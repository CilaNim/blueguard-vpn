use std::ffi::OsString;
use std::path::{Path, PathBuf};

const MAX_WAIT_ATTEMPTS: u32 = 30;
const SCRIPT_PREFIX: &str = "blueguard_update_";
const SCRIPT_SUFFIX: &str = ".cmd";
const TEMP_UPDATE_SUFFIX: &str = ".update.tmp";

/// Removes leftover `.old` executable backups and stale updater temp files.
/// Never panics; all filesystem errors are ignored on a best-effort basis.
pub fn cleanup_old_binaries() {
    if let Ok(current_exe) = std::env::current_exe() {
        let mut old_path = current_exe.as_os_str().to_os_string();
        old_path.push(".old");
        let _ = std::fs::remove_file(PathBuf::from(old_path));

        if let Some(exe_dir) = current_exe.parent() {
            cleanup_matching_files(exe_dir, "", TEMP_UPDATE_SUFFIX);
        }
    }

    let temp_dir = std::env::temp_dir();
    cleanup_matching_files(&temp_dir, SCRIPT_PREFIX, SCRIPT_SUFFIX);
    cleanup_matching_files(&temp_dir, "", TEMP_UPDATE_SUFFIX);
}

fn cleanup_matching_files(dir: &Path, prefix: &str, suffix: &str) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };

        let matches_prefix = prefix.is_empty() || name.starts_with(prefix);
        let matches_suffix = suffix.is_empty() || name.ends_with(suffix);
        if matches_prefix && matches_suffix {
            let path = entry.path();
            if path.is_file() {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

fn sanitize_batch_path(path: &Path) -> Result<String, String> {
    let raw = path
        .to_str()
        .ok_or_else(|| "Путь к файлу обновления содержит некорректную кодировку".to_string())?;

    if raw.is_empty() {
        return Err("Путь к файлу обновления пуст".to_string());
    }
    if raw.chars().any(|ch| matches!(ch, '"' | '\r' | '\n' | '\0')) {
        return Err("Путь к файлу обновления содержит недопустимые символы".to_string());
    }

    Ok(raw.replace('%', "%%"))
}

fn backup_path_for(target_exe: &Path) -> PathBuf {
    let mut bak: OsString = target_exe.as_os_str().to_os_string();
    bak.push(".old");
    PathBuf::from(bak)
}

/// Builds the Windows `.cmd` updater script after validating paths.
/// Returns an error if either path is empty, non-UTF-8, or contains quotes/newlines/NUL.
pub fn try_build_updater_script(
    pid: u32,
    new_file: &Path,
    target_exe: &Path,
) -> Result<String, String> {
    let src = sanitize_batch_path(new_file)?;
    let dst = sanitize_batch_path(target_exe)?;
    let bak = sanitize_batch_path(&backup_path_for(target_exe))?;

    let lines = [
        "@echo off".to_string(),
        "setlocal".to_string(),
        format!("set \"OLD_PID={pid}\""),
        format!("set \"SRC={src}\""),
        format!("set \"DST={dst}\""),
        format!("set \"BAK={bak}\""),
        String::new(),
        "set /a ATTEMPTS=0".to_string(),
        ":wait_loop".to_string(),
        "tasklist /FI \"PID eq %OLD_PID%\" 2>nul | find \"%OLD_PID%\" >nul".to_string(),
        "if errorlevel 1 goto replace".to_string(),
        "set /a ATTEMPTS+=1".to_string(),
        format!("if %ATTEMPTS% GEQ {MAX_WAIT_ATTEMPTS} goto replace"),
        "ping -n 2 127.0.0.1 >nul".to_string(),
        "goto wait_loop".to_string(),
        String::new(),
        ":replace".to_string(),
        "if exist \"%BAK%\" del /f /q \"%BAK%\" >nul 2>&1".to_string(),
        "if exist \"%DST%\" move /y \"%DST%\" \"%BAK%\" >nul".to_string(),
        "copy /y \"%SRC%\" \"%DST%\" >nul".to_string(),
        "if errorlevel 1 (".to_string(),
        "    if exist \"%BAK%\" move /y \"%BAK%\" \"%DST%\" >nul".to_string(),
        "    goto cleanup".to_string(),
        ")".to_string(),
        "del /f /q \"%SRC%\" >nul 2>&1".to_string(),
        "start \"\" \"%DST%\"".to_string(),
        String::new(),
        ":cleanup".to_string(),
        "(goto) 2>nul & del \"%~f0\"".to_string(),
    ];

    Ok(format!("{}\r\n", lines.join("\r\n")))
}

/// Builds a Windows `.cmd` updater script replacing `target_exe` with `new_file`
/// after process `pid` exits. Returns an empty string if path validation fails;
/// callers handling untrusted paths should prefer [`try_build_updater_script`].
#[allow(dead_code)]
pub fn build_updater_script(pid: u32, new_file: &Path, target_exe: &Path) -> String {
    try_build_updater_script(pid, new_file, target_exe).unwrap_or_default()
}

#[cfg(target_os = "windows")]
pub fn apply_windows_update(new_file: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const DETACHED_PROCESS: u32 = 0x0000_0008;

    if !new_file.is_file() {
        return Err("Загруженный файл обновления не найден".to_string());
    }

    let current_exe = std::env::current_exe()
        .map_err(|err| format!("Не удалось определить путь к приложению: {err}"))?;
    let pid = std::process::id();
    let script = try_build_updater_script(pid, new_file, &current_exe)?;

    let script_path = std::env::temp_dir().join(format!("{SCRIPT_PREFIX}{pid}{SCRIPT_SUFFIX}"));
    std::fs::write(&script_path, script.as_bytes())
        .map_err(|err| format!("Не удалось создать скрипт обновления: {err}"))?;

    Command::new("cmd.exe")
        .arg("/C")
        .arg(&script_path)
        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
        .spawn()
        .map_err(|err| {
            let _ = std::fs::remove_file(&script_path);
            format!("Не удалось запустить обновление: {err}")
        })?;

    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn apply_windows_update(new_file: &Path) -> Result<(), String> {
    let _ = new_file;
    Err("Автозамена .exe поддерживается только в Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_contains_wait_backup_copy_rollback_restart_and_self_delete() {
        let script = build_updater_script(
            4242,
            Path::new(r"C:\Temp\blueguard-updates\BlueGuard-1.3.5.exe"),
            Path::new(r"C:\Apps\BlueGuard\BlueGuard.exe"),
        );

        assert!(script.contains("set \"OLD_PID=4242\""));
        assert!(script.contains(r#"set "SRC=C:\Temp\blueguard-updates\BlueGuard-1.3.5.exe""#));
        assert!(script.contains(r#"set "DST=C:\Apps\BlueGuard\BlueGuard.exe""#));
        assert!(script.contains(r#"set "BAK=C:\Apps\BlueGuard\BlueGuard.exe.old""#));
        let wait_cmd = r#"tasklist /FI "PID eq %OLD_PID%" 2>nul | find "%OLD_PID%" >nul"#;
        assert!(script.contains(wait_cmd));
        assert!(script.contains("ping -n 2 127.0.0.1 >nul"));
        assert!(script.contains(r#"move /y "%DST%" "%BAK%" >nul"#));
        assert!(script.contains(r#"copy /y "%SRC%" "%DST%" >nul"#));
        assert!(script.contains("if errorlevel 1 ("));
        assert!(script.contains(r#"if exist "%BAK%" move /y "%BAK%" "%DST%" >nul"#));
        assert!(script.contains(r#"del /f /q "%SRC%" >nul 2>&1"#));
        assert!(script.contains(r#"start "" "%DST%""#));
        assert!(script.contains(r#"(goto) 2>nul & del "%~f0""#));
    }

    #[test]
    fn script_escapes_percent_signs_in_paths() {
        let script = try_build_updater_script(
            100,
            Path::new(r"C:\Temp\100%new\BlueGuard.exe"),
            Path::new(r"C:\Apps\Blue%Guard\BlueGuard.exe"),
        )
        .unwrap();

        assert!(script.contains(r#"set "SRC=C:\Temp\100%%new\BlueGuard.exe""#));
        assert!(script.contains(r#"set "DST=C:\Apps\Blue%%Guard\BlueGuard.exe""#));
        assert!(script.contains(r#"set "BAK=C:\Apps\Blue%%Guard\BlueGuard.exe.old""#));
    }

    #[test]
    fn script_rejects_quotes_and_newlines_in_paths() {
        let valid = Path::new(r"C:\Apps\BlueGuard.exe");

        assert!(try_build_updater_script(1, Path::new("C:\\bad\"path.exe"), valid).is_err());
        assert!(try_build_updater_script(1, Path::new("C:\\bad\npath.exe"), valid).is_err());
        assert!(try_build_updater_script(1, Path::new("C:\\bad\rpath.exe"), valid).is_err());
        assert!(try_build_updater_script(1, valid, Path::new("C:\\bad\"dst.exe")).is_err());
        assert!(try_build_updater_script(1, valid, Path::new("C:\\bad\ndst.exe")).is_err());
        assert!(try_build_updater_script(1, Path::new(""), valid).is_err());

        assert!(build_updater_script(1, Path::new("C:\\bad\"path.exe"), valid).is_empty());
        assert!(build_updater_script(1, valid, Path::new("C:\\bad\ndst.exe")).is_empty());
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn apply_windows_update_returns_error_on_non_windows() {
        let err = apply_windows_update(Path::new("/tmp/BlueGuard.exe")).unwrap_err();
        assert!(err.contains("только в Windows"));
    }
}
