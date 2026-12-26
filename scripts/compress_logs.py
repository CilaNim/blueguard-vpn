#!/usr/bin/env python3
"""Compress exported BlueGuard VPN or CI logs in-process via headroom-ai.

Preserves ERROR, FATAL, and PANIC lines without network calls.
Reports exact tokens_before, tokens_after, and tokens_saved.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

os.environ.setdefault("HEADROOM_OFFLINE", "1")


CRITICAL_MARKERS = ("ERROR", "FATAL", "PANIC")


def read_log_input(path_arg: str | None) -> str:
    if path_arg is None or path_arg == "-":
        return sys.stdin.read()
    path = Path(path_arg)
    if not path.is_file():
        raise FileNotFoundError(f"Log file not found: {path}")
    return path.read_text(encoding="utf-8", errors="replace")


def extract_tool_text(messages: list[dict]) -> str:
    parts: list[str] = []
    for msg in messages:
        if msg.get("role") == "tool":
            content = msg.get("content", "")
            if isinstance(content, str):
                parts.append(content)
            else:
                parts.append(json.dumps(content, ensure_ascii=False))
    return "\n".join(parts)


def count_critical_lines(text: str) -> dict[str, int]:
    counts = {marker: 0 for marker in CRITICAL_MARKERS}
    for line in text.splitlines():
        upper = line.upper()
        for marker in CRITICAL_MARKERS:
            if marker in upper:
                counts[marker] += 1
    return counts


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compress VPN or CI logs using headroom-ai (offline mode)."
    )
    parser.add_argument(
        "log_file",
        nargs="?",
        default="-",
        help="Path to log file, or '-' / omit to read from stdin.",
    )
    parser.add_argument(
        "--model",
        default="gpt-4o",
        help="Target tokenizer/model name passed to headroom.compress (default: gpt-4o).",
    )
    parser.add_argument(
        "--output",
        help="Optional file path to write the compressed log content.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print token metrics and critical-line checks as JSON.",
    )
    args = parser.parse_args()

    try:
        from headroom import compress
    except ImportError:
        print(
            "headroom-ai is not installed. Install it with:\n"
            "  pip install headroom-ai",
            file=sys.stderr,
        )
        return 1

    try:
        raw_log = read_log_input(args.log_file)
    except OSError as exc:
        print(f"Failed to read input: {exc}", file=sys.stderr)
        return 1

    if not raw_log.strip():
        print("Input log is empty.", file=sys.stderr)
        return 1

    # Put logs in a tool message so headroom compresses them by default.
    messages = [
        {
            "role": "user",
            "content": "Inspect the attached BlueGuard VPN or CI log for failures.",
        },
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {
                    "id": "log_read_1",
                    "type": "function",
                    "function": {"name": "read_logs", "arguments": "{}"},
                }
            ],
        },
        {
            "role": "tool",
            "tool_call_id": "log_read_1",
            "content": raw_log,
        },
    ]

    result = compress(messages, model=args.model)
    compressed_text = extract_tool_text(result.messages)

    before_markers = count_critical_lines(raw_log)
    after_markers = count_critical_lines(compressed_text)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(compressed_text, encoding="utf-8")

    summary = {
        "model": args.model,
        "headroom_offline": os.environ.get("HEADROOM_OFFLINE"),
        "tokens_before": result.tokens_before,
        "tokens_after": result.tokens_after,
        "tokens_saved": result.tokens_saved,
        "critical_lines_before": before_markers,
        "critical_lines_after": after_markers,
    }

    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print(f"tokens_before: {result.tokens_before}")
        print(f"tokens_after:  {result.tokens_after}")
        print(f"tokens_saved:  {result.tokens_saved}")
        for marker in CRITICAL_MARKERS:
            print(
                f"{marker}: before={before_markers[marker]} after={after_markers[marker]}"
            )
        if not args.output:
            print("--- compressed ---")
            print(compressed_text)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
