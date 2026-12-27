# Keep Rust JNI entry points and NativeBridge class intact.
-keep class org.blueguard.vpn.core.NativeBridge {
    native <methods>;
    static <methods>;
    *;
}

# Keep updater JNI progress callback interface and implementations intact for R8.
-keep interface org.blueguard.vpn.core.UpdateProgressCallback {
    void onProgress(int);
}
-keep class * implements org.blueguard.vpn.core.UpdateProgressCallback {
    void onProgress(int);
}

# Keep hev-socks5-tunnel JNI bridge intact for RegisterNatives.
-keep class hev.htproxy.TProxyService {
    native <methods>;
    static <methods>;
    *;
}

# Keep Kotlinx Serialization generated serializers and annotated models.
-keepattributes *Annotation*, InnerClasses, Signature
-dontnote kotlinx.serialization.AnnotationsKt

-keepclassmembers class org.blueguard.vpn.core.** {
    *** Companion;
}
-keepclasseswithmembers class org.blueguard.vpn.core.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class org.blueguard.vpn.core.**$$serializer { *; }

-keep @kotlinx.serialization.Serializable class org.blueguard.vpn.core.** { *; }

# Strip verbose debug logs from release builds.
-assumenosideeffects class android.util.Log {
    public static int d(...);
    public static int v(...);
}
