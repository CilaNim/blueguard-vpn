package hev.htproxy

/**
 * JNI bridge to native libhev-socks5-tunnel.so (heiher/hev-socks5-tunnel).
 * Exact class/package name must match RegisterNatives in src/hev-jni.c.
 */
object TProxyService {
    init {
        System.loadLibrary("hev-socks5-tunnel")
    }

    @JvmStatic
    external fun TProxyStartService(configPath: String, fd: Int): Boolean

    @JvmStatic
    external fun TProxyStopService(): Boolean

    @JvmStatic
    external fun TProxyIsRunning(): Boolean

    @JvmStatic
    external fun TProxyGetStats(): LongArray
}
