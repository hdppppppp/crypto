package com.tideengine.mobile.api

/** JNI 类名属于原生 ABI，禁止混淆、改名或插桩；句柄不能作为用户身份凭证。 */
internal object NoiseNative {
    init {
        System.getProperty("tide.noise.jni")?.let { System.load(it) } ?: System.loadLibrary("tide_transport")
    }

    external fun clientNew(publicKey: ByteArray): Int
    external fun clientHello(handle: Int): ByteArray
    external fun clientFinish(handle: Int, reply: ByteArray)
    external fun seal(handle: Int, seq: Int, message: ByteArray): ByteArray
    external fun open(handle: Int, seq: Int, packet: ByteArray): ByteArray
    external fun isDebuggerAttached(): Boolean
    external fun free(handle: Int)
}
