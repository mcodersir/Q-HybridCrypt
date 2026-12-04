package qhybridcrypt

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.ptr.LongByReference
import com.sun.jna.ptr.PointerByReference
import java.io.File

interface NativeQhc : Library {
    fun qhc_hybrid_keygen(privateKey: ByteArray, privateLen: Long, publicKey: ByteArray, publicLen: Long): Int
    fun qhc_hybrid_seal(key: ByteArray, keyLen: Long, input: ByteArray, len: Long,
                        aad: ByteArray?, aadLen: Long, out: PointerByReference, outLen: LongByReference): Int
    fun qhc_hybrid_open(key: ByteArray, keyLen: Long, input: ByteArray, len: Long,
                        aad: ByteArray?, aadLen: Long, out: PointerByReference, outLen: LongByReference): Int
    fun qhc_free(out: Pointer, len: Long)
    fun qhc_error(status: Int): String
}

/** Kotlin/JVM binding for the Linux 64-bit C library. */
class HybridCrypt(libraryPath: String) {
    private val native: NativeQhc

    init {
        require(Native.SIZE_T_SIZE == 8) { "A 64-bit native size_t is required" }
        native = Native.load(File(libraryPath).absolutePath, NativeQhc::class.java)
    }

    data class Keys(val privateKey: ByteArray, val publicKey: ByteArray)

    private fun requireSuccess(status: Int) {
        if (status != 0) throw IllegalArgumentException(native.qhc_error(status))
    }

    fun keygen(): Keys {
        val privateKey = ByteArray(32)
        val publicKey = ByteArray(1216)
        requireSuccess(native.qhc_hybrid_keygen(privateKey, 32, publicKey, 1216))
        return Keys(privateKey, publicKey)
    }

    fun seal(key: ByteArray, input: ByteArray, aad: ByteArray? = null): ByteArray =
        crypt(true, key, input, aad)

    fun open(key: ByteArray, input: ByteArray, aad: ByteArray? = null): ByteArray =
        crypt(false, key, input, aad)

    private fun crypt(seal: Boolean, key: ByteArray, input: ByteArray, aad: ByteArray?): ByteArray {
        val out = PointerByReference()
        val outLen = LongByReference()
        val kn = key.size.toLong()
        val n = input.size.toLong()
        val an = aad?.size?.toLong() ?: 0L
        requireSuccess(if (seal) native.qhc_hybrid_seal(key, kn, input, n, aad, an, out, outLen)
                       else native.qhc_hybrid_open(key, kn, input, n, aad, an, out, outLen))
        val ptr = out.value
        val len = outLen.value
        try {
            return if (len == 0L) ByteArray(0) else ptr.getByteArray(0, len.toInt())
        } finally {
            native.qhc_free(ptr, len)
        }
    }
}
