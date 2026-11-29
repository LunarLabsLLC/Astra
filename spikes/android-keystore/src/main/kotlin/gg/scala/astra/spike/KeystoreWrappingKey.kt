package gg.scala.astra.spike

import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import gg.scala.astra.ffi.DeviceKeyException
import gg.scala.astra.ffi.ProtectionLevel
import gg.scala.astra.ffi.WrappingKey
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec

/**
 * @author Luna
 * @date 2026-11-28
 */
class KeystoreWrappingKey(
    private val alias: String,
    private val authorize: (Cipher) -> Unit = {},
) : WrappingKey {
    val wraps = AtomicInteger()
    val unwraps = AtomicInteger()

    @Volatile
    var lastError: Throwable? = null

    override fun wrap(aad: ByteArray, key: ByteArray): ByteArray = guarded {
        wraps.incrementAndGet()
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, Keystore.secretKey(alias) ?: throw DeviceKeyException.Unavailable())
            authorize(cipher)
            cipher.updateAAD(aad)
            cipher.iv + cipher.doFinal(key)
        } finally {
            key.fill(0)
        }
    }

    override fun unwrap(aad: ByteArray, wrapped: ByteArray): ByteArray = guarded {
        unwraps.incrementAndGet()
        if (wrapped.size <= IV_LEN) throw DeviceKeyException.Failed()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(
            Cipher.DECRYPT_MODE,
            Keystore.secretKey(alias) ?: throw DeviceKeyException.Unavailable(),
            GCMParameterSpec(TAG_BITS, wrapped, 0, IV_LEN),
        )
        authorize(cipher)
        cipher.updateAAD(aad)
        cipher.doFinal(wrapped, IV_LEN, wrapped.size - IV_LEN)
    }

    override fun protectionLevel(): ProtectionLevel = Keystore.protectionLevel(Keystore.keyInfo(alias))

    private inline fun <T> guarded(block: () -> T): T =
        try {
            block()
        } catch (error: Throwable) {
            lastError = error
            throw when {
                error is DeviceKeyException -> error
                error.causes().any { it is KeyPermanentlyInvalidatedException } -> DeviceKeyException.Invalidated()
                error.causes().any { it is UserNotAuthenticatedException } -> DeviceKeyException.Unavailable()
                error.causes().any { it is PromptCancelled } -> DeviceKeyException.Cancelled()
                else -> DeviceKeyException.Failed()
            }
        }

    private fun Throwable.causes(): Sequence<Throwable> = generateSequence(this) { it.cause }

    private companion object {
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_LEN = 12
        const val TAG_BITS = 128
    }
}

/**
 * @author Luna
 * @date 2026-11-28
 */
class PromptCancelled(message: String) : Exception(message)
