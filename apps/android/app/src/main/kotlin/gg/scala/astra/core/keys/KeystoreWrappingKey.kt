package gg.scala.astra.core.keys

import android.os.Build
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import gg.scala.astra.ffi.DeviceKeyException
import gg.scala.astra.ffi.ProtectionLevel
import gg.scala.astra.ffi.WrappingKey
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * @author Luna
 * @date 2026-12-03
 */
class KeystoreWrappingKey(private val alias: String) : WrappingKey {

    override fun wrap(aad: ByteArray, key: ByteArray): ByteArray = guarded {
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey())
            cipher.updateAAD(aad)
            cipher.iv + cipher.doFinal(key)
        } finally {
            key.fill(0)
        }
    }

    override fun unwrap(aad: ByteArray, wrapped: ByteArray): ByteArray = guarded {
        if (wrapped.size <= IV_LEN) throw DeviceKeyException.Failed()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(TAG_BITS, wrapped, 0, IV_LEN))
        cipher.updateAAD(aad)
        cipher.doFinal(wrapped, IV_LEN, wrapped.size - IV_LEN)
    }

    override fun protectionLevel(): ProtectionLevel = guarded {
        val key = secretKey()
        val info = SecretKeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java) as KeyInfo
        level(info)
    }

    private fun secretKey(): SecretKey =
        KeyStore.getInstance(PROVIDER).apply { load(null) }.getKey(alias, null) as? SecretKey
            ?: throw DeviceKeyException.Invalidated()

    private inline fun <T> guarded(block: () -> T): T =
        try {
            block()
        } catch (error: Throwable) {
            val causes = generateSequence(error) { it.cause }
            throw when {
                error is DeviceKeyException -> error
                causes.any { it is KeyPermanentlyInvalidatedException } -> DeviceKeyException.Invalidated()
                causes.any { it is UserNotAuthenticatedException } -> DeviceKeyException.Unavailable()
                else -> DeviceKeyException.Failed()
            }
        }

    companion object {
        const val PROVIDER = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val IV_LEN = 12
        private const val TAG_BITS = 128

        @Suppress("DEPRECATION")
        fun level(info: KeyInfo): ProtectionLevel =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> ProtectionLevel.STRONG_BOX
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> ProtectionLevel.TEE
                    else -> ProtectionLevel.SOFTWARE
                }
            } else if (info.isInsideSecureHardware) {
                ProtectionLevel.TEE
            } else {
                ProtectionLevel.SOFTWARE
            }
    }
}
