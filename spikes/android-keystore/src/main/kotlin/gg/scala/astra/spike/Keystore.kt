package gg.scala.astra.spike

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import gg.scala.astra.ffi.ProtectionLevel
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * @author Luna
 * @date 2026-11-28
 */
object Keystore {
    const val PROVIDER = "AndroidKeyStore"

    fun store(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    fun secretKey(alias: String): SecretKey? = store().getKey(alias, null) as? SecretKey

    fun generate(
        alias: String,
        strongBox: Boolean = false,
        configure: KeyGenParameterSpec.Builder.() -> Unit = {},
    ): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .setIsStrongBoxBacked(strongBox)
            .apply(configure)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
            .apply { init(spec) }
            .generateKey()
    }

    fun keyInfo(alias: String): KeyInfo {
        val key = secretKey(alias) ?: error("no key $alias")
        return SecretKeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java) as KeyInfo
    }

    @Suppress("DEPRECATION")
    fun protectionLevel(info: KeyInfo): ProtectionLevel =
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

    @Suppress("DEPRECATION")
    fun describe(info: KeyInfo): String = buildString {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) append("securityLevel=${info.securityLevel} ")
        append("insideSecureHardware=${info.isInsideSecureHardware} ")
        append("origin=${info.origin} size=${info.keySize} ")
        append("authRequired=${info.isUserAuthenticationRequired} ")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) append("authType=${info.userAuthenticationType} ")
        append("authTimeout=${info.userAuthenticationValidityDurationSeconds} ")
        append("authEnforcedBySecureHardware=${info.isUserAuthenticationRequirementEnforcedBySecureHardware} ")
        append("invalidatedByBiometricEnrollment=${info.isInvalidatedByBiometricEnrollment}")
    }
}
