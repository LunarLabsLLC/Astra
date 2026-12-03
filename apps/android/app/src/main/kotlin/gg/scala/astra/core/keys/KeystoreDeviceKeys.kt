package gg.scala.astra.core.keys

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_WEAK
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import androidx.fragment.app.FragmentActivity
import gg.scala.astra.ffi.DeviceKey
import gg.scala.astra.ffi.DeviceKeyException
import java.security.KeyStore
import java.util.UUID
import javax.crypto.KeyGenerator
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext

/**
 * @author Luna
 * @date 2026-12-03
 */
class KeystoreDeviceKeys(context: Context) : DeviceKeys {
    private val prefs = context.getSharedPreferences("device-key", Context.MODE_PRIVATE)
    private val strongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

    @Volatile
    var activity: FragmentActivity? = null

    override val method: UnlockMethod?
        get() = prefs.getString(METHOD, null)?.let { runCatching { UnlockMethod.valueOf(it) }.getOrNull() }

    override fun stage(method: UnlockMethod): StagedKey {
        val alias = "astra-device-" + UUID.randomUUID()
        generate(alias, method)
        return StagedKey(alias, method, DeviceKey.Wrapping(KeystoreWrappingKey(alias)))
    }

    override fun commit(staged: StagedKey) {
        val previous = prefs.getString(ALIAS, null)
        check(prefs.edit().putString(ALIAS, staged.alias).putString(METHOD, staged.method.name).commit())
        if (previous != null && previous != staged.alias) runCatching { keyStore().deleteEntry(previous) }
    }

    override fun discard(staged: StagedKey) {
        runCatching { keyStore().deleteEntry(staged.alias) }
    }

    override fun load(): DeviceKey? {
        val alias = prefs.getString(ALIAS, null) ?: return null
        if (!keyStore().containsAlias(alias)) return null
        return DeviceKey.Wrapping(KeystoreWrappingKey(alias))
    }

    override fun delete() {
        prefs.getString(ALIAS, null)?.let { alias -> runCatching { keyStore().deleteEntry(alias) } }
        prefs.edit { clear() }
    }

    override suspend fun authenticate(reason: String, method: UnlockMethod) = withContext(Dispatchers.Main) {
        val host = activity ?: throw DeviceKeyException.Unavailable()
        suspendCancellableCoroutine { continuation ->
            val prompt = BiometricPrompt(
                host,
                ContextCompat.getMainExecutor(host),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        if (continuation.isActive) continuation.resume(Unit)
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        if (continuation.isActive) continuation.resumeWithException(promptError(errorCode))
                    }
                },
            )
            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle(reason)
                .setAllowedAuthenticators(authenticators(method))
                .setConfirmationRequired(false)
                .build()
            continuation.invokeOnCancellation { prompt.cancelAuthentication() }
            prompt.authenticate(info)
        }
    }

    private fun generate(alias: String, method: UnlockMethod) {
        if (strongBox) {
            try {
                return generate(alias, method, true)
            } catch (_: StrongBoxUnavailableException) {
            }
        }
        generate(alias, method, false)
    }

    @Suppress("DEPRECATION")
    private fun generate(alias: String, method: UnlockMethod, strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(true)
            .setIsStrongBoxBacked(strongBox)
            .apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    val types = if (method == UnlockMethod.SCREEN_LOCK) {
                        KeyProperties.AUTH_DEVICE_CREDENTIAL
                    } else {
                        KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                    }
                    setUserAuthenticationParameters(AUTH_SECONDS, types)
                } else {
                    setUserAuthenticationValidityDurationSeconds(AUTH_SECONDS)
                }
            }
            .build()
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KeystoreWrappingKey.PROVIDER)
            .apply { init(spec) }
            .generateKey()
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(KeystoreWrappingKey.PROVIDER).apply { load(null) }

    companion object {
        private const val ALIAS = "alias"
        private const val METHOD = "method"
        private const val AUTH_SECONDS = 15

        val screenLockOnlySupported: Boolean
            get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R

        fun authenticators(method: UnlockMethod): Int = when {
            Build.VERSION.SDK_INT < Build.VERSION_CODES.R -> BIOMETRIC_WEAK or DEVICE_CREDENTIAL
            method == UnlockMethod.SCREEN_LOCK -> DEVICE_CREDENTIAL
            else -> BIOMETRIC_STRONG or DEVICE_CREDENTIAL
        }

        private fun promptError(code: Int): DeviceKeyException = when (code) {
            BiometricPrompt.ERROR_USER_CANCELED,
            BiometricPrompt.ERROR_CANCELED,
            BiometricPrompt.ERROR_NEGATIVE_BUTTON,
            -> DeviceKeyException.Cancelled()
            BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL -> DeviceKeyException.Invalidated()
            else -> DeviceKeyException.Unavailable()
        }
    }
}
