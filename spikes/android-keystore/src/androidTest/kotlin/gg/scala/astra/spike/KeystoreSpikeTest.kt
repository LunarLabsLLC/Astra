package gg.scala.astra.spike

import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import android.os.SystemClock
import android.security.keystore.KeyProperties.AUTH_BIOMETRIC_STRONG
import android.security.keystore.KeyProperties.AUTH_DEVICE_CREDENTIAL
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import gg.scala.astra.ffi.AstraStore
import gg.scala.astra.ffi.Credential
import gg.scala.astra.ffi.DeviceKey
import gg.scala.astra.ffi.DeviceKeyException
import gg.scala.astra.ffi.ProtectionLevel
import gg.scala.astra.ffi.WrappingKey
import gg.scala.astra.spike.Probe.authBound
import gg.scala.astra.spike.Probe.chain
import gg.scala.astra.spike.Probe.log
import gg.scala.astra.spike.Probe.probe
import java.util.regex.Pattern
import javax.crypto.Cipher
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * @author Luna
 * @date 2026-11-28
 */
@RunWith(AndroidJUnit4::class)
class KeystoreSpikeTest {
    private val strongOrCredential = AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL
    private val promptStrongOrCredential = BIOMETRIC_STRONG or DEVICE_CREDENTIAL

    private val keys: Map<String, android.security.keystore.KeyGenParameterSpec.Builder.() -> Unit> = mapOf(
        "per-use" to authBound(0, strongOrCredential),
        "per-use-keep" to authBound(0, strongOrCredential, invalidate = false),
        "timed" to authBound(10, strongOrCredential, invalidate = false),
        "credential-only" to authBound(0, AUTH_DEVICE_CREDENTIAL),
        "biometric-only" to authBound(0, AUTH_BIOMETRIC_STRONG),
        "legacy-timed" to {
            setUserAuthenticationRequired(true)
            @Suppress("DEPRECATION")
            setUserAuthenticationValidityDurationSeconds(10)
        },
        "legacy-per-use" to {
            setUserAuthenticationRequired(true)
            @Suppress("DEPRECATION")
            setUserAuthenticationValidityDurationSeconds(-1)
        },
    )

    @Test
    fun a_noLockScreen() {
        Probe.environment()
        probe("strongbox key") { Keystore.generate("a-strongbox", strongBox = true).let { Keystore.describe(Keystore.keyInfo("a-strongbox")) } }
        probe("attestation") { Probe.attestation() }
        keys.forEach { (alias, spec) ->
            probe("auth-bound key without lock screen: $alias") {
                Keystore.generate("a-$alias", configure = spec)
                Keystore.describe(Keystore.keyInfo("a-$alias"))
            }
        }

        Keystore.generate("plain")
        val info = Keystore.keyInfo("plain")
        val level = Keystore.protectionLevel(info)
        log("plain keyInfo: ${Keystore.describe(info)} mapped=$level")
        val key = KeystoreWrappingKey("plain")
        val store = Probe.create("plain", key)
        assertEquals(level, store.deviceProtection())
        store.lock()

        Keystore.generate("plain-other")
        val other = KeystoreWrappingKey("plain-other")
        val refused = Probe.step("plain unlock with another keystore key", other, null) {
            store.unlock(Credential.Device(DeviceKey.Wrapping(other)))
        }
        assertTrue(refused.isFailure)
        assertTrue(store.isLocked())

        Probe.unlock("plain", store, key).getOrThrow()
        Probe.step("plain recovery key unlock", key, null) {
            store.unlock(Credential.RecoveryKey(Probe.recoveryKey("plain")))
        }.getOrThrow()
        assertNull(store.deviceProtection())
        Probe.step("plain enrol device", key, null) { store.enrolDevice(DeviceKey.Wrapping(key)) }.getOrThrow()
        assertEquals(level, store.deviceProtection())
        probe("plain replace recovery key with the device key (level $level)") {
            store.replaceRecoveryKey(Credential.Device(DeviceKey.Wrapping(key))).let { "allowed" }
        }
        store.lock()
        Probe.unlock("plain", store, key).getOrThrow()
        store.close()

        val throwing = object : WrappingKey by key {
            override fun protectionLevel(): ProtectionLevel = throw DeviceKeyException.Unavailable()
        }
        java.io.File(Probe.vaultFile("throwing-level")).delete()
        val fallback = AstraStore(Probe.vaultFile("throwing-level"))
        fallback.create(gg.scala.astra.ffi.NewProtection.Device(DeviceKey.Wrapping(throwing)))
        log("protectionLevel throws: core deviceProtection=${fallback.deviceProtection()}")
        assertEquals(ProtectionLevel.SOFTWARE, fallback.deviceProtection())
        fallback.close()
    }

    @Test
    fun b1_pinKeys() {
        Probe.environment()
        keys.forEach { (alias, spec) ->
            probe("auth-bound key with PIN: $alias") {
                Keystore.generate(alias, configure = spec)
                Keystore.describe(Keystore.keyInfo(alias))
            }
        }
    }

    @Test
    fun b2_afterKeyguardUnlock() {
        keys.keys.forEach { alias ->
            probe("use right after keyguard PIN unlock, no prompt: $alias") { Probe.encryptWithoutPrompt(alias) }
        }
    }

    @Test
    fun b3_prompts() {
        SystemClock.sleep(11_000)
        keys.keys.forEach { alias ->
            probe("use with no recent authentication: $alias") { Probe.encryptWithoutPrompt(alias) }
        }
        ActivityScenario.launch(ProbeActivity::class.java).use { scenario ->
            val prompt = Prompt(scenario)

            probe("one CryptoObject, two ciphers") {
                val secret = Keystore.secretKey("per-use-keep")!!
                val first = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, secret) }
                val second = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, secret) }
                val outcome = prompt.authenticate(promptStrongOrCredential, first)
                val third = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, secret) }
                listOf(first, second, third).mapIndexed { index, cipher ->
                    "cipher${index + 1}=" + runCatching { cipher.doFinal(ByteArray(32)).size.toString() }.fold({ it }, { it.chain() })
                }.joinToString("; ", prefix = "prompt=$outcome; ")
            }
            probe("prompt with BIOMETRIC_STRONG only, no biometric enrolled") { prompt.authenticate(BIOMETRIC_STRONG) }
            probe("CryptoObject on a credential-only key, DEVICE_CREDENTIAL prompt") {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, Keystore.secretKey("credential-only")) }
                "prompt=${prompt.authenticate(DEVICE_CREDENTIAL, cipher)} doFinal=${cipher.doFinal(ByteArray(32)).size}"
            }

            listOf("per-use-keep", "per-use").forEach { alias ->
                val key = KeystoreWrappingKey(alias, prompt.authorizer(promptStrongOrCredential))
                val store = Probe.create(alias, key, prompt).apply { lock() }
                Probe.unlock(alias, store, key, prompt).getOrThrow()
                store.close()
            }
            KeystoreWrappingKey("credential-only", prompt.authorizer(DEVICE_CREDENTIAL)).let { key ->
                val store = Probe.create("credential-only", key, prompt).apply { lock() }
                Probe.unlock("credential-only", store, key, prompt).getOrThrow()
                store.close()
            }

            val timed = KeystoreWrappingKey("timed")
            log("timed prompt without CryptoObject: ${prompt.authenticate(promptStrongOrCredential)}")
            val store = Probe.create("timed", timed, prompt).apply { lock() }
            Probe.unlock("timed", store, timed, prompt).getOrThrow()
            SystemClock.sleep(11_000)
            Probe.unlock("timed after 11 s", store, timed, prompt)
            log("timed prompt again: ${prompt.authenticate(promptStrongOrCredential)}")
            Probe.unlock("timed after a new prompt", store, timed, prompt).getOrThrow()
            store.close()
        }
    }

    @Test
    fun c0_enrolFingerprint() {
        val device = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())
        val biometrics = Probe.context.getSystemService(BiometricManager::class.java)
        val before = biometrics.canAuthenticate(BIOMETRIC_STRONG)
        Probe.shell("am start -a android.settings.FINGERPRINT_ENROLL")
        val buttons = Pattern.compile("(?i)(I agree|Agree|More|Next|Start|Done|OK|Continue|Got it|Accept)")
        val deadline = SystemClock.elapsedRealtime() + 150_000
        var seen = ""
        while (SystemClock.elapsedRealtime() < deadline) {
            val texts = device.findObjects(By.textContains("")).mapNotNull { it.text }.filter { it.isNotBlank() }.joinToString(" | ")
            if (texts != seen) {
                log("enrolment screen: $texts")
                seen = texts
            }
            if (texts.contains("PIN", ignoreCase = true) && device.findObject(By.focused(true)) != null && device.findObject(By.clazz("android.widget.EditText")) != null) {
                Probe.typePin()
            } else {
                device.findObject(By.text(buttons).clickable(true))?.click()
                    ?: device.findObject(By.text(buttons))?.click()
            }
            if (biometrics.canAuthenticate(BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS && texts.contains("added", ignoreCase = true)) break
            SystemClock.sleep(1500)
        }
        log("fingerprint enrolment: canAuthenticate(strong) before=$before after=${biometrics.canAuthenticate(BIOMETRIC_STRONG)}")
        Probe.shell("input keyevent 3")
        assertEquals(BiometricManager.BIOMETRIC_SUCCESS, biometrics.canAuthenticate(BIOMETRIC_STRONG))
    }

    @Test
    fun c1_afterEnrolment() {
        Probe.environment()
        keysAfterChange("after first fingerprint")
        probe("biometric-only key after enrolment") {
            Keystore.generate("biometric-only-2", configure = authBound(0, AUTH_BIOMETRIC_STRONG))
            Keystore.describe(Keystore.keyInfo("biometric-only-2"))
        }
        probe("per-use key after enrolment") {
            Keystore.generate("per-use-2", configure = authBound(0, strongOrCredential))
            Keystore.describe(Keystore.keyInfo("per-use-2"))
        }
        ActivityScenario.launch(ProbeActivity::class.java).use { scenario ->
            val pin = Prompt(scenario)
            val finger = Prompt(scenario) {}
            listOf("per-use-keep", "per-use", "credential-only").forEach { alias ->
                val store = AstraStore(Probe.vaultFile(alias))
                val key = KeystoreWrappingKey(alias, pin.authorizer(DEVICE_CREDENTIAL))
                Probe.unlock("$alias with PIN after enrolment", store, key, pin)
                store.close()
            }
            AstraStore(Probe.vaultFile("per-use-keep")).let { store ->
                val key = KeystoreWrappingKey("per-use-keep", finger.authorizer(BIOMETRIC_STRONG))
                Probe.unlock("per-use-keep with fingerprint", store, key, finger)
                store.close()
            }
            AstraStore(Probe.vaultFile("per-use")).let { store ->
                val key = KeystoreWrappingKey("per-use", pin.authorizer(DEVICE_CREDENTIAL))
                if (Probe.unlock("per-use retry", store, key, pin).isFailure) {
                    store.unlock(Credential.RecoveryKey(Probe.recoveryKey("per-use")))
                    log("per-use recovery key unlock: ok needsDeviceEnrolment=${store.needsDeviceEnrolment()}")
                    Keystore.store().deleteEntry("per-use")
                    Keystore.generate("per-use", configure = authBound(0, strongOrCredential, invalidate = false))
                    val fresh = KeystoreWrappingKey("per-use", finger.authorizer(BIOMETRIC_STRONG))
                    Probe.step("per-use re-enrol with a new key", fresh, finger) { store.enrolDevice(DeviceKey.Wrapping(fresh)) }
                    store.lock()
                    Probe.unlock("per-use after re-enrolment", store, fresh, finger)
                }
                store.close()
            }
        }
    }

    @Test
    fun c2_afterSecondFingerprint() {
        Probe.environment()
        keysAfterChange("after second fingerprint")
        ActivityScenario.launch(ProbeActivity::class.java).use { scenario ->
            val prompts = mapOf(DEVICE_CREDENTIAL to Prompt(scenario), BIOMETRIC_STRONG to Prompt(scenario) {})
            listOf(
                "per-use-2" to DEVICE_CREDENTIAL,
                "per-use-2" to BIOMETRIC_STRONG,
                "biometric-only-2" to BIOMETRIC_STRONG,
            ).forEach { (alias, authenticators) ->
                probe("$alias after second fingerprint, prompt $authenticators") {
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, Keystore.secretKey(alias)) }
                    "prompt=${prompts.getValue(authenticators).authenticate(authenticators, cipher)} doFinal=${cipher.doFinal(ByteArray(32)).size}"
                }
            }
        }
    }

    @Test
    fun d_afterPinCleared() {
        Probe.environment()
        keysAfterChange("after PIN removed")
        listOf("biometric-only-2", "per-use-2").forEach { alias ->
            probe("$alias after PIN removed, init") { initEncrypt(alias) }
        }
        listOf("per-use-keep", "timed").forEach { alias ->
            val store = AstraStore(Probe.vaultFile(alias))
            Probe.unlock("$alias after PIN removed", store, KeystoreWrappingKey(alias))
            probe("$alias recovery key unlock after PIN removed") {
                store.unlock(Credential.RecoveryKey(Probe.recoveryKey(alias)))
                "needsDeviceEnrolment=${store.needsDeviceEnrolment()}"
            }
            store.close()
        }
        AstraStore(Probe.vaultFile("plain")).let { store ->
            Probe.unlock("plain after PIN removed", store, KeystoreWrappingKey("plain")).getOrThrow()
            store.close()
        }
    }

    private fun keysAfterChange(label: String) {
        (keys.keys + "plain").forEach { alias ->
            probe("$alias $label") {
                if (Keystore.secretKey(alias) == null) "key missing" else "${initEncrypt(alias)}; ${Keystore.describe(Keystore.keyInfo(alias))}"
            }
        }
    }

    private fun initEncrypt(alias: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, Keystore.secretKey(alias) ?: return "key missing")
        return "init ok"
    }
}
