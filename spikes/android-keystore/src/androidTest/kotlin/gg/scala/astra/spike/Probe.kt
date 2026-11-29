package gg.scala.astra.spike

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import android.hardware.biometrics.BiometricPrompt
import android.app.KeyguardManager
import android.os.Build
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import gg.scala.astra.ffi.AstraStore
import gg.scala.astra.ffi.Credential
import gg.scala.astra.ffi.DeviceKey
import gg.scala.astra.ffi.NewProtection
import java.io.File
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * @author Luna
 * @date 2026-11-28
 */
object Probe {
    const val PIN = "1234"
    val context: Context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private val seed = "android keystore spike seed 01".toByteArray()

    fun log(line: String) {
        Log.i("AstraSpike", line)
    }

    fun <T> probe(name: String, block: () -> T): T? =
        try {
            block().also { log("$name: ok $it") }
        } catch (error: Throwable) {
            log("$name: ${error.chain()}")
            null
        }

    fun Throwable.chain(): String =
        generateSequence(this) { it.cause }.joinToString(" <- ") { "${it.javaClass.name}(${it.message})" }

    fun shell(command: String): String {
        val output = InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(command)
        return ParcelFileDescriptor.AutoCloseInputStream(output).bufferedReader().readText().trim()
    }

    fun typePin() {
        shell("input text $PIN")
        shell("input keyevent 66")
    }

    fun environment() {
        val packages = context.packageManager
        val biometrics = context.getSystemService(BiometricManager::class.java)
        val keyguard = context.getSystemService(KeyguardManager::class.java)
        log("device: sdk=${Build.VERSION.SDK_INT} release=${Build.VERSION.RELEASE} fingerprint=${Build.FINGERPRINT}")
        log("device: model=${Build.MODEL} hardware=${Build.HARDWARE} qemu=${shell("getprop ro.kernel.qemu")}${shell("getprop ro.boot.qemu")}")
        log("feature: strongbox=${packages.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)} hardwareKeystore=${packages.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE)} fingerprint=${packages.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT)}")
        log("keyguard: deviceSecure=${keyguard.isDeviceSecure} keyguardSecure=${keyguard.isKeyguardSecure}")
        log("canAuthenticate: strong=${biometrics.canAuthenticate(BIOMETRIC_STRONG)} credential=${biometrics.canAuthenticate(DEVICE_CREDENTIAL)} strongOrCredential=${biometrics.canAuthenticate(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)}")
        log("keymint: ${shell("getprop ro.hardware.keystore")} ${shell("getprop ro.boot.verifiedbootstate")} ${shell("service list").lines().filter { "keymint" in it.lowercase() }}")
    }

    fun authBound(timeout: Int, type: Int, invalidate: Boolean? = null): KeyGenParameterSpec.Builder.() -> Unit = {
        setUserAuthenticationRequired(true)
        setUserAuthenticationParameters(timeout, type)
        invalidate?.let { setInvalidatedByBiometricEnrollment(it) }
    }

    fun encryptWithoutPrompt(alias: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, Keystore.secretKey(alias) ?: error("no key $alias"))
        return "doFinal ${cipher.doFinal(ByteArray(32)).size} bytes"
    }

    fun attestation(): String {
        val alias = "attestation-probe"
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, Keystore.PROVIDER).apply {
            initialize(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge("astra spike".toByteArray())
                    .build(),
            )
        }.generateKeyPair()
        val chain = Keystore.store().getCertificateChain(alias).map { it as X509Certificate }
        val extension = chain.first().getExtensionValue("1.3.6.1.4.1.11129.2.1.17")
        val octets = der(extension, 0)
        var offset = der(extension, octets.first).first
        val fields = List(4) {
            val (start, end) = der(extension, offset)
            offset = end
            BigInteger(extension.copyOfRange(start, end)).toInt()
        }
        val root = chain.last()
        val rootKey = MessageDigest.getInstance("SHA-256").digest(root.publicKey.encoded).joinToString("") { "%02x".format(it) }
        Keystore.store().deleteEntry(alias)
        return "attestationVersion=${fields[0]} attestationSecurityLevel=${fields[1]} keyMintVersion=${fields[2]} " +
            "keyMintSecurityLevel=${fields[3]} chainLength=${chain.size} root=\"${root.subjectX500Principal.name}\" rootSpkiSha256=$rootKey"
    }

    private fun der(bytes: ByteArray, at: Int): Pair<Int, Int> {
        var length = bytes[at + 1].toInt() and 0xff
        var start = at + 2
        if (length and 0x80 != 0) {
            val count = length and 0x7f
            length = 0
            repeat(count) { length = (length shl 8) or (bytes[start++].toInt() and 0xff) }
        }
        return start to start + length
    }

    fun vaultFile(name: String): String = File(context.filesDir, "$name.sqlite").path

    fun create(name: String, key: KeystoreWrappingKey, prompt: Prompt? = null): AstraStore {
        File(context.filesDir, "$name.sqlite").delete()
        val store = AstraStore(vaultFile(name))
        step("$name create", key, prompt) { store.create(NewProtection.Device(DeviceKey.Wrapping(key))) }.getOrThrow()
        File(context.filesDir, "$name.rk").writeText(store.takeNewRecoveryKey()!!.grouped())
        val personal = store.vaults().single { it.personal }.id
        val uri = "otpauth://totp/Forge:luna?secret=${base32(seed)}&issuer=Forge".toByteArray()
        step("$name add", key, prompt) { store.addFromUri(personal, uri, false) }.getOrThrow()
        checkCode(store)
        log("$name deviceProtection=${store.deviceProtection()}")
        return store
    }

    fun unlock(name: String, store: AstraStore, key: KeystoreWrappingKey, prompt: Prompt? = null): Result<Unit> =
        step("$name unlock", key, prompt) {
            store.unlock(Credential.Device(DeviceKey.Wrapping(key)))
            checkCode(store)
            log("$name deviceProtection=${store.deviceProtection()} needsDeviceEnrolment=${store.needsDeviceEnrolment()}")
            store.lock()
        }

    fun recoveryKey(name: String): ByteArray = File(context.filesDir, "$name.rk").readText().toByteArray()

    fun <T> step(name: String, key: KeystoreWrappingKey, prompt: Prompt?, block: () -> T): Result<T> {
        val wraps = key.wraps.get()
        val unwraps = key.unwraps.get()
        val prompts = prompt?.count?.get() ?: 0
        key.lastError = null
        val started = SystemClock.elapsedRealtime()
        val result = runCatching(block)
        log(
            "$name: ${result.fold({ "ok" }, { it.chain() })} wraps=${key.wraps.get() - wraps} " +
                "unwraps=${key.unwraps.get() - unwraps} prompts=${(prompt?.count?.get() ?: 0) - prompts} " +
                "ms=${SystemClock.elapsedRealtime() - started} keyError=${key.lastError?.chain()}",
        )
        return result
    }

    fun checkCode(store: AstraStore) {
        val personal = store.vaults().single { it.personal }.id
        val entry = store.entries(personal).single()
        val code = store.currentCode(personal, entry.id).code
        val now = System.currentTimeMillis() / 1000
        check(code in (-1..1).map { totp(seed, now + it * 30) }) { "unexpected code" }
    }

    private fun totp(secret: ByteArray, unixSeconds: Long): String {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(secret, "HmacSHA1"))
        val digest = mac.doFinal(ByteBuffer.allocate(8).putLong(unixSeconds / 30).array())
        val offset = digest.last().toInt() and 0x0f
        val binary = ByteBuffer.wrap(digest, offset, 4).int and 0x7fffffff
        return (binary % 1_000_000).toString().padStart(6, '0')
    }

    private fun base32(bytes: ByteArray): String {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        val bits = bytes.joinToString("") { (it.toInt() and 0xff).toString(2).padStart(8, '0') }
        return bits.chunked(5).joinToString("") { alphabet[it.padEnd(5, '0').toInt(2)].toString() }
    }
}

/**
 * @author Luna
 * @date 2026-11-28
 */
class Prompt(
    private val scenario: ActivityScenario<ProbeActivity>,
    private val input: () -> Unit = Probe::typePin,
) {
    val count = AtomicInteger()

    fun authenticate(authenticators: Int, cipher: Cipher? = null): String {
        count.incrementAndGet()
        val done = CountDownLatch(1)
        var outcome = "timed out"
        val signal = CancellationSignal()
        scenario.onActivity { activity ->
            val builder = BiometricPrompt.Builder(activity)
                .setTitle("Astra keystore spike")
                .setAllowedAuthenticators(authenticators)
            if (authenticators and DEVICE_CREDENTIAL == 0) {
                builder.setNegativeButton("Cancel", activity.mainExecutor) { _, _ -> }
            }
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    outcome = "succeeded type=${result.authenticationType}"
                    done.countDown()
                }

                override fun onAuthenticationError(code: Int, message: CharSequence) {
                    outcome = "error $code $message"
                    done.countDown()
                }
            }
            try {
                if (cipher == null) {
                    builder.build().authenticate(signal, activity.mainExecutor, callback)
                } else {
                    builder.build().authenticate(BiometricPrompt.CryptoObject(cipher), signal, activity.mainExecutor, callback)
                }
            } catch (error: Exception) {
                outcome = "threw ${error.javaClass.name}: ${error.message}"
                done.countDown()
            }
        }
        for (attempt in 1..2) {
            if (done.await(2500, TimeUnit.MILLISECONDS)) break
            input()
            if (done.await(8, TimeUnit.SECONDS)) break
        }
        if (!done.await(10, TimeUnit.SECONDS)) signal.cancel()
        Probe.log("prompt ${count.get()} authenticators=$authenticators crypto=${cipher != null}: $outcome")
        return outcome
    }

    fun authorizer(authenticators: Int): (Cipher) -> Unit = { cipher ->
        val outcome = authenticate(authenticators, cipher)
        if (!outcome.startsWith("succeeded")) throw PromptCancelled(outcome)
    }
}
