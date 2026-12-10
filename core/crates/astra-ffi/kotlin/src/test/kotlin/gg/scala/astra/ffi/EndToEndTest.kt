package gg.scala.astra.ffi

import java.nio.ByteBuffer
import java.nio.file.Files
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * @author Luna
 * @date 2026-11-28
 */
class SoftwareDeviceKey : WrappingKey {
    private val random = SecureRandom()
    private val secret = SecretKeySpec(ByteArray(32).also(random::nextBytes), "AES")
    var wraps = 0
        private set
    var unwraps = 0
        private set

    fun takeCalls(): Pair<Int, Int> = Pair(wraps, unwraps).also {
        wraps = 0
        unwraps = 0
    }

    override fun wrap(aad: ByteArray, key: ByteArray): ByteArray {
        wraps++
        val iv = ByteArray(IV_LEN).also(random::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secret, GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD(aad)
        try {
            return iv + cipher.doFinal(key)
        } finally {
            key.fill(0)
        }
    }

    override fun unwrap(aad: ByteArray, wrapped: ByteArray): ByteArray {
        unwraps++
        if (wrapped.size <= IV_LEN) throw DeviceKeyException.Failed()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(TAG_BITS, wrapped, 0, IV_LEN))
        cipher.updateAAD(aad)
        try {
            return cipher.doFinal(wrapped, IV_LEN, wrapped.size - IV_LEN)
        } catch (error: AEADBadTagException) {
            throw DeviceKeyException.Invalidated()
        }
    }

    override fun protectionLevel(): ProtectionLevel = ProtectionLevel.SOFTWARE

    private companion object {
        const val IV_LEN = 12
        const val TAG_BITS = 128
    }
}

/**
 * @author Luna
 * @date 2026-11-28
 */
class EndToEndTest {
    private val directory = Files.createTempDirectory("astra-ffi-kotlin")
    private val seed = "kotlin binding test seed 0123".toByteArray()

    @AfterTest
    fun cleanUp() {
        directory.toFile().deleteRecursively()
    }

    @Test
    fun pairingUsesTheForeignTransportOnlyAfterCodeConfirmation() {
        val serverInfoCbor = hex(
            "a7617601666c696d697473a76a6d61785f7661756c747318646b6d61785f6465766963657318326b6d" +
                "61785f7265636f7264731927106b6d61785f726571756573741a002000006b6d61785f73746f72" +
                "6167651a032000006c6d61785f656e76656c6f70651a00010000706d61785f6d61696c626f785f" +
                "626c6f621a000100006876657273696f6e7381016b636f6e6e6563745f75726c78256874747073" +
                "3a2f2f706f7274616c2e7363616c612e67672f636f6e6e6563742f61737472616b726563656970" +
                "745f6b65795820e2fe2a39b7326642827d6d82d497622cd6c297fe78270eaa436b01f086b6f3cb" +
                "6b7369676e75705f6d6f646566696e766974657570616972696e675f636f6d6d69745f72657665" +
                "616cf5",
        )
        val challengeReadCbor = hex(
            "a261760164626c6f625840" + "07".repeat(32) + "58" + "66".repeat(31),
        )
        val setupTransport = object : SyncTransport {
            override fun send(request: SyncRequest): SyncResponse = when {
                request.url.endsWith("/v1/info") -> SyncResponse(200u, serverInfoCbor)
                request.url.contains("/v1/mailboxes/") -> {
                    request.mailboxReadSecret!!.fill(0)
                    SyncResponse(200u, challengeReadCbor)
                }
                request.url.contains("/v1/pairing/reveals/") -> {
                    assertEquals(SyncMethod.POST, request.method)
                    request.mailboxReadSecret!!.fill(0)
                    SyncResponse(204u, byteArrayOf())
                }
                else -> error("unexpected request: ${request.url}")
            }
        }
        val offer = pairingOffer("https://sync.example/astra", setupTransport)
        val code = offer.pairingCode(setupTransport)!!
        val qr = offer.qr()
        assertTrue(qr.isNotEmpty())
        qr.fill(0)
        var requests = 0
        val transport = object : SyncTransport {
            override fun send(request: SyncRequest): SyncResponse {
                requests++
                assertEquals(SyncMethod.GET, request.method)
                assertTrue(request.url.startsWith("https://sync.example/astra/v1/mailboxes/"))
                assertTrue(request.body.isEmpty())
                assertEquals(null, request.proof)
                request.mailboxReadSecret!!.fill(0)
                return SyncResponse(404u, byteArrayOf())
            }
        }

        val destination = AstraStore(directory.resolve("paired.sqlite").toString())
        val protection = NewProtection.Device(DeviceKey.Wrapping(SoftwareDeviceKey()))
        assertFailsWith<AstraException.SyncIntegrity> {
            pairingAccept(offer, "", transport, destination, protection)
        }
        assertEquals(0, requests)
        assertFailsWith<AstraException.SyncHttp> {
            pairingAccept(offer, code, transport, destination, protection)
        }
        assertFalse(destination.exists())
        assertEquals(1, requests)
    }

    @Test
    fun createAddCodeLockAndUnlockWithAKotlinDeviceKey() {
        val key = SoftwareDeviceKey()
        val store = AstraStore(directory.resolve("vault.sqlite").toString())
        assertFalse(store.exists())

        store.create(NewProtection.Device(DeviceKey.Wrapping(key)))
        assertEquals(Pair(1, 1), key.takeCalls())
        val recoveryKey = store.takeNewRecoveryKey()!!
        val grouped = recoveryKey.grouped()
        assertEquals(69, grouped.length)
        assertFalse(recoveryKey.toString().contains(grouped))
        assertEquals(null, store.takeNewRecoveryKey())
        assertTrue(store.recoveryKeyDisplayed())
        assertEquals(ProtectionLevel.SOFTWARE, store.deviceProtection())

        val personal = store.vaults().single { it.personal }.id
        val uri = "otpauth://totp/Forge:luna?secret=${base32(seed)}&issuer=Forge".toByteArray()
        val added = store.addFromUri(personal, uri, false) as AddResult.Added
        uri.fill(0)

        val entry = store.entries(personal).single()
        assertEquals("Forge", entry.issuer)
        assertEquals("luna", entry.label)
        assertEquals(EntryKind.Totp(30u), entry.kind)
        assertFalse(entry.toString().contains(base32(seed)))

        val before = System.currentTimeMillis() / 1000
        val code = store.currentCode(personal, added.entryId)
        val after = System.currentTimeMillis() / 1000
        assertTrue(code.code in setOf(totp(seed, before), totp(seed, after)), code.code)
        assertTrue(code.secondsRemaining!! in 1u..30u)

        store.lock()
        assertTrue(store.isLocked())
        assertFailsWith<AstraException.Locked> { store.currentCode(personal, added.entryId) }

        assertFailsWith<AstraException.DeviceKey> {
            store.unlock(Credential.Device(DeviceKey.Wrapping(SoftwareDeviceKey())))
        }
        assertTrue(store.isLocked())

        store.unlock(Credential.Device(DeviceKey.Wrapping(key)))
        assertEquals(Pair(0, 1), key.takeCalls())
        assertFalse(store.needsDeviceEnrolment())
        assertEquals(ProtectionLevel.SOFTWARE, store.deviceProtection())
        val reopened = store.currentCode(personal, added.entryId)
        val now = System.currentTimeMillis() / 1000
        assertTrue(reopened.code in setOf(totp(seed, now - 1), totp(seed, now)), reopened.code)

        store.lock()
        store.unlock(Credential.RecoveryKey(grouped.toByteArray()))
        assertEquals(null, store.deviceProtection())
        assertTrue(store.needsDeviceEnrolment())
        store.enrolDevice(DeviceKey.Wrapping(key), null)
        assertEquals(Pair(1, 1), key.takeCalls())
        assertEquals(ProtectionLevel.SOFTWARE, store.deviceProtection())
        assertFalse(store.needsDeviceEnrolment())
        assertFailsWith<AstraException.CredentialTooWeak> {
            store.enrolDevice(DeviceKey.Wrapping(SoftwareDeviceKey()), null)
        }
        store.lock()
        store.unlock(Credential.Device(DeviceKey.Wrapping(key)))
        assertEquals(Pair(0, 1), key.takeCalls())
        store.close()
    }

    @Test
    fun previewARestoreThenApplyItWithItsTicket() {
        assertEquals(PasswordStrength.WEAK, passwordStrength("7 chars".toByteArray()))
        assertEquals(PasswordStrength.FAIR, passwordStrength("8 letter".toByteArray()))
        assertEquals(PasswordStrength.FAIR, passwordStrength("backup password".toByteArray()))

        val source = AstraStore(directory.resolve("source.sqlite").toString())
        source.create(NewProtection.Device(DeviceKey.Wrapping(SoftwareDeviceKey())))
        val recoveryKey = source.takeNewRecoveryKey()!!.grouped().toByteArray()
        val personal = source.vaults().single { it.personal }.id
        val uri = "otpauth://totp/Forge:luna?secret=${base32(seed)}&issuer=Forge".toByteArray()
        source.addFromUri(personal, uri, false)
        val password = "backup password".toByteArray()
        assertFailsWith<AstraException.CredentialTooWeak> {
            source.createBackup(BackupProtection.Password(password), null)
        }
        val backup = source.createBackup(
            BackupProtection.Password(password),
            Credential.RecoveryKey(recoveryKey),
        )
        source.close()

        val target = AstraStore(directory.resolve("target.sqlite").toString())
        target.create(NewProtection.Device(DeviceKey.Wrapping(SoftwareDeviceKey())))
        val targetPersonal = target.vaults().single { it.personal }.id
        val preview = target.previewRestore(backup, BackupCredential.Password(password))
        val item = preview.summary.items.single()
        assertEquals(RestoreOutcome.ADDED, item.outcome)
        assertEquals("Forge", item.issuer)
        assertEquals("luna", item.label)
        assertTrue(target.entries(targetPersonal).isEmpty())
        assertFailsWith<AstraException.NoPendingRestore> { target.applyRestore("stale") }

        assertEquals(preview.summary, target.applyRestore(preview.ticket))
        assertEquals("luna", target.entries(targetPersonal).single().label)
        target.close()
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

    private fun hex(value: String): ByteArray =
        ByteArray(value.length / 2) { index ->
            value.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
}
