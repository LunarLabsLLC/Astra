package gg.scala.astra.core.sync

import gg.scala.astra.ffi.AstraException
import gg.scala.astra.ffi.Credential
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * @author Luna
 * @date 2026-12-03
 */
class HttpSyncTransportTest {
    private val server = "https://sync.example.com/astra"

    @Test
    fun acceptsOnlyHttpsUrlsUnderTheServer() {
        assertTrue(HttpSyncTransport.accepts(server, "$server/v1/heads"))
        assertTrue(HttpSyncTransport.accepts(server, "$server/v1/account"))
        assertTrue(HttpSyncTransport.accepts("$server/", "$server/v1/heads"))
        assertFalse(HttpSyncTransport.accepts(server, "https://evil.example.com/v1/heads"))
        assertFalse(HttpSyncTransport.accepts(server, "$server/v2/heads"))
        assertFalse(HttpSyncTransport.accepts("http://sync.example.com/astra", "http://sync.example.com/astra/v1/heads"))
        assertFalse(HttpSyncTransport.accepts(server, "$server/v1/heads#fragment"))
        assertFalse(HttpSyncTransport.accepts(server, "$server/v1/he ads"))
    }

    @Test
    fun checksServerAddresses() {
        assertNull(SyncText.addressError(SyncText.DEFAULT_SERVER))
        assertEquals("The server address must start with https://.", SyncText.addressError("http://example.com"))
        assertEquals(
            "Enter only the server address, without a username, query or fragment.",
            SyncText.addressError("https://user@example.com"),
        )
    }

    @Test
    fun pairingDistinguishesAWrongPasswordOrKeyFromAnExpiredScan() {
        val password = Credential.Password(byteArrayOf())
        val key = Credential.RecoveryKey(byteArrayOf())
        assertEquals("That password isn’t right.", SyncText.pairingFailure(AstraException.WrongCredential(), server, password))
        for (error in listOf(AstraException.WrongCredential(), AstraException.RecoveryKeyMistyped(), AstraException.InvalidInput())) {
            assertEquals("That Recovery Key isn’t right. Check each group against your copy.", SyncText.pairingFailure(error, server, key))
        }
        assertTrue(SyncText.pairingFailure(AstraException.PairingExpired(), server, key).contains("expired"))
        assertEquals(
            "The new device may already have been added. Try again to finish pairing.",
            SyncText.pairingFailure(AstraException.PairingIncomplete(), server, password),
        )
    }

    @Test
    fun formatsDeleteAccountErrors() {
        assertEquals(
            "This server doesn’t support deleting sync accounts.",
            SyncText.deleteFailure(AstraException.Unsupported(), server),
        )
        assertEquals(
            "This phone was revoked. Delete the sync account from another device.",
            SyncText.deleteFailure(AstraException.DeviceRevoked(), server),
        )
    }

    @Test
    fun encodesMailboxSecretsAsBase64Url() {
        assertEquals("-_8", HttpSyncTransport.base64Url(byteArrayOf(0xfb.toByte(), 0xff.toByte())))
    }
}
