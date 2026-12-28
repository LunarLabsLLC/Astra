package gg.scala.astra.core

import gg.scala.astra.core.keys.UnlockMethod
import gg.scala.astra.ffi.AstraException
import gg.scala.astra.ffi.AstraStore
import gg.scala.astra.ffi.Credential
import gg.scala.astra.ffi.DeviceKeyException
import gg.scala.astra.ffi.EntryKind
import gg.scala.astra.ffi.NoHandle
import gg.scala.astra.ffi.OtpAlgorithm
import gg.scala.astra.ffi.PairingScan
import gg.scala.astra.ffi.ProtectionLevel
import gg.scala.astra.ffi.RotationStatus
import gg.scala.astra.ffi.SyncStatus
import gg.scala.astra.ffi.SyncTransport
import gg.scala.astra.ffi.UnlockMethods
import gg.scala.astra.ffi.VaultView
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * @author Luna
 * @date 2026-12-03
 */
@OptIn(ExperimentalCoroutinesApi::class)
class AppModelTest {
    private val dispatcher = UnconfinedTestDispatcher()
    private lateinit var directory: File
    private lateinit var keys: FakeDeviceKeys
    private val copied = mutableListOf<String>()
    private var now = 1_000_000L

    @Before
    fun setUp() {
        Dispatchers.setMain(dispatcher)
        directory = Files.createTempDirectory("astra-test").toFile()
        keys = FakeDeviceKeys()
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        directory.deleteRecursively()
    }

    private fun model(): AppModel {
        val vault = File(directory, "vault.sqlite")
        return AppModel(AstraStore(vault.path), keys, vault, { copied += it }, "Test phone", dispatcher, { now })
    }

    private suspend fun created(password: String? = null): AppModel {
        val model = model()
        assertEquals(Phase.WELCOME, model.phase)
        model.beginCreating()
        model.createVault(UnlockMethod.BIOMETRY)
        password?.let { model.setFirstPassword(it.toByteArray()) }
        assertNotNull(model.pendingRecoveryKey())
        assertTrue(model.finishRecoveryKey(saved = true))
        model.enterVault()
        assertEquals(Phase.OPEN, model.phase)
        return model
    }

    private suspend fun AppModel.addGithub(): AddOutcome =
        addManual("GitHub", "me@example.com", "JBSWY3DPEHPK3PXP", EntryKind.Totp(30u), OtpAlgorithm.SHA1, 6)

    @Test
    fun createsAVaultAndShowsLiveCodes() = runTest(dispatcher) {
        val model = created()
        assertTrue(model.addGithub() is AddOutcome.Added)
        val entry = model.entries.single()
        assertEquals("GitHub", AccountText.title(entry))
        val code = model.code(entry)!!
        assertEquals(6, code.code.length)
        assertTrue(code.secondsRemaining!! in 1u..30u)
        model.copy(entry)
        assertEquals(listOf(code.code), copied)
        assertEquals(Messages.COPIED, model.toast?.text)
    }

    @Test
    fun refusesDuplicatesAndBadKeys() = runTest(dispatcher) {
        val model = created()
        model.addGithub()
        val duplicate = model.addGithub()
        assertTrue(duplicate is AddOutcome.Refused)
        assertEquals(Messages.duplicate("GitHub", "Personal"), (duplicate as AddOutcome.Refused).message)
        val bad = model.addManual("Site", "me", "0189", EntryKind.Totp(30u), OtpAlgorithm.SHA1, 6)
        assertEquals(AddOutcome.Refused(Messages.INVALID_KEY), bad)
        assertEquals(AddOutcome.Refused(Messages.NOT_SETUP_LINK), model.addFromUri("https://example.com"))
        assertEquals(1, model.entries.size)
    }

    @Test
    fun addsFromASetupLink() = runTest(dispatcher) {
        val model = created()
        val outcome = model.addFromUri("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
        assertEquals(AddOutcome.Added(Messages.added("Example", "Personal")), outcome)
    }

    @Test
    fun countsHotpOnlyWhenAsked() = runTest(dispatcher) {
        val model = created()
        model.addManual("Bank", "me", "JBSWY3DPEHPK3PXP", EntryKind.Hotp(0u), OtpAlgorithm.SHA1, 6)
        val entry = model.entries.single()
        assertNull(model.code(entry))
        model.copy(entry)
        assertEquals(model.code(entry)!!.code, copied.single())
    }

    @Test
    fun locksAndUnlocksWithTheDeviceKey() = runTest(dispatcher) {
        val model = created()
        model.addGithub()
        model.lock()
        assertEquals(Phase.LOCKED, model.phase)
        assertTrue(model.entries.isEmpty())
        model.unlockWithDevice()
        assertEquals(Phase.OPEN, model.phase)
        assertEquals(1, model.entries.size)
    }

    @Test
    fun cancellingThePromptKeepsTheVaultLocked() = runTest(dispatcher) {
        val model = created()
        model.lock()
        keys.refuse = DeviceKeyException.Cancelled()
        model.unlockWithDevice()
        assertEquals(Phase.LOCKED, model.phase)
        keys.refuse = DeviceKeyException.Unavailable()
        model.unlockWithDevice()
        assertEquals(Phase.UNLOCK_FAILED, model.phase)
        model.retryUnlock()
        assertEquals(Phase.LOCKED, model.phase)
    }

    @Test
    fun masterPasswordOpensAndSetsThisPhoneUpAgain() = runTest(dispatcher) {
        val model = created(password = "correct horse battery staple")
        assertTrue(model.methods.password)
        model.lock()
        assertEquals(Messages.WRONG_PASSWORD, model.unlock("wrong password".toByteArray()))
        assertEquals(Phase.LOCKED, model.phase)
        keys.delete()
        model.unlockWithDevice()
        assertEquals(Phase.KEY_MISSING, model.phase)
        assertNull(model.unlock("correct horse battery staple".toByteArray()))
        assertEquals(Phase.OPEN, model.phase)
        assertNotNull(keys.load())
        model.lock()
        model.unlockWithDevice()
        assertEquals(Phase.OPEN, model.phase)
    }

    @Test
    fun leavingTheAppOrIdlingLocks() = runTest(dispatcher) {
        val model = created()
        model.backgrounded()
        assertEquals(Phase.LOCKED, model.phase)
        model.foregrounded()
        model.unlockWithDevice()
        now += AppModel.IDLE_LOCK_MS - 1
        model.tick()
        assertEquals(Phase.OPEN, model.phase)
        now += 1
        model.tick()
        assertEquals(Phase.LOCKED, model.phase)
    }

    @Test
    fun trashAndRestore() = runTest(dispatcher) {
        val model = created()
        model.addGithub()
        val entry = model.entries.single()
        model.moveToTrash(entry)
        assertTrue(model.entries.isEmpty())
        assertEquals(1, model.trash().size)
        model.restore(model.trash().single())
        assertEquals(1, model.entries.size)
    }

    @Test
    fun aChangeHeldByAKeyUpdateSaysHowToFinishIt() {
        assertEquals(Messages.KEY_UPDATE_HELD, Messages.failure(AstraException.RotationRequired(), "Nothing was changed."))
        assertEquals("Nothing was changed.", Messages.failure(AstraException.Storage(), "Nothing was changed."))
        assertTrue(Messages.KEY_UPDATE_HELD.contains("Finish the key update"))
    }

    @Test
    fun skipsRepeatedNamesButKeepsDistinctAccountLabels() = runTest(dispatcher) {
        val model = created()
        model.addGithub()
        val entry = model.entries.single()
        assertNull(AccountText.subtitle(entry.copy(label = "GitHub")))
        assertEquals("work@example.com", AccountText.subtitle(entry.copy(label = "work@example.com", customName = "GitHub")))
        assertEquals("CW", AccountText.monogram("Calder Works"))
        assertEquals("L", AccountText.monogram("Local"))
    }

    @Test
    fun editsTheAccount() = runTest(dispatcher) {
        val model = created()
        model.addGithub()
        assertNull(model.edit(model.entries.single(), "GitHub", "work@example.com", "Work"))
        val entry = model.entries.single()
        assertEquals("Work", AccountText.title(entry))
        assertEquals("GitHub · work@example.com", AccountText.subtitle(entry))
        assertEquals(Messages.NO_ACCOUNT, model.edit(entry, "GitHub", " ", null))
    }

    @Test
    fun importsABitwardenAuthenticatorExport() = runTest(dispatcher) {
        val model = created()
        model.addGithub()
        val csv = "folder,favorite,type,name,login_uri,login_totp\n" +
            ",,login,GitHub,,otpauth://totp/GitHub:me@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub\n" +
            ",,login,Example,,otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQ&issuer=Example\n"
        val preview = model.previewImport(csv.toByteArray(), null)
        assertEquals(2, preview.candidates.size)
        val fresh = preview.candidates.filter { it.matched is gg.scala.astra.ffi.ImportMatch.New }.map { it.index }
        assertEquals(1, fresh.size)
        val summary = model.applyImport(preview.ticket, fresh) { _, _ -> }
        assertEquals(1u, summary.added)
        assertEquals(2, model.entries.size)
    }

    @Test
    fun copiesSyncAccountIdAndRefusesDeleteWhenUnsynced() = runTest(dispatcher) {
        val model = created()
        model.addGithub()
        val status = model.syncStatus!!
        assertEquals(32, status.accountId.length)
        assertTrue(status.accountId.all { it in '0'..'9' || it in 'a'..'f' })
        model.copySyncAccountId()
        assertEquals(listOf(status.accountId), copied)
        assertEquals("Account ID copied.", model.toast?.text)
        assertEquals("Sync isn’t set up on this phone.", model.deleteSyncAccount())
        assertEquals(1, model.entries.size)
    }

    @Test
    fun softwarePairingKeepsTheScanAndCodeAfterAWrongPasswordAndALostReply() = runTest(dispatcher) {
        val pending = PairingScan(NoHandle)
        val attempts = mutableListOf<Credential>()
        val store = object : AstraStore(NoHandle) {
            override fun exists() = true
            override fun unlockMethods() = UnlockMethods(deviceKey = true, password = true, recoveryKey = true)
            override fun deviceProtection() = ProtectionLevel.SOFTWARE
            override fun syncStatus() = SyncStatus("demo", "https://sync.example/astra", true, emptyList())
            override fun syncReady() = throw AstraException.Busy()
            override fun vaults() = emptyList<VaultView>()
            override fun pendingNewRecoveryKey() = null
            override fun pairingConfirm(scan: PairingScan, confirmedCode: String, credential: Credential, transport: SyncTransport) {
                assertTrue(scan === pending)
                assertEquals("428 152", confirmedCode)
                attempts += credential
                if (attempts.size == 1) throw AstraException.WrongCredential()
                if (attempts.size == 2) throw AstraException.PairingIncomplete()
            }
        }
        val model = AppModel(store, keys, directory, {}, "Test phone", dispatcher)
        model.enterVault()
        assertTrue(model.canApprovePairing)
        suspend fun approve(credential: Credential?) = model.approvePairing(pending, "428 152", credential)
        assertTrue(runCatching { approve(null) }.exceptionOrNull() is AstraException.CredentialTooWeak)
        assertTrue(attempts.isEmpty())
        val password = Credential.Password("mistake".toByteArray())
        val key = Credential.RecoveryKey("test key".toByteArray())
        assertTrue(runCatching { approve(password) }.exceptionOrNull() is AstraException.WrongCredential)
        assertTrue(runCatching { approve(key) }.exceptionOrNull() is AstraException.PairingIncomplete)
        assertEquals(listOf(password, key), attempts)
        approve(key)
        assertEquals(listOf(password, key, key), attempts)
        assertEquals(0, keys.prompts)
    }

    @Test
    fun refusesSyncedCredentialReplacementWithoutSync() = runTest(dispatcher) {
        val model = created("correct horse battery")
        assertThrows(AstraException.NotAllowed::class.java) {
            model.beginRecoveryReplacement(ByteArray(32))
        }
        model.cancelRecoveryReplacement()
        assertEquals(
            "The credential hasn't changed. Try again.",
            model.replaceLeakedPassword(ByteArray(32), "another long password".toByteArray()),
        )
        assertEquals(
            "The credential hasn't changed. Try again.",
            model.confirmRecoveryReplacement("correct horse battery".toByteArray()),
        )
        assertEquals(RotationStatus.Idle, model.rotationStatus())
    }

    @Test
    fun aSkippedRecoveryKeyBlocksSyncUntilANewKeyIsSaved() = runTest(dispatcher) {
        keys.level = ProtectionLevel.TEE
        val model = model()
        model.beginCreating()
        model.createVault(UnlockMethod.BIOMETRY)
        assertTrue(model.finishRecoveryKey(saved = false))
        model.enterVault()
        model.refreshSyncStatus()
        assertEquals(false, model.syncStatus?.registered)
        assertTrue(model.recoveryKeyMissing)
        val refused = runCatching { model.enableSync("https://sync.example/astra", null) }.exceptionOrNull()
        assertTrue(refused is AstraException.RecoveryKeyUnconfirmed)
        val recoveryKey = model.beginRecoveryKey()
        assertNull(model.confirmNewRecoveryKey(null))
        assertFalse(model.recoveryKeyMissing)
        model.lock()
        assertNull(model.unlock(recoveryKey))
    }
}
