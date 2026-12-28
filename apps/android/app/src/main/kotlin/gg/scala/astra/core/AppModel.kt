package gg.scala.astra.core

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import gg.scala.astra.core.keys.DeviceKeys
import gg.scala.astra.core.keys.StagedKey
import gg.scala.astra.core.keys.UnlockMethod
import gg.scala.astra.core.sync.HttpSyncTransport
import gg.scala.astra.core.sync.SyncText
import gg.scala.astra.ffi.AddResult
import gg.scala.astra.ffi.AstraException
import gg.scala.astra.ffi.AstraStore
import gg.scala.astra.ffi.Credential
import gg.scala.astra.ffi.CurrentCode
import gg.scala.astra.ffi.DeviceKey
import gg.scala.astra.ffi.DeviceKeyException
import gg.scala.astra.ffi.DeviceLabel
import gg.scala.astra.ffi.EntryChange
import gg.scala.astra.ffi.EntryKind
import gg.scala.astra.ffi.EntryView
import gg.scala.astra.ffi.ImportPreview
import gg.scala.astra.ffi.ImportProgress
import gg.scala.astra.ffi.ImportSummary
import gg.scala.astra.ffi.ManualEntry
import gg.scala.astra.ffi.NewProtection
import gg.scala.astra.ffi.OtpAlgorithm
import gg.scala.astra.ffi.PairingScan
import gg.scala.astra.ffi.PasswordProfile
import gg.scala.astra.ffi.ProtectionLevel
import gg.scala.astra.ffi.RotationStatus
import gg.scala.astra.ffi.SyncStatus
import gg.scala.astra.ffi.SyncTransport
import gg.scala.astra.ffi.SyncedDevice
import gg.scala.astra.ffi.UnlockMethods
import java.io.File
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class Phase { WELCOME, CREATING, RECOVERY_KEY, LOCKED, UNLOCK_FAILED, KEY_MISSING, UNSUPPORTED, OPEN }

/**
 * @author Luna
 * @date 2026-12-03
 */
data class Toast(val text: String, val failure: Boolean = false, val id: Long = System.nanoTime())

/**
 * @author Luna
 * @date 2026-12-03
 */
data class Notice(val title: String, val body: String)

sealed interface AddOutcome {
    data class Added(val message: String) : AddOutcome
    data class Refused(val message: String) : AddOutcome
    data class SeedSwap(val names: List<String>) : AddOutcome
}

fun interface Copier {
    fun copy(text: String)
}

/**
 * @author Luna
 * @date 2026-12-03
 */
class AppModel(
    private val store: AstraStore,
    val keys: DeviceKeys,
    private val vaultFile: File,
    private val copier: Copier,
    private val deviceName: String,
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val clock: () -> Long = System::currentTimeMillis,
    private val transportFactory: (String) -> SyncTransport = ::HttpSyncTransport,
) : ViewModel() {
    var phase by mutableStateOf(if (store.exists()) Phase.LOCKED else Phase.WELCOME)
        private set
    var methods by mutableStateOf(UnlockMethods(deviceKey = false, recoveryKey = false, password = false))
        private set
    var entries by mutableStateOf(emptyList<EntryView>())
        private set
    var revision by mutableStateOf(0)
        private set
    var toast by mutableStateOf<Toast?>(null)
    var notice by mutableStateOf<Notice?>(null)
    var syncStatus by mutableStateOf<SyncStatus?>(null)
        private set
    var syncBusy by mutableStateOf(false)
        private set
    var syncError by mutableStateOf<String?>(null)
        private set
    var syncStopped by mutableStateOf(false)
        private set
    var devices by mutableStateOf<List<SyncedDevice>?>(null)
        private set

    @Volatile
    var promptOpen = false
    private var foreground = true
    private var backgroundedAt = 0L
    private var session = 0
    private var lastActivity = clock()
    private var vaultCreated = false
    private var syncQueued = false
    private val shownCounterCodes = mutableMapOf<String, String>()

    init {
        refreshMethods()
    }

    val protection: ProtectionLevel?
        get() = runCatching { store.deviceProtection() }.getOrNull()

    val protectionLabel: String
        get() = when (protection) {
            ProtectionLevel.STRONG_BOX -> "StrongBox"
            ProtectionLevel.TEE -> "Secure hardware (TEE)"
            ProtectionLevel.SOFTWARE -> "Software"
            else -> "Password only"
        }

    val hardwareProtected: Boolean
        get() = protection == ProtectionLevel.STRONG_BOX || protection == ProtectionLevel.TEE

    val checkName: String
        get() = if (keys.method == UnlockMethod.SCREEN_LOCK) "your screen lock" else "your fingerprint, face or screen lock"

    fun show(text: String, failure: Boolean = false) {
        toast = Toast(text, failure)
    }

    private fun refreshMethods() {
        if (!store.exists()) {
            methods = UnlockMethods(deviceKey = false, recoveryKey = false, password = false)
            return
        }
        try {
            methods = store.unlockMethods()
        } catch (_: AstraException.Unsupported) {
            unsupported()
        } catch (_: AstraException) {
        }
    }

    private fun unsupported() {
        methods = UnlockMethods(deviceKey = false, recoveryKey = false, password = false)
        phase = Phase.UNSUPPORTED
    }

    fun changed() {
        if (phase == Phase.OPEN) {
            entries = runCatching { store.vaults().flatMap { store.entries(it.id) } }.getOrDefault(emptyList())
        }
        revision++
    }

    private fun wrote() {
        changed()
        scheduleSync()
    }

    fun beginCreating() {
        phase = Phase.CREATING
    }

    fun cancelCreating() {
        if (!vaultCreated) phase = Phase.WELCOME
    }

    suspend fun createVault(method: UnlockMethod) {
        if (vaultCreated) return
        val staged = keys.stage(method)
        promptOpen = true
        try {
            keys.authenticate("Create your vault", method)
            withContext(io) { store.createWithPendingRecoveryKey(NewProtection.Device(staged.key)) }
        } catch (error: Throwable) {
            keys.discard(staged)
            store.lock()
            throw error
        } finally {
            promptOpen = false
        }
        try {
            keys.commit(staged)
        } catch (error: Throwable) {
            keys.discard(staged)
            store.lock()
            removeVaultFiles()
            throw error
        }
        vaultCreated = true
        lastActivity = clock()
        refreshMethods()
        if (!foreground) lockCreation()
    }

    private fun removeVaultFiles() {
        for (suffix in listOf("", "-wal", "-shm", "-journal")) File(vaultFile.path + suffix).delete()
    }

    suspend fun setFirstPassword(password: ByteArray) {
        val recoveryKey = pendingRecoveryKey() ?: throw AstraException.Locked()
        withContext(io) {
            store.setMasterPassword(
                Credential.RecoveryKey(recoveryKey.toByteArray()),
                password,
                PasswordProfile.STANDARD,
                false,
                null,
                null,
            )
        }
        refreshMethods()
    }

    fun pendingRecoveryKey(): String? =
        runCatching { store.pendingNewRecoveryKey() }.getOrNull()?.let { display -> display.grouped().also { display.destroy() } }

    fun finishRecoveryKey(saved: Boolean): Boolean = try {
        store.finishNewRecoveryKey(saved)
        true
    } catch (_: AstraException) {
        show("Astra couldn't save that. Try again.", failure = true)
        false
    }

    fun enterVault() {
        vaultCreated = false
        lastActivity = clock()
        phase = Phase.OPEN
        changed()
        scheduleSync()
    }

    private fun lockCreation() {
        store.lock()
        clearSession()
        phase = Phase.LOCKED
        vaultCreated = false
    }

    suspend fun unlockWithDevice() {
        if (phase != Phase.LOCKED && phase != Phase.UNLOCK_FAILED) return
        val method = keys.method
        if (method == null) {
            phase = Phase.KEY_MISSING
            return
        }
        promptOpen = true
        try {
            keys.authenticate("Unlock your vault", method)
            val key = keys.load()
            if (key == null) {
                phase = Phase.KEY_MISSING
                return
            }
            withContext(io) { store.unlock(Credential.Device(key)) }
            promptOpen = false
            if (opened()) afterUnlock(key, null)
        } catch (error: DeviceKeyException) {
            failed(error)
        } catch (error: AstraException.DeviceKey) {
            failed(error.reason)
        } catch (_: AstraException.WrongCredential) {
            phase = Phase.KEY_MISSING
        } catch (_: AstraException.NotEnrolled) {
            phase = Phase.KEY_MISSING
        } catch (_: AstraException.Unsupported) {
            unsupported()
        } catch (_: AstraException.Locked) {
            phase = Phase.LOCKED
        } catch (_: AstraException) {
            phase = Phase.UNLOCK_FAILED
        } finally {
            promptOpen = false
        }
    }

    private fun failed(reason: DeviceKeyException) {
        phase = when (reason) {
            is DeviceKeyException.Cancelled -> phase
            is DeviceKeyException.Invalidated -> Phase.KEY_MISSING
            else -> Phase.UNLOCK_FAILED
        }
    }

    fun retryUnlock() {
        if (phase == Phase.UNLOCK_FAILED) phase = Phase.LOCKED
    }

    suspend fun unlock(password: ByteArray): String? = fallbackUnlock(Credential.Password(password))

    suspend fun unlock(recoveryKey: String): String? = fallbackUnlock(Credential.RecoveryKey(recoveryKey.toByteArray()))

    private suspend fun fallbackUnlock(credential: Credential): String? {
        try {
            withContext(io) { store.unlock(credential) }
        } catch (_: AstraException.WrongCredential) {
            return if (credential is Credential.RecoveryKey) Messages.WRONG_RECOVERY_KEY else Messages.WRONG_PASSWORD
        } catch (_: AstraException.RecoveryKeyMistyped) {
            return Messages.MISTYPED_RECOVERY_KEY
        } catch (_: AstraException.InvalidInput) {
            return Messages.MISTYPED_RECOVERY_KEY
        } catch (_: AstraException.Unsupported) {
            unsupported()
            return null
        } catch (_: AstraException.Locked) {
            return null
        } catch (_: AstraException) {
            return Messages.UNLOCK_FAILED
        }
        val keyMissing = phase == Phase.KEY_MISSING || keys.method == null || keys.load() == null
        if (!opened()) return null
        var enrolled: DeviceKey? = null
        if (keyMissing || runCatching { store.needsDeviceEnrolment() }.getOrDefault(false)) {
            enrolled = setUpDeviceAgain(credential)
        }
        afterUnlock(enrolled, (credential as? Credential.Password)?.password)
        return null
    }

    private suspend fun setUpDeviceAgain(credential: Credential): DeviceKey? {
        val needs = runCatching { store.needsDeviceEnrolment() }.getOrDefault(false)
        val method = keys.method ?: UnlockMethod.BIOMETRY
        var staged: StagedKey? = null
        promptOpen = true
        return try {
            val next = keys.stage(method)
            staged = next
            keys.authenticate("Set up this phone again", method)
            withContext(io) { store.enrolDevice(next.key, if (needs) null else credential) }
            keys.commit(next)
            notice = null
            refreshMethods()
            next.key
        } catch (_: Exception) {
            staged?.let(keys::discard)
            notice = Messages.notSetUpAgain(checkName, methods.password)
            refreshMethods()
            null
        } finally {
            promptOpen = false
        }
    }

    private fun opened(): Boolean {
        if (!foreground) {
            store.lock()
            clearSession()
            phase = Phase.LOCKED
            return false
        }
        lastActivity = clock()
        refreshMethods()
        phase = if (pendingRecoveryKey() == null) Phase.OPEN else Phase.RECOVERY_KEY
        changed()
        return true
    }

    private fun clearSession() {
        session++
        syncQueued = false
        syncStatus = null
        syncError = null
        devices = null
        entries = emptyList()
        shownCounterCodes.clear()
        toast = null
    }

    fun lock() {
        when (phase) {
            Phase.OPEN, Phase.RECOVERY_KEY -> {
                store.lock()
                clearSession()
                phase = Phase.LOCKED
            }
            Phase.CREATING -> if (vaultCreated) lockCreation() else clearSession()
            else -> {
                store.lock()
                clearSession()
            }
        }
    }

    fun touched() {
        lastActivity = clock()
    }

    fun tick() {
        val open = phase == Phase.OPEN || phase == Phase.RECOVERY_KEY
        if (open && store.isLocked()) {
            clearSession()
            phase = Phase.LOCKED
        }
        val unlocked = open || (phase == Phase.CREATING && vaultCreated)
        val idle = !promptOpen && clock() - lastActivity >= IDLE_LOCK_MS
        val away = !foreground && clock() - backgroundedAt >= IDLE_LOCK_MS
        if (unlocked && (idle || away)) {
            lock()
        }
    }

    fun backgrounded() {
        foreground = false
        backgroundedAt = clock()
        if (!promptOpen) lock()
    }

    fun foregrounded() {
        tick()
        foreground = true
        if (syncQueued) scheduleSync()
    }

    fun code(entry: EntryView): CurrentCode? {
        if (entry.kind is EntryKind.Hotp) return shownCounterCodes[entry.id]?.let { CurrentCode(it, null) }
        return runCatching { store.currentCode(entry.vaultId, entry.id) }.getOrNull()
    }

    fun nextCode(entry: EntryView) {
        val code = runCatching { store.nextCode(entry.vaultId, entry.id) }
            .onFailure { if (it is AstraException.RotationRequired) show(Messages.KEY_UPDATE_HELD, failure = true) }
            .getOrNull() ?: return
        shownCounterCodes[entry.id] = code.code
        copy(code.code)
        wrote()
    }

    fun copy(entry: EntryView) {
        if (entry.kind is EntryKind.Hotp && shownCounterCodes[entry.id] == null) {
            nextCode(entry)
            return
        }
        code(entry)?.let { copy(it.code) }
    }

    fun copy(text: String) {
        copier.copy(text)
        show(Messages.COPIED)
    }

    private fun personalVault(): String = store.vaults().first { it.personal }.id

    suspend fun addFromUri(uri: String, allowSeedSwap: Boolean = false): AddOutcome {
        if (!uri.startsWith("otpauth://", ignoreCase = true)) return AddOutcome.Refused(Messages.NOT_SETUP_LINK)
        return add { store.addFromUri(personalVault(), uri.toByteArray(), allowSeedSwap) }
    }

    suspend fun addManual(
        issuer: String?,
        label: String,
        secret: String,
        kind: EntryKind,
        algorithm: OtpAlgorithm,
        digits: Int,
        allowSeedSwap: Boolean = false,
    ): AddOutcome {
        if (label.isBlank()) return AddOutcome.Refused(Messages.NO_ACCOUNT)
        val entry = ManualEntry(issuer?.takeIf { it.isNotBlank() }?.trim(), label.trim(), kind, algorithm, digits.toUByte())
        val key = secret.filterNot { it.isWhitespace() || it == '-' }.uppercase().toByteArray()
        return add { store.addManual(personalVault(), entry, key, allowSeedSwap) }
    }

    private suspend fun add(operation: () -> AddResult): AddOutcome {
        val result = try {
            withContext(io) { operation() }
        } catch (_: AstraException.InvalidOtp) {
            return AddOutcome.Refused(Messages.INVALID_KEY)
        } catch (_: AstraException.InvalidInput) {
            return AddOutcome.Refused(Messages.BAD_ACCOUNT_TEXT)
        } catch (error: AstraException) {
            return AddOutcome.Refused(Messages.failure(error, "Astra couldn't add that account. Nothing was added."))
        }
        return when (result) {
            is AddResult.Added -> {
                wrote()
                val entry = entries.firstOrNull { it.id == result.entryId }
                val vault = entry?.vaultName ?: "Personal"
                AddOutcome.Added(Messages.added(entry?.let(AccountText::title) ?: "The account", vault))
            }
            is AddResult.Duplicate -> {
                val existing = runCatching {
                    (store.entries(personalVault()) + store.trash()).firstOrNull { it.id == result.existing.entryId }
                }.getOrNull()
                val name = existing?.let(AccountText::title) ?: "This account"
                AddOutcome.Refused(
                    if (result.existing.inTrash) Messages.duplicateInTrash(name) else Messages.duplicate(name, existing?.vaultName ?: "Astra"),
                )
            }
            is AddResult.PossibleSeedSwap -> AddOutcome.SeedSwap(
                result.existing.mapNotNull { match -> entries.firstOrNull { it.id == match.entryId }?.let(AccountText::title) },
            )
        }
    }

    suspend fun edit(entry: EntryView, issuer: String?, label: String, customName: String?): String? {
        val changes = buildList {
            val newIssuer = issuer?.trim()?.takeIf { it.isNotEmpty() }
            val newName = customName?.trim()?.takeIf { it.isNotEmpty() }
            if (newIssuer != entry.issuer) add(EntryChange.Issuer(newIssuer))
            if (label.trim() != entry.label) add(EntryChange.Label(label.trim()))
            if (newName != entry.customName) add(EntryChange.CustomName(newName))
        }
        if (label.isBlank()) return Messages.NO_ACCOUNT
        return try {
            withContext(io) { changes.forEach { store.editEntry(entry.vaultId, entry.id, it) } }
            wrote()
            null
        } catch (_: AstraException.InvalidInput) {
            Messages.BAD_ACCOUNT_TEXT
        } catch (error: AstraException) {
            Messages.failure(error, "Astra couldn't save the changes. Nothing was changed.")
        }
    }

    fun moveToTrash(entry: EntryView) {
        runCatching { store.trashEntry(entry.vaultId, entry.id) }
            .onSuccess {
                wrote()
                show("${AccountText.title(entry)} moved to Trash.")
            }
            .onFailure { show(Messages.failure(it, "Astra couldn't move ${AccountText.title(entry)} to Trash."), failure = true) }
    }

    fun trash(): List<EntryView> = runCatching { store.trash() }.getOrDefault(emptyList())

    fun restore(entry: EntryView) {
        runCatching { store.restoreEntry(entry.vaultId, entry.id) }
            .onSuccess {
                wrote()
                show("${AccountText.title(entry)} restored.")
            }
            .onFailure { show(Messages.failure(it, "Astra couldn't restore ${AccountText.title(entry)}."), failure = true) }
    }

    fun deleteForever(entry: EntryView) {
        runCatching { store.deleteForever(entry.vaultId, entry.id) }
            .onSuccess {
                wrote()
                show("${AccountText.title(entry)} deleted forever.")
            }
            .onFailure { show(Messages.failure(it, "Astra couldn't delete ${AccountText.title(entry)}."), failure = true) }
    }

    suspend fun previewImport(file: ByteArray, password: ByteArray?): ImportPreview =
        withContext(io) { store.previewImport(personalVault(), file, password) }

    suspend fun applyImport(ticket: String, selected: List<UInt>, progress: (Int, Int) -> Unit): ImportSummary {
        val relay = object : ImportProgress {
            override fun advanced(done: UInt, total: UInt) = progress(done.toInt(), total.toInt())
        }
        val summary = withContext(io) { store.applyImport(ticket, selected, null, relay) }
        wrote()
        return summary
    }

    fun discardImport(ticket: String) {
        runCatching { store.discardImport(ticket) }
    }

    val syncSummary: String
        get() {
            val status = syncStatus
            return when {
                syncStopped -> "Sync stopped"
                syncBusy -> "Syncing…"
                status?.registered != true -> if (status?.serverUrl == null) "Off" else "Setup incomplete"
                syncError != null -> "Couldn’t sync"
                else -> "Sync is on"
            }
        }

    private fun syncReady(): Boolean = runCatching { store.syncReady() }.isSuccess

    fun refreshSyncStatus() {
        if ((phase != Phase.OPEN && phase != Phase.RECOVERY_KEY) || syncBusy) return
        syncStatus = runCatching { store.syncStatus() }.getOrNull()
    }

    private fun scheduleSync() {
        if (phase != Phase.OPEN) return
        if (!foreground || promptOpen || syncBusy) {
            syncQueued = true
            return
        }
        syncQueued = false
        refreshSyncStatus()
        val server = syncStatus?.serverUrl ?: return
        if (syncStatus?.registered != true || syncStopped || !syncReady()) return
        viewModelScope.launch { runCatching { syncNow(server) } }
    }

    suspend fun syncNow(server: String) {
        performSync(server) { store, transport -> store.syncNow(transport) }
    }

    suspend fun enableSync(server: String, invite: ByteArray?) {
        val label = DeviceLabel(deviceName, "Android")
        performSync(server) { store, transport ->
            store.turnOnSync(server, invite, transport)
            runCatching { store.setDeviceLabel(label, transport) }
        }
    }

    suspend fun loadDevices() {
        val server = syncedServer()
        devices = performSync(server, reportStatus = false) { store, transport -> store.syncedDevices(transport) }
    }

    fun rotationStatus(): RotationStatus? = runCatching { store.rotationStatus() }.getOrNull()

    suspend fun revoke(device: SyncedDevice, password: ByteArray?, recoveryKey: String?): String? {
        val server = syncedServer()
        val method = keys.method
        var key: DeviceKey? = null
        try {
            if (method != null) {
                promptOpen = true
                try {
                    keys.authenticate("Revoke ${deviceTitle(device)}", method)
                } finally {
                    promptOpen = false
                }
                key = keys.load()
            }
            val credential = when {
                password != null -> Credential.Password(password)
                recoveryKey != null -> Credential.RecoveryKey(recoveryKey.toByteArray())
                key != null -> Credential.Device(key)
                else -> return "Revoking a device needs a master password or a Recovery Key."
            }
            val revokingKey = if (credential is Credential.Device) null else key
            performSync(server, reportStatus = false) { store, transport ->
                store.revokeSyncedDevice(device.deviceId, credential, revokingKey, password, null, transport)
            }
        } catch (error: DeviceKeyException) {
            return if (error is DeviceKeyException.Cancelled) null else "Astra couldn't confirm it's you. Nothing was changed."
        } catch (_: AstraException.WrongCredential) {
            return if (password != null) SyncText.WRONG_PASSWORD else SyncText.WRONG_RECOVERY_KEY
        } catch (_: AstraException.RecoveryKeyMistyped) {
            return SyncText.WRONG_RECOVERY_KEY
        } catch (_: AstraException.CredentialTooWeak) {
            return "This phone's key isn't hardware-backed. Use your master password or Recovery Key."
        } catch (_: AstraException) {
            return "Astra couldn’t revoke ${deviceTitle(device)}. Check your connection and try again."
        }
        show("${deviceTitle(device)} revoked. Encryption keys updated.")
        if (phase == Phase.OPEN) runCatching { loadDevices() }
        return null
    }

    fun beginRecoveryReplacement(recovery: ByteArray): String {
        if (phase != Phase.OPEN || syncBusy || syncStatus?.registered != true) throw AstraException.NotAllowed()
        return store.replaceRecoveryKey(Credential.RecoveryKey(recovery)).let { display ->
            try { display.grouped() } finally { display.destroy() }
        }
    }

    fun cancelRecoveryReplacement() {
        runCatching { store.cancelRecoveryKeyReplacement() }
    }

    suspend fun confirmRecoveryReplacement(password: ByteArray?): String? =
        changeSyncedCredential("Replace your Recovery Key") { key, transport ->
            store.confirmRecoveryKeySynced(key, password, transport)
        }

    suspend fun replaceLeakedPassword(recovery: ByteArray, password: ByteArray): String? =
        changeSyncedCredential("Replace your master password") { key, transport ->
            store.setMasterPasswordSynced(
                Credential.RecoveryKey(recovery), password, PasswordProfile.STANDARD, true, null, key, transport,
            )
        }

    suspend fun continueRotation(password: ByteArray?): String? {
        val profile = (rotationStatus() as? RotationStatus.ReplacingPassword)?.profile
        return changeSyncedCredential("Finish the key update", resuming = true) { key, transport ->
            store.continueRotation(key, password, profile, transport)
        }
    }

    private suspend fun promptDeviceKey(reason: String): DeviceKey? {
        val method = keys.method ?: return null
        promptOpen = true
        try {
            keys.authenticate(reason, method)
            return keys.load()
        } finally {
            promptOpen = false
        }
    }

    val recoveryKeyMissing: Boolean
        get() = phase == Phase.OPEN && syncStatus?.registered != true &&
            runCatching { !store.recoveryKeyDisplayed() }.getOrDefault(false)

    suspend fun beginRecoveryKey(): String {
        if (!recoveryKeyMissing || syncBusy) throw AstraException.NotAllowed()
        val key = promptDeviceKey("Create a Recovery Key") ?: throw AstraException.CredentialTooWeak()
        val display = withContext(io) { store.replaceRecoveryKey(Credential.Device(key)) }
        return try { display.grouped() } finally { display.destroy() }
    }

    suspend fun confirmNewRecoveryKey(password: ByteArray?): String? = try {
        val key = promptDeviceKey("Create a Recovery Key")
        withContext(io) { store.confirmRecoveryKey(key, password) }
        refreshSyncStatus()
        null
    } catch (error: CancellationException) {
        throw error
    } catch (_: DeviceKeyException.Cancelled) {
        "Confirmation was canceled."
    } catch (_: AstraException.WrongCredential) {
        "Check the master password and try again."
    } catch (_: Exception) {
        "Astra couldn't save the new Recovery Key. Try again."
    }

    private suspend fun changeSyncedCredential(
        reason: String,
        resuming: Boolean = false,
        operation: (DeviceKey?, SyncTransport) -> Unit,
    ): String? {
        val started = session
        return try {
            val key = promptDeviceKey(reason)
            if (started != session) throw AstraException.Locked()
            performSync(syncedServer(), reportStatus = false) { _, transport -> operation(key, transport) }
            refreshMethods()
            show("Encryption keys updated.")
            null
        } catch (error: CancellationException) {
            throw error
        } catch (_: DeviceKeyException.Cancelled) {
            "Confirmation was canceled."
        } catch (error: Exception) {
            if (started != session || phase != Phase.OPEN) return null
            if (error is AstraException.NewPasswordRequired) {
                return "Enter a different password. The old password can't be used."
            }
            when (rotationStatus()) {
                is RotationStatus.ReplacingPassword, is RotationStatus.Unconfirmed, is RotationStatus.Delivering -> {
                    if (resuming) return "Astra couldn't finish the key update. Try again."
                    show("Key update started. Resume it from Sync.", failure = true)
                    return null
                }
                else -> Unit
            }
            when (error) {
                is AstraException.WrongCredential, is AstraException.RecoveryKeyMistyped, is AstraException.InvalidInput ->
                    "Check the credential you entered and try again."
                is AstraException.PasswordTooWeak -> PasswordText.TOO_WEAK
                else -> "The credential hasn't changed. Try again."
            }
        }
    }

    suspend fun scanPairing(qr: String): PairingScan =
        performSync(syncedServer(), reportStatus = false) { store, transport ->
            store.pairingScan(qr.toByteArray(), transport)
        }

    suspend fun pairingCode(scan: PairingScan): String? =
        performSync(syncedServer(), reportStatus = false) { store, transport ->
            store.pairingScanCode(scan, transport)
        }

    val canApprovePairing: Boolean
        get() = methods.password || methods.recoveryKey || (methods.deviceKey && hardwareProtected)

    suspend fun approvePairing(scan: PairingScan, code: String, credential: Credential?) {
        val server = syncedServer()
        val approval = credential ?: run {
            if (!methods.deviceKey || !hardwareProtected) throw AstraException.CredentialTooWeak()
            val key = promptDeviceKey("Approve pairing a new device") ?: throw AstraException.CredentialTooWeak()
            Credential.Device(key)
        }
        performSync(server, reportStatus = false) { store, transport ->
            store.pairingConfirm(scan, code, approval, transport)
        }
    }

    fun copySyncAccountId() {
        val id = syncStatus?.accountId ?: return
        copier.copy(id)
        show("Account ID copied.")
    }

    suspend fun deleteSyncAccount(): String? {
        val server = syncStatus?.serverUrl
        if (phase != Phase.OPEN || syncStatus?.registered != true || server == null) {
            return "Sync isn’t set up on this phone."
        }
        return try {
            performSync(server, reportStatus = false, allowWhenStopped = true) { store, transport ->
                store.deleteSyncAccount(transport)
            }
            syncError = null
            syncStopped = false
            devices = null
            refreshMethods()
            refreshSyncStatus()
            show("Sync account deleted.")
            null
        } catch (error: AstraException) {
            SyncText.deleteFailure(error, server)
        }
    }

    private fun syncedServer(): String {
        val status = syncStatus
        val server = status?.serverUrl
        if (server == null || !status.registered) throw AstraException.NotAllowed()
        return server
    }

    private fun afterUnlock(key: DeviceKey?, password: ByteArray?) {
        refreshSyncStatus()
        val server = syncStatus?.serverUrl
        if (phase != Phase.OPEN || syncStatus?.registered != true || server == null) return
        viewModelScope.launch {
            try {
                val rotation = rotationStatus()
                if (rotation is RotationStatus.ReplacingPassword) return@launch
                if (rotation !is RotationStatus.Idle) {
                    performSync(server, reportStatus = false) { store, transport ->
                        store.continueRotation(key, password, null, transport)
                    }
                }
                syncNow(server)
            } catch (_: AstraException.KeyUpdateRequired) {
                runCatching {
                    performSync(server, reportStatus = false) { store, transport ->
                        store.continueRotation(key, password, null, transport)
                    }
                }
            } catch (_: Exception) {
            }
        }
    }

    private suspend fun <T> performSync(
        server: String,
        reportStatus: Boolean = true,
        allowWhenStopped: Boolean = false,
        operation: (AstraStore, SyncTransport) -> T,
    ): T {
        if (phase != Phase.OPEN) throw AstraException.Locked()
        if (syncBusy) throw AstraException.Busy()
        if (syncStopped && !allowWhenStopped) throw AstraException.NotAllowed()
        val started = session
        syncBusy = true
        if (reportStatus) syncError = null
        try {
            val result = withContext(io) { operation(store, transportFactory(server)) }
            if (phase != Phase.OPEN || started != session) throw AstraException.Locked()
            return result
        } catch (error: AstraException) {
            when (error) {
                is AstraException.SyncIntegrity, is AstraException.SyncFork, is AstraException.SyncRollback,
                is AstraException.SyncCounterDispute, is AstraException.Tampered, is AstraException.InvalidData,
                -> syncStopped = true
                is AstraException.Stale, is AstraException.Locked -> if (started == session) lock()
                else -> if (reportStatus && phase == Phase.OPEN && started == session) syncError = SyncText.failure(error, server)
            }
            throw error
        } finally {
            syncBusy = false
            val queued = syncQueued
            syncQueued = false
            refreshSyncStatus()
            if (phase == Phase.OPEN) {
                if (pendingRecoveryKey() != null) phase = Phase.RECOVERY_KEY
                changed()
            }
            if (queued) scheduleSync()
        }
    }

    companion object {
        const val IDLE_LOCK_MS = 60_000L

        fun deviceTitle(device: SyncedDevice): String =
            device.label?.name ?: ("Device " + device.deviceId.take(6))
    }
}
