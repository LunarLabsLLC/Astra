package gg.scala.astra.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import gg.scala.astra.core.AppModel
import gg.scala.astra.core.sync.SyncText
import gg.scala.astra.ffi.AstraException
import gg.scala.astra.ffi.Credential
import gg.scala.astra.ffi.DeviceKeyException
import gg.scala.astra.ffi.PairingScan
import gg.scala.astra.ffi.RotationStatus
import gg.scala.astra.ffi.SyncedDevice
import gg.scala.astra.ui.add.QrScanner
import gg.scala.astra.ui.components.AstraButton
import gg.scala.astra.ui.components.Banner
import gg.scala.astra.ui.components.Body
import gg.scala.astra.ui.components.ButtonKind
import gg.scala.astra.ui.components.Heading
import gg.scala.astra.ui.components.InlineError
import gg.scala.astra.ui.components.Screen
import gg.scala.astra.ui.components.SectionLabel
import gg.scala.astra.ui.components.TextInput
import gg.scala.astra.ui.onboarding.RecoveryKeyStep
import gg.scala.astra.ui.theme.Palette
import gg.scala.astra.ui.theme.Space
import gg.scala.astra.ui.theme.Type
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable
fun SyncScreen(model: AppModel, back: () -> Unit) {
    var pairing by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { model.refreshSyncStatus() }
    val status = model.syncStatus
    when {
        pairing -> PairingScreen(model) { pairing = false }
        status?.registered == true -> SyncOnScreen(model, back) { pairing = true }
        else -> TurnOnScreen(model, back)
    }
}

@Composable
private fun TurnOnScreen(model: AppModel, back: () -> Unit) {
    val scope = rememberCoroutineScope()
    var server by remember { mutableStateOf(model.syncStatus?.serverUrl ?: SyncText.DEFAULT_SERVER) }
    var invite by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var newRecoveryKey by remember { mutableStateOf<String?>(null) }
    val addressError = if (server.isEmpty()) null else SyncText.addressError(server)
    newRecoveryKey?.let { recovery ->
        val close = {
            model.cancelRecoveryReplacement()
            newRecoveryKey = null
        }
        RecoveryKeyStep(model, null, replacementKey = recovery, cancel = close, done = close)
        return
    }
    val recoveryKeyMissing = model.recoveryKeyMissing
    Screen("Sync", back, bottom = {
        AstraButton("Turn on sync", {
            busy = true
            error = null
            val token = invite.takeIf { it.isNotEmpty() }?.toByteArray()
            invite = ""
            scope.launch {
                try {
                    model.enableSync(server.trim(), token)
                } catch (failure: AstraException.SyncHttp) {
                    error = if (failure.status.toInt() == 401 || failure.status.toInt() == 403) {
                        "The server refused registration. Check your invite token or ask the server operator for a new one."
                    } else {
                        SyncText.failure(failure, server)
                    }
                } catch (failure: AstraException) {
                    error = SyncText.failure(failure, server)
                }
                busy = false
            }
        }, busy = busy, enabled = !recoveryKeyMissing && server.isNotEmpty() && addressError == null && invite.toByteArray().size <= 512)
    }) {
        Heading("Sync your vault")
        Body("Sync keeps your codes the same on your devices. The server only stores encrypted data it can't read.")
        if (recoveryKeyMissing) {
            Banner(
                "Create a Recovery Key first",
                "You skipped the Recovery Key for this vault. Sync needs one so a synced vault can always be recovered.",
                warning = true,
            )
            AstraButton("Create a Recovery Key", {
                error = null
                scope.launch {
                    try {
                        newRecoveryKey = model.beginRecoveryKey()
                    } catch (failure: CancellationException) {
                        throw failure
                    } catch (_: DeviceKeyException.Cancelled) {
                        error = null
                    } catch (_: AstraException.CredentialTooWeak) {
                        error = "Creating a Recovery Key needs this phone's hardware-backed key."
                    } catch (_: Exception) {
                        error = "Astra couldn't create a Recovery Key. Try again."
                    }
                }
            }, enabled = !model.syncBusy)
        }
        TextInput("Server", server, { server = it.trim() }, error = addressError)
        TextInput("Invite token", invite, { invite = it }, secure = true, placeholder = "Optional")
        Body("Enter the invite token from your server operator if this server requires one.")
        error?.let { InlineError(it) }
    }
}

@Composable
private fun SyncOnScreen(model: AppModel, back: () -> Unit, pair: () -> Unit) {
    val scope = rememberCoroutineScope()
    val status = model.syncStatus ?: return
    val server = status.serverUrl ?: return
    var error by remember { mutableStateOf<String?>(null) }
    var revoking by remember { mutableStateOf<SyncedDevice?>(null) }
    var credentialAction by remember { mutableStateOf<CredentialAction?>(null) }
    var replacementKey by remember { mutableStateOf<String?>(null) }
    var confirmingDelete by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf(false) }
    var rotation by remember { mutableStateOf(model.rotationStatus()) }
    LaunchedEffect(Unit) { runCatching { model.loadDevices() } }
    val closeRecovery = {
        model.cancelRecoveryReplacement()
        replacementKey = null
        rotation = model.rotationStatus()
    }
    replacementKey?.let { recovery ->
        RecoveryKeyStep(model, null, replacementKey = recovery, cancel = closeRecovery, done = closeRecovery)
        return
    }
    val last = status.vaults.mapNotNull { it.lastSyncedMs }.maxOrNull()
    Screen("Sync", back, bottom = {
        AstraButton("Sync now", {
            scope.launch { runCatching { model.syncNow(server) } }
        }, busy = model.syncBusy, enabled = !model.syncStopped && !deleting)
        AstraButton("Pair a new device", pair, kind = ButtonKind.SECONDARY, enabled = model.canApprovePairing && !model.syncBusy && !deleting)
        if (!model.canApprovePairing) Body(SyncText.PAIRING_UNAVAILABLE)
    }) {
        Heading(model.syncSummary)
        Body("${SyncText.host(server)} · ${SyncText.receipt(last)}")
        model.syncError?.let { Banner("Couldn’t sync", it, warning = true) }
        if (model.syncStopped) {
            Banner("Sync stopped", "Astra found sync data it can't trust and stopped syncing. Your codes still work on this phone.", warning = true)
        }
        if (rotation != null && rotation !is RotationStatus.Idle) {
            Banner("Encryption keys are being updated", "Finish the update so your other devices keep syncing.", warning = true)
            AstraButton("Finish the key update", {
                if (rotation is RotationStatus.ReplacingPassword || model.methods.password) {
                    credentialAction = CredentialAction.RESUME
                }
                else scope.launch {
                    error = model.continueRotation(null)
                    rotation = model.rotationStatus()
                }
            }, kind = ButtonKind.SECONDARY)
        }
        if (rotation is RotationStatus.Idle && !model.syncStopped && model.methods.recoveryKey) {
            if (model.methods.password) {
                AstraButton("Replace leaked password", { credentialAction = CredentialAction.PASSWORD },
                    kind = ButtonKind.SECONDARY, enabled = !model.syncBusy)
            }
            AstraButton("Replace Recovery Key", { credentialAction = CredentialAction.RECOVERY },
                kind = ButtonKind.SECONDARY, enabled = !model.syncBusy)
        }
        SectionLabel("Devices")
        val devices = model.devices
        if (devices == null) Body("Loading devices…")
        devices?.sortedByDescending { it.thisDevice }?.forEach { device ->
            Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(Space.s1)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            AppModel.deviceTitle(device) + if (device.thisDevice) " (this phone)" else "",
                            style = Type.headline,
                            color = Palette.text,
                        )
                        Text(deviceDetail(device), style = Type.bodySmall, color = Palette.textSecondary)
                    }
                    if (!device.thisDevice) AstraButton("Revoke", { revoking = device }, kind = ButtonKind.TEXT)
                }
                HorizontalDivider(color = Palette.borderSubtle)
            }
        }
        SectionLabel("Account")
        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(Space.s1)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Account ID", style = Type.headline, color = Palette.text)
                    Text(status.accountId, style = Type.codeKey, color = Palette.textSecondary)
                }
                AstraButton("Copy", { model.copySyncAccountId() }, kind = ButtonKind.TEXT)
            }
            HorizontalDivider(color = Palette.borderSubtle)
        }
        AstraButton(
            if (deleting) "Deleting sync account…" else "Delete sync account",
            { confirmingDelete = true },
            kind = ButtonKind.TEXT_DANGER,
            enabled = !deleting && !model.syncBusy,
            busy = deleting,
        )
        error?.let { InlineError(it) }
    }
    credentialAction?.let { action ->
        CredentialDialog(
            model, action,
            dismiss = { credentialAction = null },
            finished = { key ->
                credentialAction = null
                replacementKey = key
                rotation = model.rotationStatus()
            },
        )
    }
    revoking?.let { device ->
        RevokeDialog(model, device, dismiss = { revoking = null }) { message ->
            error = message
            rotation = model.rotationStatus()
        }
    }
    if (confirmingDelete) {
        AlertDialog(
            onDismissRequest = { if (!deleting) confirmingDelete = false },
            title = { Text("Delete sync account?") },
            text = {
                Text("This deletes your synced data from ${SyncText.host(server)} and stops syncing on all devices. Your vault stays on this phone. Your current Recovery Key stops working, and Astra creates a new one for you to save.")
            },
            confirmButton = {
                TextButton(
                    {
                        confirmingDelete = false
                        deleting = true
                        error = null
                        scope.launch {
                            error = model.deleteSyncAccount()
                            deleting = false
                        }
                    },
                    enabled = !deleting,
                ) { Text("Delete sync account", color = Palette.danger) }
            },
            dismissButton = {
                TextButton({ confirmingDelete = false }, enabled = !deleting) { Text("Cancel") }
            },
        )
    }
}

private fun deviceDetail(device: SyncedDevice): String {
    val format = DateFormat.getDateInstance(DateFormat.MEDIUM)
    return listOfNotNull(
        device.label?.platform,
        device.enrolledMs?.let { "Added " + format.format(Date(it.toLong())) },
        device.lastSeenMs?.let { "Last seen " + format.format(Date(it.toLong())) },
    ).joinToString(" · ")
}

@Composable
private fun RevokeDialog(model: AppModel, device: SyncedDevice, dismiss: () -> Unit, finished: (String?) -> Unit) {
    CredentialDialog(model, CredentialAction.REVOKE, dismiss, finished, device)
}

private enum class CredentialAction { REVOKE, PASSWORD, RECOVERY, RESUME }

@Composable
private fun CredentialDialog(
    model: AppModel,
    action: CredentialAction,
    dismiss: () -> Unit,
    finished: (String?) -> Unit,
    device: SyncedDevice? = null,
) {
    val scope = rememberCoroutineScope()
    var secret by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var again by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val revoke = action == CredentialAction.REVOKE
    val resumeNew = action == CredentialAction.RESUME && model.rotationStatus() is RotationStatus.ReplacingPassword
    val usePassword = (revoke || (action == CredentialAction.RESUME && !resumeNew)) && model.methods.password
    val useRecovery = if (revoke) !usePassword && !model.hardwareProtected && model.methods.recoveryKey
        else action != CredentialAction.RESUME
    val newPassword = action == CredentialAction.PASSWORD || resumeNew
    val name = device?.let { AppModel.deviceTitle(it) }
    val title = when (action) {
        CredentialAction.REVOKE -> "Revoke $name?"
        CredentialAction.PASSWORD -> "Replace a leaked master password"
        CredentialAction.RECOVERY -> "Replace your Recovery Key"
        CredentialAction.RESUME -> "Finish the key update"
    }
    AlertDialog(
        onDismissRequest = { if (!busy) dismiss() },
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(Space.s3)) {
                when (action) {
                    CredentialAction.REVOKE -> Text("$name stops syncing and Astra updates the encryption keys on your other devices.")
                    CredentialAction.PASSWORD -> Text("Astra will also replace the encryption keys for your synced vaults.")
                    CredentialAction.RECOVERY -> Text("Your current key stays active until you confirm you saved the replacement.")
                    CredentialAction.RESUME -> Text(if (resumeNew) "Enter the new password to finish the key update."
                        else "Enter your master password to finish the key update.")
                }
                if (usePassword) TextInput("Master password", secret, { secret = it }, secure = true)
                if (useRecovery) TextInput("Recovery Key", secret, { secret = it }, mono = true)
                if (newPassword) {
                    TextInput("New master password", password, { password = it }, secure = true)
                    TextInput("Type it again", again, { again = it }, secure = true)
                }
                error?.let { InlineError(it) }
            }
        },
        confirmButton = {
            TextButton(
                {
                    busy = true
                    scope.launch {
                        val entered = (if (useRecovery) secret.trim() else secret).toByteArray()
                        val replacement = password.toByteArray()
                        password = ""
                        again = ""
                        try {
                            when (action) {
                                CredentialAction.REVOKE -> {
                                    val message = model.revoke(checkNotNull(device),
                                        password = if (usePassword) secret.toByteArray() else null,
                                        recoveryKey = if (useRecovery) secret.trim() else null)
                                    dismiss()
                                    finished(message)
                                }
                                CredentialAction.PASSWORD -> {
                                    error = model.replaceLeakedPassword(entered, replacement)
                                    if (error == null) finished(null)
                                }
                                CredentialAction.RECOVERY -> finished(model.beginRecoveryReplacement(entered))
                                CredentialAction.RESUME -> {
                                    error = model.continueRotation(if (resumeNew) replacement else entered)
                                    if (error == null) finished(null)
                                }
                            }
                        } catch (_: AstraException) {
                            error = "Astra couldn’t verify that credential. Try again."
                        } finally {
                            entered.fill(0)
                            replacement.fill(0)
                            busy = false
                        }
                    }
                },
                enabled = !busy && (!(usePassword || useRecovery) || secret.isNotBlank()) &&
                    (!newPassword || (password.isNotEmpty() && password == again)),
            ) { Text(if (revoke) "Revoke" else "Continue", color = if (revoke) Palette.danger else Palette.accent) }
        },
        dismissButton = { TextButton(dismiss, enabled = !busy) { Text("Cancel") } },
    )
}

@Composable
private fun PairingScreen(model: AppModel, close: () -> Unit) {
    val scope = rememberCoroutineScope()
    var scan by remember { mutableStateOf<PairingScan?>(null) }
    var verificationCode by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var approved by remember { mutableStateOf(false) }
    var attempt by remember { mutableStateOf(0) }
    val current = scan
    val code = verificationCode
    when {
        approved -> Screen("Pair a new device", close, bottom = { AstraButton("Done", close) }) {
            Heading("Device approved", Type.title2)
            Body("Encrypted keys were sent for the new device.")
        }
        current != null && code != null -> {
            var verifying by remember { mutableStateOf(false) }
            var incomplete by remember { mutableStateOf(false) }
            var useRecoveryKey by remember { mutableStateOf(!model.methods.password) }
            var secret by remember { mutableStateOf("") }
            val ready = !verifying || if (useRecoveryKey) secret.isNotBlank() else secret.isNotEmpty()
            val action = when {
                incomplete -> "Try again"
                verifying -> "Approve pairing"
                else -> "The codes match"
            }
            Screen("Pair a new device", close, bottom = {
                AstraButton(action, {
                    busy = true
                    incomplete = false
                    error = null
                    scope.launch {
                        val entered = if (useRecoveryKey) secret.trim().toByteArray() else secret.toByteArray()
                        secret = ""
                        val credential = when {
                            !verifying -> null
                            useRecoveryKey -> Credential.RecoveryKey(entered)
                            else -> Credential.Password(entered)
                        }
                        try {
                            model.approvePairing(current, code, credential)
                            approved = true
                        } catch (_: AstraException.CredentialTooWeak) {
                            if (model.methods.password || model.methods.recoveryKey) verifying = true
                            else error = SyncText.PAIRING_UNAVAILABLE
                        } catch (failure: AstraException) {
                            if (failure is AstraException.PairingIncomplete) {
                                verifying = false
                                incomplete = true
                            }
                            error = SyncText.pairingFailure(failure, model.syncStatus?.serverUrl ?: "", credential)
                        } catch (failure: CancellationException) {
                            throw failure
                        } catch (_: DeviceKeyException.Cancelled) {
                            error = null
                        } catch (_: Exception) {
                            error = "Astra couldn’t verify your identity on this phone."
                        } finally {
                            entered.fill(0)
                            busy = false
                        }
                    }
                }, busy = busy, enabled = ready && !model.syncBusy && !model.syncStopped)
                AstraButton(if (verifying || incomplete) "Cancel" else "They don't match", close, kind = ButtonKind.TEXT, enabled = !busy)
            }) {
                Heading(if (verifying) "Confirm it’s you" else "Check this code on both devices", Type.title2)
                Text("Verification code", style = Type.labelSmall, color = Palette.textSecondary)
                Text(code, style = Type.codeHero, color = Palette.text, modifier = Modifier.clearAndSetSemantics {
                    contentDescription = code.filter(Char::isDigit).toList().joinToString(", ")
                })
                if (verifying) {
                    Body("Astra can’t verify hardware protection for this phone’s key.")
                    if (useRecoveryKey) {
                        TextInput("Recovery Key", secret, { secret = it }, mono = true, singleLine = false, error = error)
                    } else {
                        TextInput("Master password", secret, { secret = it }, secure = true, error = error)
                    }
                    if (model.methods.password && model.methods.recoveryKey) {
                        AstraButton(if (useRecoveryKey) "Use master password" else "Use your Recovery Key instead", {
                            secret = ""
                            error = null
                            useRecoveryKey = !useRecoveryKey
                        }, kind = ButtonKind.TEXT, enabled = !busy)
                    }
                } else {
                    Body("Approve only if the new device shows the same code.")
                    error?.let { InlineError(it) }
                }
            }
        }
        busy -> Screen("Pair a new device", close) {
            Body("Checking pairing code…")
        }
        else -> Screen("Pair a new device", close) {
            Body("On the new device, start pairing and scan the QR code it shows.")
            key(attempt) {
                QrScanner({ model.promptOpen = it }) { text ->
                    if (!busy) {
                        busy = true
                        error = null
                        scope.launch {
                            try {
                                val pending = model.scanPairing(text)
                                var received = model.pairingCode(pending)
                                while (received == null) {
                                    delay(1000)
                                    received = model.pairingCode(pending)
                                }
                                scan = pending
                                verificationCode = received
                            } catch (failure: CancellationException) {
                                throw failure
                            } catch (failure: AstraException) {
                                error = SyncText.failure(failure, model.syncStatus?.serverUrl ?: "")
                                attempt++
                            } finally {
                                busy = false
                            }
                        }
                    }
                }
            }
            error?.let { InlineError(it) }
        }
    }
}
