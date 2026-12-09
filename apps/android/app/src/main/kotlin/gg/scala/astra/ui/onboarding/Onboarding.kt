package gg.scala.astra.ui.onboarding

import androidx.activity.compose.BackHandler
import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import gg.scala.astra.core.AppModel
import gg.scala.astra.core.Messages
import gg.scala.astra.core.PasswordText
import gg.scala.astra.core.Phase
import gg.scala.astra.core.RecoveryKeyText
import gg.scala.astra.core.keys.KeystoreDeviceKeys
import gg.scala.astra.core.keys.UnlockMethod
import gg.scala.astra.ffi.DeviceKeyException
import gg.scala.astra.ffi.PasswordStrength
import gg.scala.astra.ffi.passwordStrength
import gg.scala.astra.ui.components.AstraButton
import gg.scala.astra.ui.components.Banner
import gg.scala.astra.ui.components.Body
import gg.scala.astra.ui.components.ButtonKind
import gg.scala.astra.ui.components.Heading
import gg.scala.astra.ui.components.InlineError
import gg.scala.astra.ui.components.Mark
import gg.scala.astra.ui.components.Screen
import gg.scala.astra.ui.components.StrengthMeter
import gg.scala.astra.ui.components.TextInput
import gg.scala.astra.ui.theme.Palette
import gg.scala.astra.ui.theme.Space
import gg.scala.astra.ui.theme.Type
import kotlinx.coroutines.launch

@Composable
fun WelcomeScreen(model: AppModel) {
    Screen(bottom = {
        AstraButton("Create a vault", { model.beginCreating() })
    }) {
        Spacer(Modifier.height(Space.s12))
        Mark(48.dp)
        Text("Your identity.\nWithout boundaries.", style = Type.display, color = Palette.text)
        Body("Sign-in codes in one vault that stays on this phone. No account needed.")
    }
}

private fun deviceSecure(context: Context): Boolean =
    context.getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true

@Composable
fun CreateVaultScreen(model: AppModel) {
    var step by rememberSaveable { mutableStateOf(1) }
    var method by rememberSaveable { mutableStateOf(UnlockMethod.BIOMETRY) }
    BackHandler(enabled = step == 1) { model.cancelCreating() }
    BackHandler(enabled = step == 2) { step = 1 }
    when (step) {
        1 -> MethodStep(onBack = { model.cancelCreating() }) { chosen ->
            method = chosen
            step = 2
        }
        2 -> PasswordStep(model, method, onBack = { step = 1 }) { step = 3 }
        3 -> RecoveryKeyStep(model, "Step 3 of 3") { step = 4 }
        else -> ReadyStep(model)
    }
}

@Composable
private fun MethodStep(onBack: () -> Unit, chosen: (UnlockMethod) -> Unit) {
    val context = LocalContext.current
    var secure by remember { mutableStateOf(deviceSecure(context)) }
    LaunchedEffect(Unit) { secure = deviceSecure(context) }
    Screen("Step 1 of 3", onBack, bottom = {
        if (secure) {
            AstraButton("Continue", { chosen(UnlockMethod.BIOMETRY) })
            if (KeystoreDeviceKeys.screenLockOnlySupported) {
                AstraButton("Use my screen lock only", { chosen(UnlockMethod.SCREEN_LOCK) }, kind = ButtonKind.SECONDARY)
            }
        } else {
            AstraButton("Set a screen lock", { context.startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS)) })
            AstraButton("I've set one", { secure = deviceSecure(context) }, kind = ButtonKind.SECONDARY)
        }
    }) {
        Heading("Unlock with your fingerprint or face", Type.display)
        Body("Astra locks itself when you leave it. Your fingerprint or face opens it again, and your screen lock is the fallback.")
        if (!secure) {
            Banner("This phone has no screen lock", "Astra keeps its key behind your screen lock. Set a PIN, pattern or password first.", warning = true)
        }
    }
}

@Composable
private fun PasswordStep(model: AppModel, method: UnlockMethod, onBack: () -> Unit, done: () -> Unit) {
    val scope = rememberCoroutineScope()
    var password by remember { mutableStateOf("") }
    var again by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<String?>(null) }
    val strength = if (password.isEmpty()) null else passwordStrength(password.toByteArray())
    val mismatch = again.isNotEmpty() && again != password

    fun create(withPassword: String?) {
        busy = true
        failure = null
        scope.launch {
            try {
                model.createVault(method)
            } catch (error: DeviceKeyException.Cancelled) {
                busy = false
                return@launch
            } catch (error: Exception) {
                failure = "Astra couldn't create the vault."
                busy = false
                return@launch
            }
            if (withPassword != null) {
                try {
                    model.setFirstPassword(withPassword.toByteArray())
                } catch (error: Exception) {
                    failure = "Astra couldn't set the master password. Try again, or skip it."
                    busy = false
                    return@launch
                }
            }
            password = ""
            again = ""
            busy = false
            if (model.phase == Phase.CREATING) done()
        }
    }

    Screen("Step 2 of 3", if (busy) ({}) else onBack, bottom = {
        AstraButton(
            "Set master password",
            { create(password) },
            busy = busy,
            enabled = strength != null && strength != PasswordStrength.WEAK && again == password,
        )
        AstraButton("Skip", { create(null) }, kind = ButtonKind.TEXT, enabled = !busy)
    }) {
        Heading("Add a master password?", Type.display)
        Body("It's optional. It opens Astra if this phone loses its key.")
        TextInput(
            "Master password",
            password,
            { password = it },
            secure = true,
            error = if (strength == PasswordStrength.WEAK) PasswordText.TOO_WEAK else null,
        )
        strength?.let { StrengthMeter(PasswordText.bars(it), PasswordText.strength(it)) }
        TextInput("Type it again", again, { again = it }, secure = true, error = if (mismatch) PasswordText.MISMATCH else null)
        Banner("Nobody can reset it", "Not Astra, not Scala Studios. It doesn't bring back a lost vault either.")
        failure?.let { InlineError(it) }
    }
}

@Composable
fun RecoveryKeyStep(
    model: AppModel,
    step: String?,
    replacementKey: String? = null,
    cancel: (() -> Unit)? = null,
    done: () -> Unit,
) {
    val replacement = model.syncStatus?.registered == true
    val key = remember(replacementKey) { replacementKey ?: model.pendingRecoveryKey() }
    val scope = rememberCoroutineScope()
    var password by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var saved by remember { mutableStateOf(false) }
    var confirmSkip by remember { mutableStateOf(false) }

    fun finish(kept: Boolean) {
        if (replacementKey == null) {
            if (model.finishRecoveryKey(kept)) done()
            return
        }
        if (busy) return
        busy = true
        scope.launch {
            val entered = password.takeIf { it.isNotEmpty() }?.toByteArray()
            password = ""
            try {
                error = if (replacement) model.confirmRecoveryReplacement(entered) else model.confirmNewRecoveryKey(entered)
                if (error == null) done()
            } finally {
                entered?.fill(0)
                busy = false
            }
        }
    }

    if (cancel != null) BackHandler { if (!busy) cancel() }

    Screen(bottom = {
        AstraButton("Continue", { finish(true) }, busy = busy,
            enabled = saved && (replacementKey == null || !model.methods.password || password.isNotEmpty()))
        if (cancel != null) AstraButton("Cancel", cancel, kind = ButtonKind.TEXT, enabled = !busy)
        if (!replacement && replacementKey == null) AstraButton("Skip", { confirmSkip = true }, kind = ButtonKind.TEXT)
    }) {
        step?.let { Text(it, style = Type.labelSmall, color = Palette.textSecondary) }
        Heading("Save your Recovery Key", Type.display)
        Body(if (replacement) "Save this key to recover your vault. It replaces your previous Recovery Key." else Messages.RECOVERY_KEY_STEP)
        if (key != null) {
            FlowRow(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(Space.s3),
                verticalArrangement = Arrangement.spacedBy(Space.s2),
            ) {
                RecoveryKeyText.groups(key).forEach { Text(it, style = Type.codeList, color = Palette.text) }
            }
            AstraButton("Copy", { model.copy(key) }, kind = ButtonKind.SECONDARY)
        }
        if (!replacement) {
            Banner("It doesn't replace a lost phone", "This vault lives only on this phone. The key has nothing else to open.")
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(saved, { saved = it }, colors = CheckboxDefaults.colors(checkedColor = Palette.accent))
            Text("I've saved it somewhere safe", style = Type.body, color = Palette.text)
        }
        if (replacementKey != null && model.methods.password) {
            TextInput("Master password", password, { password = it }, secure = true)
        }
        error?.let { InlineError(it) }
    }
    if (confirmSkip) {
        AlertDialog(
            onDismissRequest = { confirmSkip = false },
            title = { Text("Skip the Recovery Key?") },
            text = {
                Text(
                    if (model.methods.password) {
                        "Without your master password or your Recovery Key, Astra can't open this vault. Scala Studios can't either."
                    } else {
                        "If this phone loses its key and you have no Recovery Key, Astra can't open this vault. Scala Studios can't either."
                    },
                )
            },
            confirmButton = {
                TextButton({
                    confirmSkip = false
                    finish(false)
                }) { Text("Skip anyway", color = Palette.danger) }
            },
            dismissButton = { TextButton({ confirmSkip = false }) { Text("Save the key") } },
        )
    }
}

@Composable
private fun ReadyStep(model: AppModel) {
    Screen(bottom = { AstraButton("Add your first account", { model.enterVault() }) }) {
        Spacer(Modifier.height(Space.s8))
        Heading("Your vault is ready", Type.title2)
        Body("It lives only on this phone. No account was created.")
        Column(verticalArrangement = Arrangement.spacedBy(Space.s2)) {
            Text("Protection on this phone", style = Type.label, color = Palette.text)
            Body(model.protectionLabel)
        }
    }
}

@Composable
fun UnlockScreen(model: AppModel) {
    val scope = rememberCoroutineScope()
    var password by remember { mutableStateOf("") }
    var recoveryKey by remember { mutableStateOf("") }
    var useRecovery by rememberSaveable { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val methods = model.methods
    val phase = model.phase
    val deviceUsable = methods.deviceKey && phase == Phase.LOCKED

    LaunchedEffect(Unit) {
        if (deviceUsable) model.unlockWithDevice()
    }

    fun submit() {
        busy = true
        error = null
        scope.launch {
            error = if (useRecovery || !methods.password) model.unlock(recoveryKey.trim()) else model.unlock(password.toByteArray())
            if (error == null) {
                password = ""
                recoveryKey = ""
            }
            busy = false
        }
    }

    val typed = if (useRecovery || !methods.password) recoveryKey.isNotBlank() else password.isNotEmpty()
    Screen(bottom = {
        when (phase) {
            Phase.LOCKED -> if (methods.deviceKey) AstraButton("Unlock", { scope.launch { model.unlockWithDevice() } })
            Phase.UNLOCK_FAILED -> AstraButton("Try again", { model.retryUnlock() })
            else -> {}
        }
        if (phase != Phase.UNSUPPORTED && (methods.password || methods.recoveryKey)) {
            AstraButton(
                if (useRecovery || !methods.password) "Unlock with Recovery Key" else "Unlock with master password",
                { submit() },
                kind = if (methods.deviceKey && phase == Phase.LOCKED) ButtonKind.SECONDARY else ButtonKind.PRIMARY,
                enabled = typed,
                busy = busy,
            )
        }
    }) {
        Spacer(Modifier.height(Space.s8))
        Mark(40.dp)
        when (phase) {
            Phase.KEY_MISSING -> {
                Heading("This phone's key is missing", Type.display)
                Body("Your screen lock may have changed, or the key was removed. Unlock with your master password or Recovery Key to set this phone up again.")
            }
            Phase.UNLOCK_FAILED -> {
                Heading("Astra couldn't unlock", Type.display)
                Body("The vault is still locked. Try again, or use another way in.")
            }
            Phase.UNSUPPORTED -> {
                Heading("This vault needs a newer Astra", Type.display)
                Body("Update Astra to open it. Nothing was changed.")
            }
            else -> {
                Heading("Astra is locked", Type.display)
                Body(if (methods.deviceKey) "Unlock with your fingerprint, face or screen lock." else "Unlock to see your codes.")
            }
        }
        if (phase != Phase.UNSUPPORTED) {
            if (methods.password && !useRecovery) {
                TextInput("Master password", password, { password = it }, secure = true)
            } else if (methods.recoveryKey) {
                TextInput("Recovery Key", recoveryKey, { recoveryKey = it }, mono = true, singleLine = false)
            }
            error?.let { InlineError(it) }
            if (methods.password && methods.recoveryKey) {
                AstraButton(
                    if (useRecovery) "Use master password" else "Forgot your master password?",
                    {
                        useRecovery = !useRecovery
                        error = null
                    },
                    kind = ButtonKind.TEXT,
                    modifier = Modifier.padding(top = Space.s1),
                )
            }
        }
        model.notice?.let { Banner(it.title, it.body, warning = true) }
    }
}
