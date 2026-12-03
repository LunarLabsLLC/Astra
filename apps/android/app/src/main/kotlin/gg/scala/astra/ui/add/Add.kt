package gg.scala.astra.ui.add

import android.content.ClipboardManager
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import gg.scala.astra.core.AddOutcome
import gg.scala.astra.core.AppModel
import gg.scala.astra.core.Messages
import gg.scala.astra.ffi.EntryKind
import gg.scala.astra.ffi.OtpAlgorithm
import gg.scala.astra.ui.components.AstraButton
import gg.scala.astra.ui.components.Body
import gg.scala.astra.ui.components.ButtonKind
import gg.scala.astra.ui.components.InlineError
import gg.scala.astra.ui.components.Screen
import gg.scala.astra.ui.components.SectionLabel
import gg.scala.astra.ui.components.TextInput
import gg.scala.astra.ui.theme.Palette
import gg.scala.astra.ui.theme.Space
import gg.scala.astra.ui.theme.Type
import kotlinx.coroutines.launch

enum class AddRoute { MENU, SCAN, KEY, IMPORT }

@Composable
fun AddScreen(model: AppModel, close: () -> Unit) {
    var route by remember { mutableStateOf(AddRoute.MENU) }
    val scope = rememberCoroutineScope()
    var error by remember { mutableStateOf<String?>(null) }
    var seedSwap by remember { mutableStateOf<Pair<List<String>, suspend () -> AddOutcome>?>(null) }
    val context = LocalContext.current

    fun handle(outcome: AddOutcome, retry: suspend () -> AddOutcome) {
        when (outcome) {
            is AddOutcome.Added -> {
                model.show(outcome.message)
                close()
            }
            is AddOutcome.Refused -> error = outcome.message
            is AddOutcome.SeedSwap -> seedSwap = outcome.names to retry
        }
    }

    fun addUri(uri: String) {
        error = null
        scope.launch { handle(model.addFromUri(uri)) { model.addFromUri(uri, allowSeedSwap = true) } }
    }

    val back = { if (route == AddRoute.MENU) close() else route = AddRoute.MENU }
    when (route) {
        AddRoute.MENU -> Screen("Add an account", close) {
            Body("Use the QR code or setup key from the site's two-step sign-in page.")
            AstraButton("Scan a QR code", { route = AddRoute.SCAN })
            AstraButton("Enter a setup key", { route = AddRoute.KEY }, kind = ButtonKind.SECONDARY)
            AstraButton("Paste a setup link", {
                val clip = context.getSystemService(ClipboardManager::class.java)?.primaryClip
                val text = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString()?.trim()
                if (text.isNullOrEmpty()) error = Messages.NOT_SETUP_LINK else addUri(text)
            }, kind = ButtonKind.SECONDARY)
            AstraButton("Import from another app", { route = AddRoute.IMPORT }, kind = ButtonKind.SECONDARY)
            error?.let { InlineError(it) }
        }
        AddRoute.SCAN -> Screen("Scan the QR code", back, bottom = {
            AstraButton("Enter a setup key instead", { route = AddRoute.KEY }, kind = ButtonKind.TEXT)
        }) {
            Body("Hold the camera over the QR code on the site's two-step sign-in page.")
            QrScanner({ model.promptOpen = it }) { text ->
                if (text.startsWith("otpauth://", ignoreCase = true)) {
                    addUri(text)
                } else {
                    error = Messages.NOT_SETUP_CODE
                    route = AddRoute.MENU
                }
            }
            error?.let { InlineError(it) }
        }
        AddRoute.KEY -> ManualKeyScreen(model, back) { outcome, retry -> handle(outcome, retry) }
        AddRoute.IMPORT -> ImportScreen(model, back = back, done = close)
    }

    seedSwap?.let { (names, retry) ->
        AlertDialog(
            onDismissRequest = { seedSwap = null },
            title = { Text("Add another key for this account?") },
            text = {
                Text(
                    "Astra already has ${names.joinToString().ifEmpty { "an account" }} with the same service and name. " +
                        "If the site gave you a new key, the old one may stop working.",
                )
            },
            confirmButton = {
                TextButton({
                    seedSwap = null
                    scope.launch { handle(retry()) { retry() } }
                }) { Text("Add anyway") }
            },
            dismissButton = { TextButton({ seedSwap = null }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun ManualKeyScreen(model: AppModel, back: () -> Unit, handle: (AddOutcome, suspend () -> AddOutcome) -> Unit) {
    val scope = rememberCoroutineScope()
    var issuer by remember { mutableStateOf("") }
    var label by remember { mutableStateOf("") }
    var secret by remember { mutableStateOf("") }
    var counter by remember { mutableStateOf(false) }
    var digits by remember { mutableStateOf(6) }
    var period by remember { mutableStateOf("30") }
    var algorithm by remember { mutableStateOf(OtpAlgorithm.SHA1) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }

    fun submit() {
        val seconds = period.toUIntOrNull()
        if (!counter && (seconds == null || seconds == 0u)) {
            error = "Enter how often the code changes, in seconds."
            return
        }
        val kind = if (counter) EntryKind.Hotp(0u) else EntryKind.Totp(seconds!!)
        val add: suspend (Boolean) -> AddOutcome = { swap ->
            model.addManual(issuer, label, secret, kind, algorithm, digits, swap)
        }
        busy = true
        error = null
        scope.launch {
            val outcome = add(false)
            busy = false
            if (outcome is AddOutcome.Refused) error = outcome.message else handle(outcome) { add(true) }
        }
    }

    Screen("Enter a setup key", back, bottom = {
        AstraButton("Add account", { submit() }, busy = busy, enabled = secret.isNotBlank() && label.isNotBlank())
    }) {
        TextInput("Service", issuer, { issuer = it }, placeholder = "Example: GitHub")
        TextInput("Account", label, { label = it }, placeholder = "Your email address or username")
        TextInput("Setup key", secret, { secret = it }, mono = true, keyboardType = KeyboardType.Ascii)
        error?.let { InlineError(it) }
        SectionLabel("Code settings")
        Text("Most sites use the defaults.", style = Type.bodySmall, color = Palette.textSecondary)
        Choice("Type", listOf("Time-based" to false, "Counter-based" to true), counter) { counter = it }
        Choice("Digits", listOf("6" to 6, "7" to 7, "8" to 8), digits) { digits = it }
        Choice("Algorithm", OtpAlgorithm.entries.map { it.name.replace("SHA", "SHA-") to it }, algorithm) { algorithm = it }
        if (!counter) TextInput("Seconds per code", period, { period = it.filter(Char::isDigit).take(3) }, keyboardType = KeyboardType.Number)
    }
}

@Composable
private fun <T> Choice(label: String, options: List<Pair<String, T>>, selected: T, choose: (T) -> Unit) {
    Text(label, style = Type.label, color = Palette.text)
    Row(horizontalArrangement = Arrangement.spacedBy(Space.s2)) {
        options.forEach { (name, value) ->
            FilterChip(
                selected = value == selected,
                onClick = { choose(value) },
                label = { Text(name, style = Type.control) },
                colors = FilterChipDefaults.filterChipColors(
                    selectedContainerColor = Palette.accentSubtle,
                    selectedLabelColor = Palette.accent,
                ),
            )
        }
    }
}

