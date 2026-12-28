package gg.scala.astra.ui.add

import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import gg.scala.astra.core.AppModel
import gg.scala.astra.core.Messages
import gg.scala.astra.ffi.AstraException
import gg.scala.astra.ffi.ImportFailure
import gg.scala.astra.ffi.ImportMatch
import gg.scala.astra.ffi.ImportPreview
import gg.scala.astra.ui.components.AstraButton
import gg.scala.astra.ui.components.Banner
import gg.scala.astra.ui.components.Body
import gg.scala.astra.ui.components.Heading
import gg.scala.astra.ui.components.InlineError
import gg.scala.astra.ui.components.Screen
import gg.scala.astra.ui.components.TextInput
import gg.scala.astra.ui.theme.Palette
import gg.scala.astra.ui.theme.Space
import gg.scala.astra.ui.theme.Type
import java.io.ByteArrayOutputStream
import java.io.InputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val MAX_FILE_BYTES = 64 * 1024 * 1024

internal fun readLimited(stream: InputStream, limit: Int = MAX_FILE_BYTES): ByteArray? {
    val bytes = ByteArrayOutputStream()
    val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
    while (true) {
        val count = stream.read(buffer)
        if (count < 0) return bytes.toByteArray()
        if (bytes.size() + count > limit) return null
        bytes.write(buffer, 0, count)
    }
}

fun importFailure(reason: ImportFailure): String = when (reason) {
    ImportFailure.TOO_LARGE, ImportFailure.TOO_MANY_ITEMS -> "This file is larger than Astra can import. Nothing was imported."
    ImportFailure.WRONG_PASSWORD -> "That password doesn't open this file. Nothing was imported."
    ImportFailure.ACCOUNT_ENCRYPTED ->
        "This export only opens in Bitwarden. Export again and choose .json or Password protected. Nothing was imported."
    ImportFailure.ENCRYPTED_UNSUPPORTED, ImportFailure.UNSUPPORTED_KDF ->
        "Astra can't open this encrypted export. Export again without encryption. Nothing was imported."
    ImportFailure.UNKNOWN_FORMAT, ImportFailure.MALFORMED ->
        "Astra can't read this file as a Proton Authenticator, Proton Pass or Bitwarden export. Nothing was imported."
    ImportFailure.PASSWORD_REQUIRED -> "This file is locked. Enter the password you set when you exported it."
}

@Composable
fun ImportScreen(model: AppModel, back: () -> Unit, done: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var file by remember { mutableStateOf<ByteArray?>(null) }
    var needsPassword by remember { mutableStateOf(false) }
    var password by remember { mutableStateOf("") }
    var preview by remember { mutableStateOf<ImportPreview?>(null) }
    var selected by remember { mutableStateOf(emptySet<UInt>()) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf<Pair<Int, Int>?>(null) }

    fun leave() {
        preview?.let { model.discardImport(it.ticket) }
        file?.fill(0)
        back()
    }
    BackHandler(enabled = progress == null) { leave() }

    fun review(bytes: ByteArray, secret: ByteArray?) {
        busy = true
        error = null
        scope.launch {
            try {
                val found = model.previewImport(bytes, secret)
                preview = found
                selected = found.candidates.filter { it.matched is ImportMatch.New }.map { it.index }.toSet()
                needsPassword = false
                password = ""
            } catch (failure: AstraException.Import) {
                if (failure.reason == ImportFailure.PASSWORD_REQUIRED) needsPassword = true else error = importFailure(failure.reason)
            } catch (_: Exception) {
                error = "Astra couldn't open this file. Nothing was imported."
            }
            busy = false
        }
    }

    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        model.promptOpen = false
        uri ?: return@rememberLauncherForActivityResult
        scope.launch {
            val bytes = runCatching {
                withContext(Dispatchers.IO) { context.contentResolver.openInputStream(uri)?.use(::readLimited) }
            }.getOrNull()
            if (bytes == null) {
                error = "Astra couldn't open this file, or it is too large. Nothing was imported."
            } else {
                file = bytes
                review(bytes, null)
            }
        }
    }

    val current = preview
    if (current == null) {
        Screen("Import", { leave() }, bottom = {
            if (needsPassword) {
                AstraButton("Open file", { file?.let { review(it, password.toByteArray()) } }, busy = busy, enabled = password.isNotEmpty())
            } else {
                AstraButton("Choose the export file", {
                    model.promptOpen = true
                    pick.launch(arrayOf("*/*"))
                }, busy = busy)
            }
        }) {
            Heading("Import from another app")
            Body("Choose the app your accounts are in. Astra shows what it found before anything is added.")
            Steps(
                "In Proton Authenticator",
                "Open Proton Authenticator.", "Go to Settings, then Export.", "Save the file.",
            )
            Steps(
                "In Bitwarden Authenticator",
                "Open Bitwarden Authenticator.", "Go to Settings, then Export.", "Choose .json or .csv and tap Export items.",
            )
            Steps(
                "In the Bitwarden password manager",
                "Open Bitwarden and go to Settings, then Vault, then Export vault.",
                "Choose .json, .csv, or .json (Password protected).",
                "Confirm with your Bitwarden password and tap Export.",
            )
            Steps(
                "In Proton Pass",
                "Open Proton Pass and go to Settings, then Export.",
                "Choose ZIP, JSON, or CSV, and leave PGP encryption off.",
                "Export and save the file to this phone.",
            )
            Banner("This export holds your passwords too", "Save it on this phone, not in a shared folder. Delete it after the import.", warning = true)
            if (needsPassword) {
                TextInput("File password", password, { password = it }, secure = true)
                Body("Enter the password you set when you exported it.")
            }
            error?.let { InlineError(it) }
        }
        return
    }

    val running = progress
    Screen("Import", if (running == null) ({ leave() }) else ({}), bottom = {
        if (running == null) {
            AstraButton(
                if (selected.size == 1) "Import 1 account" else "Import ${selected.size} accounts",
                {
                    progress = 0 to selected.size
                    error = null
                    scope.launch {
                        try {
                            val ordered = current.candidates.map { it.index }.filter { it in selected }
                            val summary = model.applyImport(current.ticket, ordered) { done, total -> progress = done to total }
                            file?.fill(0)
                            model.show(Messages.accounts(summary.added.toInt()) + " imported. Delete the export file.")
                            done()
                        } catch (failure: Exception) {
                            progress = null
                            error = Messages.failure(failure, "Astra couldn’t confirm the import. Nothing was imported.")
                        }
                    }
                },
                enabled = selected.isNotEmpty(),
            )
        }
    }) {
        Heading(Messages.accounts(current.candidates.size) + " found")
        if (running != null) {
            Text("${running.first} of ${running.second}", style = Type.label, color = Palette.text)
            LinearProgressIndicator(
                progress = { if (running.second == 0) 0f else running.first.toFloat() / running.second },
                modifier = Modifier.fillMaxWidth(),
                color = Palette.accent,
                trackColor = Palette.countdownTrack,
            )
            Body("Keep Astra open until this finishes.")
        }
        if (current.candidates.isEmpty()) Banner("Nothing to import", "None of the accounts in this file could be imported.")
        if (current.skipped.isNotEmpty()) Body("${Messages.accounts(current.skipped.size)} can't be imported and will be left out.")
        current.candidates.forEach { candidate ->
            val note = when (candidate.matched) {
                is ImportMatch.Duplicate -> "Already in Astra"
                is ImportMatch.DuplicateInFile -> "Listed twice in this file"
                is ImportMatch.PossibleSeedSwap -> "Same account, different key. Ticking it adds a second account."
                ImportMatch.New -> null
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = candidate.index in selected,
                    onCheckedChange = { ticked -> selected = if (ticked) selected + candidate.index else selected - candidate.index },
                    enabled = running == null && candidate.matched !is ImportMatch.Duplicate,
                    colors = CheckboxDefaults.colors(checkedColor = Palette.accent),
                )
                Column(Modifier.weight(1f)) {
                    Text(candidate.issuer ?: candidate.label, style = Type.headline, color = Palette.text)
                    if (candidate.issuer != null) Text(candidate.label, style = Type.bodySmall, color = Palette.textSecondary)
                    note?.let { Text(it, style = Type.caption, color = Palette.textTertiary) }
                }
            }
        }
        error?.let { InlineError(it) }
    }
}

@Composable
private fun Steps(heading: String, vararg steps: String) {
    Column(verticalArrangement = Arrangement.spacedBy(Space.s1)) {
        Text(heading, style = Type.label, color = Palette.text)
        steps.forEachIndexed { index, step -> Text("${index + 1}. $step", style = Type.bodySmall, color = Palette.textSecondary) }
    }
}
