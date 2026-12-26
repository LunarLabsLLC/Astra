package gg.scala.astra.ui.codes

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.TextAutoSize
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import gg.scala.astra.R
import gg.scala.astra.core.AccountText
import gg.scala.astra.core.AppModel
import gg.scala.astra.core.CodeText
import gg.scala.astra.ffi.EntryKind
import gg.scala.astra.ffi.EntryView
import gg.scala.astra.ui.components.AstraButton
import gg.scala.astra.ui.components.Banner
import gg.scala.astra.ui.components.Body
import gg.scala.astra.ui.components.ButtonKind
import gg.scala.astra.ui.components.Countdown
import gg.scala.astra.ui.components.Heading
import gg.scala.astra.ui.components.InlineError
import gg.scala.astra.ui.components.ServiceIcon
import gg.scala.astra.ui.components.StarSlot
import gg.scala.astra.ui.components.Screen
import gg.scala.astra.ui.components.TextInput
import gg.scala.astra.ui.theme.Palette
import gg.scala.astra.ui.theme.Size
import gg.scala.astra.ui.theme.Space
import gg.scala.astra.ui.theme.Type
import kotlinx.coroutines.launch

@Composable
fun CodesScreen(model: AppModel, now: Long, open: (EntryView) -> Unit, add: () -> Unit, settings: () -> Unit) {
    var query by remember { mutableStateOf("") }
    val all = model.entries
    val shown = if (query.isBlank()) {
        all
    } else {
        all.filter { entry ->
            listOfNotNull(entry.issuer, entry.label, entry.customName).any { it.contains(query.trim(), ignoreCase = true) }
        }
    }
    BoxWithConstraints(
        Modifier
            .fillMaxSize()
            .background(Palette.canvas)
            .systemBarsPadding(),
    ) {
        val textWidth = maxWidth / LocalDensity.current.fontScale.coerceAtLeast(1f)
        Column(Modifier.fillMaxSize()) {
            Row(
                Modifier
                    .fillMaxWidth()
                    .defaultMinSize(minHeight = 64.dp)
                    .padding(start = Space.s4, end = Space.s1),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                StarSlot(32.dp)
                Text("Codes", style = Type.title1, color = Palette.text, modifier = Modifier.weight(1f).padding(start = Space.s2).semantics { heading() })
                if (all.isNotEmpty()) {
                    IconButton(onClick = add) { Icon(Icons.Filled.Add, "Add an account", tint = Palette.accent) }
                }
                IconButton(onClick = { model.lock() }) { Icon(Icons.Filled.Lock, "Lock", tint = Palette.textSecondary) }
                IconButton(onClick = settings) { Icon(Icons.Filled.Settings, "Settings", tint = Palette.textSecondary) }
            }
            if (all.isNotEmpty()) {
                Box(Modifier.padding(horizontal = Space.s4, vertical = Space.s2)) {
                    TextInput("Search", query, { query = it }, placeholder = "Service or account", search = true)
                }
            }
            model.notice?.let {
                Box(Modifier.padding(Space.s4)) { Banner(it.title, it.body, warning = true) }
            }
            if (all.isEmpty()) {
                Column(Modifier.padding(Space.s4), verticalArrangement = Arrangement.spacedBy(Space.s3)) {
                    Spacer(Modifier.height(Space.s8))
                    Heading("No accounts yet", Type.title2)
                    Body("Add an account by scanning its QR code, typing its setup key or importing from another app.")
                    AstraButton("Add an account", add)
                }
            } else {
                if (shown.isEmpty()) {
                    Text("No accounts match.", style = Type.body, color = Palette.textSecondary, modifier = Modifier.padding(Space.s4))
                }
                LazyColumn(contentPadding = PaddingValues(bottom = Space.s4)) {
                    items(shown, key = { it.vaultId + it.id }) { entry ->
                        CodeRow(model, entry, now, textWidth) { open(entry) }
                        HorizontalDivider(Modifier.padding(start = Space.s4 + Size.monogram + Space.s3), color = Palette.borderSubtle)
                    }
                }
            }
        }
    }
}

@Composable
private fun CodeRow(model: AppModel, entry: EntryView, now: Long, textWidth: Dp, open: () -> Unit) {
    val code = remember(now, model.revision) { model.code(entry) }
    val title = AccountText.title(entry)
    val compact = textWidth < 332.dp || entry.digits.toInt() > 6 || entry.kind is EntryKind.Hotp
    val row = Modifier
        .fillMaxWidth()
        .defaultMinSize(minHeight = Size.row)
        .clickable(onClick = open)
        .padding(start = Space.s4, end = Space.s1, top = Space.s3, bottom = Space.s3)
        .semantics(mergeDescendants = true) {}
    val subtitle = AccountText.subtitle(entry)
    val seconds = code?.secondsRemaining?.toInt()
    val heading: @Composable (Modifier) -> Unit = {
        Text(title, it, style = Type.headline, color = Palette.text, maxLines = 2, overflow = TextOverflow.Ellipsis)
    }
    val label: @Composable () -> Unit = {
        subtitle?.let {
            Text(it, style = Type.bodySmall, color = Palette.textSecondary, maxLines = 2, overflow = TextOverflow.Ellipsis)
        }
    }
    val digits: @Composable () -> Unit = {
        val kind = entry.kind
        if (kind is EntryKind.Totp && seconds != null) {
            Countdown(seconds, kind.periodSeconds.toInt(), compact = true)
        }
        Text(
            code?.code?.let(CodeText::grouped) ?: "••• •••",
            style = Type.codeList,
            color = if (seconds != null && seconds <= CodeText.EXPIRING_SECONDS) Palette.warning else Palette.text,
            maxLines = 1,
            autoSize = TextAutoSize.StepBased(
                minFontSize = 12.sp,
                maxFontSize = if (!compact && textWidth < 360.dp) 18.sp else Type.codeList.fontSize,
            ),
        )
    }
    val actions: @Composable () -> Unit = {
        if (entry.kind is EntryKind.Hotp) {
            IconButton(onClick = { model.nextCode(entry) }) { Icon(Icons.Filled.Refresh, "Next code", tint = Palette.accent) }
        }
        IconButton(onClick = { model.copy(entry) }, modifier = Modifier.semantics { contentDescription = "Copy code for $title" }) {
            Icon(painterResource(R.drawable.ic_copy), null, Modifier.size(16.dp), tint = Palette.textTertiary)
        }
    }
    if (compact) {
        Column(row, verticalArrangement = Arrangement.spacedBy(Space.s1)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s3)) {
                ServiceIcon(entry)
                Column(Modifier.weight(1f).padding(end = Space.s3)) {
                    heading(Modifier)
                    label()
                }
            }
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s2, Alignment.End)) {
                    digits()
                }
                actions()
            }
        }
    } else {
        Row(row, verticalAlignment = Alignment.CenterVertically) {
            ServiceIcon(entry)
            Column(Modifier.weight(1f).padding(start = Space.s3), verticalArrangement = Arrangement.spacedBy(Space.s1)) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s2)) {
                    heading(Modifier.weight(1f))
                    digits()
                }
                label()
            }
            actions()
        }
    }
}

@Composable
fun AccountScreen(model: AppModel, entry: EntryView, now: Long, back: () -> Unit) {
    val scope = rememberCoroutineScope()
    var editing by remember { mutableStateOf(false) }
    var confirmTrash by remember { mutableStateOf(false) }
    var issuer by remember { mutableStateOf(entry.issuer ?: "") }
    var label by remember { mutableStateOf(entry.label) }
    var customName by remember { mutableStateOf(entry.customName ?: "") }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val title = AccountText.title(entry)
    val code = remember(now, model.revision) { model.code(entry) }

    if (editing) {
        Screen("Edit account", { editing = false }, bottom = {
            AstraButton("Save", {
                busy = true
                scope.launch {
                    error = model.edit(entry, issuer, label, customName)
                    busy = false
                    if (error == null) back()
                }
            }, busy = busy, enabled = label.isNotBlank())
        }) {
            TextInput("Service", issuer, { issuer = it })
            TextInput("Account", label, { label = it })
            TextInput("Name in Astra", customName, { customName = it }, placeholder = "Optional")
            error?.let { InlineError(it) }
        }
        return
    }

    Screen(title, back, bottom = {
        AstraButton("Copy code", { model.copy(entry) })
        if (entry.kind is EntryKind.Hotp) AstraButton("Next code", { model.nextCode(entry) }, kind = ButtonKind.SECONDARY)
    }) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s3)) {
            ServiceIcon(entry, Size.monogramDetail)
            Column {
                Text(title, style = Type.title2, color = Palette.text)
                AccountText.subtitle(entry)?.let { Text(it, style = Type.bodySmall, color = Palette.textSecondary) }
            }
        }
        Column(
            Modifier
                .fillMaxWidth()
                .background(Palette.surface, RoundedCornerShape(12.dp))
                .padding(Space.s6),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(Space.s2),
        ) {
            Text(code?.code?.let(CodeText::grouped) ?: "••• •••", style = Type.codeHero, color = Palette.text)
            val kind = entry.kind
            if (kind is EntryKind.Totp && code?.secondsRemaining != null) {
                Countdown(code.secondsRemaining!!.toInt(), kind.periodSeconds.toInt())
            }
        }
        Column(verticalArrangement = Arrangement.spacedBy(Space.s1)) {
            Text("Code", style = Type.label, color = Palette.text)
            Body(AccountText.codeSettings(entry))
            Text("Vault", style = Type.label, color = Palette.text, modifier = Modifier.padding(top = Space.s2))
            Body(entry.vaultName)
        }
        AstraButton("Edit", { editing = true }, kind = ButtonKind.SECONDARY)
        AstraButton("Move to Trash", { confirmTrash = true }, kind = ButtonKind.TEXT_DANGER)
    }
    if (confirmTrash) {
        AlertDialog(
            onDismissRequest = { confirmTrash = false },
            title = { Text("Move $title to Trash?") },
            text = { Text("You can restore it from Trash in Settings.") },
            confirmButton = {
                TextButton({
                    confirmTrash = false
                    model.moveToTrash(entry)
                    back()
                }) { Text("Move to Trash", color = Palette.danger) }
            },
            dismissButton = { TextButton({ confirmTrash = false }) { Text("Cancel") } },
        )
    }
}
