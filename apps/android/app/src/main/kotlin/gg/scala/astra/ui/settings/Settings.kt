package gg.scala.astra.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import gg.scala.astra.BuildConfig
import gg.scala.astra.core.AccountText
import gg.scala.astra.core.AppModel
import gg.scala.astra.core.keys.UnlockMethod
import gg.scala.astra.ffi.EntryView
import gg.scala.astra.ui.components.AstraButton
import gg.scala.astra.ui.components.Body
import gg.scala.astra.ui.components.ButtonKind
import gg.scala.astra.ui.components.Group
import gg.scala.astra.ui.components.Screen
import gg.scala.astra.ui.components.SectionLabel
import gg.scala.astra.ui.components.SettingRow
import gg.scala.astra.ui.theme.Palette
import gg.scala.astra.ui.theme.Space
import gg.scala.astra.ui.theme.Type

@Composable
fun SettingsScreen(model: AppModel, back: () -> Unit, sync: () -> Unit, trash: () -> Unit) {
    LaunchedEffect(Unit) { model.refreshSyncStatus() }
    Screen("Settings", back) {
        SectionLabel("Security")
        Group {
            SettingRow("Protection on this phone", model.protectionLabel)
            HorizontalDivider(color = Palette.borderSubtle)
            SettingRow(
                "Unlock",
                if (model.keys.method == UnlockMethod.SCREEN_LOCK) "Screen lock" else "Fingerprint, face or screen lock",
            )
            HorizontalDivider(color = Palette.borderSubtle)
            SettingRow("Master password", if (model.methods.password) "On" else "Off")
            HorizontalDivider(color = Palette.borderSubtle)
            SettingRow("Lock after", "1 minute, and when you leave Astra")
        }
        SectionLabel("Sync")
        Group { SettingRow("Sync", model.syncSummary, sync) }
        SectionLabel("Vault")
        Group { SettingRow("Trash", null, trash) }
        AstraButton("Lock now", { model.lock() }, kind = ButtonKind.SECONDARY)
        Body("Astra ${BuildConfig.VERSION_NAME} by Scala Studios", color = Palette.textTertiary)
    }
}

@Composable
fun TrashScreen(model: AppModel, back: () -> Unit) {
    var items by remember { mutableStateOf(model.trash()) }
    var deleting by remember { mutableStateOf<EntryView?>(null) }
    val refresh = { items = model.trash() }
    Screen("Trash", back) {
        if (items.isEmpty()) Body("Trash is empty.")
        items.forEach { entry ->
            Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(Space.s2)) {
                Text(AccountText.title(entry), style = Type.headline, color = Palette.text)
                AccountText.subtitle(entry)?.let { Text(it, style = Type.bodySmall, color = Palette.textSecondary) }
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s2)) {
                    AstraButton("Restore", {
                        model.restore(entry)
                        refresh()
                    }, kind = ButtonKind.TEXT)
                    AstraButton("Delete forever", { deleting = entry }, kind = ButtonKind.TEXT_DANGER)
                }
                HorizontalDivider(Modifier.padding(top = Space.s1), color = Palette.borderSubtle)
            }
        }
    }
    deleting?.let { entry ->
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text("Delete ${AccountText.title(entry)} forever?") },
            text = { Text("Astra can't bring it back. Turn off two-step sign-in on the site first, or you may lose access.") },
            confirmButton = {
                TextButton({
                    deleting = null
                    model.deleteForever(entry)
                    refresh()
                }) { Text("Delete forever", color = Palette.danger) }
            },
            dismissButton = { TextButton({ deleting = null }) { Text("Cancel") } },
        )
    }
}
