package gg.scala.astra.ui

import android.app.Activity
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import gg.scala.astra.core.AppModel
import gg.scala.astra.core.Phase
import gg.scala.astra.ffi.EntryView
import gg.scala.astra.ui.add.AddScreen
import gg.scala.astra.ui.codes.AccountScreen
import gg.scala.astra.ui.codes.CodesScreen
import gg.scala.astra.ui.components.ToastView
import gg.scala.astra.ui.onboarding.CreateVaultScreen
import gg.scala.astra.ui.onboarding.RecoveryKeyStep
import gg.scala.astra.ui.onboarding.UnlockScreen
import gg.scala.astra.ui.onboarding.WelcomeScreen
import gg.scala.astra.ui.settings.SettingsScreen
import gg.scala.astra.ui.settings.SyncScreen
import gg.scala.astra.ui.settings.TrashScreen
import gg.scala.astra.ui.theme.Space
import kotlinx.coroutines.delay

sealed interface Route {
    data object Codes : Route
    data class Account(val entry: EntryView) : Route
    data object Add : Route
    data object Settings : Route
    data object Sync : Route
    data object Trash : Route
}

@Composable
fun SecureWindow() {
    val activity = LocalContext.current as? Activity ?: return
    DisposableEffect(activity) {
        activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose { activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE) }
    }
}

@Composable
fun Root(model: AppModel) {
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(Unit) {
        while (true) {
            delay(1000 - System.currentTimeMillis() % 1000)
            now = System.currentTimeMillis()
            model.tick()
        }
    }
    Box(Modifier.fillMaxSize()) {
        when (model.phase) {
            Phase.WELCOME -> WelcomeScreen(model)
            Phase.CREATING -> CreateVaultScreen(model)
            Phase.RECOVERY_KEY -> RecoveryKeyStep(model, null) { model.enterVault() }
            Phase.LOCKED, Phase.UNLOCK_FAILED, Phase.KEY_MISSING, Phase.UNSUPPORTED -> UnlockScreen(model)
            Phase.OPEN -> OpenVault(model, now)
        }
        model.toast?.let { toast ->
            LaunchedEffect(toast.id) {
                delay(4000)
                if (model.toast?.id == toast.id) model.toast = null
            }
            ToastView(
                toast.text,
                toast.failure,
                Modifier
                    .align(Alignment.BottomCenter)
                    .navigationBarsPadding()
                    .padding(bottom = Space.s4)
                    .semantics { liveRegion = LiveRegionMode.Polite },
            )
        }
    }
}

@Composable
private fun OpenVault(model: AppModel, now: Long) {
    var stack by remember { mutableStateOf(listOf<Route>(Route.Codes)) }
    val push = { route: Route -> stack = stack + route }
    val pop = { stack = stack.dropLast(1) }
    BackHandler(enabled = stack.size > 1) { pop() }
    when (val route = stack.last()) {
        Route.Codes -> CodesScreen(model, now, open = { push(Route.Account(it)) }, add = { push(Route.Add) }, settings = { push(Route.Settings) })
        is Route.Account -> {
            val entry = model.entries.firstOrNull { it.id == route.entry.id && it.vaultId == route.entry.vaultId }
            if (entry == null) {
                LaunchedEffect(Unit) { pop() }
            } else {
                AccountScreen(model, entry, now, pop)
            }
        }
        Route.Add -> AddScreen(model, pop)
        Route.Settings -> SettingsScreen(model, pop, sync = { push(Route.Sync) }, trash = { push(Route.Trash) })
        Route.Sync -> SyncScreen(model, pop)
        Route.Trash -> TrashScreen(model, pop)
    }
}
