package gg.scala.astra

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.provider.Settings
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import gg.scala.astra.core.AppModel
import gg.scala.astra.core.Copier
import gg.scala.astra.core.Messages
import gg.scala.astra.core.keys.KeystoreDeviceKeys
import gg.scala.astra.ffi.AstraStore
import gg.scala.astra.ui.Root
import gg.scala.astra.ui.theme.AstraTheme
import java.io.File

/**
 * @author Luna
 * @date 2026-12-03
 */
class MainActivity : FragmentActivity() {
    private val model: AppModel by viewModels {
        viewModelFactory {
            initializer {
                val directory = File(applicationContext.noBackupFilesDir, "vault").apply { mkdirs() }
                val vault = File(directory, "vault.sqlite")
                AppModel(
                    store = AstraStore(vault.path),
                    keys = KeystoreDeviceKeys(applicationContext),
                    vaultFile = vault,
                    copier = ClipboardCopier(applicationContext.getSystemService(ClipboardManager::class.java)),
                    deviceName = Settings.Global.getString(contentResolver, Settings.Global.DEVICE_NAME) ?: Build.MODEL,
                )
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            setRecentsScreenshotEnabled(false)
        } else {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        (model.keys as KeystoreDeviceKeys).activity = this
        enableEdgeToEdge()
        setContent { AstraTheme { Root(model) } }
    }

    override fun onStart() {
        super.onStart()
        (model.keys as KeystoreDeviceKeys).activity = this
        model.foregrounded()
    }

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations) model.backgrounded()
    }

    override fun onDestroy() {
        val keys = model.keys as KeystoreDeviceKeys
        if (keys.activity === this) keys.activity = null
        super.onDestroy()
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        model.touched()
    }
}

/**
 * @author Luna
 * @date 2026-12-03
 */
class ClipboardCopier(private val clipboard: ClipboardManager?) : Copier {
    private val handler = Handler(Looper.getMainLooper())

    override fun copy(text: String) {
        val clipboard = clipboard ?: return
        val clip = ClipData.newPlainText("Astra code", text)
        clip.description.extras = PersistableBundle().apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            } else {
                putBoolean("android.content.extra.IS_SENSITIVE", true)
            }
        }
        clipboard.setPrimaryClip(clip)
        handler.removeCallbacksAndMessages(null)
        handler.postDelayed({
            val label = runCatching { clipboard.primaryClipDescription?.label }.getOrNull()
            if (label == "Astra code") runCatching { clipboard.clearPrimaryClip() }
        }, Messages.CLIPBOARD_SECONDS * 1000L)
    }
}
