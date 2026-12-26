package gg.scala.astra.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import gg.scala.astra.core.AccountText
import gg.scala.astra.ffi.EntryView
import gg.scala.astra.ui.theme.Palette
import gg.scala.astra.ui.theme.Radius
import gg.scala.astra.ui.theme.Size
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.text.Normalizer

private val LocalIcons = staticCompositionLocalOf<JSONObject?> { null }

@Composable
fun ServiceIcons(content: @Composable () -> Unit) {
    val assets = LocalContext.current.assets
    val catalog by produceState<JSONObject?>(null, assets) {
        value = withContext(Dispatchers.IO) {
            assets.open("service-icons.json").bufferedReader().use { JSONObject(it.readText()) }
        }
    }
    CompositionLocalProvider(LocalIcons provides catalog, content = content)
}

private fun JSONObject.icon(entry: EntryView): JSONObject? {
    val names = getJSONObject("names")
    val icons = getJSONObject("icons")
    for (name in listOfNotNull(entry.issuer, entry.customName)) {
        val key = Normalizer.normalize(name, Normalizer.Form.NFKD).lowercase().filter { it in 'a'..'z' || it in '0'..'9' }
        icons.optJSONObject(names.optString(key))?.let { return it }
    }
    val domains = getJSONObject("domains")
    val issuer = entry.issuer ?: return null
    for (token in issuer.lowercase().split(Regex("""[\s()\[\]<>,;|]+"""))) {
        if ('@' in token) continue
        var host = token.substringAfter("://").takeWhile { it !in "/:?#" }.trim('.')
        if (host.any { it !in 'a'..'z' && it !in '0'..'9' && it !in ".-" }) continue
        while ('.' in host) {
            icons.optJSONObject(domains.optString(host))?.let { return it }
            host = host.substringAfter('.')
        }
    }
    return null
}

private fun JSONArray.glyph(): Path {
    var index = 0
    fun next() = getDouble(index++).toFloat()
    return Path().apply {
        while (index < length()) {
            when (getInt(index++)) {
                0 -> moveTo(next(), next())
                1 -> lineTo(next(), next())
                2 -> quadraticTo(next(), next(), next(), next())
                3 -> cubicTo(next(), next(), next(), next(), next(), next())
                4 -> close()
            }
        }
    }
}

@Composable
fun ServiceIcon(entry: EntryView, size: Dp = Size.monogram) {
    val catalog = LocalIcons.current
    val icon = remember(catalog, entry.issuer, entry.customName) { catalog?.icon(entry) }
    if (icon == null) {
        Monogram(AccountText.title(entry), size)
        return
    }
    val dark = isSystemInDarkTheme()
    val color = icon.optString(if (dark) "dark" else "light").toLongOrNull(16)
    val tint = color?.let { Color(it or 0xFF000000L) } ?: Palette.text
    val path = remember(icon) { icon.getJSONArray("path").glyph() }
    Box(
        Modifier.size(size).background(tint.copy(alpha = if (dark) 0.12f else 0.07f), RoundedCornerShape(Radius.md)),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(Modifier.size(if (size > Size.monogram) 24.dp else 20.dp)) {
            scale(this.size.minDimension / 24f, pivot = Offset.Zero) { drawPath(path, tint) }
        }
    }
}
