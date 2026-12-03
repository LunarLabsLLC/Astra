package gg.scala.astra.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import gg.scala.astra.R

/**
 * @author Luna
 * @date 2026-12-03
 */
@Immutable
data class AstraColors(
    val canvas: Color,
    val surface: Color,
    val raised: Color,
    val sunken: Color,
    val text: Color,
    val textSecondary: Color,
    val textTertiary: Color,
    val textDisabled: Color,
    val onAccent: Color,
    val borderSubtle: Color,
    val borderStrong: Color,
    val borderControl: Color,
    val accent: Color,
    val accentPressed: Color,
    val accentSubtle: Color,
    val success: Color,
    val warning: Color,
    val warningSubtle: Color,
    val danger: Color,
    val dangerSubtle: Color,
    val countdownTrack: Color,
)

val LightColors = AstraColors(
    canvas = Color(0xFFF3F5FA),
    surface = Color(0xFFFFFFFF),
    raised = Color(0xFFFFFFFF),
    sunken = Color(0xFFE8ECF5),
    text = Color(0xFF0A1128),
    textSecondary = Color(0xFF3F4868),
    textTertiary = Color(0xFF556080),
    textDisabled = Color(0xFFA0A9C4),
    onAccent = Color(0xFFFFFFFF),
    borderSubtle = Color(0xFFDDE2EE),
    borderStrong = Color(0xFFC3CADD),
    borderControl = Color(0xFF747E9E),
    accent = Color(0xFF08695F),
    accentPressed = Color(0xFF054840),
    accentSubtle = Color(0x1408695F),
    success = Color(0xFF256F2B),
    warning = Color(0xFF8A5300),
    warningSubtle = Color(0x148A5300),
    danger = Color(0xFFB5223A),
    dangerSubtle = Color(0x14B5223A),
    countdownTrack = Color(0xFFC3CADD),
)

val DarkColors = AstraColors(
    canvas = Color(0xFF0A1128),
    surface = Color(0xFF101936),
    raised = Color(0xFF172244),
    sunken = Color(0xFF070C1E),
    text = Color(0xFFEEF1F8),
    textSecondary = Color(0xFFB7C0DC),
    textTertiary = Color(0xFF9AA6CB),
    textDisabled = Color(0xFF56628C),
    onAccent = Color(0xFF0A1128),
    borderSubtle = Color(0xFF1E2A50),
    borderStrong = Color(0xFF33416F),
    borderControl = Color(0xFF6C7AAB),
    accent = Color(0xFF7CE0CE),
    accentPressed = Color(0xFF63CDB9),
    accentSubtle = Color(0x1F7CE0CE),
    success = Color(0xFF8BDB8F),
    warning = Color(0xFFF0BC6E),
    warningSubtle = Color(0x1FF0BC6E),
    danger = Color(0xFFFF8F8F),
    dangerSubtle = Color(0x1FFF8F8F),
    countdownTrack = Color(0xFF33416F),
)

val LocalAstraColors = staticCompositionLocalOf { LightColors }

object Space {
    val s1 = 4.dp
    val s2 = 8.dp
    val s3 = 12.dp
    val s4 = 16.dp
    val s5 = 20.dp
    val s6 = 24.dp
    val s8 = 32.dp
    val s12 = 48.dp
}

object Size {
    val target = 48.dp
    val control = 48.dp
    val row = 72.dp
    val setting = 56.dp
    val monogram = 40.dp
    val monogramDetail = 48.dp
}

object Radius {
    val sm = 8.dp
    val md = 12.dp
    val lg = 16.dp
}

@OptIn(androidx.compose.ui.text.ExperimentalTextApi::class)
private fun variable(resource: Int, weight: Int) =
    Font(resource, FontWeight(weight), variationSettings = FontVariation.Settings(FontVariation.weight(weight)))

private val Outfit = FontFamily(variable(R.font.outfit, 600))
private val DmSans = FontFamily(variable(R.font.dm_sans, 400), variable(R.font.dm_sans, 500), variable(R.font.dm_sans, 600))
private val DmMono = FontFamily(Font(R.font.dm_mono_regular, FontWeight.Normal), Font(R.font.dm_mono_medium, FontWeight.Medium))

private fun style(family: FontFamily, weight: Int, size: Int, line: Int, tracking: Double = 0.0) = TextStyle(
    fontFamily = family,
    fontWeight = FontWeight(weight),
    fontSize = size.sp,
    lineHeight = line.sp,
    letterSpacing = tracking.em,
)

object Type {
    val display = style(Outfit, 600, 28, 36, -0.02)
    val title1 = style(Outfit, 600, 24, 32, -0.015)
    val title2 = style(Outfit, 600, 20, 28, -0.01)
    val monogram = style(Outfit, 600, 16, 24)
    val headline = style(DmSans, 600, 16, 24)
    val body = style(DmSans, 400, 16, 24)
    val bodySmall = style(DmSans, 400, 14, 20)
    val label = style(DmSans, 600, 14, 20)
    val control = style(DmSans, 500, 14, 20)
    val labelSmall = style(DmSans, 600, 12, 16, 0.01)
    val caption = style(DmSans, 500, 12, 16, 0.01)
    val codeHero = style(DmMono, 500, 40, 48, 0.02)
    val codeList = style(DmMono, 500, 22, 28, 0.02)
    val codeKey = style(DmMono, 400, 14, 20)
}

@Composable
fun AstraTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val colors = if (dark) DarkColors else LightColors
    val scheme = if (dark) {
        darkColorScheme(
            primary = colors.accent,
            onPrimary = colors.onAccent,
            secondary = colors.accent,
            background = colors.canvas,
            onBackground = colors.text,
            surface = colors.surface,
            onSurface = colors.text,
            surfaceVariant = colors.sunken,
            onSurfaceVariant = colors.textSecondary,
            surfaceContainer = colors.surface,
            surfaceContainerHigh = colors.raised,
            surfaceContainerHighest = colors.raised,
            outline = colors.borderControl,
            outlineVariant = colors.borderSubtle,
            error = colors.danger,
            onError = colors.onAccent,
        )
    } else {
        lightColorScheme(
            primary = colors.accent,
            onPrimary = colors.onAccent,
            secondary = colors.accent,
            background = colors.canvas,
            onBackground = colors.text,
            surface = colors.surface,
            onSurface = colors.text,
            surfaceVariant = colors.sunken,
            onSurfaceVariant = colors.textSecondary,
            surfaceContainer = colors.surface,
            surfaceContainerHigh = colors.raised,
            surfaceContainerHighest = colors.raised,
            outline = colors.borderControl,
            outlineVariant = colors.borderSubtle,
            error = colors.danger,
            onError = colors.onAccent,
        )
    }
    val typography = Typography(
        displaySmall = Type.display,
        headlineSmall = Type.title1,
        titleLarge = Type.title2,
        titleMedium = Type.headline,
        bodyLarge = Type.body,
        bodyMedium = Type.bodySmall,
        labelLarge = Type.control,
        labelMedium = Type.labelSmall,
        labelSmall = Type.caption,
    )
    val shapes = Shapes(
        extraSmall = RoundedCornerShape(4.dp),
        small = RoundedCornerShape(Radius.sm),
        medium = RoundedCornerShape(Radius.md),
        large = RoundedCornerShape(Radius.lg),
        extraLarge = RoundedCornerShape(24.dp),
    )
    CompositionLocalProvider(LocalAstraColors provides colors) {
        MaterialTheme(colorScheme = scheme, typography = typography, shapes = shapes, content = content)
    }
}

val Palette: AstraColors
    @Composable get() = LocalAstraColors.current
