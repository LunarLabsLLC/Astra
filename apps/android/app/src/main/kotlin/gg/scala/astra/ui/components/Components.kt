package gg.scala.astra.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size as GeometrySize
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.clearAndSetSemantics
import gg.scala.astra.core.AccountText
import gg.scala.astra.core.CodeText
import gg.scala.astra.ui.theme.Palette
import gg.scala.astra.ui.theme.Radius
import gg.scala.astra.ui.theme.Size
import gg.scala.astra.ui.theme.Space
import gg.scala.astra.ui.theme.Type

enum class ButtonKind { PRIMARY, SECONDARY, TEXT, TEXT_DANGER, DANGER }

@Composable
fun AstraButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    kind: ButtonKind = ButtonKind.PRIMARY,
    enabled: Boolean = true,
    busy: Boolean = false,
    forward: Boolean = false,
) {
    val shape = RoundedCornerShape(Radius.md)
    val content: @Composable () -> Unit = {
        if (busy) {
            CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp, color = LocalContentColorFor(kind))
            Spacer(Modifier.width(Space.s2))
        }
        Text(text, style = Type.headline)
    }
    val full = if (kind == ButtonKind.TEXT || kind == ButtonKind.TEXT_DANGER) modifier else modifier.fillMaxWidth()
    val sized = full.defaultMinSize(minHeight = if (forward) 52.dp else Size.control)
    val active = enabled && !busy
    when (kind) {
        ButtonKind.PRIMARY, ButtonKind.DANGER -> Button(
            onClick = onClick,
            modifier = sized,
            enabled = active,
            shape = shape,
            contentPadding = if (forward) PaddingValues(start = Space.s5) else ButtonDefaults.ContentPadding,
            colors = ButtonDefaults.buttonColors(
                containerColor = if (kind == ButtonKind.DANGER) Palette.danger else Palette.primaryFill,
                contentColor = if (kind == ButtonKind.DANGER) Palette.onAccent else Color.White,
                disabledContainerColor = Palette.sunken,
                disabledContentColor = Palette.textDisabled,
            ),
        ) {
            if (forward) {
                Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) { content() }
                val ground = Palette.canvas
                val tip = if (active) Palette.accentPressed else Palette.borderStrong
                Box(Modifier.width(64.dp).height(52.dp), contentAlignment = Alignment.Center) {
                    Canvas(Modifier.fillMaxSize()) {
                        val cut = Path().apply {
                            lineTo(size.width, 0f)
                            lineTo(size.width, size.height)
                            lineTo(0f, size.height)
                            lineTo(10.dp.toPx(), size.height / 2)
                            close()
                        }
                        drawPath(cut, ground)
                        cut.translate(Offset(2.dp.toPx(), 0f))
                        drawPath(cut, tip)
                    }
                    Icon(Icons.AutoMirrored.Filled.ArrowForward, null, Modifier.padding(start = Space.s2))
                }
            } else content()
        }
        ButtonKind.SECONDARY -> OutlinedButton(
            onClick = onClick,
            modifier = sized,
            enabled = active,
            shape = shape,
            border = BorderStroke(1.dp, if (active) Palette.borderControl else Palette.borderSubtle),
            colors = ButtonDefaults.outlinedButtonColors(
                containerColor = Palette.surface,
                contentColor = Palette.text,
                disabledContentColor = Palette.textDisabled,
            ),
        ) { content() }
        ButtonKind.TEXT, ButtonKind.TEXT_DANGER -> TextButton(
            onClick = onClick,
            modifier = sized,
            enabled = active,
            shape = shape,
            colors = ButtonDefaults.textButtonColors(
                contentColor = if (kind == ButtonKind.TEXT_DANGER) Palette.danger else Palette.accent,
                disabledContentColor = Palette.textDisabled,
            ),
        ) { content() }
    }
}

@Composable
private fun LocalContentColorFor(kind: ButtonKind): Color = when (kind) {
    ButtonKind.PRIMARY -> Color.White
    ButtonKind.DANGER -> Palette.onAccent
    ButtonKind.SECONDARY -> Palette.text
    ButtonKind.TEXT -> Palette.accent
    ButtonKind.TEXT_DANGER -> Palette.danger
}

@Composable
fun TextInput(
    label: String,
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    secure: Boolean = false,
    mono: Boolean = false,
    error: String? = null,
    placeholder: String? = null,
    keyboardType: KeyboardType = KeyboardType.Text,
    singleLine: Boolean = true,
    search: Boolean = false,
    imeAction: ImeAction = ImeAction.Default,
    keyboardActions: KeyboardActions = KeyboardActions.Default,
) {
    var revealed by remember { mutableStateOf(false) }
    var capsLock by remember { mutableStateOf(false) }
    val field = Modifier.fillMaxWidth().semantics { contentDescription = label }
    Column(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(Space.s2)) {
        if (!search) Text(label, style = Type.label, color = Palette.text)
        OutlinedTextField(
            leadingIcon = if (search) ({ Icon(Icons.Filled.Search, null, tint = Palette.textSecondary) }) else null,
            value = value,
            onValueChange = onValueChange,
            modifier = if (secure) field.onFocusChanged { if (!it.isFocused) capsLock = false }
                .onPreviewKeyEvent { capsLock = it.nativeKeyEvent.isCapsLockOn; false } else field,
            textStyle = if (mono) Type.codeKey.copy(color = Palette.text) else Type.body.copy(color = Palette.text),
            placeholder = placeholder?.let { { Text(it, style = Type.body, color = Palette.textTertiary) } },
            isError = error != null,
            singleLine = singleLine,
            trailingIcon = if (secure) ({
                TextButton(onClick = { revealed = !revealed }) {
                    Text(if (revealed) "Hide" else "Show", style = Type.label)
                }
            }) else null,
            visualTransformation = if (secure && !revealed) PasswordVisualTransformation() else VisualTransformation.None,
            keyboardOptions = KeyboardOptions(
                keyboardType = if (secure) KeyboardType.Password else keyboardType,
                autoCorrectEnabled = false,
                imeAction = imeAction,
            ),
            keyboardActions = keyboardActions,
            shape = RoundedCornerShape(Radius.md),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = Palette.accent,
                unfocusedBorderColor = if (search) Palette.borderSubtle else Palette.borderControl,
                errorBorderColor = Palette.danger,
                focusedContainerColor = Palette.surface,
                unfocusedContainerColor = if (search) Palette.sunken else Palette.surface,
                errorContainerColor = Palette.surface,
                cursorColor = Palette.accent,
            ),
        )
        if (capsLock) Text("Caps Lock", style = Type.label, color = Palette.warning)
        error?.let { InlineError(it) }
    }
}

@Composable
fun InlineError(text: String) {
    Row(horizontalArrangement = Arrangement.spacedBy(Space.s2)) {
        Icon(Icons.Filled.Warning, null, Modifier.size(16.dp).padding(top = 2.dp), tint = Palette.danger)
        Text(text, style = Type.bodySmall, color = Palette.danger)
    }
}

@Composable
fun Banner(title: String, text: String? = null, warning: Boolean = false) {
    Row(
        Modifier
            .fillMaxWidth()
            .background(if (warning) Palette.warningSubtle else Palette.sunken, RoundedCornerShape(Radius.lg))
            .border(1.dp, Palette.borderSubtle, RoundedCornerShape(Radius.lg))
            .padding(Space.s4),
        horizontalArrangement = Arrangement.spacedBy(Space.s3),
    ) {
        Icon(Icons.Filled.Warning, null, Modifier.size(20.dp), tint = if (warning) Palette.warning else Palette.textSecondary)
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = Type.label, color = Palette.text)
            text?.let { Text(it, style = Type.bodySmall, color = Palette.textSecondary) }
        }
    }
}

@Composable
fun ToastView(text: String, failure: Boolean, modifier: Modifier = Modifier) {
    Row(
        modifier
            .padding(horizontal = Space.s4)
            .fillMaxWidth()
            .background(Palette.raised, RoundedCornerShape(Radius.lg))
            .border(1.dp, Palette.borderSubtle, RoundedCornerShape(Radius.lg))
            .padding(Space.s4),
        horizontalArrangement = Arrangement.spacedBy(Space.s3),
    ) {
        Icon(
            if (failure) Icons.Filled.Warning else Icons.Filled.CheckCircle,
            null,
            Modifier.size(20.dp),
            tint = if (failure) Palette.danger else Palette.success,
        )
        Text(text, style = Type.bodySmall, color = Palette.text)
    }
}

@Composable
fun SectionLabel(text: String, modifier: Modifier = Modifier) {
    Text(
        text.uppercase(),
        style = Type.labelSmall,
        color = Palette.textSecondary,
        modifier = modifier.padding(top = Space.s4, bottom = Space.s2).semantics { heading() },
    )
}

@Composable
fun Monogram(title: String, size: Dp = Size.monogram) {
    val dark = isSystemInDarkTheme()
    val tone = when (title.lowercase().fold(0) { hash, char -> (hash * 31 + char.code) % 6 }) {
        1 -> if (dark) Color(0xFF7CE0CE) to Color(0xFF153B39) else Color(0xFF177366) to Color(0xFFDCF5EF)
        2 -> if (dark) Color(0xFFFFBF91) to Color(0xFF46281C) else Color(0xFF9B3E17) to Color(0xFFFDEAD9)
        3 -> if (dark) Color(0xFFCBAFFF) to Color(0xFF34264B) else Color(0xFF7141B1) to Color(0xFFEFE7FF)
        4 -> if (dark) Color(0xFFFFA8C8) to Color(0xFF4A2437) else Color(0xFFB42C57) to Color(0xFFFDE1ED)
        5 -> if (dark) Color(0xFFA4DFFF) to Color(0xFF1C3C56) else Color(0xFF335B83) to Color(0xFFE2F1FB)
        else -> Palette.accent to Palette.accentSubtle
    }
    Box(
        Modifier
            .size(size)
            .background(tone.second, RoundedCornerShape(Radius.md)),
        contentAlignment = Alignment.Center,
    ) {
        Text(remember(title) { AccountText.monogram(title) }, style = Type.monogram, color = tone.first, maxLines = 1, modifier = Modifier.clearAndSetSemantics {})
    }
}

@Composable
fun Countdown(seconds: Int, period: Int, modifier: Modifier = Modifier, compact: Boolean = false) {
    val expiring = seconds <= CodeText.EXPIRING_SECONDS
    val tone = if (expiring) Palette.warning else Palette.accent
    val fraction = (seconds.toFloat() / period.coerceAtLeast(1)).coerceIn(0f, 1f)
    val track = if (compact) Palette.borderSubtle else Palette.countdownTrack
    if (compact) {
        val diameter = with(LocalDensity.current) { (if (seconds > 99) 36.sp else 28.sp).toDp() }
        Box(modifier.size(diameter).clearAndSetSemantics { contentDescription = "$seconds seconds left" }, contentAlignment = Alignment.Center) {
            Canvas(Modifier.matchParentSize()) {
                val stroke = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round)
                val radius = size.minDimension / 2
                drawCircle(track, radius, style = stroke)
                drawArc(tone, -90f, 360 * fraction, false, center - Offset(radius, radius), GeometrySize(radius * 2, radius * 2), style = stroke)
            }
            Text(
                "$seconds",
                style = Type.labelSmall,
                color = if (expiring) Palette.warning else Palette.textSecondary,
                modifier = Modifier.padding(Space.s1),
            )
        }
        return
    }
    Row(modifier, verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s2)) {
        Text("$seconds", style = Type.labelSmall, color = if (expiring) Palette.warning else Palette.textTertiary)
        Canvas(Modifier.width(48.dp).height(16.dp)) {
            val line = 2.dp.toPx()
            val y = (size.height - line) / 2
            drawRoundRect(track, Offset(0f, y), GeometrySize(size.width, line), CornerRadius(line))
            drawRoundRect(tone, Offset(0f, y), GeometrySize(size.width * fraction, line), CornerRadius(line))
        }
    }
}

@Composable
fun BackBar(title: String, onBack: () -> Unit, actions: @Composable () -> Unit = {}) {
    Row(
        Modifier
            .fillMaxWidth()
            .height(56.dp)
            .padding(horizontal = Space.s1),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        IconButton(onClick = onBack) {
            Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back", tint = Palette.text)
        }
        Text(title, style = Type.title2, color = Palette.text, modifier = Modifier.weight(1f).semantics { heading() })
        actions()
    }
}

@Composable
fun Screen(
    title: String? = null,
    onBack: (() -> Unit)? = null,
    bottom: (@Composable ColumnScope.() -> Unit)? = null,
    step: Int? = null,
    lift: Float = 0f,
    background: Color = Palette.canvas,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(
        Modifier
            .fillMaxSize()
            .background(background)
            .systemBarsPadding()
            .imePadding(),
    ) {
        if (step != null) {
            Box(Modifier.fillMaxWidth().height(48.dp)) {
                if (onBack != null) {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back", tint = Palette.text) }
                }
                Row(
                    Modifier.align(Alignment.Center).semantics { contentDescription = "Step $step of 3" },
                    horizontalArrangement = Arrangement.spacedBy(Space.s2),
                ) {
                    for (n in 1..3) {
                        Spacer(Modifier.width(if (n == step) 24.dp else 8.dp).height(8.dp)
                            .background(if (n == step) Palette.accent else Palette.borderControl, CircleShape))
                    }
                }
            }
            if (step > 1) Box(Modifier.align(Alignment.CenterHorizontally)) { StarSlot(48.dp, lift) }
        } else if (title != null && onBack != null) BackBar(title, onBack)
        Column(
            Modifier
                .fillMaxWidth()
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = Space.s4, vertical = Space.s4),
            verticalArrangement = Arrangement.spacedBy(Space.s4),
            content = content,
        )
        bottom?.let {
            Column(
                Modifier.padding(PaddingValues(Space.s4)),
                verticalArrangement = Arrangement.spacedBy(Space.s2),
                content = it,
            )
        }
    }
}

@Composable
fun Heading(text: String, style: TextStyle = Type.title1) {
    Text(text, style = style, color = Palette.text, modifier = Modifier.semantics { heading() })
}

@Composable
fun Body(text: String, color: Color = Palette.textSecondary) {
    Text(text, style = Type.body, color = color)
}

@Composable
fun SettingRow(title: String, value: String? = null, onClick: (() -> Unit)? = null) {
    Row(
        Modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = Size.setting)
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
            .padding(horizontal = Space.s4, vertical = Space.s3),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(title, style = Type.body, color = Palette.text, modifier = Modifier.weight(1f))
        value?.let { Text(it, style = Type.bodySmall, color = Palette.textSecondary) }
    }
}

@Composable
fun Group(content: @Composable ColumnScope.() -> Unit) {
    Column(
        Modifier
            .fillMaxWidth(),
    ) {
        HorizontalDivider(color = Palette.borderSubtle)
        content()
        HorizontalDivider(color = Palette.borderSubtle)
    }
}

@Composable
fun StrengthMeter(bars: Int, label: String) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s2)) {
        repeat(4) { index ->
            Box(
                Modifier
                    .weight(1f)
                    .height(4.dp)
                    .background(if (index < bars) (if (bars <= 1) Palette.danger else Palette.accent) else Palette.borderStrong, CircleShape),
            )
        }
        Text(label, style = Type.caption, color = Palette.textSecondary, modifier = Modifier.padding(start = Space.s2))
    }
}
