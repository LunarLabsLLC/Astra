package gg.scala.astra.ui.components

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.animateRectAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInRoot
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.toSize
import gg.scala.astra.R

private val LocalStar = staticCompositionLocalOf<(Any, Rect?, Float) -> Unit> { { _, _, _ -> } }

@Composable
fun StarSlot(size: Dp, lift: Float = 0f) {
    val place = LocalStar.current
    val owner = remember { Any() }
    DisposableEffect(Unit) { onDispose { place(owner, null, 0f) } }
    LaunchedEffect(lift) { place(owner, Rect.Zero, lift) }
    Spacer(
        Modifier.size(size).onGloballyPositioned {
            place(owner, Rect(it.positionInRoot(), it.size.toSize()), lift)
        },
    )
}

@Composable
fun StarStage(content: @Composable () -> Unit) {
    var current by remember { mutableStateOf<Any?>(null) }
    var slot by remember { mutableStateOf(Rect.Zero) }
    var lift by remember { mutableFloatStateOf(0f) }
    val arrival = remember { Animatable(0f) }
    val place = remember {
        { id: Any, bounds: Rect?, distance: Float ->
            if (bounds == null) {
                if (id == current) current = null
            } else {
                if (bounds != Rect.Zero) {
                    slot = bounds
                    current = id
                }
                if (current == id) lift = distance
            }
        }
    }
    Box(Modifier.fillMaxSize()) {
        CompositionLocalProvider(LocalStar provides place, content = content)
        if (slot != Rect.Zero) {
            val target by animateRectAsState(slot, spring(dampingRatio = 0.9f, stiffness = 290f))
            val offset by animateFloatAsState(lift, spring(dampingRatio = 0.75f, stiffness = 430f))
            val dark = isSystemInDarkTheme()
            LaunchedEffect(Unit) { arrival.animateTo(1f, spring(dampingRatio = 0.76f, stiffness = 190f)) }
            Box(
                Modifier.size(116.dp).graphicsLayer {
                    alpha = if (current != null) 1f else 0f
                    translationX = target.center.x - size.width / 2
                    translationY = target.center.y - size.height / 2
                    scaleX = target.width / size.width
                    scaleY = scaleX
                },
            ) {
                Image(
                    painterResource(R.drawable.mark), null,
                    Modifier.fillMaxSize().graphicsLayer {
                        rotationZ = 14f * (1 - arrival.value)
                        translationY = 28.dp.toPx() * (1 - arrival.value)
                    },
                    colorFilter = if (dark) ColorFilter.tint(Color.White) else null,
                )
                Image(
                    painterResource(R.drawable.mark_point), null,
                    Modifier.fillMaxSize().graphicsLayer {
                        rotationZ = -16f * (1 - arrival.value)
                        translationY = -36.dp.toPx() * (1 - arrival.value) - offset.dp.toPx()
                    },
                    colorFilter = if (dark) ColorFilter.tint(Color(0xFF7CE0CE)) else null,
                )
            }
        }
    }
}

@Composable
fun Folds() {
    val reveal = remember { Animatable(0f) }
    LaunchedEffect(Unit) { reveal.animateTo(1f, tween(560)) }
    val shades = remember { listOf(0xFFA8E8FC, 0xFF5EC2FA, 0xFF308DF1, 0xFF2055CE, 0xFF102F8C) }
    Canvas(Modifier.fillMaxSize()) {
        val height = minOf(size.height * 0.28f, 240.dp.toPx())
        shades.forEachIndexed { i, color ->
            val w = size.width * (1 - i * 0.084f)
            val h = height * (1 - i * 0.12f)
            val y = -height * 0.5f * (1 - (reveal.value * 1.2f - i * 0.05f).coerceIn(0f, 1f))
            val fold = Path().apply {
                moveTo(0f, y)
                lineTo(w, y)
                cubicTo(w * 0.683f, y + h * 0.479f, w * 0.214f, y + h * 0.138f, 0f, y + h)
                close()
            }
            drawPath(fold, Color(color))
        }
    }
}
