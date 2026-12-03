package de.klementev.writ

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily

@Immutable
data class Signals(val success: Color, val warning: Color, val error: Color, val muted: Color)

val LocalSignals = staticCompositionLocalOf { Signals(Color.Unspecified, Color.Unspecified, Color.Unspecified, Color.Unspecified) }

private val light = lightColorScheme(
    primary = Color(0xFF2D46D6), onPrimary = Color.White, primaryContainer = Color(0xFFE7EAFB), onPrimaryContainer = Color(0xFF10162A),
    secondary = Color(0xFFD9541E), onSecondary = Color.White,
    background = Color(0xFFF4F6FA), onBackground = Color(0xFF10162A),
    surface = Color(0xFFF4F6FA), onSurface = Color(0xFF10162A), surfaceVariant = Color(0xFFFFFFFF), onSurfaceVariant = Color(0xFF556079),
    surfaceContainer = Color(0xFFFFFFFF), surfaceContainerLow = Color(0xFFFFFFFF), surfaceContainerHigh = Color(0xFFFFFFFF),
    outline = Color(0xFFD7DCE6), outlineVariant = Color(0xFFD7DCE6), error = Color(0xFFC8312F),
)

private val dark = darkColorScheme(
    primary = Color(0xFF8C9BFF), onPrimary = Color(0xFF0B0F1C), primaryContainer = Color(0xFF1B2250), onPrimaryContainer = Color(0xFFE9ECF4),
    secondary = Color(0xFFFF8A57), onSecondary = Color(0xFF0B0F1C),
    background = Color(0xFF0B0F1C), onBackground = Color(0xFFE9ECF4),
    surface = Color(0xFF0B0F1C), onSurface = Color(0xFFE9ECF4), surfaceVariant = Color(0xFF151B2D), onSurfaceVariant = Color(0xFF9AA4BA),
    surfaceContainer = Color(0xFF151B2D), surfaceContainerLow = Color(0xFF151B2D), surfaceContainerHigh = Color(0xFF151B2D),
    outline = Color(0xFF2A3249), outlineVariant = Color(0xFF2A3249), error = Color(0xFFFF6B66),
)

val Mono = FontFamily.Monospace

@Composable
fun WritTheme(content: @Composable () -> Unit) {
    val darkMode = isSystemInDarkTheme()
    val signals = if (darkMode) Signals(Color(0xFF4CC683), Color(0xFFF2B441), Color(0xFFFF6B66), Color(0xFF9AA4BA))
    else Signals(Color(0xFF1C7F46), Color(0xFF8F5D00), Color(0xFFC8312F), Color(0xFF556079))
    MaterialTheme(colorScheme = if (darkMode) dark else light) {
        androidx.compose.runtime.CompositionLocalProvider(LocalSignals provides signals, content = content)
    }
}
