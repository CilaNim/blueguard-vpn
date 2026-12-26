package org.blueguard.vpn.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

object BlueGuardColors {
    val Background = Color(0xFFFFFFFF)
    val SurfaceVariant = Color(0xFFF4F8FC)
    val Primary = Color(0xFF0F52BA)
    val PrimaryDark = Color(0xFF1D4ED8)
    val Secondary = Color(0xFF3B82F6)
    val SecondaryContainer = Color(0xFFDBEAFE)
    val OnBackground = Color(0xFF0F172A)
    val OnSurfaceVariant = Color(0xFF1E3A8A)
    val ErrorBorder = Color(0xFF1E40AF)
    val SoftBorder = Color(0xFFBFDBFE)
    val SubtleBlue = Color(0xFF60A5FA)
    val PaleBlue = Color(0xFF93C5FD)
    val White = Color(0xFFFFFFFF)
}

private val BlueGuardLightColorScheme = lightColorScheme(
    primary = BlueGuardColors.Primary,
    onPrimary = BlueGuardColors.White,
    primaryContainer = BlueGuardColors.SecondaryContainer,
    onPrimaryContainer = BlueGuardColors.OnSurfaceVariant,
    secondary = BlueGuardColors.Secondary,
    onSecondary = BlueGuardColors.White,
    secondaryContainer = BlueGuardColors.SecondaryContainer,
    onSecondaryContainer = BlueGuardColors.OnSurfaceVariant,
    tertiary = BlueGuardColors.PrimaryDark,
    onTertiary = BlueGuardColors.White,
    background = BlueGuardColors.Background,
    onBackground = BlueGuardColors.OnBackground,
    surface = BlueGuardColors.Background,
    onSurface = BlueGuardColors.OnBackground,
    surfaceVariant = BlueGuardColors.SurfaceVariant,
    onSurfaceVariant = BlueGuardColors.OnSurfaceVariant,
    outline = BlueGuardColors.SoftBorder,
    outlineVariant = BlueGuardColors.SecondaryContainer,
    error = BlueGuardColors.ErrorBorder,
    onError = BlueGuardColors.White,
    errorContainer = BlueGuardColors.Background,
    onErrorContainer = BlueGuardColors.OnSurfaceVariant
)

private val BlueGuardTypography = Typography(
    headlineSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 22.sp,
        lineHeight = 28.sp,
        color = BlueGuardColors.OnBackground
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 18.sp,
        lineHeight = 24.sp,
        color = BlueGuardColors.OnBackground
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 15.sp,
        lineHeight = 20.sp,
        color = BlueGuardColors.OnBackground
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
        color = BlueGuardColors.OnBackground
    ),
    bodySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 12.sp,
        lineHeight = 16.sp,
        color = BlueGuardColors.OnSurfaceVariant
    ),
    labelLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 14.sp,
        lineHeight = 18.sp,
        color = BlueGuardColors.OnSurfaceVariant
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 14.sp,
        color = BlueGuardColors.OnSurfaceVariant
    )
)

@Composable
fun BlueGuardTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = BlueGuardLightColorScheme,
        typography = BlueGuardTypography,
        content = content
    )
}
