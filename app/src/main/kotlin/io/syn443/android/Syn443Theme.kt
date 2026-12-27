package io.syn443.android

import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialExpressiveTheme
import androidx.compose.material3.MotionScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.colorResource
import androidx.compose.ui.res.painterResource

@Composable
internal fun Syn443Theme(content: @Composable () -> Unit) {
    val surface = colorResource(R.color.syn443_surface)
    val palette = remember(surface) { darkColorScheme(background = surface, surface = surface) }
    // The AndroidX expressive theme defaults to a light palette. Keep every
    // destination, including the first frame, on the same dark surface.
    MaterialExpressiveTheme(
        colorScheme = palette,
        motionScheme = MotionScheme.expressive(),
        content = content,
    )
}

@Composable
internal fun Syn443BackButton(
    onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true,
) {
    FilledTonalIconButton(
        onClick = onClick,
        enabled = enabled,
        shapes = IconButtonDefaults.shapes(),
        modifier = modifier,
    ) {
        Icon(painterResource(R.drawable.ic_back), contentDescription = "Назад")
    }
}
