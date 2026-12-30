package io.syn443.android

import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.staticCompositionLocalOf

// An instrumented composition can snapshot an actual button callback.
// A Compose modifier's own click action must never run after detachment.
internal val LocalRouteActions = staticCompositionLocalOf<MutableMap<String, () -> Unit>?> { null }

@Composable
internal fun localRouteAction(tag: String, enabled: Boolean, action: () -> Unit): () -> Unit {
    val actions = LocalRouteActions.current
    if (enabled && actions != null) {
        DisposableEffect(actions, tag, action) {
            actions[tag] = action
            onDispose { if (actions[tag] === action) actions.remove(tag) }
        }
    }
    return action
}
