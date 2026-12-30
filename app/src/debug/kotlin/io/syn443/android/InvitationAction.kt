package io.syn443.android

import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.staticCompositionLocalOf

/** Only an instrumented composition can opt in. Never store invitation data
 * in node semantics. The test snapshots the same action passed to the button,
 * independent of the lifetime of the Compose clickable modifier. */
internal val LocalInvitationActions = staticCompositionLocalOf<MutableMap<String, () -> Unit>?> { null }

@Composable
internal fun invitationAction(tag: String, enabled: Boolean, action: () -> Unit): () -> Unit {
    val actions = LocalInvitationActions.current
    if (enabled && actions != null &&
        (tag == "invite-show-pair" || tag == "admin-invite-recent" ||
            tag == "admin-invite-inspect" || tag == "admin-invite-open-device" ||
            tag == "admin-invite-copy" || tag == "admin-invite-conceal")) {
        DisposableEffect(actions, tag, action) {
            actions[tag] = action
            onDispose { if (actions[tag] === action) actions.remove(tag) }
        }
    }
    return action
}
