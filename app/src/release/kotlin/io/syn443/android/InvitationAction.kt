package io.syn443.android

/** No observer or retained callback in the shipping variant. */
@Suppress("UNUSED_PARAMETER")
internal fun invitationAction(tag: String, enabled: Boolean, action: () -> Unit): () -> Unit = action
