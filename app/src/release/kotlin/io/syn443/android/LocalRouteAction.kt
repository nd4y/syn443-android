package io.syn443.android

/** No retained actions in the release build. */
@Suppress("UNUSED_PARAMETER")
internal fun localRouteAction(tag: String, enabled: Boolean, action: () -> Unit): () -> Unit = action
