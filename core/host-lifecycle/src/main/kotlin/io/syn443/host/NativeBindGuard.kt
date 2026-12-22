package io.syn443.host

/** A callback can request retirement only of its own pending registration.
 * This is not proof of cancellation, host exit or identity release. */
object NativeBindGuard {
    fun superseded(
        registered: Any?,
        active: NativeDispatchOwner.DispatchReceipt?,
        source: Any?,
        receipt: NativeDispatchOwner.DispatchReceipt?,
        currentGeneration: Long,
    ): Boolean = registered != null && registered === source &&
        active != null && active === receipt && active.generation != currentGeneration
}
