package io.syn443.host

/** Only the serialized supervisor can retire work before registration.
 * No callback, timeout or PID sample proves host exit or identity release. */
object NativeBindGuard {
    const val STOP_GRACE_MS = 3_000L

    fun superseded(active: NativeDispatchOwner.DispatchReceipt?, currentGeneration: Long): Boolean =
        active != null && active.generation != currentGeneration

    /** A callback can identify only its own still-pending registration. */
    fun acceptsCallback(
        registered: Any?,
        active: NativeDispatchOwner.DispatchReceipt?,
        source: Any?,
        receipt: NativeDispatchOwner.DispatchReceipt?,
        pending: Boolean,
    ): Boolean = pending && registered != null && registered === source && active != null && active === receipt

    /** Revocation is immediate. The original callback may still identify the
     * process during the existing stop window, but can never dispatch to it. */
    fun awaitingIdentity(pending: Boolean, elapsedMs: Long): Boolean =
        pending && elapsedMs < STOP_GRACE_MS

    /** The caller must first match exactly one same-UID engine process.
     * Sample its name and start time twice without calling into a frozen host. */
    fun confirmedStartTicks(
        pid: Int,
        supervisorPid: Int,
        binderAlive: () -> Boolean,
        startTicks: (Int) -> Long?,
    ): Long? {
        if (pid <= 0 || pid == supervisorPid || !binderAlive()) return null
        val observed = startTicks(pid) ?: return null
        return observed.takeIf { it > 0 && startTicks(pid) == it && binderAlive() }
    }
}
