package io.syn443.identity

/** Explicit worker-owned budget capability, not a UI readiness observation.
 * A reservation holds metadata without recording a start. Each dispatch guard
 * commits its own charge before effects, then checks ongoing authority again.
 * Implementations must never call authority callbacks while holding store locks.
 */
interface LocalTrialReservation {
    fun reserve(plan:LocalTrialPlan,context:LocalTrialContext):Lease
    interface Lease {
        fun current():Boolean
        fun candidate(beforeDispatch:()->Boolean,ongoing:()->Boolean):Boolean
        fun restoration(currentAuthority:()->Boolean):Boolean
        /** Only after all owned work exited; release never refunds charged starts. */
        fun release()
    }
}
