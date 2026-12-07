package io.syn443.policy

/** Local observation only. This is neither a serialized policy nor an activation permit. */
class ActivationObservation private constructor(
    val phase:Phase,val state:State,val timeoutMs:Long?=null,val remainingMs:Long?=null
) {
    enum class Phase(val wire:String) {
        IDLE("idle"),PREPARED("prepared"),APPLYING("applying"),COMMITTED("committed"),
        DEGRADED("degraded"),RELEASED("released"),ROLLED_BACK("rolled_back"),REJECTED("rejected")
    }
    enum class State(val wire:String) {
        PREPARED("prepared_candidate"),CURRENT("applying_current"),EXPIRED("applying_expired"),
        OTHER_BOOT("applying_other_boot"),NONE("no_pending_activation"),UNKNOWN("unknown")
    }
    companion object {
        fun capture(phase:String,candidateCurrent:Boolean,signedTimeoutSeconds:Int?,applyBoot:Int,
                    deadline:Long,currentBoot:Int,now:Long,clockCurrent:Boolean):ActivationObservation? {
            val p=Phase.entries.firstOrNull {it.wire==phase} ?: return null
            fun unknown()=ActivationObservation(p,State.UNKNOWN)
            if(p!=Phase.PREPARED && p!=Phase.APPLYING)return ActivationObservation(p,State.NONE)
            val timeout=signedTimeoutSeconds?.takeIf {it in 30..120}?.times(1000L) ?: return unknown()
            if(currentBoot<0 || now<0)return unknown()
            if(p==Phase.PREPARED)return if(candidateCurrent && clockCurrent && applyBoot == -1 && deadline==0L)
                ActivationObservation(p,State.PREPARED,timeout) else unknown()
            if(applyBoot<0 || deadline<=0L || deadline<timeout)return unknown()
            if(applyBoot!=currentBoot)return ActivationObservation(p,State.OTHER_BOOT,timeout)
            val start=deadline-timeout
            if(!clockCurrent || now<start)return unknown()
            if(now>=deadline)return ActivationObservation(p,State.EXPIRED,timeout,0)
            return ActivationObservation(p,State.CURRENT,timeout,deadline-now)
        }
    }
}
