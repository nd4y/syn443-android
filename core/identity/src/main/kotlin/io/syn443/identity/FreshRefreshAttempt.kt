package io.syn443.identity

/** Decision authority exists only in RAM for this invocation's newly committed
 * refresh. The Android writer still owns the journal commit and real grant/fence
 * observations; an older or recreated pending operation cannot create this owner.
 */
class FreshRefreshAttempt private constructor(
    private val previous:LoginIntent,private val pending:LoginIntent,private val epoch:Long
) {
    private val wire=RefreshWriteGate()
    fun claimBeforeHeaderWrite()=wire.claimBeforeHeaderWrite()

    fun abandonTransportFailure(reason:AuthFailure,current:LoginIntent,commandEpoch:Long,workerEpoch:Long,
                                cancelledGeneration:Long,grantCurrent:Boolean,diagnosticCurrent:Boolean):LoginIntent? {
        if(reason!=AuthFailure.TRANSPORT || !wire.abortBeforeHeaderWrite())return null
        // Abort already fences late writes even if this owner is now stale.
        if(current!=pending || commandEpoch!=epoch || workerEpoch!=epoch || cancelledGeneration==pending.generation ||
            !grantCurrent || !diagnosticCurrent)return null
        return LoginRecovery.abandonNewUndispatchedRefresh(previous,pending,pending.generation,checkNotNull(pending.operation).body)
    }

    companion object {
        fun afterNewCommit(previous:LoginIntent,pending:LoginIntent,epoch:Long):FreshRefreshAttempt? {
            if(previous.phase !in setOf(LoginPhase.PROVISIONING,LoginPhase.POLICY_CACHED) || previous==pending)return null
            // Verify the whole new transition, without performing any durable effect.
            LoginRecovery.abandonNewUndispatchedRefresh(previous,pending,pending.generation,checkNotNull(pending.operation).body)
            return FreshRefreshAttempt(previous,pending,epoch)
        }
    }
}
