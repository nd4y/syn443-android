package io.syn443.identity

import java.util.concurrent.atomic.AtomicInteger

/** RAM-only race fence, never evidence about an older/recreated operation.
 * A caller may abandon only its newly committed refresh when abort wins.
 * Claim conservatively precedes the first possible HTTP header write.
 */
class RefreshWriteGate {
    private companion object {const val OPEN=0;const val CLAIMED=1;const val ABORTED=2}
    private val state=AtomicInteger(OPEN)

    fun claimBeforeHeaderWrite() {
        while(true)when(state.get()) {
            OPEN->{if(state.compareAndSet(OPEN,CLAIMED))return}
            CLAIMED->return // A nonce retry preserves the first claim.
            else->throw DeliveryException(DeliveryFailure.CANCELLED)
        }
    }

    fun abortBeforeHeaderWrite():Boolean=state.compareAndSet(OPEN,ABORTED)
}
