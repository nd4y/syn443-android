package io.syn443.identity

/** Bounded current-account value snapshot. It contains no token, role or grant. */
class AdminLayerOwnership internal constructor(val serviceHash:String,val actor:String,val apiOrigin:String,
    val time:TimeWindow,val bootCount:Int,val observedElapsedMs:Long,val sessionUntilElapsedMs:Long,
    val legacyServiceHash:String="",private val sessionFamily:AdminSessionFamily?=null) {
    init {require(AdminIdentity.digest(serviceHash) && AdminIdentity.digest(actor) &&
        (legacyServiceHash.isEmpty() || AdminIdentity.digest(legacyServiceHash)))}
    fun sameLocalSession(other:AdminLayerOwnership):Boolean =
        sessionFamily!=null && sessionFamily===other.sessionFamily && !sessionFamily.isClosed() &&
            serviceHash==other.serviceHash && actor==other.actor && apiOrigin==other.apiOrigin &&
            bootCount==other.bootCount && sessionUntilElapsedMs==other.sessionUntilElapsedMs

    override fun toString()="AdminLayerOwnership([redacted])"
}
