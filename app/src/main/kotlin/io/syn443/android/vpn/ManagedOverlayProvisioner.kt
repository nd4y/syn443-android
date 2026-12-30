package io.syn443.android.vpn

import android.os.Looper
import io.syn443.identity.*
import io.syn443.policy.Policy

/** Worker-owned orchestration. The caller first persists the login namespace
 * claim, then supplies current signed-policy admission. No callback may perform
 * crypto, I/O or acquire a controller/UI lock. Only the worker inspects the
 * native attempt/Start markers and their public ownership manifest. */
internal class ManagedOverlayProvisioner(private val vault:OverlayVault,private val sdk:ManagedOverlayStorage,
    private val binding:OverlayCredentialBinding,private val generation:Long,
    private val roots:Map<String,String>,private val admitted:()->Boolean,
    private val window:()->TimeWindow,private val fetch:(OverlayOperation)->String,
    private val consume:(OverlayOperation)->Unit) {
    private fun worker() {
        if(Looper.myLooper()==Looper.getMainLooper() || Thread.currentThread().name.startsWith("Binder:"))
            throw LoginStorageException(LoginStorageFailure.WRONG_THREAD)
    }
    private fun current(value:OverlayEnrollment) {
        if(!admitted())throw LoginStorageException(LoginStorageFailure.STALE)
        OverlayEnrollments.requireIdentity(value,binding,generation)
        require(value.phase !in setOf(OverlayPhase.RETIRING,OverlayPhase.RETIRED))
        require(binding.offlineUntilMs>window().upperMs)
    }
    /** The returned owner is RAM only. A null result means either registered keyless use or a RECONCILING
     * probe; callers must inspect the durable phase. Only a private native
     * registration proof can confirm a probe, never merely existing key files. */
    fun prepare():OverlaySetupSecret? {
        worker();if(!admitted())throw LoginStorageException(LoginStorageFailure.STALE)
        var value=vault.snapshot() ?: vault.reserve(binding,generation)
        current(value)
        // A previously accepted live proof must finish erasing its grant even
        // if a subsequent native metadata read fails. Never erase SDK files.
        if(value.phase in setOf(OverlayPhase.REGISTERED,OverlayPhase.ERASING)) {
            value=vault.eraseRegistered(value);current(value)
        }
        val recovery=sdk.recoveryEvidence(value.operation.namespace)
        current(value)
        val sameGrant=value.operation.reference==binding.reference && value.operation.version==binding.version
        if(recovery!=null) {
            if(value.identityEvidence.isNotEmpty())require(recovery==value.identityEvidence)
            // A cached replacement must not enter the SDK over this identity.
            // Use the ordinary durable erasure transitions without opening it.
            if(value.phase==OverlayPhase.CACHED){value=vault.enrolling(value);current(value)}
            if(sameGrant && value.phase in setOf(OverlayPhase.RESERVED,OverlayPhase.DISCARDING,OverlayPhase.DISCARDED))
                throw LoginStorageException(LoginStorageFailure.UNAVAILABLE)
        }
        if(value.phase==OverlayPhase.RECONCILING_ERASING || value.phase==OverlayPhase.ENROLLING &&
            (recovery!=null || sameGrant && (value.credentialUntilMs<=window().upperMs ||
                runCatching{OverlayEnrollments.requireAuthorized(value,binding,generation)}.isFailure))) {
            // A missed proof can span a new setup reference. Keep the old
            // operation until current native proof allows its separate ACK.
            value=vault.reconcileExisting(value);current(value)
        }
        if(value.phase==OverlayPhase.RECONCILING && (sameGrant || recovery!=null))return null
        // A native attempt can become durable while policy changes, a grant
        // is delivered or its cached ciphertext is opened.
        fun reconcileIfAttempted():Boolean {
            if(sdk.recoveryEvidence(value.operation.namespace)==null)return false
            current(value)
            if(value.phase==OverlayPhase.CACHED){value=vault.enrolling(value);current(value)}
            current(vault.reconcileExisting(value))
            return true
        }
        val pending=value.phase in setOf(OverlayPhase.RESERVED,OverlayPhase.CACHED,OverlayPhase.ENROLLING)
        if(value.phase in setOf(OverlayPhase.DISCARDING,OverlayPhase.DISCARDED,OverlayPhase.RECONCILING) || pending &&
            (runCatching{OverlayEnrollments.requireAuthorized(value,binding,generation)}.isFailure ||
                value.credentialUntilMs>0 && value.credentialUntilMs<=window().upperMs)) {
            if(value.phase in setOf(OverlayPhase.CACHED,OverlayPhase.ENROLLING,OverlayPhase.RECONCILING) &&
                reconcileIfAttempted())return null
            if(value.phase!=OverlayPhase.DISCARDED)value=vault.discardUnregistered(value)
            current(value)
            // If dispatch never happened, the server atomically abandons this
            // issued grant. A lost ACK retries the exact old operation.
            consume(value.operation);current(value)
            value=vault.replaceDiscarded(value,binding,generation,true)
        }
        OverlayEnrollments.requireAuthorized(value,binding,generation)
        if(value.phase==OverlayPhase.RESERVED) {
            // A superseded, undispatched operation may still need its old ACK.
            // A possible dispatch already rules out fetching another grant.
            if(recovery!=null || sdk.recoveryEvidence(value.operation.namespace)!=null)
                throw LoginStorageException(LoginStorageFailure.UNAVAILABLE)
            current(value)
            val envelope=fetch(value.operation);current(value)
            val time=window()
            vault.prepare(value,envelope,binding,roots,time.lowerMs,time.upperMs).use{value=vault.cache(it)}
        }
        if(value.phase==OverlayPhase.CACHED)value=vault.enrolling(value)
        current(value)
        if(value.phase in setOf(OverlayPhase.ERASED,OverlayPhase.ACKNOWLEDGED))return null
        require(value.phase==OverlayPhase.ENROLLING)
        if(reconcileIfAttempted())return null
        val time=window()
        val secret=vault.credential(value,binding,roots,time.lowerMs,time.upperMs)
        var handedOff=false
        try {
            if(reconcileIfAttempted())return null
            current(value);handedOff=true;return secret
        }finally{if(!handedOff)secret.close()}
    }
    /** Caller has fenced the private native proof by current host session,
     * recovery generation and signed config hash. Recheck that fence after every
     * durable/crypto step; a late proof cannot authorize a new native launch. */
    fun registered(namespace:String,evidence:String,stillCurrent:()->Boolean):OverlayEnrollment {
        worker();require(namespace==ManagedOverlay.namespace(binding.address))
        require(evidence.length==43 && Policy.decode64(evidence).size==32)
        sdk.requireStartedIfMarked(namespace,evidence)
        check(stillCurrent());var value=checkNotNull(vault.snapshot());current(value)
        if(value.phase==OverlayPhase.ENROLLING)value=vault.registered(value,evidence)
        else if(value.phase==OverlayPhase.RECONCILING)value=vault.registeredRecovered(value,evidence)
        else require(value.identityEvidence==evidence)
        check(stillCurrent());current(value)
        if(value.phase in setOf(OverlayPhase.REGISTERED,OverlayPhase.ERASING))value=vault.eraseRegistered(value)
        check(stillCurrent());current(value)
        require(value.phase in setOf(OverlayPhase.ERASED,OverlayPhase.ACKNOWLEDGED));return value
    }
    /** Separable from preparation: an offline consumption endpoint must not
     * prevent an already registered SDK identity from using its current lease. */
    fun acknowledge():OverlayEnrollment {
        worker();val value=checkNotNull(vault.snapshot());current(value)
        require(value.phase in setOf(OverlayPhase.ERASED,OverlayPhase.ACKNOWLEDGED))
        if(value.phase==OverlayPhase.ACKNOWLEDGED)return value
        consume(value.operation);current(value)
        return vault.acknowledged(value)
    }
    override fun toString()="ManagedOverlayProvisioner([redacted])"
}
