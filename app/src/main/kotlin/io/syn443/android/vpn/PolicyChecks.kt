package io.syn443.android.vpn

import io.syn443.health.Batch
import io.syn443.health.CheckJob
import io.syn443.health.DnsResult
import io.syn443.health.Failure
import io.syn443.health.NetworkProbe
import io.syn443.health.Outcome
import io.syn443.health.Probe
import io.syn443.health.ProbePool
import io.syn443.health.Stage
import io.syn443.policy.Check
import io.syn443.recovery.PhysicalTransport
import org.json.JSONArray
import org.json.JSONObject

/** Process-wide worker cap also applies to cancelled jobs and later service generations. */
class PolicyChecks(synthetic: Boolean = false, retryClosedHandshake: Boolean = false, freshDns: Boolean = false) {
    internal val refreshesDns = freshDns && !synthetic
    private val job = CheckJob(pool, NetworkProbe(synthetic, resolve = AndroidProbeResolver(freshDns = refreshesDns)::resolveAll,
        retryClosedHandshake = retryClosedHandshake), { android.os.SystemClock.elapsedRealtime() })
    fun cancel() = job.cancel()
    fun run(checks: List<Check>) = job.run(checks)
    val failure get() = job.failure
    val failureStage get() = job.failureStage
    companion object {
        private val pool = ProbePool()

        // Activation and restoration are independent decisions. Their probes
        // can run before a mandatory health batch refreshes a retained TUN.
        internal fun forPolicyDecision(synthetic: Boolean, retryClosedHandshake: Boolean = false) =
            PolicyChecks(synthetic, retryClosedHandshake, freshDns = true)

        internal fun isHandoverRecoveryTimeout(
            failure: Failure?, stage: Stage?, transport: PhysicalTransport, networkValidated: Boolean,
        ): Boolean {
            if (failure != Failure.TIMEOUT) return false
            return when (transport) {
                PhysicalTransport.WIFI -> networkValidated && (stage == Stage.RESOLVE || stage == Stage.TLS)
                PhysicalTransport.CELLULAR -> stage == Stage.CONNECT || stage == Stage.TLS
                else -> false
            }
        }

        internal fun onlyClosedHandshakes(batch: Batch): Boolean {
            if (!batch.complete) return false
            val failed = batch.observations.filter { it.outcome == Outcome.FAIL }
            return failed.isNotEmpty() && failed.all { it.stage == Stage.TLS && it.transientTlsTransport }
        }

        internal fun isHandoverRecoveryEligible(
            batch: Batch, transport: PhysicalTransport, networkValidated: Boolean,
            realTargets: List<Check> = emptyList(),
        ): Boolean {
            if (!batch.complete) return false
            val failed = batch.observations.filter { it.outcome == Outcome.FAIL }
            when (transport) {
                PhysicalTransport.WIFI -> if (!networkValidated) return false
                PhysicalTransport.CELLULAR -> Unit
                else -> return false
            }
            // Only a single failed mandatory check can request this confirmation.
            // HandoverRecoveryProbe consumes the existing path allowance and refuses
            // these timeouts after the first success. Never replay application data.
            if (transport == PhysicalTransport.WIFI && failed.size == 1) {
                val failure = failed.single()
                // A resolver that actually replied SERVFAIL can recover before
                // the periodic tick. Never replay a mixed batch or a user request.
                if (failure.failure == Failure.DNS && failure.stage == Stage.RESOLVE &&
                    failure.dnsResult == DnsResult.SERVFAIL && batch.outcomes.size == 1 &&
                    realTargets.singleOrNull()?.let { it.required && it.type == "https_204" } == true
                ) return true
                if (failure.failure == Failure.TIMEOUT &&
                    (failure.stage == Stage.CONNECT || failure.stage == Stage.RESPONSE)) return true
            }
            // A typed transient failure cannot hide another failed mandatory check.
            return failed.isNotEmpty() && failed.all {
                it.transientTlsTransport || isHandoverRecoveryTimeout(it.failure, it.stage, transport, networkValidated)
            }
        }

        internal fun cellularJob(probe: Probe) = CheckJob(pool, probe, android.os.SystemClock::elapsedRealtime,
            checkMillis = 2_500, batchMillis = 9_000)
        private val results = PolicyCheckSnapshot()
        private val internet = PolicyCheckSnapshot(includeHandshakeRetry = true)
        internal fun recordInternet(batch: io.syn443.health.Batch, intent: Long, network: Long, activation: Long,
            request: PolicyCheckSnapshot.ReserveRequest? = null) =
            internet.record(batch, intent, network, activation, request)
        internal fun reserveAdmission(owner: NetworkApplyTiming.Owner, issuedAt: Long, admitted: Boolean) =
            internet.reserveAdmission(owner, issuedAt, admitted)
        internal fun internetView(intent: Long, network: Long, activation: Long, active: Boolean) =
            internet.read(intent,network,activation,active)
        internal fun record(batch: io.syn443.health.Batch, intent: Long, network: Long, activation: Long) = results.record(batch,intent,network,activation)
        internal fun invalidate() { results.invalidate(); internet.invalidate() }
        internal fun view(intent: Long, network: Long, activation: Long, active: Boolean) = results.read(intent,network,activation,active)
        internal fun snapshotForDiagnostics() = results.passiveSnapshot().put("internet",internet.passiveSnapshot())
        private var sampledAt = -30_000L
        private var cached = ""
        /** Explicit DEBUG diagnostics only: fixed worker names and stack symbols, never values/targets. */
        @Synchronized fun diagnostics(): JSONObject {
            check(io.syn443.android.BuildConfig.DEBUG)
            val now=android.os.SystemClock.elapsedRealtime()
            if(cached.isNotEmpty() && now-sampledAt in 0L until 30_000L)return JSONObject(cached).put("cached",true)
            val threads=JSONArray()
            Thread.getAllStackTraces().entries.filter {it.key.name=="syn443-policy-probe"}.take(2).forEach {(thread,frames)->
                threads.put(JSONObject().put("state",thread.state.name).put("frames",JSONArray(frames.take(12).map {
                    JSONObject().put("class",it.className.take(160)).put("method",it.methodName.take(80))
                })))
            }
            val result=JSONObject().put("schemaVersion",1).put("sampledElapsedMs",now).put("minIntervalMs",30_000)
                .put("cached",false).put("pool",JSONObject(pool.counters())).put("threads",threads)
            cached=result.toString();sampledAt=now
            return result
        }
    }
}
