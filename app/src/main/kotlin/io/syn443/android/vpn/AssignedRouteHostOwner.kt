package io.syn443.android.vpn

import android.os.Binder
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import io.syn443.policy.Canonical
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.longOrNull
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

internal interface AssignedRouteNativeHandle {
    fun start(): Boolean
    fun status(): String
    fun cancel()
}

/** Private engine ownership only. A live Binder is NOT proof of a foreground
 * screen, signed command, current assigned policy or user consent. A future
 * controller must verify those facts and coordinate ordinary checks before
 * invoking this capability. No production caller is wired in this stage. */
internal class AssignedRouteHostOwner(
    private val owner: IBinder,
    private val profileId: String,
    private val profileRevision: Long,
    private val deadline: Long,
    private val current: () -> Boolean,
    private val retired: (AssignedRouteHostOwner) -> Unit,
    private val clock: () -> Long = SystemClock::elapsedRealtime,
    private val sameUid: () -> Boolean = { Binder.getCallingUid() == Process.myUid() },
) : IAssignedRouteCheck.Stub(), AutoCloseable {
    private val created = clock()
    private val main = Handler(Looper.getMainLooper())
    private val closed = AtomicBoolean()
    private val preparation = AtomicBoolean()
    private val attempted = AtomicBoolean()
    private val native = AtomicReference<AssignedRouteNativeHandle?>()
    private val request = AtomicReference<String?>()
    private val terminal = AtomicReference("cancelled")
    private val expiry = Runnable { close() }
    private val death = IBinder.DeathRecipient { close() }
    @Volatile private var linked = false

    private fun live(): Boolean = !closed.get() && owner.isBinderAlive &&
        clock().let { it >= created && it < deadline } && current()

    /** All native calls are outside the service lifecycle lock. Publication of
     * the handle precedes the last owner check, so a concurrent death can revoke
     * it before any later Start, including when creation was delayed. */
    fun prepare(factory: () -> AssignedRouteNativeHandle?): Boolean {
        if (!preparation.compareAndSet(false, true)) return false
        return try {
            require(sameUid() && validReference(profileId, profileRevision) && boundedDeadline(created, deadline) && live())
            owner.linkToDeath(death, 0)
            linked = true
            require(live())
            val handle = checkNotNull(factory())
            check(native.compareAndSet(null, handle))
            if (!live()) {
                runCatching { native.getAndSet(null)?.cancel() }
                error("assigned_owner_unavailable")
            }
            val initial = AssignedRouteHostProjection.decode(handle.status(), null, profileId, profileRevision, created, clock())
            require(initial.getString("state") == "ready")
            request.set(initial.getString("request"))
            require(live() && main.postDelayed(expiry, deadline - clock()))
            require(live())
            true
        } catch (_: Exception) {
            close("unavailable")
            // A death/host invalidation can race linkToDeath or native creation.
            if (linked) runCatching { owner.unlinkToDeath(death, 0) }
            main.removeCallbacks(expiry)
            false
        }
    }

    override fun start(): String {
        if (!sameUid()) return unavailable()
        if (!live()) { close(); return terminalView() }
        if (attempted.compareAndSet(false, true)) {
            try {
                check(live())
                checkNotNull(native.get()).start()
            } catch (_: Exception) { close("unavailable") }
        }
        return status()
    }

    override fun status(): String {
        if (!sameUid()) return unavailable()
        if (!live()) { close(); return terminalView() }
        return try {
            val value = AssignedRouteHostProjection.decode(checkNotNull(native.get()).status(),
                checkNotNull(request.get()), profileId, profileRevision, created, clock())
            if (!live()) { close(); terminalView() } else value.toString()
        } catch (_: Exception) {
            close("unavailable")
            terminalView()
        }
    }

    override fun cancel() { if (sameUid()) close() }
    override fun close() = close("cancelled")

    private fun close(state: String) {
        if (!closed.compareAndSet(false, true)) return
        terminal.set(state)
        // Never wait for a lifecycle lock before revoking this native request.
        runCatching { native.getAndSet(null)?.cancel() }
        main.removeCallbacks(expiry)
        if (linked) runCatching { owner.unlinkToDeath(death, 0) }
        retired(this)
    }

    private fun terminalView() = JSONObject().put("state", terminal.get()).also { value ->
        request.get()?.let { value.put("request", it) }
    }.toString()

    companion object {
        private val identifier = Regex("[a-z][a-z0-9._-]{0,63}")
        fun validReference(id: String, revision: Long) = identifier.matches(id) && revision in 1L..9_007_199_254_740_991L
        fun boundedDeadline(now: Long, deadline: Long) = now in 0L..Long.MAX_VALUE - 30_000 && deadline > now && deadline - now <= 30_000
        fun unavailable() = "{\"state\":\"unavailable\"}"
    }
}

/** Independent, closed status path. Never hands a diagnostic to routeState,
 * route health or selector callbacks, and never returns unparsed native bytes. */
internal object AssignedRouteHostProjection {
    private val nonce = Regex("[0-9a-f]{32}")
    private val identifier = Regex("[a-z][a-z0-9._-]{0,63}")
    private val failureCodes = setOf("dial_failed", "check_timeout", "tls_failed", "ssh_banner_mismatch",
        "request_failed", "response_failed", "http_response_mismatch", "exit_evidence_invalid", "exit_ip_mismatch", "exit_country_mismatch")
    private val unknownCodes = setOf("probe_unavailable", "cancelled", "check_timeout", "unsupported", "outbound_unavailable")

    fun decode(raw: String, request: String?, profileId: String, revision: Long, created: Long, now: Long): JSONObject {
        require(raw.length in 1..4096 && raw.toByteArray(Charsets.UTF_8).size <= 4096 && now >= created)
        val value = Canonical.parse(raw) as JsonObject
        require(value.keys.containsAll(setOf("request", "state")) &&
            value.keys.all { it in setOf("request", "state", "sampledElapsedMs", "checkPlan") })
        val id = text(value, "request")
        require(nonce.matches(id) && (request == null || request == id))
        val state = text(value, "state")
        require(state in setOf("ready", "running", "completed", "cancelled", "unavailable"))
        val output = JSONObject().put("request", id).put("state", state)
        val plan = value["checkPlan"]
        if (plan == null) {
            require(!value.containsKey("sampledElapsedMs") && state != "completed")
            return output
        }
        require(state in setOf("running", "completed") && plan is JsonObject &&
            plan.keys == setOf("id", "revision", "outcome", "leaves"))
        require(text(plan, "id") == profileId && integer(plan, "revision") == revision)
        val sampled = integer(value, "sampledElapsedMs")
        require(sampled in created..now)
        val outcome = text(plan, "outcome")
        require(outcome in setOf("TRUE", "FALSE", "UNKNOWN"))
        val leaves = plan.getValue("leaves") as kotlinx.serialization.json.JsonArray
        require(leaves.size in 1..4)
        val seen = mutableSetOf<String>()
        val projected = JSONArray()
        for (leaf in leaves) {
            require(leaf is JsonObject && leaf.keys == setOf("id", "outcome", "code"))
            val leafId = text(leaf, "id")
            require(identifier.matches(leafId) && seen.add(leafId))
            val result = text(leaf, "outcome")
            val code = text(leaf, "code")
            require(when (result) {
                "TRUE" -> code == "ok"
                "FALSE" -> code in failureCodes
                "UNKNOWN" -> code in unknownCodes
                "SKIPPED" -> code == "not_checked"
                else -> false
            })
            projected.put(JSONObject().put("id", leafId).put("outcome", result).put("code", code))
        }
        // Native can expose a row just before its worker drains. Validate that
        // row, but do not give a running partial sample to a future consumer.
        if (state == "completed") output.put("sampledElapsedMs", sampled).put("checkPlan", JSONObject().put("id", profileId)
            .put("revision", revision).put("outcome", outcome).put("leaves", projected))
        return output
    }

    private fun text(value: JsonObject, key: String): String = (value.getValue(key) as JsonPrimitive).let {
        require(it.isString); it.content
    }
    private fun integer(value: JsonObject, key: String): Long = (value.getValue(key) as JsonPrimitive).let {
        require(!it.isString); requireNotNull(it.longOrNull)
    }
}
