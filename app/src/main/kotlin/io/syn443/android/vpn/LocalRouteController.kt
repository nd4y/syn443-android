package io.syn443.android.vpn

import android.app.KeyguardManager
import android.content.Context
import android.os.Bundle
import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject

// Use a scheduling snapshot, never claim a worker's in-flight request.
// The caller holds StateStore through the eligibility check and the write.
internal fun LocalSubscriptionTarget.editSubscriptionMode(
    current: LocalRoutePlan, slot: Int, mode: String,
    poll: (LocalSubscription) -> LocalSubscriptionPoll?,
    save: (LocalRoutePlan) -> LocalRoutePlan,
): LocalRoutePlan? {
    val source = plan.subscriptions[slot]
    val effective = current.subscriptions[slot]
    require(request == null && source.id == effective.id && source.mode == effective.mode)
    if (poll(source) == null) return null // Only a terminal revocation disables renewal.
    val next = current.subscription(slot, mode)
    return if (next === current) current else save(next)
}

/** Only called by the same UID through the controller. No secret-bearing exception crosses Binder. */
internal class LocalRouteController(private val context: Context) {
    private class Failure(val reason: String) : Exception()
    private class Preview(val digest: String, val base: String, val generation: Long, val at: Long)
    private var review: Preview? = null
    private val store = StateStore.get(context)
    private val policies = RuntimePolicies(context)

    @Synchronized fun call(action: String?, extras: Bundle?): Bundle {
        val result = try {
            execute(action, extras)
        } catch (_: LocalRoutePlan.PackageMismatch) {
            failed("package_mismatch")
        } catch (e: Failure) {
            failed(e.reason)
        } catch (_: Exception) {
            failed("operation_failed")
        } finally {
            if (action == "preview" || action == "install") runCatching { extras?.getByteArray("data")?.fill(0) }
        }
        return Bundle().apply {
            putString("json", result.toString())
            putBoolean("ok", result.optBoolean("ok"))
        }
    }

    private fun failed(code: String) = JSONObject().put("ok", false).put("error", code)

    private fun execute(action: String?, extras: Bundle?): JSONObject {
        if (context.getSystemService(KeyguardManager::class.java)?.isDeviceLocked != false) throw Failure("unavailable")
        val expected = when (action) {
            "state" -> emptySet()
            "preview" -> setOf("data")
            "install" -> setOf("data", "digest")
            "subscription" -> setOf("digest", "index", "mode")
            "home" -> setOf("digest", "mode")
            "select" -> setOf("digest", "index", "member")
            else -> throw Failure("unavailable")
        }
        require(extras?.keySet().orEmpty() == expected && extras?.hasFileDescriptors() != true)
        val (cp, stored, writable) = store.serialized {
            if (policies.managed()) throw Failure("managed")
            val state = store.read()
            val checkpoint = store.checkpoint(state)
            Triple(checkpoint, store.originalConfig(), store.localRoutesWritable())
        }
        val generation = cp.generation
        val owner = if (cp.desiredOn) LifecycleAccess.localRouteOwner(generation) else null
        val previous = stored?.let { LocalRoutePlan.sha256(it) } ?: "none"
        val installedLocally = LocalRoutePlan.isLocal(stored)
        fun response(plan: LocalRoutePlan?, pending: Boolean = false): JSONObject {
            val running = !pending && !writable && plan != null
            val readback = if (running) owner?.localRouteStatus(requireNotNull(plan)) else null
            val snapshot = if (running) readback?.groups ?: JSONArray() else null
            if (policies.managed() || generation != store.checkpoint().generation) throw Failure("stale")
            val description = plan?.describe(snapshot) ?: JSONObject()
            readback?.flows?.let { flows ->
                description.put("activity", flows)
                val labels = requireNotNull(plan).activityLabels(flows)
                if (labels.length() > 0) description.put("activityLabels", labels)
            }
            if (plan != null && !pending && plan.overlayTags.isNotEmpty()) {
                description.put("meshEnrolled", store.localMeshEnrolled())
            }
            if (plan != null && !pending && plan.subscriptions.isNotEmpty()) {
                // Stop can commit before the old engine has retired. Editing
                // remains locked, but there is no longer an intended live VPN.
                description.put("subscriptions", readback?.subscriptions
                    ?: store.subscriptionStatus(plan, running && cp.desiredOn))
                LocalSubscriptionWork.completedEditPasses()?.let { description.put("scheduleEditsApplied", it) }
            }
            return description.put("available", true).put("ok", true)
                .put("writable", writable).put("active", readback?.active == true)
                .put("installed", if (pending) installedLocally else plan != null)
        }
        // Never start or edit routes whose selections cannot be verified. Import is
        // independently authorized against the readable base, generation and review.
        val current = if (!installedLocally || action == "preview" || action == "install") null else try {
            store.localRoutePlan(requireNotNull(stored))
        } catch (_: LocalMeshMaterial.SelectionUnavailable) {
            if (action != "state") throw Failure("selection_unavailable")
            return response(null).put("installed", true).put("selectionUnavailable", true)
        }
        if (action == "state") return response(current)
        if (!writable && (action != "select" || owner == null)) throw Failure("busy")
        val args = requireNotNull(extras)
        val accepted = review
        review = null
        if (action == "install" || action == "preview") {
            val candidate = try {
                val data = requireNotNull(args.getByteArray("data"))
                require(data.size in 2..LocalRouteDocument.LIMIT)
                LocalRoutePlan.parse(data.decodeToString(throwOnInvalidSequence = true)).also {
                    it.requireExternalRegistration()
                }
            } catch (_: Exception) {
                throw Failure("invalid_document")
            }
            if (store.localMeshConflict(candidate)) throw Failure("mesh_identity_conflict")
            candidate.resolve(LocalRoutePlan.packages(context), importing = true)
            if (candidate.subscriptions.any { !it.isPanel }) throw Failure("invalid_document")
            val now = SystemClock.elapsedRealtime()
            if (action == "preview") {
                review = Preview(candidate.digest, previous, generation, now)
                return response(candidate, pending = true)
            }
            if (accepted == null || accepted.base != previous || accepted.generation != generation ||
                now - accepted.at !in 0L..600_000L || accepted.digest != candidate.digest ||
                args.getString("digest") != accepted.digest) throw Failure("stale")
            val installed = store.saveLocalRoutes(candidate, previous, generation)
            if (candidate.subscriptions.isEmpty()) LocalSubscriptionWork.cancel(context)
            else LocalSubscriptionWork.schedule(context)
            RouteSnapshot.configure(installed.raw, installed.digest)
            return response(installed)
        }
        if (current == null || args.getString("digest") != current.digest) throw Failure("stale")
        if (action == "subscription") {
            val slot = args.getInt("index", -1)
            val mode = requireNotNull(args.getString("mode"))
            // A 410 can arrive after the screen read without changing the document digest.
            val storedPlan = store.serialized {
                val target = store.subscriptionTarget() ?: throw Failure("stale")
                if (target.generation != generation || target.plan.digest != previous) throw Failure("stale")
                target.editSubscriptionMode(current, slot, mode,
                    poll = { store.subscriptionPoll(target, it, System.currentTimeMillis()) },
                    save = { store.saveLocalRoutes(it, previous, generation, changedSlot = slot) })
                    ?: throw Failure("subscription_revoked")
            }
            if (storedPlan === current) return response(current)
            RouteSnapshot.configure(storedPlan.raw, storedPlan.digest)
            LocalSubscriptionWork.schedule(context, changedSlot = slot)
            return response(storedPlan)
        }
        if (action == "home") {
            val next = current.home(requireNotNull(args.getString("mode")))
            val storedPlan = store.saveLocalRoutes(next, previous, generation)
            RouteSnapshot.configure(storedPlan.raw, storedPlan.digest)
            return response(storedPlan)
        }
        val index = args.getInt("index", -1)
        val member = args.getInt("member", -1)
        current.select(index, member) // Validate both positions before crossing the process boundary.
        val next = if (owner == null) {
            store.chooseLocalGroup(current.digest, generation, index, member, null)
        } else {
            owner.commitLocalGroup(generation, current.digest, index, current.positions().getInt(index.toString()), member)
                ?: throw Failure("selection_failed")
        }
        return response(next)
    }
}
