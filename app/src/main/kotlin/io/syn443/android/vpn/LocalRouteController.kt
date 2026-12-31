package io.syn443.android.vpn

import android.app.KeyguardManager
import android.content.Context
import android.os.Bundle
import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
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
    private class Preview(
        val digest: String, val base: String, val generation: Long, val at: Long,
        val registration: LocalMeshMaterial.Review, val replacementReview: String?, val recoveryReview: String?,
    ) {
        // A later preview can cover the same candidate but replace a different
        // engine configuration. Only its own confirmation may consume it.
        @Suppress("DEPRECATION")
        fun matchesReplacement(args: Bundle, replacing: Boolean): Boolean =
            (if (recoveryReview != null) args.get("recoveryReview") == recoveryReview
            else !args.containsKey("recoveryReview")) &&
                (if (replacing) replacementReview != null && args.get("replacesEngineConfig") == true &&
                    args.get("replacementReview") == replacementReview
                else replacementReview == null && !args.containsKey("replacesEngineConfig") && !args.containsKey("replacementReview"))
    }
    private var review: Preview? = null
    private val store = StateStore.get(context)
    private val policies = RuntimePolicies(context)
    private val manual = LocalManualRefresh()
    private val downloads = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @Synchronized fun call(action: String?, extras: Bundle?): Bundle {
        val result = try {
            execute(action, extras)
        } catch (_: LocalRoutePlan.PackageMismatch) {
            failed("package_mismatch")
        } catch (_: LocalMeshMaterial.IdentityConflict) {
            failed("mesh_identity_conflict")
        } catch (_: LocalMeshMaterial.IdentityUnavailable) {
            failed("mesh_identity_unavailable")
        } catch (_: LocalMeshMaterial.StaleReview) {
            failed("stale")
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
            "install" -> setOf("data", "digest") + listOf("replacesEngineConfig", "replacementReview", "recoveryReview")
                .filter { extras?.containsKey(it) == true }
            "subscription" -> setOf("digest", "index", "mode")
            "refresh-subscription" -> setOf("digest", "index", "mode", "generation")
            "home" -> setOf("digest", "mode")
            "select" -> setOf("digest", "index", "member", "generation")
            else -> throw Failure("unavailable")
        }
        if (action == "select" && extras?.containsKey("generation") != true) throw Failure("stale")
        require(extras?.keySet().orEmpty() == expected && extras?.hasFileDescriptors() != true)
        val (cp, stored, writable) = store.serialized {
            if (policies.managed()) throw Failure("managed")
            val state = store.read()
            val checkpoint = store.checkpoint(state)
            // A live choice must never become an offline edit (or vice versa)
            // just because the next VPN generation uses the same profile.
            if (action == "select") {
                @Suppress("DEPRECATION")
                val reviewed = extras?.get("generation") as? Long
                if (reviewed == null || reviewed < 0L || reviewed != checkpoint.generation) throw Failure("stale")
            }
            val base = if (action == "preview" || action == "install") store.localRouteImportBase() else store.originalConfig()
            Triple(checkpoint, base, store.localRoutesWritable())
        }
        val generation = cp.generation
        val owner = if (cp.desiredOn) LifecycleAccess.localRouteOwner(generation) else null
        val previous = stored?.let { LocalRoutePlan.sha256(it) } ?: "none"
        val installedLocally = LocalRoutePlan.isLocal(stored)
        fun response(plan: LocalRoutePlan?, pending: Boolean = false): JSONObject {
            // Read feedback before the journal. If the task finishes between
            // snapshots, report running for one more tick, never a new receipt
            // alongside an older result. Import previews never inherit feedback.
            val requests = if (pending || plan == null) emptyMap() else plan.subscriptions.associate { source ->
                source.index to manual.status(source.index, source.mode, generation, plan.digest, previous)
            }
            val running = !pending && !writable && plan != null
            val readback = if (running) owner?.localRouteStatus(requireNotNull(plan)) else null
            val snapshot = if (running) readback?.groups ?: JSONArray() else null
            if (policies.managed() || generation != store.checkpoint().generation) throw Failure("stale")
            val description = plan?.describe(snapshot) ?: JSONObject()
            readback?.activity?.let { activity ->
                description.put("activity", activity.flows)
                activity.window?.let { description.put("activityWindow", it) }
                val labels = requireNotNull(plan).activityLabels(activity.flows)
                if (labels.length() > 0) description.put("activityLabels", labels)
            }
            if (plan != null && !pending && plan.overlayTags.isNotEmpty()) {
                description.put("meshEnrolled", store.localMeshEnrolled())
            }
            if (plan != null && !pending && plan.subscriptions.isNotEmpty()) {
                // Stop can commit before the old engine has retired. Editing
                // remains locked, but there is no longer an intended live VPN.
                val sources = readback?.subscriptions ?: store.subscriptionStatus(plan, running && cp.desiredOn)
                for (i in 0 until sources.length()) {
                    val source = sources.getJSONObject(i)
                    if (source.opt("result") != "denied") requests[source.getInt("index")]?.let {
                        source.put("manualRefresh", it)
                    }
                }
                description.put("subscriptions", sources)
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
        if (action == "refresh-subscription") {
            val args = requireNotNull(extras)
            val index = args.getInt("index", -1)
            val plan = current ?: throw Failure("stale")
            val source = plan.subscriptions.getOrNull(index) ?: throw Failure("stale")
            if (args.getLong("generation", -1L) != generation || args.getString("digest") != plan.digest ||
                args.getString("mode") != source.mode) throw Failure("stale")
            if (!writable && (!cp.desiredOn || owner == null)) throw Failure("busy")
            store.serialized {
                val target = store.subscriptionTarget() ?: throw Failure("stale")
                if (target.generation != generation || target.plan.digest != previous) throw Failure("stale")
                val selected = target.plan.subscriptions.getOrNull(index) ?: throw Failure("stale")
                if (selected.id != source.id || selected.mode != source.mode) throw Failure("stale")
                if (store.subscriptionPoll(target, selected) == null) {
                    throw Failure("subscription_revoked")
                }
            }
            // Revalidate eligibility after claiming the shared slot, before
            // touching the network. A tap never restarts the running engine,
            // cancels periodic work or changes the address source.
            val request = LocalManualRefresh.Request(index, source.mode, generation, plan.digest, previous)
            val app = context.applicationContext
            if (!manual.start(downloads, request, retire = { LocalSubscriptionWork.schedule(app) }) { early ->
                    LocalSubscriptionRefresh.manual(app, request, early)
                }) throw Failure("busy")
            return response(plan)
        }
        if (!writable && (action != "select" || owner == null)) throw Failure("busy")
        val args = requireNotNull(extras)
        val accepted = review
        val replacing = stored != null && !installedLocally
        if (action == "install" && accepted?.matchesReplacement(args, replacing) != true) throw Failure("stale")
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
            candidate.resolve(LocalRoutePlan.packages(context), importing = true)
            if (candidate.subscriptions.any { !it.isPanel }) throw Failure("invalid_document")
            val now = SystemClock.elapsedRealtime()
            if (action == "preview") {
                val registration = store.previewLocalRegistration(candidate, previous, generation)
                val result = response(candidate, pending = true)
                candidate.meshPreview(registration.registration)?.let { result.put("meshPreview", it) }
                val replacement = if (replacing) java.util.UUID.randomUUID().toString() else null
                if (replacement != null) result.put("replacesEngineConfig", true).put("replacementReview", replacement)
                val recovery = if (registration.registration == LocalMeshMaterial.Registration.RECOVERY)
                    java.util.UUID.randomUUID().toString() else null
                if (recovery != null) result.put("recoveryReview", recovery)
                review = Preview(candidate.digest, previous, generation, now, registration, replacement, recovery)
                return result
            }
            if (accepted == null || accepted.base != previous || accepted.generation != generation ||
                now - accepted.at !in 0L..600_000L || accepted.digest != candidate.digest ||
                args.getString("digest") != accepted.digest) throw Failure("stale")
            val installed = store.saveLocalRoutes(candidate, previous, generation, reviewed = accepted.registration)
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
                    poll = { store.subscriptionPoll(target, it) },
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
