package io.syn443.android.vpn

import android.app.KeyguardManager
import android.content.Context
import android.os.Bundle
import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject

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
        val current = if (LocalRoutePlan.isLocal(stored)) store.localRoutePlan(requireNotNull(stored)) else null
        fun response(plan: LocalRoutePlan?, pending: Boolean = false): JSONObject {
            val snapshot = if (pending || writable || plan == null) null else JSONArray(owner?.localGroupStatus() ?: "[]")
            if (policies.managed() || generation != store.checkpoint().generation) throw Failure("stale")
            val description = plan?.describe(snapshot) ?: JSONObject()
            if (plan != null && !pending && plan.overlayTags.isNotEmpty()) {
                description.put("meshEnrolled", store.localMeshEnrolled())
            }
            if (plan != null && !pending && plan.subscriptions.isNotEmpty()) {
                description.put("subscriptions", store.subscriptionStatus(plan))
            }
            return description.put("available", true).put("ok", true)
                .put("writable", writable).put("active", snapshot != null && snapshot.length() > 0)
                .put("installed", if (pending) current != null else plan != null)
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
            else LocalSubscriptionWork.schedule(context, subscriptions = candidate.subscriptions, restart = true)
            RouteSnapshot.configure(installed.raw, installed.digest)
            return response(installed)
        }
        if (current == null || args.getString("digest") != current.digest) throw Failure("stale")
        if (action == "subscription") {
            val next = current.subscription(args.getInt("index", -1), requireNotNull(args.getString("mode")))
            if (next !== current) {
                store.saveLocalRoutes(next, previous, generation)
                RouteSnapshot.configure(next.raw, next.digest)
                LocalSubscriptionWork.schedule(context, subscriptions = next.subscriptions, restart = true)
            }
            return response(next)
        }
        if (action == "home") {
            val next = current.home(requireNotNull(args.getString("mode")))
            store.saveLocalRoutes(next, previous, generation)
            RouteSnapshot.configure(next.raw, next.digest)
            return response(next)
        }
        val index = args.getInt("index", -1)
        val member = args.getInt("member", -1)
        current.select(index, member) // Validate both positions before crossing the process boundary.
        // Do not hold the StateStore lock across a binder call. Only persist an
        // acknowledged choice for the same, still-current engine owner.
        val before = if (owner == null) -1 else selected(owner, index)
        if (owner != null && (before < 0 || !owner.selectLocalGroup(index, member) ||
                selected(owner, index) != member)) throw Failure("selection_failed")
        val next = try {
            store.chooseLocalGroup(current.digest, generation, index, member, owner)
        } catch (_: Exception) {
            if (owner != null && LifecycleAccess.localRouteOwner(generation) === owner &&
                selected(owner, index) == member) owner.selectLocalGroup(index, before)
            throw Failure("stale")
        }
        return response(next)
    }

    private fun selected(owner: TunnelService, index: Int): Int {
        val groups = JSONArray(owner.localGroupStatus())
        for (i in 0 until groups.length()) {
            val group = groups.getJSONObject(i)
            if (group.optInt("index", -1) == index && group.opt("manual") == true) return group.optInt("selected", -1)
        }
        return -1
    }
}
