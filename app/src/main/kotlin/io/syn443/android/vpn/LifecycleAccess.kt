package io.syn443.android.vpn

import android.content.Context
import android.os.UserManager
import org.json.JSONObject

/** No credential storage, Keystore or login recovery may run in Direct Boot. */
object LifecycleAccess {
    fun unlocked(context:Context)=checkNotNull(context.getSystemService(UserManager::class.java)).isUserUnlocked
    fun lockedStatus()=JSONObject().put("phase","NeedsUnlock").put("reason","credential_storage_locked")
        .put("desiredOn",JSONObject.NULL).put("desiredOnKnown",false).put("generation",JSONObject.NULL)
        .put("engineActive",false).put("osPolicy",JSONObject().put("unlocked",false).put("known",false))
    @Volatile private var service:java.lang.ref.WeakReference<TunnelService>?=null
    internal fun localRouteOwner(generation: Long): TunnelService? =
        service?.get()?.takeIf { generation >= 0 && it.ownsReadyEngine(generation) }

    internal fun invalidatePeerStarts() { service?.get()?.invalidatePeerStarts() }
    internal fun requestPeerStart(generation: Long, epoch: Long, requestedAt: Long): Boolean {
        val owner = service?.get() ?: return false
        return owner.requestPeerStart(generation, epoch, requestedAt) { service?.get() === owner }
    }
    internal fun cancelNetBirdDiagnostic(generation: Long, jobId: String): Boolean =
        service?.get()?.cancelNetBirdDiagnostic(generation, jobId) == true
    internal fun cancelManualAdaptiveCheck(generation:Long,ticket:String):Boolean =
        service?.get()?.cancelManualAdaptiveCheck(generation,ticket)==true
    internal fun routeJob(method: String, arg: String, generation: Long): JSONObject {
        val owner = service?.get()?.takeIf { generation >= 0 && it.ownsReadyEngine(generation) }
        val current = if (owner == null) -1L else generation
        return when (method) {
            "route-job-start" -> {
                val provider = requireNotNull(owner)
                require(arg.length in 44..45)
                val route = arg.substringBefore(':')
                val displayed = arg.substringAfter(':', "")
                require(displayed.length == 36 && java.util.UUID.fromString(displayed).toString() == displayed)
                AddressedRouteJobs.start(route, generation, displayed) { job ->
                    provider.postRouteJob(job, false) { service?.get() === provider }
                }
            }
            "route-job-status" -> AddressedRouteJobs.observe(arg, current)
            "route-job-cancel" -> AddressedRouteJobs.observe(arg, current) { job ->
                owner?.postRouteJob(job, true) { service?.get() === owner } == true
            }
            else -> error("unsupported_operation")
        }
    }
    @Synchronized fun attach(value:TunnelService){service=java.lang.ref.WeakReference(value)}
    @Synchronized fun detach(value:TunnelService){if(service?.get()===value)service=null}
    internal fun controllerDetached(): Boolean = service?.get() == null
    internal fun controllerAttached(value: TunnelService): Boolean = service?.get() === value
    @Synchronized internal fun recordControllerStartup(store: StateStore) {
        val state = store.read()
        val intent = store.checkpoint(state)
        if (!intent.desiredOn) return
        val needsResume = state.optBoolean("resumeRequired")
        // BOOT_COMPLETED may have restored the service before the first UI or
        // shell request. That service owns its current phase, even during startup.
        if (!needsResume && service?.get() != null) return
        store.event(
            if (needsResume) "NeedsAction" else "Recovering",
            if (needsResume) "explicit_resume_required" else "controller_recreated",
            state.optLong("networkEpoch"), generation = intent.generation,
        )
    }
    internal fun ownsReadyEngine(generation: Long): Boolean = service?.get()?.ownsReadyEngine(generation) == true
    internal fun ownsOverlayNetwork(generation: Long, epoch: Long): Boolean =
        service?.get()?.ownsOverlayNetwork(generation, epoch) == true

    internal fun assignedRouteDiagnosticEngine(authority: AssignedRouteDiagnosticAuthority): AssignedRouteDiagnosticEngine? {
        val owner = service?.get() ?: return null
        return owner.assignedRouteDiagnosticEngine(authority) { service?.get() === owner }
    }

    internal fun runtimeRouteSelection(
        generation: Long, networkEpoch: Long, physicalHandle: Long, envelope: String,
    ): RuntimeRouteEvidence? {
        val owner = localRouteOwner(generation) ?: return null
        return runCatching {
            owner.runtimeRouteSelection(generation, networkEpoch, physicalHandle, envelope)
        }.getOrNull()?.takeIf { localRouteOwner(generation) === owner }
    }

    internal fun readyConfigurationHash(generation: Long): String? {
        val owner = service?.get() ?: return null
        return owner.readyConfigurationHash(generation)?.takeIf { service?.get() === owner }
    }

    internal fun advisoryTargets(result: (List<RouteAdvisoryTarget>) -> Unit): Boolean {
        val owner = service?.get() ?: return false
        return owner.advisoryTargets { targets -> result(targets.takeIf { service?.get() === owner }.orEmpty()) }
    }

    internal fun applyAdvisoryReset(
        target: RouteAdvisoryTarget,
        authorize: (() -> Boolean) -> Boolean,
        result: (Boolean) -> Unit,
    ): Boolean {
        val owner = service?.get() ?: return false
        return owner.applyAdvisoryReset(target, { effect -> service?.get() === owner && authorize(effect) }, result)
    }

    internal fun routeCooldownRows(generation: Long, networkEpoch: Long): org.json.JSONArray? {
        val owner = service?.get() ?: return null
        return owner.routeCooldownRows(generation, networkEpoch)?.takeIf { service?.get() === owner }
    }

    internal fun nativeNetworkApplyTiming(consent: Any): NetworkApplyTiming.Sample? {
        val owner = service?.get() ?: return null
        return owner.nativeNetworkApplyTiming(consent)?.takeIf { service?.get() === owner }
    }

    internal fun finalTcpObservation(status: JSONObject): JSONObject? {
        if (!io.syn443.android.BuildConfig.DEBUG || status.opt("desiredOn") != true ||
            status.opt("engineActive") != true) return null
        val owner = service?.get() ?: return null
        return owner.finalTcpObservation(status.optLong("generation", -1L), status.optLong("networkEpoch", -1L))
            ?.takeIf { service?.get() === owner }
    }

    internal fun netBirdWifiOverlap(status: JSONObject): Boolean {
        val owner = service?.get() ?: return false
        return owner.warnsAboutWifiOverlap(status) && service?.get() === owner
    }

    internal fun physicalLink(status: JSONObject): JSONObject? =
        if (status.optBoolean("desiredOn")) service?.get()?.physicalLinkReport(
            status.optLong("generation", -1), status.optLong("networkEpoch", -1)) else null

    internal fun requestNetworkMode(stamp:String,mode:String,minutes:Int) = service?.get()?.requestNetworkMode(stamp,mode,minutes)==true

    fun engineStatus(status:JSONObject,engineReady:Boolean,processPresent:Boolean?, serviceAttached:Boolean = true):JSONObject {
        // A newly attached controller can still be waiting for an old owner or
        // a restart budget. Only the current engine handshake is positive evidence.
        val awaitingResume = status.optBoolean("resumeRequired")
        // Process death can interrupt retirement after the durable Stop but before
        // engineActive is cleared. Both the service and native process must be absent.
        val detachedStop = !serviceAttached && status.opt("desiredOn") == false && status.optString("phase") == "Off"
        val active = when {
            engineReady -> true
            processPresent == false && (detachedStop || awaitingResume || !status.optBoolean("engineActive")) -> false
            else -> null
        }
        return status.put("engineActive",active ?: JSONObject.NULL).put("engineStateKnown",active!=null)
    }
    fun engineStatus(context:Context,status:JSONObject):JSONObject {
        val controller = service?.get()
        val ready = controller?.ownsReadyEngine(status.optLong("generation", -1)) == true
        val present=if(ready)null else runCatching {
            context.getSystemService(android.app.ActivityManager::class.java)?.runningAppProcesses?.any {
                it.uid==android.os.Process.myUid() && it.processName==context.packageName+":engine"
            }
        }.getOrNull()
        return engineStatus(status,ready,present,serviceAttached = controller != null || service?.get() != null)
    }
    fun policy(context:Context):JSONObject {
        val result=JSONObject().put("unlocked",unlocked(context)).put("known",false)
        service?.get()?.let {vpn->runCatching {result.put("alwaysOn",vpn.isAlwaysOn).put("lockdown",vpn.isLockdownEnabled).put("known",true)}}
        return result
    }
}
