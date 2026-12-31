package io.syn443.android.vpn

import android.content.ContentProvider
import android.app.KeyguardManager
import android.content.ContentValues
import android.content.Intent
import android.database.Cursor
import android.net.Uri
import android.os.Binder
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.Os
import android.system.OsConstants
import android.util.Base64
import androidx.core.os.BundleCompat
import io.syn443.android.admin.AdminReadAction
import io.syn443.android.admin.editorDigest
import io.syn443.android.chat.ChatIpc
import io.syn443.android.chat.ChatLimits
import io.syn443.recovery.Recovery
import org.json.JSONObject

/** The caller holds the intent writer's lock through admission, launch and any failure write. */
internal fun reconcileForegroundVpn(
    generation: Long, state: () -> JSONObject, consentResult: Boolean, start: () -> Unit, onRestricted: (Long) -> Unit,
): Boolean {
    fun current(value: JSONObject): Boolean = value.opt("desiredOn") == true &&
        value.vpnIntentGeneration() == generation && !value.optBoolean("resumeRequired")
    val value = state()
    if (!current(value) || (consentResult && value.optString("phase") != "NeedsPermission")) return false
    try {
        start()
    } catch (failure: RuntimeException) {
        if (failure !is IllegalStateException && failure !is SecurityException) throw failure
        if (current(state())) onRestricted(generation)
    }
    return true
}

/** Freeze the displayed owner before a tap. The controller reads its own
 * current owner independently and never retargets a page to a newer network. */
internal class NetBirdCommandOwner private constructor(val generation: Long, val epoch: Long) {
    companion object {
        fun read(status: JSONObject): NetBirdCommandOwner? {
            if (status.opt("desiredOn") != true) return null
            val generation = status.vpnIntentGeneration() ?: return null
            val epoch = when (val value = status.opt("networkEpoch")) {
                is Int -> value.toLong()
                is Long -> value
                else -> return null
            }
            return if (epoch >= 0) NetBirdCommandOwner(generation, epoch) else null
        }
    }

    fun viewExtras() = Bundle().apply {
        putLong("generation", generation)
        putLong("networkEpoch", epoch)
    }

    fun acceptsView(extras: Bundle?, shell: Boolean): Boolean {
        // Only the already authenticated debug shell has no displayed frame.
        if (shell) return extras == null || extras.isEmpty
        return extras != null && extras.keySet() == setOf("generation", "networkEpoch") &&
            extras.getLong("generation", -1L) == generation && extras.getLong("networkEpoch", -1L) == epoch
    }
}

/** Decode the private, same-UID read before entering the controller's single-flight queue.
 * A missing or ill-typed field must not silently turn a filtered request into discovery. */
@Suppress("DEPRECATION")
internal fun AdminController.startAdminRead(id:String,input:Bundle):Boolean {
    val generation=input.get("generation") as? Long ?: return false
    val kind=input.get("action") as? String ?: return false
    val target=input.get("target") as? String ?: return false
    val action=AdminReadAction.entries.singleOrNull { it.wire==kind } ?: return false
    val fields=mutableSetOf("generation","action","target")
    val prefix=if(input.containsKey("prefix")) {
        fields+="prefix"
        (input.get("prefix") as? String)?.takeIf { it.isNotEmpty() } ?: return false
    } else ""
    val owner=if(action==AdminReadAction.OWNER_DEVICES) {
        fields+="owner"
        input.get("owner") as? String ?: return false
    } else ""
    var revision=0L
    var hash=""
    if(action==AdminReadAction.PUBLICATION || action==AdminReadAction.COMPARISON) {
        fields+=setOf("publicationRevision","publicationHash")
        revision=input.get("publicationRevision") as? Long ?: return false
        hash=input.get("publicationHash") as? String ?: return false
    }
    val windowId=if(action==AdminReadAction.DIAGNOSTIC_RESULT) {
        fields+="windowId"
        input.get("windowId") as? String ?: return false
    } else ""
    return generation>=0 && input.keySet()==fields && readStart(id,generation,kind,target,prefix,revision,hash,owner,windowId)
}

/** The review capability stays separate from the public, read-only status document. */
@Suppress("DEPRECATION")
internal fun AdminController.invitationIpc(method: String, id: String?, input: Bundle): Boolean {
    val generation = (input.get("generation") as? Long)?.takeIf { it >= 0L } ?: return false
    val token = Regex("[a-f0-9]{32}")
    val screen = (input.get("screen") as? String)?.takeIf(token::matches) ?: return false
    val fields = input.keySet()
    if (method == "admin-invitation-discard")
        return id == null && fields == setOf("generation", "screen") && discardInvitation(generation, screen)
    if (id == null || !token.matches(id)) return false
    return when (method) {
        "admin-invitation-receive" -> fields == setOf("generation", "screen", "handle") &&
            receiveInvitation(id, generation, screen, (input.get("handle") as? String)?.takeIf(token::matches) ?: return false)
        "admin-invitation-start" -> {
            if (fields != setOf("generation", "screen", "command")) return false
            val sub = input.get("command") as? Bundle ?: return false
            val command = try { io.syn443.android.admin.AdminInvitationIpc.parse(sub) }
                catch (_: Exception) { return false }
            startInvitation(id, generation, screen, command)
        }
        else -> false
    }
}

@Suppress("DEPRECATION")
internal fun AdminController.revocationIpc(method: String, id: String?, input: Bundle): Boolean {
    val generation = (input.get("generation") as? Long)?.takeIf { it >= 0 } ?: return false
    if (method == "admin-revocation-discard" && id != null) return false
    if (method != "admin-revocation-discard" && (id == null || !id.matches(Regex("[a-f0-9]{32}")))) return false
    val handle = if (method == "admin-revocation-review") "" else
        (input.get("reviewHandle") as? String)?.takeIf(::editorDigest) ?: return false
    val fields = input.keySet()
    return when (method) {
        "admin-revocation-review" -> fields == setOf("generation", "device") &&
            readStart(checkNotNull(id), generation, AdminReadAction.REVOCATION.wire,
                input.get("device") as? String ?: return false, prepareRevocation = true)
        "admin-revocation-receive" -> fields == setOf("generation", "reviewHandle") &&
            receiveRevocation(checkNotNull(id), generation, handle)
        "admin-revocation-discard" -> fields == setOf("generation", "reviewHandle") &&
            discardRevocation(generation, handle)
        "admin-revocation-apply" -> fields == setOf("generation", "device", "reviewHandle", "confirmDevice") &&
            applyRevocationStart(checkNotNull(id), generation, input.get("device") as? String ?: return false,
                handle, input.get("confirmDevice") as? String ?: return false)
        else -> false
    }
}

/** Decode only the editor envelope. The provider checks the caller and operation ID
 * first, and the controller independently enforces session ownership on admission. */
@Suppress("DEPRECATION")
internal fun decodeAdminEditorRequest(input: Bundle): Pair<Long, AdminEditorCoordinator.Command> {
    fun text(key: String, limit: Int) = requireNotNull(input.get(key) as? String).also { require(it.length <= limit) }
    fun number(key: String) = requireNotNull(input.get(key) as? Long).also { require(it >= 0L) }
    val fields = setOf("generation", "kind", "device", "binding", "localRevision", "pages",
        "reviewBinding", "reviewDeadline", "comparisonBinding")
    val generation = number("generation")
    val kind = AdminEditorCoordinator.Kind.valueOf(requireNotNull(input.get("kind") as? String))
    val initial = if (kind == AdminEditorCoordinator.Kind.OPEN_INITIAL) {
        require(input.keySet() == fields + setOf("operationBinding", "draftId", "draftRevision", "draftSavedAtMs"))
        io.syn443.android.admin.AdminInitialDraft(
            text("draftId", 64), number("draftRevision"), number("draftSavedAtMs"))
    } else {
        require(input.keySet() == fields || input.keySet() == fields + "operationBinding")
        null
    }
    val pages = requireNotNull(input.get("pages") as? ArrayList<*>)
    require(pages.size <= 64)
    val chunks = pages.map { requireNotNull(it as? String).also { page -> require(page.length <= 8192) } }
    require(chunks.sumOf { it.length } <= 262_144)
    return generation to AdminEditorCoordinator.Command(
        kind = kind, device = text("device", 64), binding = text("binding", 128),
        localRevision = number("localRevision"), pages = chunks, reviewBinding = text("reviewBinding", 128),
        reviewDeadline = number("reviewDeadline"), comparisonBinding = text("comparisonBinding", 43),
        operationBinding = if (input.containsKey("operationBinding")) text("operationBinding", 43) else "",
        initialDraft = initial)
}

/** One durable command writer in :controller. Shell access exists in debug builds only. */
class ControlProvider : ContentProvider() {
    private class ForegroundPolicyRenewalRequired : IllegalStateException()

    private val resources by lazy { ResourceDiagnostics(checkNotNull(context).applicationContext) }
    private val localRoutes by lazy { LocalRouteController(checkNotNull(context).applicationContext) }
    private val bundleShell = io.syn443.android.support.BundleShellConnection()
    private var explicitConnectGeneration = -1L
    private var initialized=false
    @Synchronized private fun initializeUnlocked() {
        if(initialized)return
        check(LifecycleAccess.unlocked(checkNotNull(context)))
        val store = StateStore.get(checkNotNull(context))
        OsIntentGate.observe(checkNotNull(context), store)
        LifecycleAccess.recordControllerStartup(store)
        LoginController.get(checkNotNull(context)).recoverOnStartup()
        runCatching {RouteSnapshot.configure(store.config(),store.read().optString("configRevision"))}
        LocalSubscriptionWork.reconcile(checkNotNull(context))
        initialized=true
    }
    override fun onCreate(): Boolean = true
    private fun requestReconcile(context: android.content.Context, store: StateStore, action: String = TunnelService.RECONCILE) {
        val requested = store.checkpoint()
        if (!requested.desiredOn) return
        // A missing VPN grant also removes Android's background FGS exemption.
        // Persist intent, but wait for the ordinary Activity permission dialog.
        if (android.net.VpnService.prepare(context) != null) {
            store.event("NeedsPermission", "vpn_permission_required", store.read().optLong("networkEpoch"), requested.generation)
            return
        }
        context.startForegroundService(Intent(context, TunnelService::class.java).setAction(action))
    }
    private fun reconcileExplicit(context: android.content.Context, store: StateStore, generation: Long, consentResult: Boolean = false): Boolean =
        store.serialized {
            reconcileForegroundVpn(generation, store::read, consentResult, start = {
                val state = store.read()
                val login = LoginController.get(context)
                val permitOnly = state.optBoolean("permitOnlyConnect")
                val foreground = context.getSystemService(KeyguardManager::class.java)?.isDeviceLocked == false
                val allowed = when {
                    permitOnly -> foreground && login.hasRenewedConnectPermit()
                    consentResult -> foreground && login.allowsConnect()
                    else -> true
                }
                if (allowed) {
                    if (consentResult) store.update { it.put("phase", "Connecting").put("reason", "") }
                    requestReconcile(context, store)
                } else store.event("NeedsAction", "explicit_resume_required", state.optLong("networkEpoch"), generation,
                    requireExplicitResume = true)
            }, onRestricted = { attempted ->
                store.event("NeedsAction", "os_start_restricted", store.read().optLong("networkEpoch"), attempted,
                    requireExplicitResume = true)
            })
        }
    private fun readLegacyImport(context: android.content.Context): String {
        val source = java.io.File(context.noBackupFilesDir, "operator-import.json")
        fun ownedFile(file: java.io.File) = Os.lstat(file.path).also {
            require(OsConstants.S_ISREG(it.st_mode) && it.st_uid == Process.myUid())
        }
        ownedFile(source)
        // Claim the input before checking VPN state. Later requests reuse only the fixed name.
        val file = java.io.File(context.noBackupFilesDir, "operator-import-${java.util.UUID.randomUUID()}.json")
        Os.rename(source.path, file.path)
        val staged = ownedFile(file)
        fun removeStaged() {
            val current = ownedFile(file)
            check(current.st_dev == staged.st_dev && current.st_ino == staged.st_ino)
            check(file.delete())
        }
        var removed = false
        try {
            file.inputStream().use { input ->
                val opened = Os.fstat(input.fd)
                check(opened.st_dev == staged.st_dev && opened.st_ino == staged.st_ino)
                // Keep only the open descriptor during initialization, validation and reading.
                removeStaged()
                removed = true
                require(opened.st_size in 1L..262_144L)
                initializeUnlocked()
                require(!StateStore.get(context).checkpoint().desiredOn) { "stop before importing" }
                val bytes = ByteArray(opened.st_size.toInt())
                try {
                    java.io.DataInputStream(input).readFully(bytes)
                    require(input.read() == -1)
                    return io.syn443.policy.Policy.utf8(bytes)
                } finally { bytes.fill(0) }
            }
        } finally {
            if (!removed) removeStaged()
        }
    }
    override fun call(method: String, arg: String?, extras: Bundle?): Bundle {
        val context = checkNotNull(context)
        val caller = Binder.getCallingUid()
        val debugLocalWrite = io.syn443.android.BuildConfig.DEBUG && caller == 2000 &&
            (method == "import" || method == "config-apply-file") && (extras == null || extras.isEmpty)
        val requestedAt = if (method == "netbird-diagnose") android.os.SystemClock.elapsedRealtime() else 0L
        require(caller == Process.myUid() || (io.syn443.android.BuildConfig.DEBUG && caller == 2000)) { "unauthorized caller" }
        if(!LifecycleAccess.unlocked(context))return Bundle().apply {
            putBoolean("ok",method=="status")
            if(method=="status")putString("json",LifecycleAccess.lockedStatus().toString()) else putString("error","needs_unlock")
        }
        return try {
            // An availability read must not start account recovery. These commands
            // belong only to the app, including on builds with debug shell access.
            when (method) {
                "local-routes" -> {
                    require(caller == Process.myUid())
                    initializeUnlocked()
                    return localRoutes.call(arg, extras)
                }
                "auth-telemetry-route" -> {
                    require(caller == Process.myUid() && extras == null)
                    val input = requireNotNull(arg)
                    require(input.length in 50..69 && input.matches(Regex("(0|[1-9][0-9]{0,18}):(true|false):[A-Za-z0-9_-]{43}")))
                    val generation = input.substringBefore(':').toLong()
                    val enabled = input.substringAfter(':').substringBefore(':').toBooleanStrict()
                    initializeUnlocked()
                    val changed = LoginController.get(context).chooseRuntimeSelection(generation, enabled, input.substringAfterLast(':'))
                    return Bundle().apply { putBoolean("ok", changed) }
                }
                "auth-netbird-availability" -> {
                    require(caller == Process.myUid() && extras == null)
                    val owner = requireNotNull(arg)
                    require(owner.length <= 39 && owner.matches(Regex("[0-9]{1,19}:[0-9]{1,19}")))
                    return LoginController.get(context).restrictedAvailability(
                        owner.substringBefore(':').toLong(), owner.substringAfter(':').toLong()
                    )
                }
                "auth-netbird-request", "auth-netbird-check" -> {
                    require(caller == Process.myUid() && extras == null)
                    val ticket = requireNotNull(arg)
                    require(ticket.length == 32 && ticket.matches(Regex("[0-9a-f]{32}")))
                    val admitted = LoginController.get(context).submitRestrictedInventory(
                        ticket, method == "auth-netbird-request"
                    )
                    return Bundle().apply { putBoolean("admitted", admitted) }
                }
            }
            if (io.syn443.android.BuildConfig.DEBUG && method == "pilot-refresh-login") {
                // Re-read the removed fixture without killing a live provider client.
                require(caller == Process.myUid() && arg == null && (extras == null || extras.isEmpty))
                require(android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
                val login = LoginController.get(context)
                val signedOut = login.status()
                require(signedOut.getString("phase") == "SIGNED_OUT" && !signedOut.getBoolean("busy"))
                require(!java.io.File(context.noBackupFilesDir, "identity-bootstrap.json").exists())
                login.recover()
                return Bundle().apply { putBoolean("ok", true) }
            }
            if (io.syn443.android.BuildConfig.DEBUG && method == "test-chat-attachment") {
                // Emulator-only private round trip. No session, controller or network.
                require(caller == Process.myUid() && arg == null &&
                    android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
                val input = ChatIpc.readStart(requireNotNull(extras))
                require(input.action == "uploads/part" && input.generation == 7L)
                val part = JSONObject(input.body)
                val expected = ByteArray(ChatLimits.chunk) { -1 }
                val data = Base64.encodeToString(expected, Base64.NO_WRAP)
                val hash = ChatLimits.hash(expected)
                require(part.getString("data") == data && part.getString("sha256") == hash)
                val body = """{"data":"$data","sha256":"$hash"}"""
                return ChatIpc.result(JSONObject().put("state", "done").put("body", body))
                    .apply { putInt("fixturePid", Process.myPid()) }
            }
            if (method == "operator-read-access") {
                require(caller == Process.myUid() && extras == null)
                val remaining = OperatorReadGrant.applyOwnerAction(requireNotNull(arg))
                return Bundle().apply {
                    putBoolean("ok", true)
                    putString("json", org.json.JSONObject().put("remainingMs", remaining).toString())
                }
            }
            if (method == "operator-mode-get" || method == "operator-mode-set") {
                require(io.syn443.android.BuildConfig.DEBUG && caller == 2000 && (extras == null || extras.isEmpty))
                val state = StateStore.get(context).read()
                val report = LifecycleAccess.physicalLink(state)?.optJSONObject("modeSelection")
                val view = OperatorNetworkMode.observe(state, report, android.os.SystemClock.elapsedRealtime())
                val result = if (method == "operator-mode-get") {
                    require(arg == null)
                    view
                } else OperatorNetworkMode.request(view, requireNotNull(arg), LifecycleAccess::requestNetworkMode)
                return Bundle().apply { putBoolean("ok", true); putString("json", result.toString()) }
            }
            // Passive diagnostics must not initialize login, observe OS intent,
            // configure routes, or reconcile the VPN as a side effect of collection.
            if (method in setOf("bundle-shell-hold", "bundle-shell-state", "bundle-shell-release")) {
                require(io.syn443.android.BuildConfig.DEBUG && caller == 2000 && (extras == null || extras.isEmpty))
                val state = bundleShell.command(method, requireNotNull(arg))
                return Bundle().apply { putBoolean("ok", true); putString("json", org.json.JSONObject().put("state", state).toString()) }
            }
            if (method == "bundle-collect-before") {
                require(io.syn443.android.BuildConfig.DEBUG && caller == 2000 && (extras == null || extras.isEmpty))
                val result = io.syn443.android.support.SupportBundleController.get(context).collectBefore(requireNotNull(arg))
                return Bundle().apply { putBoolean("ok", true); putString("json", result.toString()) }
            }
            if (method in setOf("bundle-collect", "bundle-status", "bundle-cancel", "bundle-open", "bundle-read")) {
                require(extras == null || extras.isEmpty)
                val bundles = io.syn443.android.support.SupportBundleController.get(context)
                val result = when (method) {
                    "bundle-collect" -> { require(arg == null); bundles.collect() }
                    "bundle-status" -> bundles.status(requireNotNull(arg))
                    "bundle-cancel" -> bundles.cancel(requireNotNull(arg))
                    "bundle-open" -> bundles.open(requireNotNull(arg))
                    else -> bundles.read(requireNotNull(arg))
                }
                return Bundle().apply { putBoolean("ok", true); putString("json", result.toString()) }
            }
            if (method == "overlay-status" || method == "overlay-health") {
                require(extras == null || extras.isEmpty)
                val provider = requireNotNull(arg)
                val result = if (method == "overlay-health") OverlayProviderHealth.health(context, provider)
                    else OverlayProviderHealth.live(context, provider)
                return Bundle().apply { putBoolean("ok", true); putString("json", result.toString()) }
            }
            if (method == "route-explain") {
                require(caller == Process.myUid() && arg != null && arg.length <= 2048 && extras == null)
                val query = LocalRouteQuery.parse(arg)
                val store = StateStore.get(context)
                val raw = checkNotNull(store.config())
                var selected: String? = null
                val result = LocalRouteExplanation.describe(raw, query, LocalRoutePlan.packages(context)) { selected = it }
                val revision = io.syn443.policy.Policy.hash(raw)
                // A revocation or replacement concurrent with evaluation invalidates the answer.
                require(store.config() == raw)
                return Bundle().apply {
                    putBoolean("ok", true)
                    putString("description", result)
                    putString("outbound", selected)
                    putString("revision", revision)
                }
            }
            val stagedImport = if (method == "import-file") {
                require(io.syn443.android.BuildConfig.DEBUG && caller == 2000 &&
                    arg == null && (extras == null || extras.isEmpty))
                readLegacyImport(context)
            } else {
                initializeUnlocked()
                null
            }
            val store = StateStore.get(context)
            when (method) {
                "release-context" -> {
                    require(caller == Process.myUid() && arg == null && extras == null)
                    return LoginController.get(context).releaseContext()
                }
                "network-mode" -> {
                    require(caller==Process.myUid() && extras==null && arg!=null && arg.length<=96)
                    val values=arg.split('|')
                    require(values.size==3 && values[0].length==36 && values[1] in setOf("AUTO","WIFI","HOME_WIFI","CELLULAR","CELLULAR_RESTRICTED"))
                    val minutes=values[2].toIntOrNull() ?: throw IllegalArgumentException("invalid_duration")
                    require(minutes in 0..1440 && LifecycleAccess.requestNetworkMode(values[0],values[1],minutes))
                    return Bundle().apply {putBoolean("ok",true)}
                }
                "admin-status" -> {
                    require(caller==Process.myUid() && arg==null)
                    return Bundle().apply {putBoolean("ok",true);putString("json",AdminController.get(context).status().toString())}
                }
                "admin-advisory-start", "admin-advisory-view", "admin-advisory-confirm" -> {
                    require(caller == Process.myUid())
                    val input = requireNotNull(extras)
                    val fields = setOf("owner", "generation")
                    require(input.keySet() == when (method) {
                        "admin-advisory-start" -> fields + "foreground"
                        "admin-advisory-confirm" -> fields + "route"
                        else -> fields
                    })
                    val id = requireNotNull(arg).also { require(it.matches(Regex("[0-9a-f]{32}"))) }
                    val generation = input.getLong("generation", -1).also { require(it >= 0) }
                    val owner = requireNotNull(input.getBinder("owner"))
                    val admin = AdminController.get(context)
                    return Bundle().apply {
                        putBoolean("ok", true)
                        when (method) {
                            "admin-advisory-start" -> putBoolean("admitted", admin.advisoryStart(id, generation, owner,
                                checkNotNull(BundleCompat.getParcelable(input, "foreground", ParcelFileDescriptor::class.java))))
                            "admin-advisory-confirm" -> putBoolean("admitted",
                                admin.advisoryConfirm(id, generation, owner, input.getInt("route", -1)))
                            "admin-advisory-view" -> putString("json", admin.advisoryView(id, generation, owner).toString())
                        }
                    }
                }
                "admin-login", "admin-logout" -> {
                    require(caller==Process.myUid())
                    val generation=requireNotNull(arg?.toLongOrNull()).also {require(it>=0)}
                    val service=extras?.let {
                        require(method=="admin-login")
                        AdminServiceEntry.decode(it)
                    }
                    val admin=AdminController.get(context)
                    return Bundle().apply {
                        val admitted=if(method=="admin-login")admin.start(generation,service) else admin.logout(generation)
                        putBoolean("ok",true);putBoolean("admitted",admitted)
                    }
                }
                "admin-browser-start", "admin-browser-result", "admin-browser-cancel" -> {
                    require(caller==Process.myUid())
                    val id=requireNotNull(arg).also {require(it.matches(Regex("[a-f0-9]{32}")))}
                    val generation=requireNotNull(extras).getLong("generation",-1).also {require(it>=0)}
                    val admin=AdminController.get(context)
                    return Bundle().apply {
                        putBoolean("ok",true)
                        when(method) {
                            "admin-browser-start" -> putBoolean("admitted",admin.prepareBrowser(id,generation))
                            "admin-browser-cancel" -> putBoolean("admitted",admin.browserCancel(id,generation))
                            else -> {
                                val result=admin.browserResult(id,generation)
                                putString("json",org.json.JSONObject().put("state",result.state).put("reason",result.reason).toString())
                                if(result.state=="done") {putString("url",result.url);putLong("expiresAtElapsedMs",result.expiresAtElapsedMs)}
                            }
                        }
                    }
                }
                "admin-callback" -> {
                    require(caller==Process.myUid() && extras==null)
                    val callback=requireNotNull(arg).also {require(it.length in 1..8192)}
                    val route=AdminController.get(context).offerCallback(callback)
                    return Bundle().apply {
                        putBoolean("ok",true);putBoolean("admitted",route!=null)
                        route?.service?.let {putBundle("selection",it.extras())}
                    }
                }
                "admin-local-trial-progress" -> {
                    require(caller == Process.myUid() && arg == null)
                    val input = requireNotNull(extras)
                    require(input.keySet() == setOf("generation", "owner"))
                    val generation = input.getLong("generation", -1)
                    require(generation in 0L..9_007_199_254_740_991L)
                    val owner = requireNotNull(input.getBinder("owner"))
                    val phase = AdminController.get(context).trialProgress(generation, owner)
                    return Bundle().apply { putBoolean("ok", true); putInt("stage", phase) }
                }
                "admin-local-trial-prepare", "admin-local-trial-confirm" -> {
                    require(caller == Process.myUid())
                    val controller = AdminController.get(context)
                    val admitted = AdminTrialRequest.submit(arg, requireNotNull(extras),
                        if (method == "admin-local-trial-prepare") controller::prepareLocalTrialOffer
                        else controller::confirmLocalTrialOffer)
                    return Bundle().apply { putBoolean("ok", true); putBoolean("admitted", admitted) }
                }
                "admin-local-trial-check" -> {
                    require(caller == Process.myUid())
                    val admitted = AdminTrialRequest.submit(arg, requireNotNull(extras),
                        AdminController.get(context)::startLocalTrialReview)
                    return Bundle().apply { putBoolean("ok", true); putBoolean("admitted", admitted) }
                }
                "admin-editor-start" -> {
                    require(caller==Process.myUid())
                    val id=requireNotNull(arg).also {require(it.matches(Regex("[a-f0-9]{32}")))}
                    val (generation,command)=decodeAdminEditorRequest(requireNotNull(extras))
                    return Bundle().apply {putBoolean("ok",true);putBoolean("admitted",AdminController.get(context).editorStart(id,generation,command))}
                }
                "admin-comparison-start" -> {
                    require(caller==Process.myUid())
                    val id=requireNotNull(arg).also {require(it.matches(Regex("[a-f0-9]{32}")))}
                    val input=requireNotNull(extras)
                    require(input.keySet()==setOf("generation","kind","device","documentBinding","localRevision","comparisonBinding",
                        "section","offset","rowId","side","page","choice"))
                    val generation=input.getLong("generation",-1).also {require(it>=0)}
                    val kind=AdminEditorCoordinator.ComparisonKind.valueOf(requireNotNull(input.getString("kind")))
                    val device=requireNotNull(input.getString("device")).also {require(it.length<=64)}
                    val document=requireNotNull(input.getString("documentBinding")).also {require(it.length<=128)}
                    val revision=input.getLong("localRevision",-1).also {require(it>=0)}
                    val binding=requireNotNull(input.getString("comparisonBinding")).also {require(it.length<=43)}
                    val section=io.syn443.android.admin.AdminComparisonSection.valueOf(requireNotNull(input.getString("section")))
                    val offset=input.getInt("offset",-1).also {require(it in 0..8194)}
                    val row=requireNotNull(input.getString("rowId")).also {require(it.length<=43)}
                    val side=io.syn443.android.admin.AdminComparisonSide.valueOf(requireNotNull(input.getString("side")))
                    val page=input.getInt("page",-1).also {require(it in 0..255)}
                    val choice=requireNotNull(input.getString("choice")).also {require(it in setOf("","LOCAL","CURRENT"))}
                    val command=AdminEditorCoordinator.ComparisonCommand(kind,device,document,revision,binding,section,offset,row,side,page,choice)
                    return Bundle().apply {putBoolean("ok",true);putBoolean("admitted",AdminController.get(context).comparisonStart(id,generation,command))}
                }
                "admin-promotion-start" -> {
                    require(caller == Process.myUid())
                    val id = requireNotNull(arg).also { require(it.matches(Regex("[a-f0-9]{32}"))) }
                    val input = requireNotNull(extras)
                    require(input.keySet() == setOf("generation", "device", "documentBinding", "localRevision", "kind", "target"))
                    val generation = input.getLong("generation", -1).also { require(it >= 0) }
                    val device = requireNotNull(input.getString("device")).also { require(it.length in 1..64) }
                    val binding = requireNotNull(input.getString("documentBinding")).also { require(it.length == 43) }
                    val revision = input.getLong("localRevision", -1).also { require(it > 0) }
                    val kind = io.syn443.identity.AdminPromotionTargetKind.valueOf(requireNotNull(input.getString("kind")))
                    val target = requireNotNull(input.getString("target")).also { require(it.length in 1..64) }
                    val command = AdminEditorCoordinator.PromotionCommand(device, binding, revision, kind, target)
                    return Bundle().apply {
                        putBoolean("ok", true)
                        putBoolean("admitted", AdminController.get(context).promotionStart(id, generation, command))
                    }
                }
                "admin-promotion-draft-start" -> {
                    require(caller==Process.myUid())
                    val id=requireNotNull(arg).also {require(it.matches(Regex("[a-f0-9]{32}")))}
                    val input=requireNotNull(extras)
                    require(input.keySet()==setOf("generation","device","documentBinding","localRevision","reviewBinding","reviewDeadline","sealBinding"))
                    val generation=input.getLong("generation",-1).also {require(it>=0)}
                    val device=requireNotNull(input.getString("device")).also {require(it.matches(Regex("[A-Za-z0-9_-]{1,64}")))}
                    val binding=requireNotNull(input.getString("documentBinding")).also {require(io.syn443.android.admin.editorDigest(it))}
                    val revision=input.getLong("localRevision",-1).also {require(it>0)}
                    val review=requireNotNull(input.getString("reviewBinding")).also {require(it.isEmpty() || io.syn443.android.admin.editorDigest(it))}
                    val deadline=input.getLong("reviewDeadline",-1).also {require(if(review.isEmpty())it==0L else it>0)}
                    val seal=requireNotNull(input.getString("sealBinding"))
                    require(seal.isEmpty() || review.isEmpty() && io.syn443.android.admin.editorDigest(seal))
                    val command=AdminEditorCoordinator.PromotionDraftCommand(device,binding,revision,review,deadline,seal)
                    return Bundle().apply {
                        putBoolean("ok",true)
                        putBoolean("admitted",AdminController.get(context).promotionDraftStart(id,generation,command))
                    }
                }
                "admin-invitation-start", "admin-invitation-receive", "admin-invitation-discard" -> {
                    require(caller == Process.myUid())
                    val admitted = AdminController.get(context).invitationIpc(method, arg, requireNotNull(extras))
                    return Bundle().apply { putBoolean("ok", true); putBoolean("admitted", admitted) }
                }
                "admin-revocation-review", "admin-revocation-receive", "admin-revocation-discard", "admin-revocation-apply" -> {
                    require(caller == Process.myUid())
                    val admitted = AdminController.get(context).revocationIpc(method, arg, requireNotNull(extras))
                    return Bundle().apply { putBoolean("ok", true); putBoolean("admitted", admitted) }
                }
                "admin-read-start", "admin-read-result", "admin-read-cancel" -> {
                    require(caller==Process.myUid())
                    val id=requireNotNull(arg).also {require(it.matches(Regex("[a-f0-9]{32}")))}
                    val input=requireNotNull(extras)
                    if(method!="admin-read-start")require(input.keySet()==setOf("generation"))
                    val admin=AdminController.get(context)
                    return Bundle().apply {
                        putBoolean("ok",true)
                        when(method) {
                            "admin-read-start" -> putBoolean("admitted",admin.startAdminRead(id,input))
                            "admin-read-cancel" -> putBoolean("admitted",admin.readCancel(id,input.getLong("generation",-1).also {require(it>=0)}))
                            else -> {
                                val result=admin.readResult(id,input.getLong("generation",-1).also {require(it>=0)})
                                putString("json",org.json.JSONObject().put("state",result.state).put("reason",result.reason).toString())
                                if(result.state=="done")putByteArray("body",result.bodyBytes())
                            }
                        }
                    }
                }
                "chat-start" -> {
                    require(caller == Process.myUid())
                    val input = ChatIpc.readStart(requireNotNull(extras))
                    val accepted = LoginController.get(context).chatStart(
                        requireNotNull(arg), input.generation, input.action, input.body)
                    return Bundle().apply { putBoolean("ok", accepted) }
                }
                "chat-result" -> {
                    require(caller==Process.myUid())
                    return ChatIpc.result(LoginController.get(context).chatResult(
                        requireNotNull(arg), requireNotNull(extras).getLong("generation",-1)))
                }
                "chat-cancel" -> {require(caller==Process.myUid());LoginController.get(context).chatCancel(requireNotNull(arg))}
                "support-status-start", "support-status-status", "support-status-preview",
                "support-status-submit", "support-status-cancel", "support-reconnect-start", "support-reconnect-status",
                "support-reconnect-acknowledge", "support-reconnect-dismiss", "support-reconnect-cancel",
                "support-archive-start", "support-archive-status", "support-archive-preview",
                "support-archive-submit", "support-archive-cancel" -> {
                    val kind = when {
                        method.startsWith("support-reconnect-") -> ForegroundSupportKind.RECONNECT
                        method.startsWith("support-archive-") -> ForegroundSupportKind.ARCHIVE
                        else -> ForegroundSupportKind.STATUS
                    }
                    val opening = method == "support-status-start" || method == "support-reconnect-start" ||
                        method == "support-archive-start"
                    require(caller == Process.myUid() && extras != null &&
                        extras.keySet() == (if (opening) setOf("owner", "foreground") else setOf("owner")))
                    val id = requireNotNull(arg).also { require(it.matches(Regex("[0-9a-f]{32}"))) }
                    val owner = requireNotNull(extras.getBinder("owner"))
                    val controller = LoginController.get(context)
                    val result = when (method) {
                        "support-status-start", "support-reconnect-start", "support-archive-start" ->
                            controller.startSupportStatus(id, owner,
                            checkNotNull(BundleCompat.getParcelable(extras, "foreground", ParcelFileDescriptor::class.java)), kind)
                        "support-archive-preview" -> controller.supportStatusAction(id, owner, send = false, archive = true)
                        "support-archive-submit" -> controller.supportStatusAction(id, owner, send = true, archive = true)
                        "support-status-preview" -> controller.supportStatusAction(id, owner, send = false)
                        "support-status-submit" -> controller.supportStatusAction(id, owner, send = true)
                        "support-reconnect-acknowledge" -> controller.supportStatusAction(id, owner, send = true,
                            disposition = io.syn443.identity.SupportReconnectDisposition.ACKNOWLEDGED)
                        "support-reconnect-dismiss" -> controller.supportStatusAction(id, owner, send = true,
                            disposition = io.syn443.identity.SupportReconnectDisposition.DISMISSED)
                        "support-status-cancel", "support-reconnect-cancel", "support-archive-cancel" -> {
                            controller.cancelSupportStatus(id, owner, kind)
                            supportStatusState(SupportStatusStage.UNAVAILABLE)
                        }
                        else -> controller.supportStatusView(id, owner, kind)
                    }
                    return Bundle().apply { putBoolean("ok", true); putString("json", result.toString()) }
                }
                "diagnostic-window-start", "diagnostic-window-status", "diagnostic-window-accept", "diagnostic-window-revoke",
                "diagnostic-window-prepare-send", "diagnostic-window-send" -> {
                    val sending=method=="diagnostic-window-send"
                    require(caller==Process.myUid() && extras!=null &&
                        extras.keySet()==(if(sending)setOf("owner","foreground") else setOf("owner")))
                    val id=requireNotNull(arg).also {require(it.matches(Regex("[0-9a-f]{32}")))}
                    val owner=requireNotNull(extras.getBinder("owner"))
                    val controller=LoginController.get(context)
                    val result=when(method) {
                        "diagnostic-window-start" -> JSONObject().put("state",if(controller.startDiagnosticWindow(id,owner))"pending" else "unavailable")
                        "diagnostic-window-revoke" -> { controller.revokeDiagnosticWindow(id,owner); JSONObject().put("state","unavailable") }
                        "diagnostic-window-send" -> controller.sendDiagnosticCounters(id,owner,
                            checkNotNull(BundleCompat.getParcelable(extras,"foreground",ParcelFileDescriptor::class.java)))
                        else -> controller.diagnosticWindow(id,owner,accept=method=="diagnostic-window-accept",
                            prepareSend=method=="diagnostic-window-prepare-send")
                    }
                    return Bundle().apply {putBoolean("ok",true);putString("json",result.toString())}
                }
                "auth-invite-preview" -> {
                    require(caller==Process.myUid())
                    return Bundle().apply {putBoolean("admitted",LoginController.get(context).previewInvitation(requireNotNull(arg),requireNotNull(extras?.getString("link"))))}
                }
                "auth-invite-result" -> {require(caller==Process.myUid());return Bundle().apply {putString("json",LoginController.get(context).invitationPreview(requireNotNull(arg)).toString())}}
                "auth-invite-start" -> {require(caller==Process.myUid());LoginController.get(context).startInvitation(requireNotNull(arg))}
                "auth-service-start" -> {require(caller==Process.myUid());LoginController.get(context).startInvitation(requireNotNull(arg),false)}
                "auth-profile-change-realm" -> {
                    require(caller==Process.myUid())
                    val accepted=LoginController.get(context).confirmRealmChange(requireNotNull(arg),
                        requireNotNull(extras?.getString("confirmation")))
                    return Bundle().apply {putBoolean("ok",accepted)}
                }
                "auth-profile-save" -> {
                    require(caller==Process.myUid())
                    LoginController.get(context).startInvitation(requireNotNull(arg),manual=false,saveProfile=true)
                }
                "auth-portal-start" -> {
                    require(caller==Process.myUid())
                    val generation=requireNotNull(extras).getLong("generation",-1)
                    val admitted=LoginController.get(context).requestPortal(requireNotNull(arg),generation)
                    return Bundle().apply {putBoolean("admitted",admitted)}
                }
                "auth-portal-result" -> {
                    require(caller==Process.myUid())
                    val origin=LoginController.get(context).consumePortal(requireNotNull(arg))
                    return Bundle().apply {putString("origin",origin)}
                }
                "auth-trust-rotation" -> {require(caller==Process.myUid());LoginController.get(context).rotateBootstrap(requireNotNull(arg))}
                "auth-status" -> {
                    val login=LoginController.get(context)
                    val result=if(caller==Process.myUid())login.accountStatus() else login.status()
                    return Bundle().apply {putBoolean("ok",true);putString("json",result.toString())}
                }
                "auth-telemetry" -> {
                    require(caller==Process.myUid())
                    val parts=requireNotNull(arg).split(':',limit=3)
                    require(parts.size==2)
                    val changed=LoginController.get(context).chooseTechnicalTelemetry(parts[0].toLong(),parts[1].toBooleanStrict())
                    return Bundle().apply {putBoolean("ok",changed)}
                }
                "auth-bootstrap-file" -> {
                    require(io.syn443.android.BuildConfig.DEBUG && caller==2000)
                    val file=java.io.File(context.noBackupFilesDir,"operator-identity.json")
                    val raw=try {require(file.length() in 1..16_384);file.readText(Charsets.UTF_8)} finally {file.delete()}
                    LoginController.get(context).configure(raw)
                }
                "auth-start" -> LoginController.get(context).start(requireNotNull(arg?.toLongOrNull()))
                "auth-retry" -> LoginController.get(context).retry(requireNotNull(arg?.toLongOrNull()))
                "auth-reauth" -> {
                    require(caller==Process.myUid())
                    val parts=requireNotNull(arg).split(':',limit=3)
                    require(parts.size==2)
                    val admitted=LoginController.get(context).startReauthentication(parts[0].toLong(),parts[1].toLong())
                    return Bundle().apply {putBoolean("ok",admitted)}
                }
                "auth-local-browser-expiry" -> {
                    require(caller==Process.myUid() && extras==null)
                    val parts=requireNotNull(arg).split(':',limit=3)
                    require(parts.size==2)
                    val admitted=LoginController.get(context).finishLocalBrowserExpiry(parts[0].toLong(),parts[1].toLong())
                    return Bundle().apply {putBoolean("admitted",admitted)}
                }
                "auth-policy-poll" -> {
                    require(caller==Process.myUid() && extras==null)
                    val generation=requireNotNull(arg?.toLongOrNull()).also { require(it>=0) }
                    return Bundle().apply {
                        putBoolean("ok",true)
                        putBoolean("admitted",LoginController.get(context).refreshAssignment(false,generation))
                    }
                }
                "auth-poll" -> return Bundle().apply {
                    putBoolean("ok",true)
                    putBoolean("admitted",LoginController.get(context).pollProvisioning(requireNotNull(arg?.toLongOrNull())))
                }
                "auth-browser" -> {
                    require(caller==Process.myUid())
                    return Bundle().apply {putBoolean("ok",true);putString("url",LoginController.get(context).browserUrl(requireNotNull(arg?.toLongOrNull())))}
                }
                "auth-admin-panel" -> {
                    require(caller==Process.myUid())
                    val url=LoginController.get(context).adminPanelUrl(requireNotNull(arg?.toLongOrNull()))
                    return Bundle().apply {putBoolean("ok",url!=null);putString("url",url)}
                }
                "auth-admin-poll" -> {
                    require(caller==Process.myUid())
                    return Bundle().apply {
                        putBoolean("ok",true)
                        putBoolean("admitted",LoginController.get(context).pollAdminPanel(requireNotNull(arg?.toLongOrNull())))
                    }
                }
                "auth-callback" -> {
                    require(caller==Process.myUid());LoginController.get(context).callback(requireNotNull(arg))
                }
                "auth-cancel", "auth-reviewed-cancel" -> {
                    val reviewed = method == "auth-reviewed-cancel"
                    val stamp = if (reviewed) {
                        require(caller == Process.myUid() && extras == null)
                        val parts = requireNotNull(arg).split(':', limit = 3)
                        require(parts.size == 2)
                        parts[0].toLong() to parts[1].toLong()
                    } else null
                    var reconcile = false
                    try {
                        val accepted = store.serialized {
                            val controller = LoginController.get(context)
                            fun stopVpn() {
                                LifecycleAccess.invalidatePeerStarts()
                                reconcile = true
                                store.update {
                                    store.put(it,Recovery.command(store.checkpoint(it),false))
                                    OsIntentGate.command(context,it,false)
                                    it.put("phase","Off")
                                }
                            }
                            if (stamp != null) controller.cancelReviewed(stamp.first, stamp.second, ::stopVpn)
                            else { stopVpn(); controller.cancel(); true }
                        }
                        if (reviewed) return Bundle().apply { putBoolean("ok",accepted) }
                    } finally {
                        if (reconcile) context.startService(Intent(context,TunnelService::class.java).setAction(TunnelService.RECONCILE))
                    }
                }
                "engine-exits" -> {
                    require(arg == null || (io.syn443.android.BuildConfig.DEBUG && caller == 2000 && arg.toIntOrNull()?.let { it > 0 } == true))
                    return Bundle().apply { putBoolean("ok", true); putString("json", EngineExitDiagnostics.snapshot(context, arg?.toInt()).toString()) }
                }
                "resources" -> return Bundle().apply { putBoolean("ok", true); putString("json", resources.snapshot().toString()) }
                "health-workers" -> {
                    require(io.syn443.android.BuildConfig.DEBUG && (caller==2000 || caller==Process.myUid()))
                    return Bundle().apply {putBoolean("ok",true);putString("json",PolicyChecks.diagnostics().toString())}
                }
                "logs" -> return Bundle().apply {
                    putBoolean("ok", true)
                    putString("json", io.syn443.android.support.DiagnosticProjection.logs(store.read()).toString())
                }
                "status" -> Unit
                "foreground-open" -> {
                    require(caller == Process.myUid() && extras == null)
                    val generation = arg?.toLongOrNull()
                    val cp = store.checkpoint()
                    val serviceExists = checkNotNull(context.getSystemService(android.app.ActivityManager::class.java)).getRunningServices(16)
                        .any { it.service.className == TunnelService::class.java.name }
                    if (generation != null && cp.desiredOn && !serviceExists) {
                        store.effectCurrent(generation) {
                            val current = store.read()
                            if (explicitConnectGeneration != generation && current.optString("phase") != "NeedsPermission" &&
                                !current.optBoolean("resumeRequired")) {
                                store.event("NeedsAction", "explicit_resume_required", current.optLong("networkEpoch"), generation,
                                    requireExplicitResume = true)
                            }
                        }
                    }
                }
                "policy-bind-file", "policy-stage-file" -> {
                    require(io.syn443.android.BuildConfig.DEBUG && caller == 2000)
                    val file = java.io.File(context.noBackupFilesDir, "operator-policy.json")
                    val raw = try { require(file.length() in 1..524_288); file.readText(Charsets.UTF_8) } finally { file.delete() }
                    val policy = ManagedPolicyStore.get(context)
                    store.serialized {
                        require(!LoginController.get(context).ownsPolicy())
                        if (method == "policy-bind-file") policy.bind(raw) else policy.stage(raw.trim(), store.originalConfig())
                    }
                    if (store.checkpoint().desiredOn) requestReconcile(context, store)
                }
                "policy-refresh" -> {
                    val policies=RuntimePolicies(context)
                    require(policies.managed())
                    if (store.checkpoint().desiredOn) {
                        requestReconcile(context, store, method)
                    } else {
                        require(policies.read().enrolled)
                        val admitted=policies.refreshAssigned(true)
                        return Bundle().apply {
                            putBoolean("ok",true)
                            putString("json",org.json.JSONObject().put("admitted",admitted).toString())
                        }
                    }
                }
                "config-plan-file", "config-apply-file" -> {
                    require(io.syn443.android.BuildConfig.DEBUG && caller==2000)
                    val fields=requireNotNull(arg).split(':')
                    require(fields.size==3 && (fields[0]=="none" || fields[0].matches(Regex("[0-9a-f]{64}"))) &&
                        fields[1].matches(Regex("[0-9a-f]{64}")) && fields[2].matches(Regex("[0-9a-f]{32}")))
                    val file=java.io.File(context.noBackupFilesDir,"operator-local-config-${fields[2]}.json")
                    val raw=try {
                        require(file.length() in 1..262_144)
                        val bytes=ByteArray(262_145)
                        try {
                            var size=0
                            file.inputStream().use {input->
                                while(size<bytes.size) {
                                    val count=input.read(bytes,size,bytes.size-size)
                                    if(count<0)break
                                    require(count>0);size+=count
                                }
                            }
                            require(size in 1..262_144)
                            val frame=bytes.copyOf(size)
                            try {io.syn443.policy.Policy.utf8(frame)} finally {frame.fill(0)}
                        }finally {bytes.fill(0)}
                    }finally {check(!file.exists() || file.delete())}
                    val plan=store.serialized {
                        val checked=store.localConfig(raw,fields[0],fields[1],method=="config-apply-file",
                            debugShell = debugLocalWrite)
                        if(checked.getBoolean("written"))RouteSnapshot.configure(raw,fields[1])
                        checked
                    }
                    return Bundle().apply {putBoolean("ok",true);putString("json",plan.toString())}
                }
                "import", "import-file" -> {
                    val raw = stagedImport ?: run {
                        require(!store.checkpoint().desiredOn) { "stop before importing" }
                        val bytes = Base64.decode(requireNotNull(arg), Base64.NO_WRAP)
                        try { io.syn443.policy.Policy.utf8(bytes) } finally { bytes.fill(0) }
                    }
                    store.importConfig(raw, debugShell = debugLocalWrite &&
                        arg == Base64.encodeToString(raw.toByteArray(), Base64.NO_WRAP))
                    RouteSnapshot.configure(raw,store.read().optString("configRevision"))
                }
                "connect", "disconnect", "connect-renewed" -> {
                    val on = method != "disconnect"
                    val login = LoginController.get(context)
                    var cancelledWait = false
                    var waiting: LoginController.PolicyConnect? = null
                    var acceptedGeneration = -1L
                    store.serialized {
                        val current = store.checkpoint()
                        fun writeIntent() {
                            val accepted = Recovery.command(current, on)
                            LifecycleAccess.invalidatePeerStarts()
                            store.update {
                                store.put(it, accepted)
                                OsIntentGate.command(context, it, on)
                                if (method == "connect-renewed") it.put("permitOnlyConnect", true) else it.remove("permitOnlyConnect")
                                it.put("phase", if (on) "Connecting" else "Off")
                            }
                            store.wifiStarts.command(current, accepted, android.os.SystemClock.elapsedRealtime())
                            acceptedGeneration = accepted.generation
                            explicitConnectGeneration = if (on) acceptedGeneration else -1L
                        }
                        when {
                            !on -> {
                                cancelledWait = !current.desiredOn && login.pendingPolicyConnect(current.generation) != null &&
                                    LifecycleAccess.engineStatus(context, store.read()).opt("engineActive") == false
                                login.cancelPolicyConnect()
                                writeIntent()
                                // Inject process death after the durable Off intent, before any
                                // reconciliation. Only the emulator test can arm these private files.
                                if (io.syn443.android.BuildConfig.DEBUG && caller == 2000 && current.desiredOn &&
                                    android.os.Build.HARDWARE in setOf("ranchu", "goldfish")) {
                                    val marker = java.io.File(context.cacheDir, "test-stop-death-${current.generation}")
                                    val frozen = java.io.File(context.cacheDir, "test-prelock-tun-${current.generation}")
                                    if (marker.isFile && marker.length() == 0L && frozen.length() == 1L) {
                                        marker.writeBytes(byteArrayOf(1))
                                        Process.killProcess(Process.myPid())
                                    }
                                }
                            }
                            method == "connect-renewed" -> {
                                require(caller == Process.myUid() && extras == null && !current.desiredOn && arg?.length == 43)
                                require(context.getSystemService(KeyguardManager::class.java)?.isDeviceLocked == false)
                                require(LifecycleAccess.engineStatus(context, store.read()).opt("engineActive") == false)
                                require(login.completePolicyConnect(current.generation, requireNotNull(arg), ::writeIntent))
                            }
                            else -> {
                                waiting = login.connectOrDefer(current.generation, canDefer = {
                                    val localTap = caller == Process.myUid()
                                    val debugCommand = io.syn443.android.BuildConfig.DEBUG && caller == 2000 &&
                                        (extras == null || extras.isEmpty)
                                    val vpnOff = arg == null && !current.desiredOn &&
                                        LifecycleAccess.engineStatus(context, store.read()).opt("engineActive") == false
                                    if (debugCommand && vpnOff && login.canRenewForConnect()) {
                                        throw ForegroundPolicyRenewalRequired()
                                    }
                                    localTap && extras == null && vpnOff
                                }, writeIntent = ::writeIntent)
                            }
                        }
                    }
                    if (acceptedGeneration >= 0) login.cancelSupportStatusOnIntentChange()
                    waiting?.let { pending ->
                        val response = store.serialized {
                            val current = store.read()
                            val checkpoint = store.checkpoint(current)
                            require(!checkpoint.desiredOn && login.pendingPolicyConnect(checkpoint.generation)?.id == pending.id)
                            current.put("pendingPolicyConnect", pending.id)
                        }
                        return Bundle().apply { putBoolean("ok", true); putString("json", response.toString()) }
                    }
                    val intent = Intent(context, TunnelService::class.java).setAction(TunnelService.RECONCILE)
                    if (on) require(reconcileExplicit(context, store, acceptedGeneration))
                    else if (!cancelledWait) context.startService(intent)
                    val response = store.read()
                    require(response.vpnIntentGeneration() == acceptedGeneration)
                    return Bundle().apply { putBoolean("ok", true); putString("json", response.toString()) }
                }
                "resume" -> {
                    require(extras == null || extras.isEmpty)
                    val fromConsent = caller == Process.myUid()
                    if (fromConsent) require(context.getSystemService(KeyguardManager::class.java)?.isDeviceLocked == false)
                    val generation = if (fromConsent) checkNotNull(arg?.toLongOrNull())
                        else store.checkpoint().generation.also { require(arg == null) }
                    if (fromConsent) require(android.net.VpnService.prepare(context) == null)
                    require(reconcileExplicit(context, store, generation, fromConsent))
                    val response = store.read()
                    require(response.vpnIntentGeneration() == generation)
                    return Bundle().apply { putBoolean("ok", true); putString("json", response.toString()) }
                }
                "fault-revoke" -> {
                    require(io.syn443.android.BuildConfig.DEBUG && caller == 2000 &&
                        android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
                    context.startService(Intent(context, TunnelService::class.java).setAction(method))
                }
                "fault-crash", "fault-hang", "fault-owner", "fault-java", "fault-native" -> {
                    require(io.syn443.android.BuildConfig.DEBUG && caller == 2000)
                    val checkpoint = store.checkpoint()
                    require(method !in setOf("fault-java", "fault-native") ||
                        checkpoint.desiredOn && LifecycleAccess.ownsReadyEngine(checkpoint.generation))
                    context.startService(Intent(context, TunnelService::class.java).setAction(method))
                }
                "netbird-diagnose" -> {
                    require(extras == null || extras.isEmpty)
                    val owner = requireNotNull(NetBirdCommandOwner.read(store.read()))
                    require(PeerStartGate.acceptsOwner(arg, caller == 2000, owner.generation, owner.epoch))
                    require(LifecycleAccess.requestPeerStart(owner.generation, owner.epoch, requestedAt))
                    return Bundle().apply {
                        putBoolean("ok", true)
                        putString("json", org.json.JSONObject().put("pending", true).toString())
                    }
                }
                "netbird-cancel" -> {
                    val jobId = requireNotNull(arg)
                    require(NetBirdPresentation.validDiagnosticId(jobId) && (extras == null || extras.isEmpty))
                    val checkpoint = store.checkpoint()
                    require(checkpoint.desiredOn && LifecycleAccess.cancelNetBirdDiagnostic(checkpoint.generation, jobId))
                    return Bundle().apply {
                        putBoolean("ok", true)
                        putString("json", org.json.JSONObject().put("pending", true).toString())
                    }
                }
                "netbird-view" -> {
                    val owner = requireNotNull(NetBirdCommandOwner.read(store.read()))
                    require(owner.acceptsView(extras, caller == 2000))
                    require(LifecycleAccess.ownsOverlayNetwork(owner.generation, owner.epoch))
                    val view = requireNotNull(OverlayViewRequest.parse(arg))
                    context.startService(Intent(context, TunnelService::class.java).setAction(method)
                        .putExtra("viewRequest", arg).putExtra("viewGeneration", owner.generation)
                        .putExtra("viewEpoch", owner.epoch))
                    return Bundle().apply {
                        putBoolean("ok", true)
                        putString("json", org.json.JSONObject().put("pending", true).put("section", view.section)
                            .put("page", view.page).put("request", view.request).toString())
                    }
                }
                "route-job-start", "route-job-status", "route-job-cancel" -> {
                    require(io.syn443.android.BuildConfig.DEBUG && caller == 2000 && (extras == null || extras.isEmpty))
                    val checkpoint = store.checkpoint()
                    val result = LifecycleAccess.routeJob(method, requireNotNull(arg),
                        if (checkpoint.desiredOn) checkpoint.generation else -1L)
                    return Bundle().apply { putBoolean("ok", true); putString("json", result.toString()) }
                }
                "routes-status" -> return Bundle().apply {
                    putBoolean("ok",true)
                    putString("json",RouteSnapshot.view(LifecycleAccess.engineStatus(context,store.read())).toString())
                }
                "routes-cancel-manual" -> {
                    require(caller==Process.myUid() && extras==null)
                    val checkpoint=store.checkpoint()
                    val ticket=requireNotNull(arg)
                    require(checkpoint.desiredOn && LifecycleAccess.cancelManualAdaptiveCheck(checkpoint.generation,ticket))
                }
                "routes-check", "routes-cancel" -> {
                    val checkpoint = store.checkpoint()
                    require(checkpoint.desiredOn && LifecycleAccess.ownsReadyEngine(checkpoint.generation))
                    require(arg==null || (method=="routes-check" && Regex("route-[1-9][0-9]?").matches(arg)))
                    require(method!="routes-check" || RouteSnapshot.accepts(arg))
                    val command=Intent(context,TunnelService::class.java).setAction(method)
                    if(arg!=null) {
                        val displayed=if(extras==null || extras.isEmpty) null else {
                            require(extras.keySet()==setOf("checkContext"))
                            requireNotNull(extras.getString("checkContext"))
                        }
                        val stamp=requireNotNull(RouteSnapshot.captureManualCheck(arg,checkpoint.generation,displayed))
                        command.putExtra("routeId",arg).putExtra("checkContext",stamp)
                    }
                    context.startService(command)
                }
                "fault-ui", "fault-controller" -> {
                    require(io.syn443.android.BuildConfig.DEBUG && caller == 2000)
                    if (method == "fault-controller") {
                        android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({ Process.killProcess(Process.myPid()) }, 100)
                    } else {
                        val process = checkNotNull(context.getSystemService(android.app.ActivityManager::class.java).runningAppProcesses
                            ?.firstOrNull { it.uid == Process.myUid() && it.processName == context.packageName })
                        require(java.io.File("/proc/${process.pid}/cmdline").readText().trimEnd('\u0000') == context.packageName)
                        Process.killProcess(process.pid)
                    }
                }
                "test-health" -> {
                    require(io.syn443.android.BuildConfig.DEBUG)
                    require(arg == "synthetic-http" || arg == "production-https")
                    require(arg != "synthetic-http" || android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
                    store.update { it.put("testHealth", arg == "synthetic-http") }
                }
                "test-native-start" -> {
                    require(io.syn443.android.BuildConfig.DEBUG && caller == Process.myUid() &&
                        android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
                    val releaseEpoch = arg?.takeIf { it.startsWith("ready-release:") && it.length <= 32 }
                        ?.substringAfter(':')?.toLongOrNull()?.takeIf { it >= 1L }
                    require(arg in setOf("hold", "missing-underlay", "expired-policy", "ready-missing",
                        "ready-lookup-error", "identity-unavailable", "release") || releaseEpoch != null)
                    store.update { value ->
                        if (extras != null && !extras.isEmpty) {
                            val generation = extras.getLong("holdGeneration", -1L)
                            require(arg == "release" || arg == "missing-underlay")
                            require(Recovery.current(store.checkpoint(value), generation))
                            require(value.optString("testNativeStart") == "hold" &&
                                value.optLong("testNativeHoldGeneration", -1L) == generation &&
                                value.optString("testNativeHoldState") == "held")
                            value.put("testNativeHoldState", "requested")
                        } else {
                            // A new fixture or unqualified cleanup cannot release a held dispatch.
                            value.remove("testNativeHoldGeneration")
                            value.remove("testNativeHoldState")
                        }
                        if (releaseEpoch != null) {
                            value.put("testReadyNetworkReleaseEpoch", releaseEpoch)
                            return@update
                        }
                        value.remove("testReadyNetworkReleaseEpoch")
                        if (arg != "release") {
                            value.remove("testNativeIdentityUnavailable")
                            value.remove("testMissingNativeUnderlayObserved")
                            value.remove("testNativeUnderlayChecks")
                            value.remove("testNativeUnderlayRechecked")
                            value.remove("testNativeUnderlayPolicyTick")
                            value.remove("testReadyNetworkBlockedEpoch")
                            value.remove("testReadyNetworkFailedRetryEpoch")
                            value.remove("testReadyNetworkRejectedReleaseEpoch")
                            value.remove("testReadyNetworkDeliveredEpoch")
                            value.remove("testReadyNetworkDeliveryCount")
                            value.remove("testReadyNetworkDeliveredByTimer")
                        }
                        if (arg == "release") value.remove("testNativeStart") else value.put("testNativeStart", arg)
                    }
                }
                "test-reset-ready" -> {
                    require(io.syn443.android.BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
                    // Owner-only serialized snapshot: no foreign process reads AtomicFile
                    // and no budget-reset command is replayed while Stop is settling.
                    val ready=store.serialized {
                        val value=store.read()
                        !store.checkpoint(value).desiredOn && !value.optBoolean("engineActive") &&
                            LifecycleAccess.controllerDetached()
                    }
                    return Bundle().apply {putBoolean("ok",true);putBoolean("ready",ready)}
                }
                "test-reset" -> {
                    require(io.syn443.android.BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
                    store.update { value ->
                        require(!store.checkpoint(value).desiredOn && !value.optBoolean("engineActive"))
                        val isolated = io.syn443.recovery.Checkpoint(generation = store.checkpoint(value).generation)
                        store.put(value, Recovery.command(isolated, false))
                        value.remove("testNativeStart")
                        value.remove("testNativeHoldGeneration")
                        value.remove("testNativeHoldState")
                        value.remove("testMissingNativeUnderlayObserved")
                        value.remove("testNativeUnderlayChecks")
                        value.remove("testNativeUnderlayRechecked")
                        value.remove("testNativeUnderlayPolicyTick")
                        value.remove("testNativeIdentityUnavailable")
                        value.remove("testReadyNetworkBlockedEpoch")
                        value.remove("testReadyNetworkReleaseEpoch")
                        value.remove("testReadyNetworkFailedRetryEpoch")
                        value.remove("testReadyNetworkRejectedReleaseEpoch")
                        value.remove("testReadyNetworkDeliveredEpoch")
                        value.remove("testReadyNetworkDeliveryCount")
                        value.remove("testReadyNetworkDeliveredByTimer")
                    }
                }
                "policy-test-reset" -> {
                    require(io.syn443.android.BuildConfig.DEBUG && caller == 2000 && android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
                    require(!store.checkpoint().desiredOn && !store.read().optBoolean("engineActive"))
                    ManagedPolicyStore.get(context).resetEmulator()
                }
                else -> error("unknown command")
            }
            val result = store.read()
            if (method == "status") {
                LifecycleAccess.engineStatus(context,result)
                if (caller == Process.myUid() && result.opt("desiredOn") == false) {
                    result.vpnIntentGeneration()?.let { generation ->
                        val login = LoginController.get(context)
                        val pending = login.pendingPolicyConnect(generation)
                        result.put("policyConnectAvailable", result.opt("engineActive") == false && login.canRenewForConnect())
                        if (pending != null) {
                            result.put("pendingPolicyConnect", pending.id)
                                .put("pendingPolicyConnectReady", pending.ready && result.opt("engineActive") == false &&
                                    context.getSystemService(KeyguardManager::class.java)?.isDeviceLocked == false)
                        }
                    }
                }
                result.put("physicalLink", LifecycleAccess.physicalLink(result) ?: org.json.JSONObject.NULL)
                if (io.syn443.android.BuildConfig.DEBUG && caller == 2000) {
                    runCatching { LifecycleAccess.finalTcpObservation(result) }.getOrNull()?.let {
                        result.put("finalTcpObservation", it)
                    }
                }
                result.put("netbirdDiagnosticCancellation", true).put("overlayProviderHealth", true)
                if (io.syn443.android.BuildConfig.DEBUG && caller == 2000) result.put("overlayDetailedHealth", true)
                result.put("localConfigControl",io.syn443.android.BuildConfig.DEBUG)
                result.put("operatorNetworkMode",io.syn443.android.BuildConfig.DEBUG)
                if (io.syn443.android.BuildConfig.DEBUG && caller == 2000) result.put("addressedRouteJobs", true)
                if (result.optString("reason") == "policy_waiting_restart_budget" && result.optBoolean("desiredOn")) {
                    result.put("policyRetryAt", Recovery.replacementReadyAt(store.checkpoint(result), System.currentTimeMillis()))
                }
                val os=LifecycleAccess.policy(context)
                val overlay = OverlaySnapshot.forStatus(result.optLong("generation", -1), result.optLong("networkEpoch", -1), result.opt("desiredOn") == true, result.opt("engineActive") == true)
                val ownStatus = caller == Process.myUid()
                result.remove("slowEngineStop")
                if (ownStatus && extras?.getBoolean("includeSlowEngineStop") == true) {
                    val unlocked = context.getSystemService(KeyguardManager::class.java)?.isDeviceLocked == false
                    SlowEngineStop.forDetails(ownStatus, unlocked, android.os.SystemClock.elapsedRealtime())
                        ?.let { result.put("slowEngineStop", it) }
                }
                val showHistory = ownStatus && extras?.getBoolean("includeRouteFailureHistory") == true
                val policy = RuntimePolicies(context).status(includeRollbackPreflight = ownStatus, includeHistory = showHistory,
                    retryHistory = showHistory && extras?.getBoolean("retryRouteFailureHistory") == true)
                result.put("netbird", overlay).put("policy", policy)
                    .put("routeHealth", RouteSnapshot.view(result, includeManual = ownStatus,
                        includeIngressDependencies = ownStatus, includeStability = ownStatus,
                        includeTcpReplies = ownStatus && extras?.getBoolean("includeRouteReplies") == true))
                    .put("osPolicy", os)
                result.put("internetChecks",PolicyChecks.internetView(result.optLong("generation"),result.optLong("networkEpoch"),
                    result.getJSONObject("policy").optLong("activationGeneration"),result.optBoolean("engineActive") && result.optBoolean("desiredOn")))
                result.put("policyChecks",PolicyChecks.view(result.optLong("generation"),result.optLong("networkEpoch"),
                    result.getJSONObject("policy").optLong("activationGeneration"),result.optBoolean("engineActive")))
                // The warning may precede READY. Never widen physicalLink or
                // persist a device-local, time-sensitive overlap observation.
                result.remove("netBirdWifiOverlap")
                if (ownStatus) {
                    if (LifecycleAccess.netBirdWifiOverlap(result)) {
                        result.put("netBirdWifiOverlap", true)
                    } else {
                        result.optJSONObject("physicalLink")?.remove("netBirdWifiOverlap")
                    }
                }
                // Legacy fields must not expose the old persisted sample as current.
                for(key in listOf("alwaysOn","lockdown"))result.put(key,if(os.optBoolean("known"))os.getBoolean(key) else org.json.JSONObject.NULL)
            }
            Bundle().apply { putBoolean("ok", true); putString("json", result.toString()) }
        } catch (_: StateStore.ManagedPolicyLocked) {
            Bundle().apply {
                putBoolean("ok", false)
                putString("error", if (debugLocalWrite) "managed_policy_locked" else "command_rejected")
            }
        } catch (_: ForegroundPolicyRenewalRequired) {
            Bundle().apply { putBoolean("ok", false); putString("error", "policy_refresh_requires_foreground") }
        } catch (_: Exception) {
            Bundle().apply { putBoolean("ok", false); putString("error", "command_rejected") }
        }
    }
    override fun query(uri: Uri, projection: Array<out String>?, selection: String?, selectionArgs: Array<out String>?, sortOrder: String?): Cursor? = null
    override fun getType(uri: Uri): String? =
        if (!io.syn443.android.BuildConfig.DEBUG) null else when (uri.toString()) {
            "content://io.syn443.control/support-bundle-window" -> "application/vnd.syn443.bundle-window-v1"
            "content://io.syn443.control/support-bundle-session" -> "application/vnd.syn443.bundle-session-v1"
            "content://io.syn443.control/network-mode" -> "application/vnd.syn443.network-mode-v1"
            "content://io.syn443.control/overlay-status" -> "application/vnd.syn443.overlay-status-v1"
            "content://io.syn443.control/overlay-health" -> "application/vnd.syn443.overlay-health-v1"
            else -> null
        }
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?) = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?) = 0
}
