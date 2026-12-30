package io.syn443.android

import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Process
import android.os.SystemClock
import io.syn443.android.vpn.LocalMeshMaterial
import io.syn443.android.vpn.LocalRoutePlan
import io.syn443.android.vpn.LocalRouteTransfer
import io.syn443.android.vpn.LocalSubscriptionRefresh.Observation
import io.syn443.android.vpn.StateStore
import io.syn443.recovery.Recovery
import org.json.JSONArray
import org.json.JSONObject

/** Disposable AVD only. Nothing passes between runs except the app's own persisted state. */
internal class LocalRouteImportFixture(private val target: Context, private val testPackage: String) {
    private val uri = Uri.parse("content://io.syn443.control")
    private var failure = "unsupported"

    @Suppress("DEPRECATION")
    fun run(phase: String): String = try {
        check(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish"))
        check(phase in setOf("import", "restore", "seed", "schedule"))
        failure = "package_failed"
        check(testPackage == target.packageName + ".test")
        val uid = target.packageManager.getApplicationInfo(testPackage, 0).uid
        check(uid > 0 && uid != Process.myUid())
        failure = "document_failed"
        val first = document(uid)
        val replacement = document(uid, replacement = true)
        val base = stored(first)
        val selected = base.select(6, 1)
        check(base.digest != first.digest && selected.digest != base.digest && base.homeMode == "ssid")
        if (phase == "seed" || phase == "schedule") {
            val fixture = LocalScheduleFixture(target)
            val source = fixture.document(first)
            if (phase == "seed") {
                failure = "seed_failed"
                fixture.seed(source)
                "seed_ok"
            } else {
                failure = "schedule_state_failed"
                fixture.beforeColdRead()
                val committed = stored(source)
                // A normal state read starts the controller. No explicit calls
                // to WorkManager scheduling are made by this fixture.
                state(committed)
                failure = "schedule_missing"
                val ids = fixture.awaitRestored()
                failure = "schedule_modes_failed"
                earlyManual(committed, active = false)
                check(fixture.awaitRestored() == ids)
                val history = ids.toMutableSet()
                val returned = switchSubscriptionModes(committed) {
                    val current = fixture.awaitRestored()
                    check(current[0] == ids[0] && history.add(current[1]))
                }
                check(history.size == 4)
                failure = "schedule_replace_failed"
                install(replacement, stored(replacement), returned)
                failure = "schedule_retire_failed"
                fixture.awaitRetired(history)
                state(stored(replacement))
                "schedule_modes_ok"
            }
        } else if (phase == "import") {
            failure = "initial_failed"
            state(null)
            failure = "package_check_failed"
            LocalRouteTransfer().use { transfer ->
                rejected(transfer.review(document(Process.myUid()).raw.toByteArray(), ::call), "package_mismatch")
            }
            state(null)
            failure = "stale_failed"
            rejectUnreviewed(first)
            state(null)
            failure = "import_failed"
            install(first, base, null)
            failure = "selection_failed"
            val choice = selection(base, 6, 1, 0L)
            rejected(call("select", Bundle(choice).apply { remove("generation") }), "stale")
            rejected(call("select", Bundle(choice).apply { putInt("generation", 0) }), "stale")
            state(base)
            val reply = call("select", choice)
            description(reply, selected, member = 1)
            state(base, selected)

            // These are previews only. Neither replacing the transport nor omitting
            // NetBird may change the installed peer, selected group or revision.
            failure = "pending_failed"
            val vless = document(uid, root = LocalRoutePlanTest().document(cellularExit = "hop2"))
            LocalRouteTransfer().use { transfer ->
                description(preview(transfer, vless), vless, preview = true, meshCellular = "vless")
            }
            state(base, selected)
            val plain = document(uid, root = LocalRoutePlanTest().withoutMesh())
            LocalRouteTransfer().use { transfer ->
                description(preview(transfer, plain), plain, preview = true, meshCellular = null)
            }
            state(base, selected)

            // Leave a valid review in :controller. The host now force-stops the entire app.
            LocalRouteTransfer().use { transfer ->
                description(preview(transfer, replacement), replacement, preview = true)
            }
            state(base, selected)
            "import_ok"
        } else {
            failure = "restore_failed"
            state(base, selected)
            // State reads do not consume reviews. Replay the very same document and digest.
            failure = "replay_failed"
            rejectUnreviewed(replacement)
            state(base, selected)
            failure = "replacement_failed"
            val alias = JSONObject(replacement.raw)
            alias.getJSONArray("outbounds").getJSONObject(4).put("management_url", "https://management.example.invalid:443")
            LocalRouteTransfer().use { transfer ->
                rejected(transfer.review(alias.toString().toByteArray(), ::call), "mesh_identity_conflict")
            }
            state(base, selected)
            val updated = stored(replacement)
            check(updated.digest != base.digest)
            install(replacement, updated, base, selected)
            failure = "home_failed"
            val tls = home(updated, "tls")
            check(home(tls, "ssid").digest == updated.digest)
            "restore_ok"
        }
    } catch (_: Throwable) {
        // Never let instrumentation report a parser error, a label, or a provider payload.
        failure
    }

    /** One runner remains alive while a separate APK UID uses Android's real TUN. */
    @Suppress("DEPRECATION")
    fun traffic(port: Int, fallbackPort: Int? = null, progress: (String) -> Unit): String = try {
        check(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish") && port in 1024..65535)
        val datagram = fallbackPort != null
        if (fallbackPort != null) check(fallbackPort in 1024..65535 && fallbackPort != port)
        failure = "package_failed"
        check(testPackage == target.packageName + ".test")
        val uid = target.packageManager.getApplicationInfo(testPackage, 0).uid
        check(uid > 0 && uid != Process.myUid())
        failure = "local_permission_failed"
        if (Build.VERSION.SDK_INT >= 37) {
            check(target.checkSelfPermission(android.Manifest.permission.ACCESS_LOCAL_NETWORK) ==
                android.content.pm.PackageManager.PERMISSION_GRANTED)
        }
        val received = java.io.File(target.cacheDir, "local-route-traffic-received")
        if (received.exists()) check(received.isFile && received.delete())

        failure = "document_failed"
        val plan = trafficPlan(uid, port, fallbackPort)
        var seededAt = 0L
        var rotatedAt = 0L
        // The datagram trial starts on a fresh install. Seed the encrypted
        // journal before scheduling, with both next downloads at least 59 min
        // away. These unreachable VLESS entries are never used for test traffic.
        if (datagram) {
            failure = "traffic_seed_failed"
            LocalScheduleFixture(target).beforeFirstControllerRead {
                val store = StateStore.get(target)
                check(!store.hasStoredConfig() && store.localRoutesWritable())
                check(store.saveLocalRoutes(plan, "none", 0L).digest == plan.digest)
                val then = System.currentTimeMillis() - 10_000L
                seededAt = then
                seedAddress(plan, 0, 1, then)
                seedAddress(plan, 1, 8, then)
                check(store.subscriptionSchedule(checkNotNull(store.subscriptionTarget()), then)
                    .map { it.delayMs } == listOf(60 * 60_000L, 1440 * 60_000L))
                // Retire the original Off intent while keeping exactly the same profile.
                val stopped = store.adjustCheckpoint { Recovery.command(it, false) }
                check(!stopped.desiredOn && stopped.generation == 1L)
            }
        }
        failure = "import_failed"
        // Keep the fresh import and datagram paths intact. In the TCP trial
        // replace an ordinary engine document through the same provider as the UI.
        val prior = if (datagram) null else prepareEngineReplacement(plan)
        if (prior != null) failure = "traffic_engine_review_failed"
        LocalRouteTransfer().use { transfer ->
            val reviewed = preview(transfer, plan)
            check(reviewed.opt("ok") == true && reviewed.opt("digest") == plan.digest)
            if (prior != null) {
                val token = replacementToken(reviewed, plan)
                check(token != prior.first)
                failure = "traffic_engine_matrix_failed"
                rejectUnreviewed(plan)
                rejectUnreviewed(plan) { putString("replacementReview", token) }
                rejectUnreviewed(plan) { putBoolean("replacesEngineConfig", false); putString("replacementReview", token) }
                rejectUnreviewed(plan) { putString("replacesEngineConfig", "true"); putString("replacementReview", token) }
                rejectUnreviewed(plan) { putBoolean("replacesEngineConfig", true) }
                rejectUnreviewed(plan) { putBoolean("replacesEngineConfig", true); putString("replacementReview", prior.first) }
                state(null, engineRevision = prior.second)
                failure = "traffic_engine_install_failed"
            } else check(!reviewed.has("replacesEngineConfig") && !reviewed.has("replacementReview"))
            val confirmed = transfer.install(plan.digest, ::call)
            check(confirmed.opt("ok") == true && confirmed.opt("digest") == plan.digest)
            check(!confirmed.has("replacesEngineConfig") && !confirmed.has("replacementReview"))
            check(!reviewed.has("meshPreview") && !confirmed.has("meshPreview"))
            check(!reviewed.has("activityWindow") && !confirmed.has("activityWindow"))
            check(confirmed.opt("active") == false && !confirmed.has("activity") && !confirmed.has("activityLabels"))
            if (datagram) {
                failure = "traffic_selection_failed"
                check(vpnGeneration() == 1L)
                rejected(call("select", selection(plan, 0, 1, 0L)), "stale")
                val unchanged = call("state", Bundle())
                check(unchanged.opt("ok") == true && unchanged.opt("digest") == plan.digest)
                check(unchanged.opt("active") == false && unchanged.opt("writable") == true)
                val choice = unchanged.getJSONArray("groups").getJSONObject(0)
                check(choice.opt("index") == 0 && choice.opt("selected") == 0 && choice.opt("udp") == -1)
                failure = "import_failed"
                for (i in 0..1) {
                    check(!reviewed.getJSONArray("subscriptions").getJSONObject(i).has("vpnAddresses"))
                    val saved = confirmed.getJSONArray("subscriptions").getJSONObject(i)
                    check(saved.opt("result") == "ok" && !saved.has("vpnAddresses"))
                    check(seededAt > 0L && saved.getLong("updatedAt") == seededAt)
                }
            }
        }

        fun rotate(digest: String) = checkNotNull(target.contentResolver.call(
            Uri.parse("content://io.syn443.address.fixture"), "rotate", digest, null)).getBoolean("ok")
        if (datagram) check(!rotate(plan.digest)) // Not running yet.

        data class Counts(val tcp: Int = 0, val udp: Int = 0)
        var rotated = false
        var activityWindow: String? = null
        val appRule = if (datagram) 2 else 1
        val selected = if (datagram) plan.select(0, 1) else plan
        failure = "traffic_start_failed"
        val readiness = LocalRouteTrafficReadiness(trafficStatus(), plan.digest, SystemClock.elapsedRealtime())
        fun windowOf(state: JSONObject): String {
            val window = state.opt("activityWindow")
            check(window is String && window.matches(Regex("[0-9a-f]{32}")))
            check(state.opt("activity") is JSONArray)
            return window
        }
        fun decisions(expected: LocalRoutePlan, starting: Boolean = false,
                      state: JSONObject = call("state", Bundle())): Counts {
            check(state.opt("ok") == true && state.opt("digest") == expected.digest && state.opt("active") == true)
            // Only compare counters from one continuous native network window.
            val window = windowOf(state)
            if (activityWindow == null) activityWindow = window else check(activityWindow == window)
            val groups = state.getJSONArray("groups")
            if (datagram) {
                check(groups.length() == 1)
                val choice = groups.getJSONObject(0)
                check(choice.opt("index") == 0 && choice.opt("manual") == true)
                val member = if (expected.digest == plan.digest) 0 else 1
                check(choice.opt("selected") == member && choice.opt("udp") == member)
                failure = "traffic_addresses_failed"
                val rows = state.getJSONArray("subscriptions")
                check(rows.length() == 2)
                if (rotated && rotatedAt == 0L) {
                    rotatedAt = rows.getJSONObject(0).getLong("updatedAt")
                    check(rotatedAt > seededAt)
                }
                for (index in 0..1) {
                    val row = rows.getJSONObject(index)
                    check(row.opt("index") == index && row.opt("result") == "ok")
                    val expectedState = if (index == 1 && rotated) "pending" else "current"
                    check(row.opt("vpnAddresses") == expectedState)
                    check(row.getLong("updatedAt") == if (rotated) rotatedAt else seededAt)
                    check(!row.has("addresses") && !row.has("server") && !row.has("id"))
                }
                failure = if (starting) "traffic_selection_failed" else "traffic_match_failed"
            } else check(groups.length() == 0)
            val flows = state.getJSONArray("activity")
            var counts = Counts()
            for (i in 0 until flows.length()) {
                val row = flows.getJSONObject(i)
                check(!row.has("window") && !row.has("activityWindow"))
                val rule = row.getInt("rule")
                // Hijacked DNS must never appear as an outbound TUN flow.
                if (datagram) check(rule == appRule)
                if (rule == appRule) {
                    check(row.opt("match") == "app" && row.opt("outbound") == 0)
                    check(row.opt("kind") == if (datagram) "selector" else "direct")
                    counts = Counts(row.getInt("tcp"), row.getInt("udp"))
                    val field = if (datagram) "udpReply" else "tcpReply"
                    val answered = if (datagram) "udpAnswered" else "tcpAnswered"
                    if (starting) {
                        check(!row.has(field) && !row.has(answered))
                    } else {
                        failure = "traffic_reply_failed"
                        check(row.opt(answered) == 1)
                        val path = row.getJSONArray(field)
                        check(path.length() == 1 && path.opt(0) == if (datagram) 2 else 0)
                        val labels = state.getJSONObject("activityLabels")
                        check(labels.opt(path.getInt(0).toString()) == if (datagram) "selected" else "application")
                        check(!row.has("activityLabels") && !row.has("tag"))
                        if (datagram) check(!row.has("tcpReply") && !row.has("tcpAnswered") && labels.length() == 1)
                        failure = "traffic_match_failed"
                    }
                }
            }
            readiness.checkCurrent(trafficStatus())
            return counts
        }
        fun baseline(): Counts {
            while (true) {
                val from = SystemClock.elapsedRealtime()
                readiness.remaining(from)
                val first = trafficStatus()
                // Avoid a state read racing the initial Connect. Once the engine is
                // known, active also requires an acknowledged network in the host.
                val state = if (first.desiredOn && first.engineActive == true) call("state", Bundle()) else null
                val active = if (state == null) false else {
                    check(state.opt("ok") == true && state.opt("digest") == plan.digest)
                    val value = checkNotNull(state.opt("active") as? Boolean)
                    // Reject broken telemetry immediately but only pin the window at baseline.
                    if (value) windowOf(state) else check(!state.has("activityWindow"))
                    value
                }
                val last = if (state == null) first else trafficStatus()
                if (readiness.observe(from, first, active, last, SystemClock.elapsedRealtime())) {
                    val counts = decisions(plan, starting = true, state = checkNotNull(state))
                    readiness.remaining(SystemClock.elapsedRealtime())
                    return counts
                }
                SystemClock.sleep(minOf(250L, readiness.remaining(SystemClock.elapsedRealtime())))
            }
        }
        progress("traffic_ready")
        val before = baseline()
        check(if (datagram) before.udp == 0 else before.tcp == 0)
        if (datagram) {
            failure = "traffic_selection_failed"
            check(selected.digest != plan.digest)
            val generation = trafficStatus().also(readiness::checkCurrent).generation
            check(generation > 1L)
            fun select(member: Int, expected: Long = generation) = call("select", selection(plan, 0, member, expected))
            rejected(select(1, generation - 1L), "stale")
            check(decisions(plan, starting = true) == before)
            // Switch the live group before the other UID may send its first packet.
            // A stale request to return to the first exit must leave both protocols alone.
            check(decisions(selected, starting = true, state = select(1)) == before)
            rejected(select(0), "stale")
            check(decisions(selected, starting = true) == before)
            progress("traffic_switched")
            // Revalidate one source unchanged, rotate the other. The selector
            // was just changed, but the launch plan must remain the same.
            failure = "traffic_addresses_failed"
            earlyManual(selected, active = true)
            check(!rotate(selected.digest)) // Live selector state is not the installed base.
            check(decisions(selected, starting = true) == before)
            check(rotate(plan.digest))
            rotated = true
            check(decisions(selected, starting = true) == before)
            progress("traffic_addresses")
        }
        failure = "traffic_delivery_failed"
        readiness.checkCurrent(trafficStatus())
        progress("traffic_armed")
        // The datagram receipt follows the UDP probe and both DNS exchanges.
        val end = SystemClock.elapsedRealtime() + (if (datagram) 80_000L else 70_000L)
        while (!received.exists() && SystemClock.elapsedRealtime() < end) SystemClock.sleep(100L)
        check(received.isFile && received.length() == 0L && received.delete())
        failure = "traffic_match_failed"
        val after = decisions(selected)
        if (datagram) check(after == before.copy(udp = before.udp + 1))
        else check(after.tcp == before.tcp + 1)
        progress(if (datagram) "traffic_udp_reply_counted" else "traffic_tcp_reply_counted")
        "traffic_ok"
    } catch (_: Throwable) {
        failure
    }

    private fun selection(plan: LocalRoutePlan, index: Int, member: Int, generation: Long) = Bundle().apply {
        putString("digest", plan.digest)
        putInt("index", index)
        putInt("member", member)
        putLong("generation", generation)
    }

    private fun vpnStatus(): JSONObject {
        val status = checkNotNull(target.contentResolver.call(uri, "status", null, null))
        check(status.getBoolean("ok"))
        return JSONObject(checkNotNull(status.getString("json")))
    }

    private fun vpnGeneration(): Long = vpnStatus().getLong("generation")

    private fun trafficStatus(): LocalRouteTrafficReadiness.Status {
        val status = vpnStatus()
        fun integer(key: String) = checkNotNull(when (val value = status.opt(key)) {
            is Long -> value
            is Int -> value.toLong()
            else -> null
        })
        val known = checkNotNull(status.opt("engineStateKnown") as? Boolean)
        val active = if (known) checkNotNull(status.opt("engineActive") as? Boolean) else {
            check(status.opt("engineActive") === JSONObject.NULL)
            null
        }
        return LocalRouteTrafficReadiness.Status(
            generation = integer("generation"),
            configRevision = checkNotNull(status.opt("configRevision") as? String),
            desiredOn = checkNotNull(status.opt("desiredOn") as? Boolean),
            engineActive = active,
            networkEpoch = if (status.has("networkEpoch")) integer("networkEpoch") else null,
        )
    }

    /** Real same-UID Binder calls without ever making an external request.
     * Both synthetic sources have been read within their respective periods. */
    private fun earlyManual(plan: LocalRoutePlan, active: Boolean) {
        val generation = vpnGeneration()
        val baseline = call("state", Bundle())
        val before = baseline.getJSONArray("subscriptions")
        val slot = if (active) 1 else 0
        fun request(index: Int = slot, epoch: Long = generation, mode: String = "panel",
                    digest: String = plan.digest) = call("refresh-subscription", Bundle().apply {
            putString("digest", digest)
            putInt("index", index)
            putString("mode", mode)
            putLong("generation", epoch)
        })
        rejected(request(epoch = generation + 1), "stale")
        rejected(request(mode = "direct"), "stale")
        rejected(request(digest = "stale"), "stale")
        rejected(request(index = before.length()), "stale")
        if (!active) rejected(request(index = 2), "subscription_revoked")
        var state = request()
        val limit = SystemClock.elapsedRealtime() + 5_000L
        while (true) {
            check(state.opt("ok") == true && state.opt("active") == active && state.opt("digest") == plan.digest)
            val rows = state.getJSONArray("subscriptions")
            check(rows.length() == before.length())
            var pending = false
            for (i in 0 until rows.length()) {
                val row = rows.getJSONObject(i)
                val old = before.getJSONObject(i)
                for (field in listOf("result", "mode", "updatedAt", "attemptedAtMs", "vpnAddresses")) {
                    check(old.opt(field) == row.opt(field))
                }
                check(!row.has("unconfirmedAtMs"))
                if (i != slot) check(!row.has("manualRefresh"))
                else when (row.opt("manualRefresh")) {
                    "running" -> pending = true
                    "early" -> Unit
                    else -> error("manual refresh receipt")
                }
            }
            if (!pending) break
            check(SystemClock.elapsedRealtime() < limit)
            SystemClock.sleep(50L)
            state = call("state", Bundle())
        }
        check(state.opt("scheduleEditsApplied") == baseline.opt("scheduleEditsApplied"))
    }

    private fun seedAddress(plan: LocalRoutePlan, index: Int, value: Int, now: Long) {
        val store = StateStore.get(target)
        val request = checkNotNull(store.subscriptionTarget(index))
        check(request.plan.digest == plan.digest && store.ownsSubscription(request))
        val key = plan.subscriptions[index].expected.single()
        val patch = mapOf(key to List(4) { value }.joinToString("."))
        store.storeSubscription(request, index, Observation("ok", now, patch = patch, evidenceTimeMs = now))
    }

    private fun trafficPlan(uid: Int, port: Int, fallbackPort: Int?): LocalRoutePlan {
        fun array(vararg values: Any) = JSONArray(values.toList())
        fun direct(tag: String) = JSONObject().put("tag", tag).put("type", "direct")
        fun reject(destinations: JSONArray) = JSONObject().put("action", "reject")
            .put("ip_cidr", destinations).put("source_ip_cidr", array("0.0.0.0/0", "::/0"))
        // The only permitted IP is the emulator's built-in alias for runner loopback.
        val octets = listOf(10, 0, 2, 2)
        val host = octets.fold(0L) { acc, part -> (acc shl 8) or part.toLong() }
        val others = JSONArray().put("::/0")
        for (prefix in 1..32) {
            val bit = 1L shl (32 - prefix)
            val other = (host xor bit) and -bit
            val address = (3 downTo 0).joinToString(".") { ((other shr (it * 8)) and 255L).toString() }
            others.put(address + "/" + prefix)
        }
        val root = LocalRoutePlanTest().document()
        root.remove("endpoints")
        if (fallbackPort == null) {
            root.put("outbounds", array(direct("application"), direct("unmatched")))
        } else {
            // Different rule target, member offset and physical exit ordinal.
            val pick = JSONObject().put("tag", "application").put("type", "selector")
                .put("outbounds", array("unmatched", "selected")).put("default", "unmatched")
            val exits = root.getJSONArray("outbounds")
            root.put("outbounds", array(pick, direct("unmatched"), direct("selected"),
                exits.getJSONObject(2), exits.getJSONObject(3)))
            root.getJSONObject("local_routes").put("subscriptions", LocalScheduleFixture(target).sources(listOf(3, 4)))
        }
        val rules = JSONArray()
        if (fallbackPort != null) rules.put(JSONObject().put("action", "hijack-dns").put("port", array(53)))
        rules.put(reject(others))
        root.getJSONObject("local_routes").apply {
            remove("proof")
            val source = if (fallbackPort == null) "traffic-$port" else "datagram-$port-$fallbackPort"
            put("source_sha256", LocalRoutePlan.sha256(source))
            put("applications", array(JSONObject().put("index", rules.length()).put("packages", array(testPackage))))
        }
        root.getJSONObject("route").apply {
            remove("rule_set")
            put("final", "unmatched")
            // A missing or misattributed UID must not reach the listener via
            // route.final even when another flow increments the app counter.
            rules.put(JSONObject().put("user_id", array(uid)).put("outbound", "application"))
            rules.put(reject(array("0.0.0.0/0", "::/0")))
            put("rules", rules)
        }
        root.getJSONObject("dns").apply {
            if (fallbackPort == null) {
                put("servers", array(JSONObject().put("tag", "physical").put("address", "local").put("detour", "unmatched")))
                put("rules", array(JSONObject().put("domain", array("fixture.invalid")).put("server", "physical")))
            } else {
                fun resolver(tag: String, socket: Int) = JSONObject().put("type", "udp").put("tag", tag)
                    .put("server", octets.joinToString(".")).put("server_port", socket)
                put("servers", array(resolver("primary", port), resolver("fallback", fallbackPort)))
                put("final", "fallback")
                put("rules", array(
                    JSONObject().put("domain_suffix", array("example.invalid")).put("server", "primary"),
                    JSONObject().put("domain_suffix", array("invalid")).put("server", "fallback"),
                ))
            }
        }
        return LocalRoutePlan.parse(root.toString())
    }

    private fun document(uid: Int, replacement: Boolean = false,
                         root: JSONObject = LocalRoutePlanTest().document()): LocalRoutePlan {
        val options = root.getJSONObject("local_routes")
        if (replacement) options.put("source_sha256", "b".repeat(64)).put("metered", true)
        val binding = options.getJSONArray("applications").getJSONObject(0)
        binding.put("packages", JSONArray().put(testPackage))
        root.getJSONObject("route").getJSONArray("rules").getJSONObject(binding.getInt("index"))
            .put("user_id", JSONArray().put(uid))
        return LocalRoutePlan.parse(root.toString())
    }

    // Installation separates the synthetic registration material from the route revision.
    private fun stored(plan: LocalRoutePlan) = LocalRoutePlan.parse(LocalMeshMaterial.prepare(plan, null).document)

    private fun call(action: String, args: Bundle): JSONObject {
        val result = checkNotNull(target.contentResolver.call(uri, "local-routes", action, args))
        check(result.keySet() == setOf("ok", "json"))
        val reply = JSONObject(checkNotNull(result.getString("json")))
        check(reply.opt("ok") == result.getBoolean("ok"))
        return reply
    }

    private fun rejected(reply: JSONObject, reason: String) {
        check(reply.keys().asSequence().toSet() == setOf("ok", "error"))
        check(reply.opt("ok") == false && reply.opt("error") == reason)
    }

    private fun rejectUnreviewed(plan: LocalRoutePlan, extra: Bundle.() -> Unit = {}) {
        val raw = plan.raw.toByteArray()
        try {
            rejected(call("install", Bundle().apply {
                putByteArray("data", raw)
                putString("digest", plan.digest)
                extra()
            }), "stale")
        } finally {
            raw.fill(0)
        }
    }

    private fun replacementToken(review: JSONObject, plan: LocalRoutePlan): String {
        check(review.keys().asSequence().toSet() == plan.describe().keys().asSequence().toSet() +
            setOf("ok", "available", "writable", "active", "installed", "replacesEngineConfig", "replacementReview"))
        check(review.opt("installed") == false && review.opt("replacesEngineConfig") == true)
        check(review.opt("digest") == plan.digest && review.opt("writable") == true && review.opt("active") == false)
        return checkNotNull(review.opt("replacementReview") as? String).also { check(it.isNotBlank()) }
    }

    private fun prepareEngineReplacement(plan: LocalRoutePlan): Pair<String, String> {
        fun save(tag: String): String {
            val raw = """{"outbounds":[{"type":"direct","tag":"$tag"}],"route":{"final":"$tag"}}"""
            val encoded = android.util.Base64.encodeToString(raw.toByteArray(), android.util.Base64.NO_WRAP)
            check(target.contentResolver.call(uri, "import", encoded, null)?.getBoolean("ok") == true)
            return LocalRoutePlan.sha256(raw).also { state(null, engineRevision = it) }
        }
        failure = "traffic_engine_initial_failed"
        state(null)
        failure = "traffic_engine_import_failed"
        save("previous")
        failure = "traffic_engine_preview_failed"
        val revision = LocalRouteTransfer().use { stale ->
            replacementToken(stale.review(plan.raw.toByteArray(), ::call), plan)
            failure = "traffic_engine_reimport_failed"
            val changed = save("changed")
            failure = "traffic_engine_stale_failed"
            rejected(stale.install(plan.digest, ::call), "stale")
            state(null, engineRevision = changed)
            changed
        }
        // A second preview of the same candidate and base supersedes this one.
        failure = "traffic_engine_recheck_failed"
        return LocalRouteTransfer().use { previous ->
            replacementToken(previous.review(plan.raw.toByteArray(), ::call), plan) to revision
        }
    }

    private fun preview(transfer: LocalRouteTransfer, plan: LocalRoutePlan): JSONObject {
        val raw = plan.raw.toByteArray()
        val blob = try { LocalRouteEnvelopeTest().seal(transfer.createRecipient(), raw) }
            finally { raw.fill(0) }
        return try { transfer.preview(blob, ::call) } finally { blob.fill(0) }
    }

    private fun install(plan: LocalRoutePlan, expected: LocalRoutePlan,
                        previous: LocalRoutePlan?, selected: LocalRoutePlan? = null) {
        LocalRouteTransfer().use { transfer ->
            val review = preview(transfer, plan)
            description(review, plan, preview = true, installed = previous != null)
            rejectUnreviewed(plan) {
                putBoolean("replacesEngineConfig", true)
                putString("replacementReview", java.util.UUID.randomUUID().toString())
            }
            state(previous, selected)
            description(transfer.install(review.getString("digest"), ::call), expected)
        }
        state(expected)
    }

    // Cross the real controller boundary while the VPN is off. Keep the
    // revoked source terminal. Only the daily source may be rescheduled.
    // The HTTP fixture separately exercises both network paths.
    private fun switchSubscriptionModes(original: LocalRoutePlan, verifyJobs: () -> Unit): LocalRoutePlan {
        fun completed(expected: LocalRoutePlan): Long {
            val result = call("state", Bundle())
            description(result, expected)
            return result.getLong("scheduleEditsApplied")
        }
        fun awaitEdit(expected: LocalRoutePlan, previous: Long) {
            val deadline = SystemClock.elapsedRealtime() + 10_000L
            while (true) {
                val count = completed(expected)
                if (count == previous + 1) break
                check(count == previous && SystemClock.elapsedRealtime() < deadline)
                SystemClock.sleep(100)
            }
            verifyJobs()
        }
        val baseline = completed(original)
        check(original.subscriptions.size == 3 && original.subscriptions.all { it.isPanel })
        fun request(plan: LocalRoutePlan, mode: String, slot: Int = 1) = call("subscription", Bundle().apply {
            putString("digest", plan.digest)
            putInt("index", slot)
            putString("mode", mode)
        })
        rejected(request(original, "direct", slot = 2), "subscription_revoked")
        check(completed(original) == baseline)
        val direct = original.subscription(1, "direct")
        check(direct.digest != original.digest && !direct.subscriptions[1].isPanel)
        description(request(original, "direct"), direct)
        awaitEdit(direct, baseline)
        state(direct)
        rejected(request(original, "panel"), "stale")
        state(direct)
        val returned = direct.subscription(1, "panel")
        check(returned.digest != direct.digest && returned.subscriptions.all { it.isPanel })
        check(returned.subscriptions.map { it.id } == original.subscriptions.map { it.id })
        description(request(direct, "panel"), returned)
        awaitEdit(returned, baseline + 1)
        state(returned)
        return returned
    }

    private fun home(current: LocalRoutePlan, mode: String): LocalRoutePlan {
        val expected = current.home(mode)
        check(expected.homeMode == mode && expected.digest != current.digest)
        val reply = call("home", Bundle().apply {
            putString("digest", current.digest)
            putString("mode", mode)
        })
        description(reply, expected)
        state(expected)
        return expected
    }

    private fun state(base: LocalRoutePlan?, selected: LocalRoutePlan? = null, engineRevision: String? = null) {
        // Offline selection changes the effective plan, but not the stored document revision.
        description(call("state", Bundle()), selected ?: base, member = if (selected == null) 0 else 1)
        val status = checkNotNull(target.contentResolver.call(uri, "status", null, null))
        check(status.getBoolean("ok"))
        val value = JSONObject(checkNotNull(status.getString("json")))
        check(value.opt("desiredOn") == false && value.opt("engineActive") == false)
        check(value.opt("engineStateKnown") == true && value.getLong("generation") == 0L)
        check(value.opt("configRevision") == (base?.digest ?: engineRevision))
    }

    private fun description(value: JSONObject, plan: LocalRoutePlan?, member: Int = 0,
                            preview: Boolean = false, installed: Boolean = plan != null,
                            meshCellular: String? = "urltest") {
        val fields = mutableSetOf("ok", "available", "writable", "active", "installed")
        check(value.opt("ok") == true && value.opt("available") == true && value.opt("writable") == true)
        check(value.opt("active") == false && value.opt("installed") == installed)
        if (plan != null) {
            fields += setOf("digest", "groups", "homeMode", "subscriptions", "tlsAvailable", "hasHome",
                "routes", "dnsRules", "applications")
            val hasMesh = meshCellular != null
            check(plan.overlayTags.isNotEmpty() == hasMesh)
            if (preview && meshCellular != null) {
                fields += "meshPreview"
                checkMeshPreview(value.optJSONObject("meshPreview"), meshCellular, "required")
            }
            if (!preview) {
                if (hasMesh) {
                    fields += "meshEnrolled"
                    check(value.opt("meshEnrolled") == false)
                }
                if (plan.subscriptions.isNotEmpty()) {
                    fields += "scheduleEditsApplied"
                    check(value.getLong("scheduleEditsApplied") >= 0)
                }
            }
            check(value.opt("digest") == plan.digest && value.opt("homeMode") == plan.homeMode)
            check(value.opt("hasHome") == true && value.opt("tlsAvailable") == true)
            check(value.opt("routes") == (if (hasMesh) 8 else 6))
            check(value.opt("dnsRules") == (if (hasMesh) 3 else 2) && value.opt("applications") == 1)
            val subscriptions = value.getJSONArray("subscriptions")
            check(subscriptions.length() == plan.subscriptions.size)
            if (plan.subscriptions.isNotEmpty()) {
                fields += setOf("vlessTotal", "vlessCovered")
                val outputs = JSONObject(plan.raw).getJSONArray("outbounds")
                val total = (0 until outputs.length()).count { outputs.getJSONObject(it).getString("type") == "vless" }
                check(value.opt("vlessTotal") == total)
                check(value.opt("vlessCovered") == plan.subscriptions.sumOf { it.expected.size })
            }
            plan.subscriptions.forEachIndexed { index, expected ->
                val row = subscriptions.getJSONObject(index)
                check(row.opt("index") == index && row.opt("minutes") == expected.minutes)
                if (index != 1) check(expected.isPanel)
                check(row.opt("mode") == expected.mode && row.opt("size") == 1)
                val result = when {
                    index == 2 -> "denied"
                    expected.isPanel -> "failed"
                    else -> "waiting"
                }
                if (!expected.isPanel) {
                    check(!row.has("attemptedAtMs"))
                    check(row.getLong("directAllowedAtMs") > System.currentTimeMillis())
                } else check(!row.has("directAllowedAtMs"))
                check(row.opt("result") == result && row.getLong("updatedAt") == 0L)
            }
            val groups = value.getJSONArray("groups")
            check(groups.length() == 2)
            fun group(index: Int, id: Int, name: String, selected: Int, members: List<String>) {
                val item = groups.getJSONObject(index)
                check(item.keys().asSequence().toSet() == setOf("index", "name", "manual", "selected", "udp", "members"))
                check(item.opt("index") == id && item.opt("name") == name && item.opt("manual") == (index == 1))
                check(item.opt("selected") == selected && item.opt("udp") == -1)
                check(item.getJSONArray("members").toString() == JSONArray(members).toString())
            }
            group(0, 1, "pool", -1, listOf("hop2", "hop3"))
            group(1, if (hasMesh) 6 else 5, "pick", member, listOf("pool", "lan"))
        }
        check(value.keys().asSequence().toSet() == fields)
    }
}
