package io.syn443.android

import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Process
import io.syn443.android.vpn.LocalMeshMaterial
import io.syn443.android.vpn.LocalRoutePlan
import io.syn443.android.vpn.LocalRouteTransfer
import org.json.JSONArray
import org.json.JSONObject

/** Disposable AVD only. Nothing passes between runs except the app's own persisted state. */
internal class LocalRouteImportFixture(private val target: Context, private val testPackage: String) {
    private val uri = Uri.parse("content://io.syn443.control")
    private var failure = "unsupported"

    @Suppress("DEPRECATION")
    fun run(phase: String): String = try {
        check(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish"))
        check(phase == "import" || phase == "restore")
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
        if (phase == "import") {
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
            val reply = call("select", Bundle().apply {
                putString("digest", base.digest)
                putInt("index", 6)
                putInt("member", 1)
            })
            description(reply, selected, member = 1)
            state(base, selected)

            // Leave a valid review in :controller. The host now force-stops the entire app.
            failure = "pending_failed"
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

    private fun document(uid: Int, replacement: Boolean = false): LocalRoutePlan {
        val root = LocalRoutePlanTest().document()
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

    private fun rejectUnreviewed(plan: LocalRoutePlan) {
        val raw = plan.raw.toByteArray()
        try {
            rejected(call("install", Bundle().apply {
                putByteArray("data", raw)
                putString("digest", plan.digest)
            }), "stale")
        } finally {
            raw.fill(0)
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
            state(previous, selected)
            description(transfer.install(review.getString("digest"), ::call), expected)
        }
        state(expected)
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

    private fun state(base: LocalRoutePlan?, selected: LocalRoutePlan? = null) {
        // Offline selection changes the effective plan, but not the stored document revision.
        description(call("state", Bundle()), selected ?: base, member = if (selected == null) 0 else 1)
        val status = checkNotNull(target.contentResolver.call(uri, "status", null, null))
        check(status.getBoolean("ok"))
        val value = JSONObject(checkNotNull(status.getString("json")))
        check(value.opt("desiredOn") == false && value.opt("engineActive") == false)
        check(value.opt("engineStateKnown") == true && value.getLong("generation") == 0L)
        check(value.opt("configRevision") == base?.digest)
    }

    private fun description(value: JSONObject, plan: LocalRoutePlan?, member: Int = 0,
                            preview: Boolean = false, installed: Boolean = plan != null) {
        val fields = mutableSetOf("ok", "available", "writable", "active", "installed")
        check(value.opt("ok") == true && value.opt("available") == true && value.opt("writable") == true)
        check(value.opt("active") == false && value.opt("installed") == installed)
        if (plan != null) {
            fields += setOf("digest", "groups", "homeMode", "subscriptions", "tlsAvailable", "hasHome",
                "routes", "dnsRules", "applications")
            if (!preview) {
                fields += "meshEnrolled"
                check(value.opt("meshEnrolled") == false)
            }
            check(value.opt("digest") == plan.digest && value.opt("homeMode") == plan.homeMode)
            check(value.opt("hasHome") == true && value.opt("tlsAvailable") == true)
            check(value.opt("routes") == 8 && value.opt("dnsRules") == 3 && value.opt("applications") == 1)
            check(value.getJSONArray("subscriptions").length() == 0)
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
            group(1, 6, "pick", member, listOf("pool", "lan"))
        }
        check(value.keys().asSequence().toSet() == fields)
    }
}
