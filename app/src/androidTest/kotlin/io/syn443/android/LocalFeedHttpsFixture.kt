package io.syn443.android

import android.content.Context
import android.os.Build
import android.os.Bundle
import io.syn443.android.vpn.LocalRoutePlan
import io.syn443.android.vpn.LocalSubscription
import io.syn443.android.vpn.LocalSubscriptionJournal
import io.syn443.android.vpn.LocalSubscriptionRefresh
import io.syn443.android.vpn.PhysicalIdentityRoute
import io.syn443.identity.BoundedHttp
import io.syn443.identity.DeliveryException
import io.syn443.identity.HttpRoute
import io.syn443.identity.IdentityScope
import io.syn443.identity.SubscriptionDownload
import java.net.InetAddress
import java.net.URI
import java.nio.file.Files
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.KeyGenerator
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject

/**
 * Test APK on a disposable emulator. The four real HTTPS requests terminate on
 * the runner's loopback. Only this fixture supplies DNS, port and per-call CA.
 * No global trust, WorkManager database or installed profile is changed.
 */
internal class LocalFeedHttpsFixture(private val target: Context) {
    private val address = InetAddress.getByAddress(byteArrayOf(10, 0, 2, 2))
    private val panel = "panel.example.invalid"
    private val upstream = "access.example.invalid"
    private var stage = "unsupported"

    fun run(args: Bundle): String = try {
        check(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish"))
        val port = requireNotNull(args.getString("localFeedPort")?.toIntOrNull())
        require(port in 1024..65535)
        val encoded = requireNotNull(args.getString("localFeedCa"))
        require(encoded.length in 1..4096)
        val der = Base64.getDecoder().decode(encoded)
        require(der.isNotEmpty() && Base64.getEncoder().encodeToString(der) == encoded)
        val pem = "-----BEGIN CERTIFICATE-----\n" + encoded.chunked(64).joinToString("\n") +
            "\n-----END CERTIFICATE-----\n"
        stage = "document"
        val initial = document(der)
        val direct = initial.subscription(0, LocalSubscription.DIRECT)
        val reverted = direct.subscription(0, LocalSubscription.PANEL)
        check(initial.subscriptions.single().isPanel && !direct.subscriptions.single().isPanel)
        check(reverted.subscriptions.single().isPanel)
        check(listOf(initial, direct, reverted).map { it.subscriptions.single().id }.distinct().size == 1)
        val directory = Files.createTempDirectory(target.cacheDir.toPath(), "fixture-feed-").toFile()
        try {
            val secret = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
            fun journal() = LocalSubscriptionJournal(directory) { secret }
            BoundedHttp().use { http ->
                runBlocking {
                    // Simulate the scheduling clock only. The actual TLS clock, network
                    // ownership, parsing, encrypted writes and reads are unchanged.
                    val base = System.currentTimeMillis() / 1000L * 1000L
                    suspend fun fetch(plan: LocalRoutePlan, offset: Long, expected: Int,
                                      active: LocalRoutePlan, comparison: String, status: String = "ok"): LocalRoutePlan {
                        stage = "transport"
                        val now = base + offset
                        val source = plan.subscriptions.single()
                        // Build the expected document before the update without
                        // using the address projection under test.
                        val host = List(4) { expected }.joinToString(".")
                        val approved = JSONObject(plan.raw)
                        val exit = approved.getJSONArray("outbounds").getJSONObject(2)
                        check(exit.getString("server") != host)
                        exit.put("server", host)
                        val changed = LocalSubscriptionRefresh.refreshDue(source, { true },
                            { journal().poll(source, now) },
                            { entry, update ->
                                check(update.result == "ok" && update.patch != null)
                                stage = "journal"
                                journal().record(plan, entry.index, update)
                            }, { error("early") }, { emptySet() }) { entry, previous, _ ->
                            try {
                                exchange(http, entry, plan, port, pem, now, previous) {
                                    check(journal().admit(plan, entry.index, now))
                                    val row = journal().describe(plan, now / 1000).getJSONObject(entry.index)
                                    check(row.getLong("unconfirmedAtMs") == now)
                                    check(!journal().admit(plan, entry.index, now))
                                }
                            } catch (failure: DeliveryException) {
                                // refreshDue intentionally collapses network failures.
                                // Preserve only its closed category for the test runner.
                                stage = failure.reason.name.lowercase()
                                throw failure
                            }
                        }
                        check(changed == true)
                        stage = "restore"
                        val snapshot = journal().describe(plan, now / 1000).getJSONObject(0)
                        check(snapshot.getString("result") == status)
                        check(!snapshot.has("vpnAddresses") && !snapshot.has("unconfirmedAtMs"))
                        // The first panel is a legacy service. A later cache hit
                        // must not replace the newer direct provider measurement.
                        if (offset == 0L) check(!snapshot.has("usage")) else {
                            val sample = snapshot.getJSONObject("usage")
                            val latest = offset == 3_602_000L
                            val measured = if (latest) now else base + 1_000L
                            check(sample.get("used") == (if (latest) "19" else "12") && sample.get("total") == "20")
                            check(sample.getLong("observedAtMs") == measured && sample.getLong("receivedAtMs") == measured)
                            check(sample.getLong("validUntilMs") == measured + source.minutes * 60_000L)
                        }
                        val restored = journal().project(plan, now / 1000)
                        check(JSONObject(restored.raw).getJSONArray("outbounds").getJSONObject(2).getString("server") == host)
                        check(restored.raw == approved.toString())
                        // Compare a retained launch plan with the accepted projection,
                        // then simulate a new launch. This fixture never starts a VPN.
                        fun verify(running: LocalRoutePlan, expectedState: String) {
                            val row = journal().describe(plan, now / 1000, running = true,
                                activePlan = running).getJSONObject(0)
                            check(row.getString("result") == status && row.getString("vpnAddresses") == expectedState)
                        }
                        verify(active, comparison)
                        verify(restored, "current")
                        check(journal().due(source, now + 1) == null)
                        return restored
                    }
                    val panelLaunch = fetch(initial, 0, 1, initial, "pending")
                    val directLaunch = fetch(direct, 1_000, 8, panelLaunch, "pending")
                    fetch(reverted, 2_000, 8, directLaunch, "current", "panel_stale")
                    fetch(reverted, 3_602_000, 9, directLaunch, "pending")
                }
            }
        } finally {
            directory.listFiles()?.forEach { check(it.isFile && it.delete()) }
            check(directory.delete())
        }
        "ok"
    } catch (_: Throwable) {
        stage
    }

    private fun document(certificate: ByteArray): LocalRoutePlan {
        val token = Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(certificate))
        val document = LocalRoutePlanTest().document()
        val exit = document.getJSONArray("outbounds").getJSONObject(2)
        val tls = exit.getJSONObject("tls")
        check(exit.getString("type") == "vless" && tls.getBoolean("enabled"))
        val digest = LocalRoutePlan.sha256("vless://" + exit.getString("uuid") + "@_:" + exit.getInt("server_port") +
            "?security=tls&sni=" + tls.getString("server_name") + "#" + exit.getString("tag"))
        fun endpoint(url: String) = JSONObject().put("url", url)
            .put("networks", JSONArray().put(address.hostAddress + "/32"))
        val row = JSONObject().put("minutes", 60)
            .put("panel", endpoint("https://$panel/v1/local/addresses").put("token", token))
            .put("direct", endpoint("https://$upstream/source")
                .put("clientId", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"))
            .put("slots", JSONArray().put(JSONObject().put("index", 2).put("key", digest)))
        document.getJSONObject("local_routes").put("subscriptions", JSONArray().put(row))
        return LocalRoutePlan.parse(document.toString())
    }

    private fun exchange(http: BoundedHttp, source: LocalSubscription, plan: LocalRoutePlan,
                         port: Int, pem: String, now: Long, previous: Long,
                         admit: () -> Unit): LocalSubscriptionRefresh.Observation {
        val path = URI(source.credential.url)
        val expected = if (source.isPanel) panel else upstream
        check(path.host == expected && path.port == -1)
        val physical = PhysicalIdentityRoute.capture(target)
        val route = object : HttpRoute by physical {
            override fun resolve(host: String): List<InetAddress> {
                require(host == expected)
                physical.check()
                return listOf(address)
            }
        }
        val testOrigin = "https://$expected:$port" + path.rawPath
        val credential = source.credential.copy(url = testOrigin, rootCa = pem)
        val blocked = if (source.isPanel) emptySet() else setOf("https://$panel:$port")
        val scope = IdentityScope()
        try {
            val writes = java.util.concurrent.atomic.AtomicInteger()
            val response = SubscriptionDownload(http, maxBytes = LocalSubscriptionRefresh.maxBytes(source.isPanel))
                .fetch(credential, route, scope, blocked, strictOrigin = true, requestPanelUsage = source.isPanel,
                    onFirstWrite = {
                        check(writes.incrementAndGet() == 1)
                        admit()
                    })
            try {
                check(writes.get() == 1)
                physical.check()
                stage = "observe"
                return LocalSubscriptionRefresh.observe(plan, source, response, now, previous, now)
            } finally { response.body.fill(0) }
        } finally { scope.cancel() }
    }
}
