package io.syn443.android

import io.syn443.android.vpn.LocalRoutePlan
import io.syn443.android.vpn.LocalSubscription
import io.syn443.android.vpn.LocalSubscriptionJournal
import io.syn443.android.vpn.LocalSubscriptionRefresh
import io.syn443.android.vpn.LocalSubscriptionWork
import io.syn443.identity.Reply
import io.syn443.identity.SubscriptionLimits
import java.io.File
import java.util.Base64
import java.util.UUID
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class LocalSubscriptionJournalTest {
    @get:Rule val folder = TemporaryFolder()
    private val secret = SecretKeySpec(ByteArray(32) { it.toByte() }, "AES")
    private val key = "a".repeat(64)
    private val token = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { it.toByte() })
    private val hostname = "access.example"
    private val path = "https://$hostname/source"
    private fun document(edit: (JSONObject) -> Unit = {}): JSONObject {
        val document = LocalRoutePlanTest().document()
        val row = JSONObject().put("minutes", 60)
            .put("panel", JSONObject().put("url", "https://panel.example/v1/local/addresses").put("token", token))
            .put("direct", JSONObject().put("url", path).put("clientId", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
                .put("networks", JSONArray().put(listOf(10, 4, 3, 5).joinToString(".") + "/32")))
            .put("slots", JSONArray().put(JSONObject().put("index", 2).put("key", key)))
        edit(row)
        document.getJSONObject("local_routes").put("subscriptions", JSONArray().put(row))
        return document
    }
    private fun plan() = LocalRoutePlan.parse(document().toString())
    private fun journal() = LocalSubscriptionJournal(folder.root) { secret }
    private fun address() = listOf(1, 1, 1, 1).joinToString(".")

    private fun twoSources(): LocalRoutePlan {
        val doc = document { it.put("minutes", 720) }
        val rows = doc.getJSONObject("local_routes").getJSONArray("subscriptions")
        val other = JSONObject(rows.getJSONObject(0).toString()).put("minutes", 120)
        other.getJSONObject("panel").put("token", Base64.getUrlEncoder().withoutPadding()
            .encodeToString(ByteArray(32) { (it + 1).toByte() }))
        other.getJSONObject("direct").put("url", path + "/second").remove("clientId")
        other.getJSONArray("slots").getJSONObject(0).put("key", "b".repeat(64)).put("index", 3)
        rows.put(other)
        return LocalRoutePlan.parse(doc.toString())
    }

    private fun panelReply(slot: String, quota: String? = null): Reply {
        val headers = mutableMapOf("content-type" to listOf("application/json"))
        if (quota != null) headers["subscription-userinfo"] = listOf(quota)
        val exits = JSONArray().put(JSONObject().put("key", slot).put("server", address()))
        return Reply(200, headers, JSONObject().put("version", 1).put("exits", exits).toString().toByteArray())
    }

    private fun LocalSubscriptionJournal.save(base: LocalRoutePlan, source: LocalSubscription,
                                              update: LocalSubscriptionRefresh.Observation) =
        record(base, source.index, update.result, update.at, update.expiry, update.patch, update.quotaVerified)

    @Test fun panelFirstAndDirectAreExplicitAndPrivate() {
        val base = plan()
        val feed = base.subscriptions.single()
        assertTrue(feed.isPanel)
        assertFalse(feed.credential.headers.containsKey("X-HWID"))
        val direct = base.subscription(0, LocalSubscription.DIRECT)
        assertNotEquals(base.digest, direct.digest)
        assertEquals(path, direct.subscriptions.single().credential.url)
        assertEquals(feed.id, direct.subscriptions.single().id)
        assertTrue(direct.subscriptions.single().credential.clientId.isNotEmpty())
        assertFalse(direct.subscriptions.single().credential.headers.containsKey("Authorization"))
        assertTrue(direct.subscription(0, "panel").subscriptions.single().isPanel)
        val rendered = direct.render(File(folder.root, "app"), false, false, direct.resolve({ 12345 }))
        for (text in listOf(rendered.toString(), base.describe().toString(), feed.toString())) {
            for (sensitive in listOf(token, hostname, "clientId", "panel.example", key)) {
                assertFalse(text.contains(sensitive))
            }
        }
        assertFalse(rendered.has("local_routes"))
    }

    @Test fun onlyScopedEgressAndSingleVlessAssignmentsAreAdmitted() {
        val changes = listOf<(JSONObject) -> Unit>(
            { it.getJSONObject("panel").put("url", "https://panel.example/v1/other") },
            { it.getJSONObject("panel").put("token", "x".repeat(43)) },
            { it.getJSONObject("direct").put("clientId", "") },
            { it.getJSONObject("direct").put("url", "http://source.example/") },
            { it.getJSONObject("direct").put("headers", JSONObject()) },
            { it.getJSONObject("direct").put("networks", JSONArray().put(listOf(10, 4, 3, 5).joinToString(".") + "/24")) },
            { it.getJSONArray("slots").getJSONObject(0).put("index", 1) },
            { it.getJSONArray("slots").put(JSONObject().put("key", key).put("index", 3)) },
            { it.put("minutes", 59) },
            { it.put("mode", "implicit") },
        )
        for (change in changes) {
            val failure = assertThrows(IllegalArgumentException::class.java) {
                LocalRoutePlan.parse(document(change).toString())
            }
            assertFalse(failure.toString().contains(token))
        }
    }

    @Test fun addressRotationIsSealedAndOnlyAffectsNextEngine() {
        val base = plan()
        val store = journal()
        val feed = base.subscriptions.single()
        val now = 100_000L
        assertEquals(0L, store.due(feed, now))
        val data = JSONObject().put("version", 1)
            .put("exits", JSONArray().put(JSONObject().put("key", key).put("server", address())))
        val update = feed.project(data.toString().toByteArray())
        store.record(base, 0, "ok", now, 10_000L, update)
        val edited = journal().project(base, 100L)
        assertEquals(base.digest, store.project(base, 10_000L).digest)
        val expected = JSONObject(base.raw)
        expected.getJSONArray("outbounds").getJSONObject(2).put("server", address())
        assertEquals(expected.toString(), edited.raw)
        assertNotEquals(edited.digest, base.digest)
        assertEquals(base.digest, plan().digest)
        assertNull(store.due(feed, now + 3_599_999L))
        assertEquals(10_000L, store.due(feed, now + 3_600_000L))
        assertEquals(10_000L, store.due(base.subscription(0, "direct").subscriptions.single(), now + 1))
        val encrypted = File(folder.root, "vpn-local-addresses.enc").readBytes()
        assertFalse(encrypted.decodeToString().contains(address()))
        val other = LocalSubscriptionJournal(folder.root) { SecretKeySpec(ByteArray(32) { 3 }, "AES") }
        assertThrows(Exception::class.java) { other.project(base) }
        val fresh = LocalRoutePlan.parse(document { it.getJSONObject("direct").put("url", path + "/changed") }.toString())
        assertEquals(fresh.digest, store.project(fresh).digest)
    }

    @Test fun failureKeepsKnownAddressesAndDenialNeverFallsBack() {
        val base = plan()
        val store = journal()
        val good = mapOf(key to address())
        store.record(base, 0, "ok", 1_000L, patch = good)
        val expected = store.project(base).digest
        for (bad in listOf(emptyMap(), mapOf("b".repeat(64) to address()), mapOf(key to "edge.example"), mapOf(key to "127.0.0.1"))) {
            assertThrows(IllegalArgumentException::class.java) { store.record(base, 0, "ok", 2_000L, patch = bad) }
        }
        for (failure in listOf("changed", "failed", "denied")) {
            store.record(base, 0, failure, 3_000L)
            val item = store.describe(base).getJSONObject(0)
            assertEquals(1_000L, item.getLong("updatedAt"))
            assertEquals(failure, item.getString("result"))
            assertEquals(if (failure == "denied") base.digest else expected, store.project(base).digest)
        }
        assertNull(store.due(base.subscriptions.single(), Long.MAX_VALUE))
        assertNull(store.due(base.subscription(0, "direct").subscriptions.single(), Long.MAX_VALUE))
    }

    @Test fun panelRejectsNonJsonAndCredentialDenialBeforeParsing() {
        val json = Reply(200, mapOf("content-type" to listOf("application/json; charset=utf-8")), byteArrayOf(1))
        assertEquals(55L, LocalSubscriptionRefresh.validate(json, true, 50L, 55L))
        assertThrows(IllegalArgumentException::class.java) {
            LocalSubscriptionRefresh.validate(json.copy(headers = emptyMap()), true, 50, 0)
        }
        for (panel in listOf(true, false)) {
            for (status in listOf(401, 403, 404, 429, 503)) {
                assertThrows(IllegalArgumentException::class.java) {
                    LocalSubscriptionRefresh.validate(json.copy(status = status), panel, 50, 0)
                }
            }
            assertThrows(SubscriptionLimits.Denied::class.java) {
                LocalSubscriptionRefresh.validate(json.copy(status = 410), panel, 50, 0)
            }
        }
    }

    @Test fun scheduleAndResponseLimitsFollowTheSelectedSources() {
        val sources = twoSources().subscriptions
        assertEquals(120L, LocalSubscriptionWork.intervalMinutes(sources))
        assertEquals(720L, LocalSubscriptionWork.intervalMinutes(sources.take(1)))
        assertEquals(60L, LocalSubscriptionWork.intervalMinutes(plan().subscriptions))
        assertEquals(65_536, LocalSubscriptionRefresh.maxBytes(true))
        assertEquals(8 * 1024 * 1024, LocalSubscriptionRefresh.maxBytes(false))
        val reply = panelReply(key).copy(body = ByteArray(65_537))
        assertThrows(IllegalArgumentException::class.java) { LocalSubscriptionRefresh.validate(reply, true, 50, 0) }
        assertEquals(0L, LocalSubscriptionRefresh.validate(reply, false, 50, 0))

        fun link(host: String) = "vless://" + UUID(2, 2) + "@" + host + ":443?security=tls#hop2"
        val slot = LocalRoutePlan.sha256(link("_"))
        val doc = document { it.getJSONArray("slots").getJSONObject(0).put("key", slot) }
        val panel = LocalRoutePlan.parse(doc.toString())
        val direct = panel.subscription(0, "direct")
        val raw = Reply(200, emptyMap(), link(address()).toByteArray())
        val fromDevice = LocalSubscriptionRefresh.observe(direct, direct.subscriptions.single(), raw, 50_000L, 0)
        val fromPanel = LocalSubscriptionRefresh.observe(panel, panel.subscriptions.single(), panelReply(slot), 50_000L, 0)
        assertEquals(mapOf(slot to address()), fromDevice.patch)
        assertEquals(fromDevice.patch, fromPanel.patch)
        assertEquals("changed", LocalSubscriptionRefresh.observe(direct, direct.subscriptions.single(),
            panelReply(slot), 50_000L, 0).result)
    }

    @Test fun transientFailuresPreserveAddressesAndDoNotDelayOtherSources() = runBlocking {
        val base = twoSources()
        val store = journal()
        store.record(base, 0, "ok", 1_000L, patch = mapOf(key to address()))
        for (status in listOf(401, 403, 404, 503, 0)) {
            val attempts = mutableListOf<Int>()
            val completed = LocalSubscriptionRefresh.refreshDue(base, { true }, { 0L },
                { source, update -> store.save(base, source, update) }, { error("Live sources") }) { source, previous ->
                attempts += source.index
                val reply = if (source.index == 0) {
                    if (status == 0) throw java.io.IOException()
                    panelReply(key).copy(status = status)
                } else panelReply("b".repeat(64))
                LocalSubscriptionRefresh.observe(base, source, reply, 10_000L, previous)
            }
            assertEquals(true, completed)
            assertEquals(listOf(0, 1), attempts)
            val items = store.describe(base)
            assertEquals("failed", items.getJSONObject(0).getString("result"))
            assertEquals(1_000L, items.getJSONObject(0).getLong("updatedAt"))
            assertEquals("ok", items.getJSONObject(1).getString("result"))
            val outputs = JSONObject(store.project(base).raw).getJSONArray("outbounds")
            for (i in 2..3) assertEquals(address(), outputs.getJSONObject(i).getString("server"))
        }
        val first = base.subscriptions.first()
        store.record(base, 0, "failed", 1_000L)
        assertNull(store.due(first, 1_000L + 15 * 60_000L))
        assertEquals(0L, store.due(first, 1_000L + first.minutes * 60_000L))
        assertEquals(0L, store.due(base.subscription(0, "direct").subscriptions.first(), 1_001L))
    }

    @Test fun expiredAndExhaustedSourcesRequireConfirmedRenewal() {
        val base = plan()
        val feed = base.subscriptions.single()
        val store = journal()
        val direct = base.subscription(0, "direct")
        val valid = "upload=1;download=2;total=10"
        fun report(at: Long, previous: Long, quota: String?) {
            val update = LocalSubscriptionRefresh.observe(base, feed, panelReply(key, quota), at * 1000, previous)
            store.save(base, feed, update)
        }
        fun status(at: Long, plan: LocalRoutePlan = base) = store.describe(plan, at).getJSONObject(0).getString("result")
        report(10, 0, "$valid;expire=100")
        val good = store.project(base, 99).digest
        assertNotEquals(base.digest, good)
        assertEquals("ok", status(99))
        assertEquals("expired", status(100))
        assertEquals("expired", status(100, direct))
        assertEquals(base.digest, store.project(base, 100).digest)
        assertEquals(100L, store.due(feed, 3_610_000L))
        report(101, 100, null)
        assertEquals("expired", status(101))
        store.record(base, 0, "changed", 102_000L, 300)
        assertEquals("expired", status(102))
        assertEquals(100L, store.due(feed, 4_000_000L))
        report(103, 100, "$valid;expire=300")
        assertEquals(good, store.project(base, 103).digest)
        report(104, 300, "upload=1;download=9;total=10")
        assertEquals("exhausted", status(104, direct))
        assertEquals(base.digest, store.project(base, 104).digest)
        assertEquals(300L, store.due(feed, 4_000_000L))
        store.record(base, 0, "failed", 105_000L)
        report(106, 300, null)
        assertEquals("exhausted", status(106))
        assertEquals(base.digest, store.project(base, 106).digest)
        assertEquals(103_000L, store.describe(base, 106).getJSONObject(0).getLong("updatedAt"))
        report(107, 300, valid)
        assertEquals("ok", status(107))
        assertEquals(good, store.project(base, 107).digest)
        // A quota reset alone must not undo an earlier, shorter expiry.
        report(108, 300, "upload=1;download=9;total=10;expire=109")
        assertEquals("exhausted", status(108))
        assertEquals("expired", status(109))
        assertEquals(109L, store.due(feed, 4_000_000L))
        report(110, 109, valid)
        assertEquals(base.digest, store.project(base, 110).digest)
        report(111, 109, "$valid;expire=400")
        assertEquals(good, store.project(base, 111).digest)
    }

    @Test fun refreshChecksOwnershipCancellationAndRevokedRetirement() = runBlocking {
        val base = plan()
        val store = journal()
        var owned = true
        suspend fun refresh(read: (LocalSubscription) -> Reply) = LocalSubscriptionRefresh.refreshDue(
            base, { owned }, { store.due(it, 10_000L) }, { source, update -> store.save(base, source, update) },
            { store.describe(base).getJSONObject(0).getString("result") == "denied" }
        ) { source, previous -> LocalSubscriptionRefresh.observe(base, source, read(source), 10_000L, previous) }
        assertEquals(false, refresh { owned = false; panelReply(key) })
        owned = true
        assertTrue(runCatching { refresh { throw CancellationException() } }.exceptionOrNull() is CancellationException)
        assertEquals("waiting", store.describe(base).getJSONObject(0).getString("result"))
        assertNull(refresh { panelReply(key).copy(status = 410) })
        assertNull(refresh { error("Revoked source must not be fetched") })
        assertNull(store.due(base.subscription(0, "direct").subscriptions.single(), Long.MAX_VALUE))
    }
}
