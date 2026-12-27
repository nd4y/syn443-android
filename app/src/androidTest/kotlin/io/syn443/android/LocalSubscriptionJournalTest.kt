package io.syn443.android

import io.syn443.android.vpn.LocalRoutePlan
import io.syn443.android.vpn.LocalSubscription
import io.syn443.android.vpn.LocalSubscriptionJournal
import io.syn443.android.vpn.LocalSubscriptionRefresh
import io.syn443.identity.Reply
import io.syn443.identity.SubscriptionLimits
import java.io.File
import java.util.Base64
import javax.crypto.spec.SecretKeySpec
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
        for (status in listOf(401, 403, 404, 410)) {
            assertThrows(SubscriptionLimits.Denied::class.java) {
                LocalSubscriptionRefresh.validate(json.copy(status = status), true, 50, 0)
            }
        }
    }
}
