package io.syn443.android

import android.database.ContentObserver
import android.net.Uri
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.LOCAL_SUBSCRIPTION_CHANGES
import io.syn443.android.vpn.LocalRouteDocument
import io.syn443.android.vpn.LocalRoutePlan
import io.syn443.android.vpn.editSubscriptionMode
import io.syn443.android.vpn.localSubscriptionRefreshPending
import io.syn443.android.vpn.LocalSubscription
import io.syn443.android.vpn.LocalSubscriptionJournal
import io.syn443.android.vpn.LocalSubscriptionReads
import io.syn443.android.vpn.LocalSubscriptionRefresh
import io.syn443.android.vpn.LocalSubscriptionTarget
import io.syn443.android.vpn.LocalSubscriptionTiming
import io.syn443.identity.DeliveryException
import io.syn443.identity.DeliveryFailure
import io.syn443.identity.HttpRoute
import io.syn443.identity.Reply
import io.syn443.identity.SubscriptionLimits
import java.io.File
import java.net.InetAddress
import java.net.Socket
import java.util.Base64
import java.util.UUID
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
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

    // Inspect an independent future branch without moving the test's actual
    // clock past expiry and then asking it to keep the now-retired addresses.
    private fun futureJournal(): LocalSubscriptionJournal {
        val copy = folder.newFolder()
        val name = "vpn-local-addresses.enc"
        File(folder.root, name).copyTo(File(copy, name))
        return LocalSubscriptionJournal(copy) { secret }
    }
    private fun address() = listOf(1, 1, 1, 1).joinToString(".")

    private fun twoSources(firstMinutes: Int = 720, secondMinutes: Int = 120): LocalRoutePlan {
        val doc = document { it.put("minutes", firstMinutes) }
        val rows = doc.getJSONObject("local_routes").getJSONArray("subscriptions")
        val other = JSONObject(rows.getJSONObject(0).toString()).put("minutes", secondMinutes)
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

    private fun accessReply(value: String, status: Int = 200, slot: String = key): Reply {
        val source = panelReply(slot)
        return Reply(status, source.headers + ("SYN443-Feed-Access" to listOf(value)),
            if (status == 200) source.body else byteArrayOf())
    }

    private fun Reply.withAge(ms: String) = copy(headers = headers + ("SYN443-Feed-Age-Ms" to listOf(ms)))

    private fun LocalSubscriptionJournal.save(base: LocalRoutePlan, source: LocalSubscription,
                                              update: LocalSubscriptionRefresh.Observation) =
        record(base, source.index, update)

    private fun Reply.withUsage(value: String) =
        copy(headers = headers + ("SYN443-Feed-Usage" to listOf(value)))

    @Test fun countersNeverAuthorizeAccessAndOnlyBelongToTheirMeasuredSource() {
        val panel = twoSources(60, 1440)
        val feed = panel.subscriptions[0]
        val sibling = panel.subscriptions[1]
        val at = 1_000_523L
        val began = at - 400L
        val seen = began - 123L
        val base = accessReply("v1;quota=ok;expires=4000").withAge("123")
        val numbers = "v1;used=18446744073709551614;total=18446744073709551615;ageMs=123"
        val backup = panel.withAddresses(mapOf(0 to mapOf(key to address())))
        fun read(r: Reply) = LocalSubscriptionRefresh.observe(panel, feed, r, at, 0, began)
        val confirmed = read(base.withUsage(numbers))
        assertEquals("ok", confirmed.result)
        assertTrue(confirmed.quotaVerified)
        assertEquals(seen, checkNotNull(confirmed.usage).observedAtMs)
        for (r in listOf(
            base, base.withUsage(numbers + ";other=1"), base.withUsage(numbers.replace("123", "124")),
            base.withUsage("v1;used=10;total=9;ageMs=123"),
            base.copy(headers = base.headers + ("SYN443-Feed-Usage" to listOf(numbers, numbers))),
            base.withUsage(numbers).copy(headers = base.withUsage(numbers).headers - "SYN443-Feed-Age-Ms"),
            accessReply("v1;quota=unknown;expires=4000").withAge("123").withUsage(numbers),
        )) {
            val result = read(r)
            assertEquals("ok", result.result)
            assertEquals(confirmed.patch, result.patch)
            assertEquals(confirmed.expiry, result.expiry)
            assertNull(result.usage)
        }
        // Untrusted optional numbers never clear a block or authorize an address.
        val blocked = accessReply("v1;quota=spent;expires=0", 204).withAge("123")
        val unchanged = read(blocked.withUsage(numbers))
        assertEquals("exhausted", unchanged.result)
        assertNull(unchanged.usage)
        assertNull(unchanged.patch)
        val siblingKey = sibling.expected.single()
        journal().save(panel, feed, confirmed)
        val switched = panel.subscription(0, LocalSubscription.DIRECT)
        val row = journal().describeAt(switched, at).getJSONObject(0)
        val sample = row.getJSONObject("usage")
        assertEquals("18446744073709551614", sample.get("used"))
        assertEquals("18446744073709551615", sample.get("total"))
        assertEquals(seen, sample.getLong("observedAtMs"))
        assertEquals(at, sample.getLong("receivedAtMs"))
        assertEquals(4_000_000L, sample.getLong("validUntilMs"))
        assertEquals(setOf("used", "total", "observedAtMs", "receivedAtMs", "validUntilMs", "validUntilElapsedMs"),
            sample.keys().asSequence().toSet())
        assertFalse(journal().describeAt(switched, at).getJSONObject(1).has("usage"))
        assertEquals(backup.digest, journal().project(panel, 1001L).digest)
        val prior = 1_001_000L
        journal().record(panel, 1, "ok", prior, patch = mapOf(siblingKey to address()), evidenceTimeMs = prior)
        // The expiry is older than the active subscription. The exhaustion
        // is newer and belongs to the second source only.
        val dual = accessReply("v1;quota=spent;expires=2000", 204, siblingKey).withAge("3000")
            .withUsage("v1;used=11;total=10;ageMs=100")
            .let { it.copy(headers = it.headers + ("SYN443-Feed-Bounds-Ms" to listOf("v1;quota=100;expires=3000"))) }
        val update = LocalSubscriptionRefresh.observe(panel, sibling, dual, prior + 1000, 0)
        journal().save(panel, sibling, update)
        val result = journal().describeAt(panel, prior + 1001)
        assertEquals(sample.getString("used"), result.getJSONObject(0).getJSONObject("usage").get("used"))
        val second = result.getJSONObject(1)
        assertTrue(second.getBoolean("quotaBlocked"))
        assertFalse(second.has("effectiveUntilSeconds"))
        assertEquals("11", second.getJSONObject("usage").getString("used"))
        assertEquals(prior + 900, second.getJSONObject("usage").getLong("observedAtMs"))
        assertEquals(backup.digest, journal().project(panel, 1003L).digest)
        assertFalse(File(folder.root, "vpn-local-addresses.enc").readBytes().decodeToString().contains("18446744073709551614"))
        assertFalse(panel.describe().toString().contains("18446744073709551614"))
        journal().record(panel, 0, "denied", prior + 3000)
        val denied = journal().describeAt(panel, prior + 3000)
        assertFalse(denied.getJSONObject(0).has("usage"))
        assertTrue(denied.getJSONObject(1).getBoolean("quotaBlocked"))
        assertEquals(panel.digest, journal().project(panel, 1004L).digest)
    }

    @Test fun providerSamplesExpireOnEitherClockWithoutLosingAConfirmedAddress() {
        val base = plan()
        val feed = base.subscriptions.single()
        val at = 1_000_123L
        val measured = at - 20_000L
        val until = measured + 3_600_000L
        val cutoff = 7_000_000L + until - at
        val reply = accessReply("v1;quota=ok;expires=0").withAge("20000")
            .withUsage("v1;used=0;total=0;ageMs=20000")
        val update = LocalSubscriptionRefresh.observe(base, feed, reply, at, 0)
        val digest = base.withAddresses(mapOf(0 to mapOf(key to address()))).digest
        var tick = 7_000_000L
        var boot = 13
        fun open(dir: File) = LocalSubscriptionJournal(dir, { boot }, { tick }) { secret }
        fun fresh(): File {
            tick = 7_000_000L
            boot = 13
            val dir = folder.newFolder()
            open(dir).save(base, feed, update)
            return dir
        }
        fun shown(dir: File, ms: Long) = open(dir).describeAt(base, ms).getJSONObject(0).has("usage")
        for (case in 0..5) {
            val dir = fresh()
            val sample = open(dir).describeAt(base, at).getJSONObject(0).getJSONObject("usage")
            assertEquals("0", sample.get("total"))
            assertEquals(until, sample.getLong("validUntilMs"))
            assertEquals(cutoff, sample.getLong("validUntilElapsedMs"))
            assertTrue(shown(dir, until - 1L))
            when (case) {
                0 -> assertFalse(shown(dir, until))
                1 -> assertFalse(shown(dir, at - 1L))
                2 -> { tick = cutoff - 1L; assertTrue(shown(dir, at + 1000)); tick++; assertFalse(shown(dir, at + 1000)) }
                3 -> { boot++; assertFalse(shown(dir, at + 1L)) }
                4 -> { tick--; assertFalse(shown(dir, at + 1L)) }
                5 -> { boot = -1; assertFalse(shown(dir, at + 1L)) }
            }
            boot = 13
            tick = 7_000_000L
            assertFalse(shown(dir, at))
            assertEquals(digest, open(dir).project(base, 1001L).digest)
        }
        val dir = fresh()
        val unknown = LocalSubscriptionRefresh.observe(base, feed,
            accessReply("v1;quota=ok;expires=0").withAge("0"), at + 1L, 0)
        open(dir).save(base, feed, unknown)
        assertFalse(shown(dir, at + 1L))
        assertEquals(digest, open(dir).project(base, 1001L).digest)
    }

    @Test fun responseTimePrecedesDecoderContentionAndCancellationClearsTheBody(): Unit = runBlocking {
        val panel = plan()
        val source = panel.subscriptions.single()
        val receivedAt = 4_000_000L
        val receivedTick = 7_000_000L
        val started = receivedAt - 100L
        var wall = receivedAt
        var tick = receivedTick
        var checks = 0
        val route = object : HttpRoute by TestNetwork() {
            override fun check() {
                checks++
                if (checks == 1) {
                    // Revalidating ownership can itself wait for the journal lock.
                    wall += 5L
                    tick += 500L
                }
            }
        }
        // At receipt, exactly one second of this hourly measurement remains.
        fun reply() = accessReply("v1;quota=ok;expires=7200").withAge("3598900")
            .withUsage("v1;used=2;total=10;ageMs=3598900")
        val response = reply()
        val decoder = kotlinx.coroutines.sync.Mutex(locked = true)
        val stamped = CompletableDeferred<Unit>()
        var fetchThread: Thread? = null
        val pending = async(start = CoroutineStart.UNDISPATCHED) {
            LocalSubscriptionRefresh.fetchAndObserve(panel, source, 0L, started, route, decoder,
                elapsedMs = { assertSame(fetchThread, Thread.currentThread()); tick },
                wallMs = {
                    assertSame(fetchThread, Thread.currentThread())
                    wall.also { stamped.complete(Unit) }
                }) {
                fetchThread = Thread.currentThread()
                response
            }
        }
        try {
            kotlinx.coroutines.withTimeout(5_000L) { stamped.await() }
            assertFalse(pending.isCompleted)
            assertEquals(0, checks)
            wall += 5L
            tick += 1_500L
        } finally { decoder.unlock() }
        val update = pending.await()
        assertTrue(response.body.isNotEmpty() && response.body.all { it == 0.toByte() })
        assertEquals(2, checks)
        assertEquals("ok", update.result)
        assertEquals(receivedAt, update.at)
        val usage = checkNotNull(update.usage)
        assertEquals(receivedTick, checkNotNull(usage.receivedElapsedMs))
        assertEquals(receivedAt + 1_000L, usage.observedAtMs + 3_600_000L)
        assertEquals(10L, wall - receivedAt)
        assertEquals(2_000L, tick - receivedTick)
        fun open() = LocalSubscriptionJournal(folder.root, { 13 }, { tick }) { secret }
        open().record(panel, 0, update, maintenanceAtMs = wall)
        val row = open().describeAt(panel, wall).getJSONObject(0)
        assertEquals(receivedAt, row.getLong("updatedAt"))
        assertEquals(receivedAt, row.getLong("attemptedAtMs"))
        assertEquals(7200L, row.getLong("effectiveUntilSeconds"))
        assertFalse(row.has("usage"))
        assertEquals(panel.withAddresses(mapOf(0 to mapOf(key to address()))).digest,
            open().project(panel, 4_001L).digest)

        // Cancellation may win either before IO hands off the reply or while decoding is queued.
        for (atHandoff in listOf(true, false)) {
            val late = reply()
            val blocked = kotlinx.coroutines.sync.Mutex(locked = true)
            val captured = CompletableDeferred<Unit>()
            val cancelled = async(start = CoroutineStart.UNDISPATCHED) {
                val job = checkNotNull(coroutineContext[kotlinx.coroutines.Job])
                LocalSubscriptionRefresh.fetchAndObserve(panel, source, 0L, started, route, blocked,
                    elapsedMs = { receivedTick }, wallMs = { captured.complete(Unit); receivedAt }) {
                    if (atHandoff) job.cancel()
                    late
                }
            }
            try {
                kotlinx.coroutines.withTimeout(5_000L) {
                    if (!atHandoff) {
                        captured.await()
                        cancelled.cancel()
                    }
                    cancelled.join()
                }
                assertTrue(cancelled.isCancelled)
                assertTrue(late.body.isNotEmpty() && late.body.all { it == 0.toByte() })
                assertEquals(2, checks)
            } finally { blocked.unlock() }
        }
    }

    @Test fun delayedJournalCommitSeparatesResponseTimeFromSiblingMaintenance() {
        val panel = twoSources(60, 1440)
        val other = listOf(8, 8, 8, 8).joinToString(".")
        val firstPatch = mapOf(0 to mapOf(key to address()))
        val both = panel.withAddresses(firstPatch + (1 to mapOf(panel.subscriptions[1].expected.single() to other)))
        val boot = 13
        val firstTick = 7_000_001L
        var tick = firstTick
        fun open(dir: File) = LocalSubscriptionJournal(dir, { boot }, { tick }) { secret }
        fun response(index: Int, at: Long, age: Long, expiry: Long, receivedTick: Long? = null): LocalSubscriptionRefresh.Observation {
            val source = panel.subscriptions[index]
            val reply = accessReply("v1;quota=ok;expires=$expiry", slot = source.expected.single())
                .withPanelServer(if (index == 0) address() else other).withAge(age.toString())
                .withUsage("v1;used=${index + 1};total=10;ageMs=$age")
            return LocalSubscriptionRefresh.observe(panel, source, reply, at, 0,
                receivedElapsedMs = receivedTick).also {
                assertEquals("ok", it.result)
                assertEquals(at - age, checkNotNull(it.usage).observedAtMs)
            }
        }

        // Both replies arrived before the first source acquired the journal lock.
        // With a measured receipt, a longer monotonic pause cannot extend the counter's lifetime.
        for (extraPause in listOf(0L, 240L)) {
            val dir = folder.newFolder()
            val first = response(0, 100_001L, 11L, 4000L, if (extraPause == 0L) null else firstTick)
            val second = response(1, 100_002L, 17L, 7200L)
            tick = firstTick + 1L
            open(dir).record(panel, 1, second)
            val committed = 100_010L
            tick = firstTick + (committed - first.at) + extraPause
            open(dir).record(panel, 0, first, maintenanceAtMs = committed)

            fun verify(wall: Long, visible: Boolean) {
                val rows = open(dir).describeAt(panel, wall, running = true, activePlan = both)
                for ((index, update) in listOf(first, second).withIndex()) {
                    val row = rows.getJSONObject(index)
                    assertEquals("ok", row.getString("result"))
                    assertEquals("current", row.getString("vpnAddresses"))
                    assertEquals(update.at, row.getLong("updatedAt"))
                    assertEquals(update.at, row.getLong("attemptedAtMs"))
                    assertEquals(update.expiry, row.getLong("effectiveUntilSeconds"))
                    assertEquals(visible, row.has("usage"))
                    if (!visible) continue
                    val usage = row.getJSONObject("usage")
                    val observed = checkNotNull(update.usage).observedAtMs
                    val until = if (index == 0) observed + 3_600_000L else 7_200_000L
                    val receivedTick = firstTick + index
                    assertEquals((index + 1).toString(), usage.get("used"))
                    assertEquals("10", usage.get("total"))
                    assertEquals(observed, usage.getLong("observedAtMs"))
                    assertEquals(update.at, usage.getLong("receivedAtMs"))
                    assertEquals(until, usage.getLong("validUntilMs"))
                    assertEquals(receivedTick + until - update.at, usage.getLong("validUntilElapsedMs"))
                }
            }
            verify(committed, true)
            tick++
            verify(first.at - 1L, false)
            tick++
            verify(committed + 1L, false)
            assertEquals(both.digest, open(dir).project(panel, 101L).digest)
        }

        // The first read after a delayed commit already sees corrected wall time.
        // Neither the counter period nor a retired address lease can restart on that read.
        for (leaseExpired in listOf(false, true)) {
            val dir = folder.newFolder()
            val late = response(0, 3_700_999L, if (leaseExpired) 0L else 3_599_999L,
                if (leaseExpired) 3701L else 4000L)
            tick = 10_601_001L
            open(dir).record(panel, 0, late.result, late.at, late.expiry, late.patch, late.quotaVerified,
                late.evidenceTimeMs, reportedExpiry = late.reportedExpiry, usage = late.usage,
                maintenanceAtMs = 3_701_001L)
            val row = open(dir).describeAt(panel, late.at).getJSONObject(0)
            assertFalse(row.has("usage"))
            assertEquals(late.at, row.getLong("attemptedAtMs"))
            assertEquals(late.expiry, row.getLong("effectiveUntilSeconds"))
            assertEquals(if (leaseExpired) "expired" else "ok", row.getString("result"))
            val expected = if (leaseExpired) panel else panel.withAddresses(firstPatch)
            assertEquals(expected.digest, open(dir).project(panel, 3701L).digest)
        }
    }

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

    @Test fun backupOnlySubscriptionRecordPreservesRevocation() {
        val base = plan()
        val source = base.subscriptions.single()
        journal().record(base, 0, "denied", 100_000L)
        val file = File(folder.root, "vpn-local-addresses.enc")
        assertTrue(file.renameTo(File(file.path + ".bak")))
        assertNull(journal().due(source, 1_000_000L))
        assertEquals("denied", journal().describe(base).getJSONObject(0).getString("result"))
        assertTrue(file.isFile)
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

    @Test fun activeVpnAddressesFollowEachSourceAndOnlyItsEffectiveServers() {
        val panel = twoSources()
        val switched = panel.subscription(1, LocalSubscription.DIRECT).select(6, 1)
        val first = mapOf(key to address())
        val secondKey = panel.subscriptions[1].expected.single()
        val original = mapOf(secondKey to List(4) { 8 }.joinToString("."))
        val rotated = mapOf(secondKey to List(4) { 9 }.joinToString("."))
        fun compare(active: LocalRoutePlan?, now: Long, a: String, b: String) {
            val rows = journal().describe(switched, now, running = true, activePlan = active)
            assertEquals(2, rows.length())
            for ((index, expected) in listOf(a, b).withIndex()) {
                val row = rows.getJSONObject(index)
                assertEquals(index, row.getInt("index"))
                assertTrue(row.getString("vpnAddresses") == expected)
            }
            val text = rows.toString()
            for (privateValue in listOf(token, key, secondKey, hostname, address(), original.getValue(secondKey),
                rotated.getValue(secondKey), switched.digest) + switched.subscriptions.map { it.id }) {
                assertFalse(text.contains(privateValue))
            }
        }
        journal().record(panel, 0, "ok", 99_000L, patch = first, evidenceTimeMs = 98_000L)
        journal().record(panel, 1, "ok", 100_000L, patch = original, evidenceTimeMs = 99_000L)
        val running = journal().project(panel, 100L)
        val stopped = journal().describe(switched, 100L, running = false, activePlan = running)
        for (index in 0..1) assertFalse(stopped.getJSONObject(index).has("vpnAddresses"))
        compare(null, 100L, "unknown", "unknown")
        // A mode change, selector edit and a new receipt for identical servers
        // all leave the active addresses unchanged.
        compare(running, 100L, "current", "current")
        journal().record(switched, 1, "ok", 101_000L, patch = original)
        compare(running, 101L, "current", "current")
        journal().record(switched, 1, "ok", 102_000L, expiry = 150L, patch = rotated)
        compare(running, 102L, "current", "pending")
        val next = journal().project(switched, 102L)
        compare(next, 102L, "current", "current")
        val otherScope = twoSources(secondMinutes = 180).withAddresses(mapOf(0 to first, 1 to rotated))
        compare(otherScope, 102L, "current", "unknown")

        // At the deadline and on revocation the next launch uses the approved
        // original server, independently for each slot.
        compare(next, 149L, "current", "current")
        compare(next, 150L, "current", "pending")
        compare(panel, 150L, "pending", "current")
        journal().record(switched, 0, "denied", 151_000L)
        compare(next, 151L, "pending", "pending")
        compare(panel, 151L, "current", "current")
        val unreadable = LocalSubscriptionJournal(folder.root) { SecretKeySpec(ByteArray(32) { 3 }, "AES") }
        val rows = unreadable.describe(switched, 151L, running = true, activePlan = panel)
        for (index in 0..1) assertTrue(rows.getJSONObject(index).getString("vpnAddresses") == "unknown")
        combinedAddressLimit(panel)
    }

    private fun combinedAddressLimit(panel: LocalRoutePlan) {
        // Both IPv4 replacements add six bytes. Fill with valid rule entries, since
        // insignificant whitespace would disappear when the document is projected.
        val doc = JSONObject(panel.select(6, 1).raw)
        val rules = doc.getJSONObject("route").getJSONArray("rules")
        val suffix = ("a".repeat(55) + ".").repeat(3) + "invalid"
        val domains = List(5) { group ->
            val names = JSONArray()
            repeat(256) { names.put("n$group-$it.$suffix") }
            rules.put(JSONObject().put("domain", names).put("outbound", "lan"))
            names
        }
        var remaining = LocalRouteDocument.LIMIT - 12 - doc.toString().toByteArray().size
        for (names in domains) for (i in 0 until names.length()) {
            if (remaining <= 0) break
            val extra = minOf(remaining, 56)
            names.put(i, "x".repeat(extra) + names.getString(i))
            remaining -= extra
        }
        assertEquals(0, remaining)
        val exact = LocalRoutePlan.parse(doc.toString())
        val longer = exact.select(6, 0) // "lan" -> "pool", same source bindings, one extra byte
        val a = mapOf(key to List(4) { 111 }.joinToString("."))
        val b = mapOf(panel.subscriptions[1].expected.single() to List(4) { 112 }.joinToString("."))
        val both = mapOf(0 to a, 1 to b)
        assertThrows(IllegalArgumentException::class.java) { longer.withAddresses(both) }

        val directory = folder.newFolder()
        fun reopen() = LocalSubscriptionJournal(directory) { secret }
        val store = reopen()
        store.record(exact, 0, "ok", 10_000L, patch = a, evidenceTimeMs = 9_000L)
        store.record(exact, 1, "ok", 11_000L, 30L, b, evidenceTimeMs = 10_000L)
        val active = reopen().project(exact, 12L)
        assertEquals(LocalRouteDocument.LIMIT, active.raw.toByteArray().size)
        val file = File(directory, "vpn-local-addresses.enc")
        val encrypted = file.readBytes()
        val view = reopen()
        assertEquals("ok", view.describe(exact, 12L).getJSONObject(1).getString("result"))
        assertEquals("failed", view.describe(longer, 12L).getJSONObject(1).getString("result"))
        val cold = reopen().project(longer, 12L)
        assertEquals("current", cold.compareServers(0, active))
        assertEquals("pending", cold.compareServers(1, active))
        val rows = view.describe(longer, 12L, running = true, activePlan = active)
        assertEquals("ok", rows.getJSONObject(0).getString("result"))
        assertEquals("current", rows.getJSONObject(0).getString("vpnAddresses"))
        assertEquals("failed", rows.getJSONObject(1).getString("result"))
        assertEquals("pending", rows.getJSONObject(1).getString("vpnAddresses"))
        assertEquals("current", view.describe(longer, 12L, true, cold).getJSONObject(1).getString("vpnAddresses"))
        assertTrue(encrypted.contentEquals(file.readBytes()))
        assertEquals(active.digest, reopen().project(exact, 12L).digest)

        // Replacing the first slot cannot evict the second, renew an old copy or
        // suppress a shorter limit. Keep a second reader open across disk writes.
        store.record(exact, 0, LocalSubscriptionRefresh.Observation(
            "ok", 13_000L, 100L, mapOf(key to address()), evidenceTimeMs = 12_500L), selected = longer)
        val good = reopen().project(longer, 13L)
        assertEquals("current", good.compareServers(1, active))
        assertEquals("pending", good.compareServers(0, active))
        val changed = view.describe(longer, 13L, true, cold)
        assertEquals("pending", changed.getJSONObject(0).getString("vpnAddresses"))
        assertEquals("pending", changed.getJSONObject(1).getString("vpnAddresses"))
        store.record(exact, 0, LocalSubscriptionRefresh.Observation(
            "ok", 14_000L, 200L, a, evidenceTimeMs = 13_500L, reportedExpiry = 200L), selected = longer)
        val rejected = view.describe(longer, 14L, true, good)
        assertEquals("failed", rejected.getJSONObject(0).getString("result"))
        assertEquals(13_000L, rejected.getJSONObject(0).getLong("updatedAt"))
        assertEquals("ok", rejected.getJSONObject(1).getString("result"))
        assertEquals(100L, checkNotNull(view.poll(longer.subscriptions[0], 14_000L)).previousSeconds)
        assertEquals(good.digest, reopen().project(longer, 14L).digest)
        store.record(longer, 0, "ok", 15_000L, 50L, a, evidenceTimeMs = 14_500L, reportedExpiry = 50L)
        assertEquals(50L, checkNotNull(view.poll(longer.subscriptions[0], 15_000L)).previousSeconds)
        val expired = view.describe(longer, 30L, true, good)
        assertEquals("current", expired.getJSONObject(0).getString("vpnAddresses"))
        assertEquals("expired", expired.getJSONObject(1).getString("result"))
        assertEquals("pending", expired.getJSONObject(1).getString("vpnAddresses"))
        store.record(longer, 0, "ok", 31_000L, 50L, a, evidenceTimeMs = 30_500L, reportedExpiry = 50L)
        assertEquals(cold.digest, reopen().project(longer, 31L).digest)
        // The rejected second slot cannot undo its expiry even with a newer explicit term.
        store.record(exact, 1, LocalSubscriptionRefresh.Observation(
            "ok", 32_000L, 60L, b, evidenceTimeMs = 31_500L, reportedExpiry = 60L), selected = longer)
        assertEquals("expired", view.describe(longer, 32L).getJSONObject(1).getString("result"))
        assertEquals(cold.digest, reopen().project(longer, 32L).digest)

        // A's six-byte rotation fits exactly when its request starts. B's
        // panel -> direct edit adds one byte before A can commit its reply.
        doc.getJSONObject("local_routes").getJSONArray("subscriptions").getJSONObject(1).put("mode", "panel")
        val trim = doc.toString().toByteArray().size + 6 - LocalRouteDocument.LIMIT
        assertTrue(trim in 1..56)
        domains.first().put(0, domains.first().getString(0).drop(trim))
        val beforeEdit = LocalRoutePlan.parse(doc.toString())
        val reads = LocalSubscriptionReads()
        val target = checkNotNull(reads.capture(beforeEdit, 1L, 0))
        val reply = accessReply("v1;quota=ok;expires=50").withAge("0").withPanelServer(a.getValue(key))
        val update = LocalSubscriptionRefresh.observe(beforeEdit, beforeEdit.subscriptions[0], reply, 40_000L, 100L)
        assertEquals("ok", update.result)
        val edited = beforeEdit.subscription(1, LocalSubscription.DIRECT)
        reads.saved(beforeEdit.digest, edited, 1)
        val current = reads.forRecord(target, 0, 1L, edited.raw)
        assertEquals(LocalRouteDocument.LIMIT - 5, current.raw.toByteArray().size)
        assertThrows(IllegalArgumentException::class.java) { current.withAddresses(mapOf(0 to a)) }

        val raceDirectory = folder.newFolder()
        fun restored() = LocalSubscriptionJournal(raceDirectory) { secret }
        val prior = mapOf(key to address())
        val sibling = mapOf(b.keys.single() to List(4) { 8 }.joinToString("."))
        restored().record(beforeEdit, 0, "ok", 1_000L, 100L, prior, evidenceTimeMs = 900L)
        restored().record(beforeEdit, 1, "ok", 2_000L, patch = sibling, evidenceTimeMs = 1_900L)
        restored().record(current, 0, update)
        val retained = restored().describe(current, 40L).getJSONObject(0)
        assertEquals("failed", retained.getString("result"))
        assertEquals(1_000L, retained.getLong("updatedAt"))
        assertEquals(50L, checkNotNull(restored().poll(current.subscriptions[0], 40_000L)).previousSeconds)
        // Neither another oversized offer nor a network failure can renew that lease.
        restored().record(current, 0, "ok", 41_000L, 200L, a, evidenceTimeMs = 40_500L, reportedExpiry = 200L)
        restored().record(current, 0, "failed", 42_000L)
        assertEquals(current.withAddresses(mapOf(0 to prior, 1 to sibling)).digest, restored().project(current, 49L).digest)
        assertEquals(current.withAddresses(mapOf(1 to sibling)).digest, restored().project(current, 50L).digest)
    }

    @Test fun committedJournalChangesNotifyOnlyThePrivateSubscriptionUri() {
        val resolver = InstrumentationRegistry.getInstrumentation().targetContext.contentResolver
        val received = LinkedBlockingQueue<Uri>()
        val observer = object : ContentObserver(null) {
            override fun onChange(selfChange: Boolean, uri: Uri?) {
                received.offer(uri ?: Uri.EMPTY)
            }
        }
        val base = plan()
        fun open() = LocalSubscriptionJournal(folder.root, notifications = resolver) { secret }
        fun expectCommit() {
            assertEquals(LOCAL_SUBSCRIPTION_CHANGES, received.poll(15, TimeUnit.SECONDS))
        }
        assertEquals("content://io.syn443.control/local-subscription-state", LOCAL_SUBSCRIPTION_CHANGES.toString())
        resolver.registerContentObserver(LOCAL_SUBSCRIPTION_CHANGES, true, observer)
        try {
            assertTrue(open().admit(base, 0, 900L))
            expectCommit()
            open().record(base, 0, "ok", 1_000L, expiry = 5L, patch = mapOf(key to address()))
            expectCommit()
            assertEquals("ok", open().describeAt(base, 4_999L).getJSONObject(0).getString("result"))
            assertEquals("expired", open().describeAt(base, 5_000L).getJSONObject(0).getString("result"))
            expectCommit()
            open().record(base, 0, "denied", 6_000L)
            expectCommit()
            assertEquals("denied", open().describeAt(base, 7_000L).getJSONObject(0).getString("result"))
            assertThrows(IllegalArgumentException::class.java) { open().record(base, 0, "failed", 8_000L) }
            assertTrue(received.isEmpty())
        } finally {
            resolver.unregisterContentObserver(observer)
        }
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

    @Test fun panelAccessHeaderBindsStatusAndRejectsAmbiguity() {
        val base = plan()
        fun observe(reply: Reply) = LocalSubscriptionRefresh.observe(base, base.subscriptions.single(), reply, 50_000L, 75)
        val valid = "v1;quota=ok;expires=9007199254740991"
        val accepted = accessReply(valid)
        val fresh = observe(accepted)
        assertTrue(fresh.quotaVerified)
        assertEquals(9_007_199_254_740_991L, fresh.expiry)
        val retained = observe(accessReply("v1;quota=unknown;expires=0"))
        assertFalse(retained.quotaVerified)
        assertEquals(75L, retained.expiry)
        assertEquals("expired", observe(accessReply("v1;quota=unknown;expires=50", 204)).result)
        val skew = observe(accessReply("v1;quota=ok;expires=51", 204))
        assertEquals("failed", skew.result)
        assertEquals(51L, skew.expiry)
        assertNull(skew.patch)
        assertFalse(skew.quotaVerified)
        assertEquals(75L, observe(accessReply(valid, 204)).expiry)
        val spent = observe(accessReply("v1;quota=spent;expires=0", 204))
        assertEquals("exhausted", spent.result)
        assertEquals(75L, spent.expiry)
        assertNull(spent.patch)
        val outage = accessReply("v1;quota=unknown;expires=60", 503)
        val shortened = observe(outage)
        assertEquals("failed", shortened.result)
        assertEquals(60L, shortened.expiry)
        assertNull(shortened.patch)
        assertFalse(shortened.quotaVerified)
        assertEquals(60L, LocalSubscriptionRefresh.validate(outage, true, 50, 0))
        assertEquals(45L, LocalSubscriptionRefresh.validate(outage, true, 50, 45))
        assertThrows(IllegalArgumentException::class.java) {
            LocalSubscriptionRefresh.validate(outage, false, 50, 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            LocalSubscriptionRefresh.validate(accepted, false, 50, 0)
        }
        for (invalid in listOf("", "v2;quota=ok;expires=100", "v1;quota=OK;expires=100",
            "v1;quota=spent;expires=1", "v1;quota=ok;expires=00", "v1;quota=ok;expires=-1",
            "v1;quota=ok;expires=9007199254740992", "v1;quota=ok;expires=100;expires=200",
            "v1;quota=ok;expires=100 ", "$valid,$valid")) {
            assertThrows(IllegalArgumentException::class.java) { observe(accessReply(invalid)) }
        }
        val mixed = accepted.copy(headers = accepted.headers + ("Subscription-USERINFO" to listOf("")))
        for (bad in listOf(mixed,
            accepted.copy(headers = accepted.headers + ("syn443-feed-access" to listOf(valid))),
            accepted.copy(headers = accepted.headers + ("SYN443-Feed-Access" to listOf(valid, valid))),
            accessReply("v1;quota=unknown;expires=0", 204), accessReply("v1;quota=spent;expires=0", 204).copy(body = accepted.body),
            outage.copy(body = accepted.body), outage.copy(status = 401), outage.copy(status = 502),
            outage.copy(headers = outage.headers + ("syn443-feed-access" to listOf(valid))),
            accessReply("v1;quota=unknown;expires=0", 503), accessReply(valid, 503),
            accessReply("v1;quota=spent;expires=60", 503), accessReply("v1;quota=spent;expires=0", 401))) {
            assertThrows(IllegalArgumentException::class.java) { observe(bad) }
        }
        assertEquals(9_007_199_254_740_991L, observe(accepted.withAge("2147483647")).expiry)
        for (age in listOf("", "01", "-1", "+0", "10 ", "0,0", "2147483648", "00000000000")) {
            assertThrows(IllegalArgumentException::class.java) { observe(accepted.withAge(age)) }
        }
        val timed = accepted.withAge("1")
        assertEquals(49_999L, observe(outage.withAge("1")).evidenceTimeMs)
        for (bad in listOf(panelReply(key).withAge("0"), outage.withAge("0").copy(status = 401),
            timed.copy(headers = timed.headers + ("syn443-feed-age-ms" to listOf("1"))),
            timed.copy(headers = timed.headers + ("SYN443-Feed-Age-Ms" to listOf("1", "1"))))) {
            assertThrows(IllegalArgumentException::class.java) { observe(bad) }
        }
        assertThrows(IllegalArgumentException::class.java) {
            LocalSubscriptionRefresh.validate(panelReply(key).withAge("0"), false, 50, 0)
        }
        assertEquals("denied", observe(mixed.withAge("invalid").copy(status = 410)).result)
    }

    @Test fun inheritedCeilingConstrainsNewReadersWithoutRenewingAnExistingDeadline() {
        val panel = plan()
        val feed = panel.subscriptions.single()
        val known = "v1;quota=unknown;expires=0;ceiling=5000"
        fun update(previous: Long, at: Long = 4600, value: String = known) =
            LocalSubscriptionRefresh.observe(panel, feed, accessReply(value).withAge("0"), at * 1000, previous)
        val store = journal()
        val first = update(0)
        assertEquals("ok", first.result)
        assertEquals(5000L, first.expiry)
        assertFalse(first.quotaVerified)
        store.save(panel, feed, first)
        assertNull(journal().due(feed, 5_000_000))
        assertNotEquals(panel.digest, journal().project(panel, 4999).digest)
        assertEquals(panel.digest, journal().project(panel, 5000).digest)
        assertEquals("expired", journal().describe(panel, 5000).getJSONObject(0).getString("result"))
        assertEquals(4800L, update(4800).expiry)
        assertEquals(5000L, update(6000).expiry)
        assertEquals("expired", update(4500).result)
        assertEquals("expired", update(0, 5000).result)
        assertTrue(update(0, value = known.replace("unknown", "ok")).quotaVerified)
        for (bad in listOf("0", "05000", "-1", "9007199254740992", "8000;ceiling=9000")) {
            assertThrows(IllegalArgumentException::class.java) {
                update(0, value = known.substringBeforeLast("=") + "=" + bad)
            }
        }
        for (bad in listOf(accessReply(known.replace("expires=0", "expires=8000")), accessReply(known, 204),
            accessReply(known, 503), accessReply(known.replace("unknown", "spent"), 204))) {
            assertThrows(IllegalArgumentException::class.java) {
                LocalSubscriptionRefresh.observe(panel, feed, bad, 4_600_000, 0)
            }
        }
    }

    @Test fun cachedRestrictionCannotUndoANewerDirectRenewal() {
        val panel = plan()
        val direct = panel.subscription(0, "direct")
        val feed = panel.subscriptions.single()
        val spent = accessReply("v1;quota=spent;expires=2000", 204)
        val shorter = accessReply("v1;quota=unknown;expires=1400", 503)
        val expired = accessReply("v1;quota=unknown;expires=1190", 204)
        val store = journal()
        store.record(direct, 0, "ok", 1_100_000, 9000, mapOf(key to address()), quotaVerified = true)
        val good = store.project(panel, 1100).digest
        assertNotEquals(panel.digest, good)
        fun checkPanel(reply: Reply) {
            val until = checkNotNull(journal().due(feed, Long.MAX_VALUE))
            val update = LocalSubscriptionRefresh.observe(panel, feed, reply, 1_200_200, until, 1_200_000)
            journal().save(panel, feed, update)
        }
        for (reply in listOf(spent, expired, shorter)) {
            for (candidate in listOf(reply, reply.withAge("200000"), reply.withAge("100000"))) {
                checkPanel(candidate)
                val status = if (candidate === reply) "panel_unverified" else "panel_stale"
                assertEquals(status, store.describe(panel, 1200).getJSONObject(0).getString("result"))
                assertEquals(9000L, store.due(feed, Long.MAX_VALUE))
                assertEquals(good, store.project(panel, 2500).digest)
            }
        }
        checkPanel(shorter.withAge("99999"))
        assertEquals(1400L, store.due(feed, Long.MAX_VALUE))
        assertEquals(good, store.project(panel, 1300).digest)
        checkPanel(spent.withAge("0"))
        assertEquals(panel.digest, store.project(panel, 1300).digest)
        assertEquals("exhausted", store.describe(panel, 1300).getJSONObject(0).getString("result"))
        assertEquals(1400L, store.due(feed, Long.MAX_VALUE))
    }

    @Test fun panelBoundsRequireOneConsistentCombinedDenial() {
        val panel = plan()
        val feed = panel.subscriptions.single()
        val name = "SYN443-Feed-Bounds-Ms"
        val combined = accessReply("v1;quota=spent;expires=1400", 204)
        val valid = "v1;quota=200;expires=100"
        fun Reply.bounded(value: String = valid) = copy(headers = headers + (name to listOf(value)))
        fun read(reply: Reply, begin: Long = 1_200_000L) =
            LocalSubscriptionRefresh.observe(panel, feed, reply, 1_200_300L, 5000, begin)
        val reply = combined.withAge("200").bounded()
        val bounds = checkNotNull(read(reply).bounds)
        assertEquals(1_199_800L, bounds.quotaAt)
        assertEquals(1_199_900L, bounds.expiryAt)
        val rollback = checkNotNull(read(reply, 1_200_301).bounds)
        assertEquals(0L, rollback.quotaAt)
        assertEquals(0L, rollback.expiryAt)
        assertNull(read(combined.withAge("200")).bounds)
        val oneUnknown = checkNotNull(read(combined.bounded("v1;quota=unknown;expires=0")).bounds)
        assertEquals(0L, oneUnknown.quotaAt)
        assertEquals(1_200_000L, oneUnknown.expiryAt)
        val limit = combined.bounded("v1;quota=604800000;expires=604800000").withAge("604800000")
        assertEquals(0L, checkNotNull(read(limit).bounds).expiryAt)
        for (invalid in listOf(
            reply.copy(headers = reply.headers + (name to listOf(valid, valid))),
            reply.copy(headers = reply.headers + (name.lowercase() to listOf(valid))),
            reply.copy(headers = reply.headers + ("Subscription-Userinfo" to listOf("expire=1"))),
            combined.bounded(), combined.bounded().withAge("100"),
            combined.bounded("v1;quota=unknown;expires=200").withAge("200"),
            combined.bounded("v1;quota=604800001;expires=0").withAge("604800001"),
            accessReply("v1;quota=ok;expires=1400").bounded().withAge("200"),
            accessReply("v1;quota=unknown;expires=1400", 503).bounded().withAge("200"),
            accessReply("v1;quota=spent;expires=0", 204).bounded().withAge("200"),
            accessReply("v1;quota=unknown;expires=1000", 204).bounded().withAge("200"),
            reply.copy(body = byteArrayOf(1)),
        )) {
            assertThrows(IllegalArgumentException::class.java) { read(invalid) }
        }
        for (bad in listOf("v2;quota=200;expires=100", "v1;quota=0200;expires=100",
            "v1;quota=200;expires=-1", "v1;expires=100;quota=200", "$valid ", "$valid,$valid")) {
            assertThrows(IllegalArgumentException::class.java) { read(combined.bounded(bad).withAge("200")) }
        }
        assertThrows(IllegalArgumentException::class.java) {
            LocalSubscriptionRefresh.validate(combined.bounded("v1;quota=unknown;expires=0"), false, 1200, 0)
        }
        assertEquals("denied", read(reply.copy(status = 410)).result)
    }

    @Test fun freshPanelSpentBlocksDespiteStaleOrUnknownExpiry() {
        val panel = plan()
        val direct = panel.subscription(0, LocalSubscription.DIRECT)
        val feed = panel.subscriptions.single()
        for ((index, age) in listOf("100001", "unknown").withIndex()) {
            val start = 1_200_000L + index * 1_000_000L
            val now = start / 1000
            journal().record(direct, 0, "ok", start - 100_000, 9000, mapOf(key to address()), quotaVerified = true)
            assertNotEquals(panel.digest, journal().project(panel, now).digest)
            val source = accessReply("v1;quota=spent;expires=${now - 1}", 204)
            val bounded = source.copy(headers = source.headers +
                ("SYN443-Feed-Bounds-Ms" to listOf("v1;quota=99999;expires=$age")))
            val reply = if (age == "unknown") bounded else bounded.withAge(age)
            val previous = checkNotNull(journal().due(feed, Long.MAX_VALUE))
            journal().save(panel, feed, LocalSubscriptionRefresh.observe(panel, feed, reply, start + 200, previous, start))

            val reopened = journal()
            assertEquals(9000L, reopened.due(feed, Long.MAX_VALUE))
            for (mode in listOf(panel, direct)) {
                assertEquals(mode.digest, reopened.project(mode, now).digest)
                assertEquals("exhausted", reopened.describe(mode, now).getJSONObject(0).getString("result"))
            }
        }
    }

    @Test fun freshPanelExpiryOnlyShortensDespiteStaleSpent() {
        val panel = plan()
        val direct = panel.subscription(0, LocalSubscription.DIRECT)
        val feed = panel.subscriptions.single()
        journal().record(direct, 0, "ok", 1_100_000, 9000, mapOf(key to address()), quotaVerified = true)
        val confirmed = journal().project(panel, 1100).digest
        assertNotEquals(panel.digest, confirmed)
        for ((index, expires) in listOf(1400L, 9900L).withIndex()) {
            val start = 1_200_000L + index * 1000L
            // Stale by 1 ms at request start, even though receipt is 200 ms later.
            val age = (start - 1_100_000L + 1).toString()
            val source = accessReply("v1;quota=spent;expires=$expires", 204).withAge(age)
            val reply = source.copy(headers = source.headers +
                ("SYN443-Feed-Bounds-Ms" to listOf("v1;quota=$age;expires=99999")))
            val previous = checkNotNull(journal().due(feed, Long.MAX_VALUE))
            journal().save(panel, feed, LocalSubscriptionRefresh.observe(panel, feed, reply, start + 200, previous, start))

            val reopened = journal()
            assertEquals(1400L, reopened.due(feed, Long.MAX_VALUE))
            val row = reopened.describe(panel, 1399).getJSONObject(0)
            assertNotEquals("exhausted", row.optString("result"))
            assertEquals(1_100_000L, row.getLong("updatedAt"))
            assertEquals(confirmed, reopened.project(panel, 1399).digest)
            val future = futureJournal()
            assertEquals(panel.digest, future.project(panel, 1400).digest)
            assertEquals("expired", future.describe(panel, 1400).getJSONObject(0).getString("result"))
            assertEquals(panel.digest, future.project(panel, 1399).digest)
        }
    }

    @Test fun panelQuotaRenewalSurvivesModeChanges() {
        fun link(host: String) = "vless://" + UUID(2, 2) + "@" + host + ":443?security=tls#hop2"
        val slot = LocalRoutePlan.sha256(link("_"))
        val panel = LocalRoutePlan.parse(document { it.getJSONArray("slots").getJSONObject(0).put("key", slot) }.toString())
        val direct = panel.subscription(0, "direct")
        val store = journal()
        fun source(at: Long, plan: LocalRoutePlan, reply: Reply) {
            val feed = plan.subscriptions.single()
            val previous = checkNotNull(store.due(feed, Long.MAX_VALUE))
            store.save(plan, feed, LocalSubscriptionRefresh.observe(plan, feed, reply, at * 1000, previous))
        }
        fun device(at: Long, used: Int, expires: Int) = source(at, direct, Reply(200, mapOf(
            "subscription-userinfo" to listOf("upload=0;download=$used;total=10;expire=$expires")
        ), link(address()).toByteArray()))
        fun server(at: Long, quota: String, expires: Int, status: Int = 200) {
            val reply = accessReply("v1;quota=$quota;expires=$expires", status, slot)
            source(at, panel, if (status == 200) reply.withAge("0") else reply)
        }
        fun blocked(at: Long) {
            for (plan in listOf(panel, direct)) assertEquals(plan.digest, store.project(plan, at).digest)
        }
        device(10, 1, 120)
        val good = store.project(panel, 10).digest
        assertNotEquals(panel.digest, good)
        device(12, 10, 120)
        server(13, "unknown", 0)
        blocked(13)
        server(14, "ok", 0)
        assertEquals(good, store.project(panel, 14).digest)
        assertEquals(120L, store.due(panel.subscriptions.single(), Long.MAX_VALUE))
        // One response can report both an expired lease and a spent quota.
        server(16, "spent", 15, 204)
        server(17, "unknown", 300, 503)
        blocked(17)
        server(17, "ok", 0)
        blocked(17)
        server(18, "unknown", 300)
        blocked(18)
        source(19, panel, accessReply("v1;quota=ok;expires=300").withAge("0")) // wrong exit
        blocked(19)
        server(20, "ok", 300)
        assertEquals(good, store.project(panel, 20).digest)
        server(21, "unknown", 260, 503)
        assertEquals("failed", store.describe(panel, 21).getJSONObject(0).getString("result"))
        assertEquals(good, store.project(panel, 259).digest)
        blocked(260)
        server(21, "unknown", 500, 503)
        blocked(260)
        server(22, "unknown", 21, 204)
        device(23, 1, 0)
        blocked(23)
        device(24, 1, 400)
        assertEquals(good, store.project(panel, 24).digest)
        server(25, "unknown", 0, 410)
        blocked(25)
        assertNull(store.due(direct.subscriptions.single(), Long.MAX_VALUE))
    }

    @Test fun olderPanelCannotReplaceDirectEvidence() {
        val panel = plan()
        val direct = panel.subscription(0, "direct")
        val feed = panel.subscriptions.single()
        val fresh = accessReply("v1;quota=ok;expires=120")
        val local = mapOf(key to listOf(8, 8, 8, 8).joinToString("."))
        val store = journal()
        fun cached(start: Long, end: Long, reply: Reply) {
            val previous = checkNotNull(store.due(feed, Long.MAX_VALUE))
            val update = LocalSubscriptionRefresh.observe(panel, feed, reply, end, previous, start)
            // Read the encrypted state again on each commit, including after a mode switch.
            journal().save(panel, feed, update)
        }
        store.record(direct, 0, "ok", 10_000, 90, local)
        val recent = store.project(panel, 10).digest
        assertNotEquals(panel.digest, recent)
        cached(11_000, 13_000, fresh.withAge("1200")) // Older at request start, newer if measured from receipt.
        cached(13_000, 13_100, fresh.withAge("3000")) // Equal timestamps cannot establish freshness.
        assertEquals("panel_stale", store.describe(panel, 13).getJSONObject(0).getString("result"))
        cached(13_300, 13_200, fresh.withAge("0")) // Local clock went backwards during the request.
        assertEquals("panel_unverified", store.describe(panel, 13).getJSONObject(0).getString("result"))
        cached(13_400, 13_500, panelReply(key))
        cached(13_600, 13_700, fresh)
        val stale = store.describe(panel, 14).getJSONObject(0)
        assertEquals("panel_unverified", stale.getString("result"))
        assertEquals(10_000L, stale.getLong("updatedAt"))
        assertEquals(recent, store.project(panel, 14).digest)
        assertEquals(90L, store.due(feed, 13_700L + feed.minutes * 60_000L))
        cached(15_000, 15_100, fresh.withAge("4999"))
        val renewed = store.project(panel, 15).digest
        assertNotEquals(recent, renewed)
        assertNotEquals(panel.digest, renewed)
        assertEquals(120L, store.due(feed, Long.MAX_VALUE))

        store.record(direct, 0, "changed", 16_000, 20)
        store.record(panel, 0, "failed", 16_100)
        cached(16_200, 16_300, accessReply("v1;quota=unknown;expires=120", 503))
        store.record(panel, 0, "failed", 16_400)
        cached(17_000, 17_100, fresh.withAge("2000"))
        assertEquals(20L, store.due(feed, Long.MAX_VALUE))
        cached(17_200, 17_300, accessReply("v1;quota=ok;expires=0").withAge("0"))
        assertEquals("ok", store.describe(panel, 17).getJSONObject(0).getString("result"))
        assertEquals(20L, store.due(feed, Long.MAX_VALUE))
        assertEquals(panel.digest, store.project(panel, 20).digest)
        store.record(direct, 0, "exhausted", 18_000, 20)
        cached(19_000, 19_100, fresh.withAge("1500"))
        assertEquals("exhausted", store.describe(panel, 19).getJSONObject(0).getString("result"))
        store.record(direct, 0, "expired", 21_000, 20, reportedExpiry = 20)
        cached(22_000, 22_100, fresh.withAge("2000"))
        assertEquals(panel.digest, store.project(panel, 22).digest)
        cached(23_000, 23_100, fresh.withAge("0"))
        assertEquals(renewed, store.project(panel, 23).digest)
        store.record(direct, 0, "ok", 24_000, 120, local, evidenceTimeMs = 30_000)
        cached(25_000, 25_100, fresh.withAge("0"))
        assertEquals("panel_unverified", store.describe(panel, 25).getJSONObject(0).getString("result"))
        assertEquals(recent, store.project(panel, 25).digest)
        cached(26_000, 26_100, fresh.withAge("bad").copy(status = 410))
        assertNull(store.due(feed, Long.MAX_VALUE))
        assertEquals(panel.digest, store.project(panel, 26).digest)
    }

    @Test fun panelFreshnessStatusesPreserveCopyDeadlineAndSchedule() {
        val panel = plan()
        val direct = panel.subscription(0, "direct")
        val feed = panel.subscriptions.single()
        val period = feed.minutes * 60_000L
        val store = journal()
        store.record(direct, 0, "ok", 10_000, 9000, mapOf(key to listOf(8, 8, 8, 8).joinToString(".")))
        val saved = store.project(panel, 10).digest
        assertNotEquals(panel.digest, saved)
        val reply = accessReply("v1;quota=ok;expires=9900")
        fun attempt(at: Long, response: Reply) {
            val previous = checkNotNull(store.due(feed, at))
            store.save(panel, feed, LocalSubscriptionRefresh.observe(panel, feed, response, at, previous))
        }
        fun retained(at: Long, status: String) {
            val reopened = journal()
            val row = reopened.describe(panel, at / 1000).getJSONObject(0)
            assertEquals(status, row.getString("result"))
            assertTrue(row.getBoolean("hasConfirmedCopy"))
            assertEquals(10_000L, row.getLong("updatedAt"))
            assertEquals(saved, reopened.project(panel, at / 1000).digest)
            assertNull(reopened.due(feed, at + period - 1))
            assertEquals(9000L, reopened.due(feed, at + period))
            val future = futureJournal()
            assertEquals("expired", future.describe(panel, 9000).getJSONObject(0).getString("result"))
            assertEquals(panel.digest, future.project(panel, 9000).digest)
            assertEquals(panel.digest, future.project(panel, 8999).digest)
            assertEquals("expired", future.describe(panel, 8999).getJSONObject(0).getString("result"))
        }
        val first = 11_000L
        attempt(first, reply.withAge("1001"))
        retained(first, "panel_stale")
        attempt(first + period, reply)
        retained(first + period, "panel_unverified")
        val next = first + 2 * period
        attempt(next, reply.withAge("0"))
        val accepted = journal().describe(panel, next / 1000).getJSONObject(0)
        assertEquals("ok", accepted.getString("result"))
        assertEquals(next, accepted.getLong("updatedAt"))
        assertEquals(9900L, store.due(feed, next + period))
        assertNotEquals(saved, store.project(panel, next / 1000).digest)

        // Moving the clock behind a confirmed expiry cannot restore the removed copy.
        store.record(direct, 0, "expired", 9_901_000, 9900, reportedExpiry = 9900)
        attempt(9_800_000, reply.withAge("0"))
        val rolledBack = journal().describe(panel, 9800).getJSONObject(0)
        assertEquals("panel_unverified", rolledBack.getString("result"))
        assertEquals(next, rolledBack.getLong("updatedAt"))
        assertFalse(rolledBack.getBoolean("hasConfirmedCopy"))
        assertEquals(panel.digest, store.project(panel, 9800).digest)
    }

    private fun Reply.withPanelServer(server: String): Reply {
        val payload = JSONObject(body.decodeToString())
        payload.getJSONArray("exits").getJSONObject(0).put("server", server)
        return copy(body = payload.toString().toByteArray())
    }

    private fun scheduledObservation(plan: LocalRoutePlan, at: Long, reply: Reply,
                                     index: Int = 0, expected: String = "ok") {
        val feed = plan.subscriptions[index]
        val previous = checkNotNull(journal().due(feed, at))
        val update = LocalSubscriptionRefresh.observe(plan, feed, reply, at, previous)
        assertEquals(expected, update.result)
        journal().save(plan, feed, update)
    }

    private fun reimportWithDifferentSourceHash(base: LocalRoutePlan): LocalRoutePlan {
        val copy = JSONObject(base.raw)
        // The source fingerprint covers the complete export, including unrelated route edits.
        copy.getJSONObject("local_routes").put("source_sha256", LocalRoutePlan.sha256("changed fixture revision"))
        return LocalRoutePlan.parse(copy.toString()).also { assertNotEquals(base.digest, it.digest) }
    }

    @Test fun directAdmissionSurvivesReimportWithoutCarryingOverAddresses() {
        val original = twoSources(60, 1440)
        val direct = original.subscription(0, LocalSubscription.DIRECT)
        val imported = reimportWithDifferentSourceHash(original)
        val selected = imported.subscription(0, LocalSubscription.DIRECT)
        val start = 1_800_000_000_000L
        val hour = 3_600_000L
        for (answered in listOf(false, true)) {
            val directory = folder.newFolder()
            var tick = 7_000_000L
            fun open() = LocalSubscriptionJournal(directory, { 19 }, { tick }) { secret }

            assertTrue(open().admit(direct, 0, start, dispatchElapsedMs = tick))
            val at = if (answered) {
                tick += 250L
                open().record(direct, 0, "ok", start + 250L, patch = mapOf(key to address()), attemptElapsedMs = tick)
                start + 250L
            } else start

            // Reopen after either a completed read or process death just after dispatch.
            tick += 1_000L
            val now = at + 1_000L
            if (answered) assertNotEquals(direct.digest, open().project(direct, now / 1000).digest)
            for (plan in listOf(imported, selected)) {
                assertEquals(plan.digest, open().project(plan, now / 1000).digest)
            }
            val provider = selected.subscriptions[0]
            assertEquals(hour - 1_000L, checkNotNull(open().poll(provider, now)).timing.delayMs)
            assertFalse(open().admit(selected, 0, now, dispatchElapsedMs = tick))

            // A successful reservation and write for an independent slot must retain this fence.
            assertTrue(open().admit(imported, 1, now, dispatchElapsedMs = tick))
            open().record(imported, 1, "failed", now, attemptElapsedMs = tick)
            tick += hour - 1_001L
            assertEquals(1L, checkNotNull(open().poll(provider, at + hour - 1)).timing.delayMs)
            assertFalse(open().admit(selected, 0, at + hour - 1, dispatchElapsedMs = tick))
            tick++
            assertTrue(open().admit(selected, 0, at + hour, dispatchElapsedMs = tick))
        }
    }

    @Test fun revokedReaderSurvivesReimportInBothSourceModes() {
        val original = twoSources(60, 1440)
        val imported = reimportWithDifferentSourceHash(original)
        val selected = imported.subscription(0, LocalSubscription.DIRECT)
        val at = 1_800_000_000_000L
        for (source in listOf(original, original.subscription(0, LocalSubscription.DIRECT))) {
            val directory = folder.newFolder()
            fun open() = LocalSubscriptionJournal(directory) { secret }
            val gone = LocalSubscriptionRefresh.observe(source, source.subscriptions[0],
                panelReply(key).copy(status = 410, body = byteArrayOf()), at, 0L)
            assertEquals("denied", gone.result)
            open().record(source, 0, gone)

            fun verify(now: Long) {
                for (plan in listOf(imported, selected)) {
                    assertEquals("denied", open().describeAt(plan, now).getJSONObject(0).getString("result"))
                    assertNull(open().poll(plan.subscriptions[0], now))
                    assertEquals(listOf(1), open().schedule(plan, now).map { it.slot })
                    assertFalse(open().admit(plan, 0, now))
                }
            }
            verify(at + 1)
            assertTrue(open().admit(imported, 1, at + 2))
            open().record(imported, 1, "failed", at + 3)
            verify(at + 86_400_000L)
        }
    }

    @Test fun legacyReplacementIsIdempotentAndPreservesCurrentProjection() {
        val previous = twoSources(60, 1440).subscription(0, LocalSubscription.DIRECT)
        val replacement = reimportWithDifferentSourceHash(previous)
        val now = 1_800_000_000_000L
        val patch = mapOf(key to address())
        val old = JSONObject().put("mode", "direct").put("result", "ok")
            .put("attempt", now).put("updatedAt", now).put("addresses", JSONObject(patch))
        val denied = JSONObject().put("mode", "panel").put("result", "denied").put("attempt", now)
        val payload = JSONObject().put(previous.subscriptions[0].id, old)
            .put(previous.subscriptions[1].id, denied).toString().toByteArray()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, secret)
            updateAAD("syn443/approved-addresses/v1".toByteArray())
        }
        val record = File(folder.root, "vpn-local-addresses.enc")
        val legacy = cipher.iv + cipher.doFinal(payload)
        record.writeBytes(legacy)
        val expected = previous.withAddresses(mapOf(0 to patch)).digest
        assertNotEquals(previous.digest, expected)
        assertEquals(expected, journal().project(previous, now / 1000).digest)
        // Unmarked legacy rows can be attributed only by the exact installed document.
        assertTrue(checkNotNull(journal().poll(replacement.subscriptions[0], now + 1)).timing.firstAttempt)
        assertTrue(checkNotNull(journal().poll(replacement.subscriptions[1], now + 1)).timing.firstAttempt)

        journal().prepareReplacement(previous)
        val upgraded = record.readBytes()
        assertFalse(legacy.contentEquals(upgraded))
        // Simulate process death before replacing the separate route file.
        assertEquals(expected, journal().project(previous, now / 1000).digest)
        assertNull(journal().poll(previous.subscriptions[1], now + 1))
        journal().prepareReplacement(previous)
        assertTrue(upgraded.contentEquals(record.readBytes()))
        assertEquals(replacement.digest, journal().project(replacement, now / 1000).digest)
        assertEquals(3_599_999L, checkNotNull(journal().poll(replacement.subscriptions[0], now + 1)).timing.delayMs)
        assertNull(journal().poll(replacement.subscriptions[1], now + 1))
    }

    @Test fun readerAndProviderRestrictionsFollowTheirOwnIdentity() {
        val original = plan()
        val direct = original.subscription(0, LocalSubscription.DIRECT)
        val at = 1_800_000_000_000L
        val nextToken = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { (it + 5).toByte() })
        fun changed(reader: Boolean, provider: Boolean) = LocalRoutePlan.parse(document { row ->
            if (reader) row.getJSONObject("panel").put("token", nextToken)
            if (provider) row.getJSONObject("direct").put("url", "$path/replacement")
        }.toString())
        val readerOnly = changed(true, false)
        val providerOnly = changed(false, true)
        val both = changed(true, true)

        journal().record(direct, 0, "exhausted", at, at / 1000 + 86_400L)
        journal().prepareReplacement(direct)
        val sameProvider = readerOnly.subscription(0, LocalSubscription.DIRECT)
        assertEquals(3_599_999L, checkNotNull(journal().poll(sameProvider.subscriptions.single(), at + 1)).timing.delayMs)
        assertFalse(journal().admit(sameProvider, 0, at + 1))
        assertTrue(journal().describeAt(sameProvider, at + 1).getJSONObject(0).getBoolean("quotaBlocked"))
        for (replacement in listOf(providerOnly, both)) {
            val next = replacement.subscription(0, LocalSubscription.DIRECT)
            val row = journal().describeAt(next, at + 1).getJSONObject(0)
            assertFalse(row.has("quotaBlocked"))
            assertFalse(row.has("effectiveUntilSeconds"))
            assertTrue(checkNotNull(journal().poll(next.subscriptions.single(), at + 1)).timing.firstAttempt)
        }

        for (source in listOf(original, direct)) {
            val directory = folder.newFolder()
            fun open() = LocalSubscriptionJournal(directory) { secret }
            val feed = source.subscriptions.single()
            val gone = LocalSubscriptionRefresh.observe(source, feed, Reply(410, emptyMap(), byteArrayOf()), at, 0L)
            assertEquals("denied", gone.result)
            open().record(source, 0, gone)
            open().prepareReplacement(source)
            val retained = if (feed.isPanel) providerOnly else readerOnly
            val released = if (feed.isPanel) readerOnly else providerOnly
            for (mode in listOf(LocalSubscription.PANEL, LocalSubscription.DIRECT)) {
                val blocked = retained.subscription(0, mode)
                assertNull(open().poll(blocked.subscriptions.single(), at + 1))
                assertFalse(open().admit(blocked, 0, at + 1))
                for (other in listOf(released, both)) {
                    val next = other.subscription(0, mode)
                    assertTrue(checkNotNull(open().poll(next.subscriptions.single(), at + 1)).timing.firstAttempt)
                }
            }
        }

        // A 410 for the reader must not hide an expiry observed by its
        // replacement, even before the replacement has stored a response.
        val expiry = at / 1000 + 100L
        val directory = folder.newFolder()
        fun afterRestart() = LocalSubscriptionJournal(directory) { secret }
        val patch = mapOf(key to address())
        afterRestart().record(direct, 0, "ok", at, expiry, patch, reportedExpiry = expiry)
        afterRestart().record(original, 0, "denied", at + 1)
        afterRestart().prepareReplacement(original, readerOnly)
        assertEquals("expired", afterRestart().describeAt(readerOnly, expiry * 1000)
            .getJSONObject(0).getString("result"))
        assertNull(afterRestart().poll(original.subscriptions.single(), at + 2))
        assertEquals("expired", afterRestart().describeAt(readerOnly, at + 2)
            .getJSONObject(0).getString("result"))
        afterRestart().record(sameProvider, 0, "ok", at + 3, expiry, patch, reportedExpiry = expiry)
        assertEquals(sameProvider.digest, afterRestart().project(sameProvider, at / 1000).digest)
        assertNull(afterRestart().poll(original.subscriptions.single(), at + 4))
        afterRestart().record(sameProvider, 0, "ok", at + 5, expiry + 1, patch, reportedExpiry = expiry + 1)
        assertNotEquals(sameProvider.digest, afterRestart().project(sameProvider, at / 1000).digest)
    }

    @Test fun movedProviderKeepsDailyPauseAcrossReplacementAndReboot() {
        val first = twoSources(1440, 60).subscription(0, LocalSubscription.DIRECT)
        // The intermediate profile has only B. On return A moves to the second slot
        // and asks for an hourly interval while the original daily pause is live.
        val middle = JSONObject(first.raw)
        middle.getJSONObject("local_routes").apply {
            put("source_sha256", LocalRoutePlan.sha256("intermediate profile"))
            getJSONArray("subscriptions").remove(0)
        }
        val onlyB = LocalRoutePlan.parse(middle.toString())
        val reordered = JSONObject(reimportWithDifferentSourceHash(twoSources(60, 60)).raw)
        val rows = reordered.getJSONObject("local_routes").getJSONArray("subscriptions")
        rows.put(rows.remove(0))
        val returned = LocalRoutePlan.parse(reordered.toString()).subscription(1, LocalSubscription.DIRECT)
        val provider = returned.subscriptions[1]
        assertTrue(first.subscriptions[0].expected == provider.expected)

        val start = 1_800_000_000_000L
        val hour = 3_600_000L
        val day = 24 * hour
        var boot = 27
        var tick = 7_000_000L
        fun open() = LocalSubscriptionJournal(folder.root, { boot }, { tick }) { secret }
        assertTrue(open().admit(first, 0, start, dispatchElapsedMs = tick))
        open().record(first, 0, "ok", start, patch = mapOf(key to address()), attemptElapsedMs = tick)
        assertNotEquals(first.digest, open().project(first, start / 1000).digest)
        open().prepareReplacement(first)

        tick += 60_000L
        assertTrue(open().admit(onlyB, 0, start + 60_000L, dispatchElapsedMs = tick))
        open().record(onlyB, 0, "failed", start + 60_000L, attemptElapsedMs = tick)
        open().prepareReplacement(onlyB)
        tick += 2 * hour - 60_000L
        val rollback = start - hour
        assertEquals(returned.digest, open().project(returned, rollback / 1000).digest)
        assertEquals(day - 2 * hour, checkNotNull(open().poll(provider, rollback)).timing.delayMs)
        assertEquals(day - 2 * hour, open().schedule(returned, rollback).single { it.slot == 1 }.delayMs)
        assertFalse(open().admit(returned, 1, rollback, dispatchElapsedMs = tick))

        // After reboot the saved wall timestamp takes over from the old elapsed clock.
        boot++
        tick = 5_000L
        val justBefore = start + day - 1
        assertEquals(1L, checkNotNull(open().poll(provider, justBefore)).timing.delayMs)
        assertFalse(open().admit(returned, 1, justBefore, dispatchElapsedMs = tick))
        tick++
        assertTrue(open().admit(returned, 1, start + day, dispatchElapsedMs = tick))
        open().record(returned, 1, "failed", start + day, attemptElapsedMs = tick)
        assertEquals(hour, checkNotNull(open().poll(provider, start + day)).timing.delayMs)
        assertEquals(returned.digest, open().project(returned, (start + day) / 1000).digest)

        // Real elapsed time allowed the new hourly reservation on a clock
        // set back before the original daily attempt. Reboot before its reply.
        val directory = folder.newFolder()
        fun interrupted() = LocalSubscriptionJournal(directory, { boot }, { tick }) { secret }
        interrupted().record(first, 0, "failed", start, attemptElapsedMs = tick)
        tick += day
        assertTrue(interrupted().admit(returned, 1, rollback, dispatchElapsedMs = tick))
        boot++
        tick = 2_000L
        val next = rollback + hour
        assertEquals(1L, checkNotNull(interrupted().poll(provider, next - 1)).timing.delayMs)
        val pending = interrupted().describeAt(returned, next - 1).getJSONObject(1)
        assertEquals(next, pending.getLong("nextAttemptAtMs"))
        assertEquals(next, pending.getLong("directAllowedAtMs"))
        assertFalse(interrupted().admit(returned, 1, next - 1, dispatchElapsedMs = tick))
        assertTrue(interrupted().admit(returned, 1, next, dispatchElapsedMs = tick + 1))
    }

    @Test fun interruptedDailyReadShowsTheInheritedDeadlineAfterReboot() {
        val at = 1_800_000_000_000L
        val day = 86_400_000L
        for (mode in listOf(LocalSubscription.DIRECT, LocalSubscription.PANEL)) {
            val directory = folder.newFolder()
            val old = twoSources(1440, 60).subscription(0, mode)
            val shorter = reimportWithDifferentSourceHash(twoSources(60, 60)).subscription(0, mode)
            fun open(boot: Int) = LocalSubscriptionJournal(directory, { boot }, { 7_000L }) { secret }
            assertTrue(open(4).admit(old, 0, at, dispatchElapsedMs = 7_000L))
            open(4).prepareReplacement(old, shorter)
            val now = at + 3_600_000L
            val row = open(5).describeAt(shorter, now).getJSONObject(0)
            assertEquals(at, row.getLong("unconfirmedAtMs"))
            assertEquals(at + day, row.getLong("nextAttemptAtMs"))
            if (mode == LocalSubscription.DIRECT) assertEquals(at + day, row.getLong("directAllowedAtMs"))
            assertFalse(open(5).admit(shorter, 0, at + day - 1))
            assertTrue(open(5).admit(shorter, 0, at + day))
        }
    }

    @Test fun unrelatedReplacementsRetireOldTimersWithoutDiscardingRestrictions() {
        val at = 1_800_000_000_000L
        val month = 31 * 86_400_000L
        val original = twoSources(60, 1440)
        journal().record(original, 0, "denied", at)
        journal().record(original, 1, "exhausted", at + 1)
        val file = File(folder.root, "vpn-local-addresses.enc")
        fun alternate(index: Int) = LocalRoutePlan.parse(document { row ->
            row.getJSONObject("direct").put("url", "$path/unrelated/$index")
            row.getJSONObject("panel").put("token", Base64.getUrlEncoder().withoutPadding()
                .encodeToString(ByteArray(32) { (it + index + 10).toByte() }))
        }.toString()).subscription(0, LocalSubscription.DIRECT)
        var size = 0L
        repeat(24) { n ->
            val swap = alternate(n)
            val time = at + (n + 1) * month
            assertTrue(journal().admit(swap, 0, time))
            journal().record(swap, 0, "ok", time + 1, patch = mapOf(key to address()))
            if (n == 0) size = file.length()
            assertTrue(file.length() <= size + 96L)
        }
        val returned = reimportWithDifferentSourceHash(original)
        val now = at + 25 * month
        assertNull(journal().poll(returned.subscriptions[0], now))
        assertTrue(journal().describeAt(returned, now).getJSONObject(1).getBoolean("quotaBlocked"))
        assertTrue(checkNotNull(journal().poll(alternate(0).subscriptions.single(), now)).timing.firstAttempt)
        assertEquals(returned.digest, journal().project(returned, now / 1000).digest)
    }

    @Test fun damagedJournalAllowsOfflineReplacementButNeverARead() {
        val old = plan()
        val offline = LocalRoutePlan.parse(LocalRoutePlanTest().document().toString())
        assertTrue(offline.subscriptions.isEmpty())
        val file = File(folder.root, "vpn-local-addresses.enc")
        val damaged = byteArrayOf(1, 2, 3)
        file.writeBytes(damaged)
        journal().prepareReplacement(old, offline)
        assertEquals(offline.digest, journal().project(offline).digest)
        assertThrows(IllegalArgumentException::class.java) { journal().prepareReplacement(offline, old) }
        assertThrows(IllegalArgumentException::class.java) { journal().admit(old, 0, 1000L) }
        assertTrue(file.readBytes().contentEquals(damaged))
    }

    @Test fun reimportedLimitsRequireFreshPanelRenewalWithoutOldAddresses() {
        val original = plan()
        val direct = original.subscription(0, LocalSubscription.DIRECT)
        val panel = reimportWithDifferentSourceHash(original)
        val accepted = 1_800_000_000_000L
        val hour = 3_600_000L
        val spent = accepted + hour
        val limit = accepted / 1000 + 43_200L
        val extended = limit + 86_400L
        val oldAddress = listOf(8, 8, 8, 8).joinToString(".")
        journal().record(direct, 0, "ok", accepted, extended, mapOf(key to oldAddress), quotaVerified = true)
        assertNotEquals(direct.digest, journal().project(direct, accepted / 1000).digest)
        val denial = Reply(204, mapOf("subscription-userinfo" to
            listOf("upload=1;download=9;total=10;expire=$limit")), byteArrayOf())
        scheduledObservation(direct, spent, denial, expected = "exhausted")
        assertEquals(accepted, journal().describeAt(direct, spent).getJSONObject(0).getLong("updatedAt"))
        journal().prepareReplacement(direct)

        fun restricted(at: Long) {
            val row = journal().describeAt(panel, at).getJSONObject(0)
            assertEquals("exhausted", row.getString("result"))
            assertTrue(row.getBoolean("quotaBlocked"))
            assertEquals(limit, row.getLong("effectiveUntilSeconds"))
            assertEquals(0L, row.getLong("updatedAt"))
            assertFalse(row.has("usage"))
            assertEquals(limit, checkNotNull(journal().poll(panel.subscriptions.single(), at)).previousSeconds)
            assertEquals(panel.digest, journal().project(panel, at / 1000).digest)
        }
        restricted(spent + 1)
        val renewed = accessReply("v1;quota=ok;expires=$extended")
        val staleAt = spent + 60_000L
        // A valid document measured just before exhaustion cannot undo the later restriction.
        scheduledObservation(panel, staleAt, renewed.withAge("60001"))
        restricted(staleAt)
        val freshAt = staleAt + hour
        scheduledObservation(panel, freshAt, renewed.withAge("1000"))
        val row = journal().describeAt(panel, freshAt).getJSONObject(0)
        assertEquals("ok", row.getString("result"))
        assertFalse(row.has("quotaBlocked"))
        assertEquals(extended, row.getLong("effectiveUntilSeconds"))
        assertEquals(freshAt, row.getLong("updatedAt"))
        val expected = panel.withAddresses(mapOf(0 to mapOf(key to address())))
        assertEquals(expected.digest, journal().project(panel, freshAt / 1000).digest)
    }

    @Test fun movedSourceCannotOverlapByReaderOrProviderDuringRetirement(): Unit = runBlocking {
        val gate = io.syn443.android.vpn.LocalSubscriptionGate()
        val previous = twoSources()
        val source = previous.subscriptions[0]
        fun replacement(keepReader: Boolean): LocalSubscription {
            val root = JSONObject(previous.raw)
            val rows = root.getJSONObject("local_routes").getJSONArray("subscriptions")
            val next = rows.getJSONObject(1)
            rows.getJSONObject(0).getJSONObject("direct").put("url", "$path/replaced")
            rows.getJSONObject(0).getJSONObject("panel").put("token", Base64.getUrlEncoder().withoutPadding()
                .encodeToString(ByteArray(32) { (it + 3).toByte() }))
            if (keepReader) next.getJSONObject("panel").put("token", token)
            else next.getJSONObject("direct").put("url", path)
            return LocalRoutePlan.parse(root.toString()).subscription(1, LocalSubscription.DIRECT).subscriptions[1]
        }
        val release = CompletableDeferred<Unit>()
        val pending = async(start = CoroutineStart.UNDISPATCHED) {
            gate.withSource(source) { release.await(); true }
        }
        try {
            val byProvider = replacement(false)
            val byReader = replacement(true)
            assertNotEquals(source.id, byProvider.id)
            assertNotEquals(source.id, byReader.id)
            for (conflict in listOf(byProvider, byReader, source)) {
                assertEquals(false, gate.withSource(conflict) { error("overlapping refresh") })
            }
            // Failed reservations must not hold either half of the sibling's pair.
            assertEquals(true, gate.withSource(previous.subscriptions[1]) { true })
        } finally {
            release.complete(Unit)
        }
        assertEquals(true, pending.await())
        val stopped = async(start = CoroutineStart.UNDISPATCHED) {
            gate.withSource(source) { CompletableDeferred<Unit>().await(); true }
        }
        stopped.cancel()
        stopped.join()
        assertNull(gate.withSource(replacement(true)) { null })
        try {
            gate.withSource(replacement(false)) { error("fixture interrupted") }
            throw AssertionError("exception missing")
        } catch (_: IllegalStateException) {
            // The reservation ends even when the response cannot be processed.
        }
        assertEquals(true, gate.withSource(source) { true })
    }

    @Test fun timingAndLimitEvidenceStaysWithTheCorrectSource() {
        val panel = twoSources(60, 1440)
        val direct = panel.subscription(0, LocalSubscription.DIRECT)
        val hour = 3_600_000L
        val accepted = 1_800_000_000_123L
        val dailyAt = accepted + 375
        val original = accepted / 1000 + 86_400
        val shorter = original - 43_200
        val extended = original + 86_400

        fun evidence(row: JSONObject, result: String, updated: Long, attempt: Long?,
                     until: Long? = null, blocked: Boolean = false) {
            assertEquals(result, row.getString("result"))
            assertEquals(updated, row.getLong("updatedAt"))
            if (attempt == null) assertFalse(row.has("attemptedAtMs"))
            else assertEquals(attempt, row.get("attemptedAtMs"))
            if (until == null) assertFalse(row.has("effectiveUntilSeconds"))
            else assertEquals(until, row.getLong("effectiveUntilSeconds"))
            if (blocked) assertEquals(true, row.get("quotaBlocked"))
            else assertFalse(row.has("quotaBlocked"))
        }
        fun hourly(plan: LocalRoutePlan, at: Long): JSONObject {
            val rows = journal().describe(plan, at / 1000)
            evidence(rows.getJSONObject(1), "ok", dailyAt, dailyAt)
            return rows.getJSONObject(0)
        }

        scheduledObservation(panel, accepted, accessReply("v1;quota=ok;expires=$original").withAge("17"))
        evidence(journal().describe(panel, accepted / 1000).getJSONObject(1), "waiting", 0L, null)
        scheduledObservation(panel, dailyAt, panelReply(panel.subscriptions[1].expected.single()), index = 1)
        evidence(hourly(panel, dailyAt), "ok", accepted, accepted, original)

        val failed = accepted + hour
        scheduledObservation(panel, failed, accessReply("v1;quota=unknown;expires=$shorter", 503).withAge("29"),
            expected = "failed")
        evidence(hourly(panel, failed), "failed", accepted, failed, shorter)
        evidence(hourly(direct, failed), "waiting", accepted, null, shorter)

        val spent = failed + 500
        val limits = mapOf("subscription-userinfo" to listOf("upload=1;download=9;total=10;expire=$shorter"))
        scheduledObservation(direct, spent, Reply(204, limits, byteArrayOf()), expected = "exhausted")
        evidence(hourly(direct, spent), "exhausted", accepted, spent, shorter, blocked = true)
        evidence(hourly(panel, spent), "exhausted", accepted, null, shorter, blocked = true)

        // Replacing a source at the same position must not transfer its history.
        val changed = JSONObject(panel.raw)
        changed.getJSONObject("local_routes").getJSONArray("subscriptions").getJSONObject(0)
            .getJSONObject("direct").put("url", "$path/replacement")
        evidence(hourly(LocalRoutePlan.parse(changed.toString()), spent), "waiting", 0L, null)

        val renewed = spent + 1_000
        scheduledObservation(panel, renewed, accessReply("v1;quota=ok;expires=$extended").withAge("15"))
        evidence(hourly(panel, renewed), "ok", renewed, renewed, extended)
        val exhausted = renewed + hour
        scheduledObservation(panel, exhausted, accessReply("v1;quota=spent;expires=0", 204).withAge("0"),
            expected = "exhausted")
        evidence(hourly(panel, exhausted), "exhausted", renewed, exhausted, extended, blocked = true)
        val denied = exhausted + hour
        scheduledObservation(panel, denied, Reply(410, emptyMap(), byteArrayOf()), expected = "denied")
        evidence(hourly(panel, denied), "denied", renewed, denied)
        evidence(hourly(direct, denied), "denied", renewed, null)
    }

    @Test fun panelRenewalRejectsRollbackAcrossScheduledReadsAndRestarts() {
        val hour = 3_600_000L
        val start = 900_000L
        val directAt = 1_000_000L
        val acceptedAt = 1_060_000L
        val observedAt = acceptedAt - 10_000L
        val expires = (acceptedAt + 4 * hour) / 1000
        fun link(host: String) = "vless://" + UUID(2, 2) + "@" + host + ":443?security=tls#hop2"
        val firstKey = LocalRoutePlan.sha256(link("_"))
        val document = JSONObject(twoSources(60, 1440).raw)
        document.getJSONObject("local_routes").getJSONArray("subscriptions").getJSONObject(0)
            .getJSONArray("slots").getJSONObject(0).put("key", firstKey)
        val initial = LocalRoutePlan.parse(document.toString())
        val direct = initial.subscription(0, LocalSubscription.DIRECT)
        val panel = direct.subscription(0, LocalSubscription.PANEL)
        val hourly = panel.subscriptions[0]
        val daily = panel.subscriptions[1]
        val dailyKey = daily.expected.single()
        val alternate = listOf(8, 8, 8, 8).joinToString(".")
        val sibling = mapOf(dailyKey to address())

        // An old panel can still initialize each independent source without an age.
        scheduledObservation(initial, start, panelReply(firstKey))
        scheduledObservation(initial, start, panelReply(dailyKey), index = 1)
        scheduledObservation(direct, directAt, Reply(200, mapOf(
            "subscription-userinfo" to listOf("upload=0;download=1;total=10;expire=90000")
        ), link(alternate).toByteArray()))
        val both = panel.withAddresses(mapOf(0 to mapOf(firstKey to alternate), 1 to sibling)).digest
        assertEquals(both, journal().project(panel, directAt / 1000).digest)
        scheduledObservation(panel, acceptedAt, accessReply("v1;quota=ok;expires=$expires", slot = firstKey)
            .withAge((acceptedAt - observedAt).toString()))
        val confirmed = panel.withAddresses(mapOf(0 to mapOf(firstKey to address()), 1 to sibling)).digest
        val dailyOnly = panel.withAddresses(mapOf(1 to sibling)).digest
        assertNotEquals(both, confirmed)
        assertEquals(confirmed, journal().project(panel, acceptedAt / 1000).digest)

        // A valid update for this exact slot, with a different server and a longer lease.
        val candidate = accessReply("v1;quota=ok;expires=90000", slot = firstKey).withPanelServer(alternate)
        fun rejected(period: Int, observed: Long?, status: String) {
            val at = acceptedAt + period * hour
            assertNull(journal().due(hourly, at - 1))
            assertEquals(expires, journal().due(hourly, at))
            val response = if (observed == null) candidate else candidate.withAge((at - observed).toString())
            scheduledObservation(panel, at, response)
            val reopened = journal()
            val rows = reopened.describe(panel, at / 1000)
            val row = rows.getJSONObject(0)
            assertEquals(status, row.getString("result"))
            assertEquals(acceptedAt, row.getLong("updatedAt"))
            val active = at / 1000 < expires
            assertEquals(active, row.optBoolean("hasConfirmedCopy"))
            assertEquals(if (active) confirmed else dailyOnly, reopened.project(panel, at / 1000).digest)
            assertEquals(expires, reopened.due(hourly, at + hour))
            assertEquals("ok", rows.getJSONObject(1).getString("result"))
            assertEquals(start, rows.getJSONObject(1).getLong("updatedAt"))
            assertEquals(listOf(LocalSubscriptionTiming(0, 60, hour, false),
                LocalSubscriptionTiming(1, 1440, start + 24 * hour - at, false)), reopened.schedule(panel, at))
        }
        rejected(1, directAt - 1, "panel_stale")
        rejected(2, observedAt - 1, "panel_stale")
        rejected(3, null, "panel_unverified")
        assertEquals(confirmed, journal().project(panel, expires - 1).digest)
        rejected(4, directAt - 1, "expired")
        rejected(5, observedAt - 1, "expired")

        val renewedAt = acceptedAt + 6 * hour
        scheduledObservation(panel, renewedAt, candidate.withAge("0"))
        val restored = journal().describe(panel, renewedAt / 1000).getJSONObject(0)
        assertEquals("ok", restored.getString("result"))
        assertEquals(renewedAt, restored.getLong("updatedAt"))
        assertEquals(90_000L, journal().due(hourly, renewedAt + hour))
        assertEquals(both, journal().project(panel, renewedAt / 1000).digest)
        val dailyAt = start + 24 * hour
        assertNull(journal().due(daily, dailyAt - 1))
        assertEquals(0L, journal().due(daily, dailyAt))
        val prior = journal().schedule(panel, dailyAt).first()
        val rotated = listOf(9, 9, 9, 9).joinToString(".")
        scheduledObservation(panel, dailyAt, panelReply(dailyKey).withPanelServer(rotated), index = 1)
        assertEquals(listOf(prior, LocalSubscriptionTiming(1, 1440, 24 * hour, false)),
            journal().schedule(panel, dailyAt))
        assertEquals(renewedAt, journal().describe(panel, dailyAt / 1000).getJSONObject(0).getLong("updatedAt"))
        val independent = panel.withAddresses(mapOf(0 to mapOf(firstKey to alternate), 1 to mapOf(dailyKey to rotated)))
        assertEquals(independent.digest, journal().project(panel, dailyAt / 1000).digest)
    }

    @Test fun stalePanelSuccessCannotClearNewerSpentQuota() {
        val panel = plan()
        val direct = panel.subscription(0, LocalSubscription.DIRECT)
        val feed = panel.subscriptions.single()
        val hour = feed.minutes * 60_000L
        val acceptedAt = 1_100_000L
        val deniedAt = acceptedAt + hour
        val spentAt = deniedAt - 10_000L
        journal().record(direct, 0, "ok", 1_000_000, 90_000, mapOf(key to address()), quotaVerified = true)
        val ok = accessReply("v1;quota=ok;expires=90000")
        scheduledObservation(panel, acceptedAt, ok.withAge("0"))
        val good = journal().project(panel, acceptedAt / 1000).digest
        assertNotEquals(panel.digest, good)
        scheduledObservation(panel, deniedAt, accessReply("v1;quota=spent;expires=0", 204).withAge("10000"),
            expected = "exhausted")
        fun blocked(at: Long) {
            val reopened = journal()
            for (mode in listOf(panel, direct)) {
                val row = reopened.describe(mode, at / 1000).getJSONObject(0)
                assertEquals("exhausted", row.getString("result"))
                assertEquals(acceptedAt, row.getLong("updatedAt"))
                assertEquals(mode.digest, reopened.project(mode, at / 1000).digest)
            }
            assertNull(reopened.due(feed, at + hour - 1))
            assertEquals(90_000L, reopened.due(feed, at + hour))
        }
        blocked(deniedAt)
        for ((period, observed) in listOf(spentAt - 1, spentAt, null).withIndex()) {
            val at = deniedAt + (period + 1) * hour
            scheduledObservation(panel, at, if (observed == null) ok else ok.withAge((at - observed).toString()))
            blocked(at)
        }
        val renewedAt = deniedAt + 4 * hour
        scheduledObservation(panel, renewedAt, ok.withAge((renewedAt - (spentAt + 1)).toString()))
        val row = journal().describe(panel, renewedAt / 1000).getJSONObject(0)
        assertEquals("ok", row.getString("result"))
        assertEquals(renewedAt, row.getLong("updatedAt"))
        assertEquals(good, journal().project(panel, renewedAt / 1000).digest)

        // A combined denial can carry older evidence for one limit. The
        // independently newer half must also survive the next positive cache read.
        val header = "SYN443-Feed-Bounds-Ms"
        val shorterAt = renewedAt + hour
        val old = (shorterAt - spentAt).toString()
        val limit = accessReply("v1;quota=spent;expires=50000", 204).withAge(old)
        scheduledObservation(panel, shorterAt, limit.copy(headers = limit.headers +
            (header to listOf("v1;quota=$old;expires=5"))), expected = "exhausted")
        assertEquals(good, journal().project(panel, shorterAt / 1000).digest)
        val later = shorterAt + hour
        scheduledObservation(panel, later, ok.withAge((hour + 6).toString()))
        assertEquals(50_000L, journal().due(feed, Long.MAX_VALUE))
        assertEquals("panel_stale", journal().describe(panel, later / 1000).getJSONObject(0).getString("result"))
        assertEquals(good, journal().project(panel, 49_999).digest)
        assertEquals(panel.digest, journal().project(panel, 50_000).digest)

        val quotaAt = later + hour
        val spent = accessReply("v1;quota=spent;expires=1", 204)
        scheduledObservation(panel, quotaAt, spent.copy(headers = spent.headers +
            (header to listOf("v1;quota=0;expires=unknown"))), expected = "exhausted")
        scheduledObservation(panel, quotaAt + hour, ok.withAge(hour.toString()))
        val denied = journal().describe(panel, (quotaAt + hour) / 1000).getJSONObject(0)
        assertEquals("exhausted", denied.getString("result"))
        assertEquals(renewedAt, denied.getLong("updatedAt"))
        assertEquals(50_000L, journal().due(feed, Long.MAX_VALUE))
        scheduledObservation(panel, quotaAt + 2 * hour, ok.withAge((2 * hour - 1).toString()))
        assertEquals(good, journal().project(panel, 50_000).digest)
    }

    @Test fun repeatedExplicitDeadlineRejectsOlderRenewals() {
        val hour = 3_600_000L
        val start = 1_000_000L
        val checkedAt = start + hour
        val expired = checkedAt / 1000
        val future = (checkedAt + 5 * hour) / 1000
        val replacement = listOf(8, 8, 8, 8).joinToString(".")
        val renewal = accessReply("v1;quota=ok;expires=90000").withPanelServer(replacement)

        fun scenario(name: String, deadline: Long, confirmation: Reply, result: String, retained: String,
                     expiryAgeMs: Long = 0, inherited: Boolean = false) {
            // Different source scopes keep the five histories independent in the same encrypted journal.
            val panel = LocalRoutePlan.parse(document { it.getJSONObject("direct").put("url", "$path/$name") }.toString())
            val feed = panel.subscriptions.single()
            scheduledObservation(panel, start, accessReply("v1;quota=ok;expires=$deadline").withAge("0"))
            val original = journal().project(panel, start / 1000).digest
            assertNotEquals(panel.digest, original)
            assertEquals(deadline, journal().due(feed, checkedAt))
            scheduledObservation(panel, checkedAt, confirmation, expected = result)
            val allowed = if (retained == "panel_stale") original else panel.digest
            assertEquals(name, allowed, journal().project(panel, checkedAt / 1000).digest)
            val evidenceAt = checkedAt - expiryAgeMs
            val offsets = if (inherited) listOf(-1L) else listOf(-1L, 0L, 1L)
            for ((period, offset) in offsets.withIndex()) {
                val at = checkedAt + (period + 1) * hour
                assertNull(journal().due(feed, at - 1))
                assertEquals(deadline, journal().due(feed, at))
                scheduledObservation(panel, at, renewal.withAge((at - (evidenceAt + offset)).toString()))
                val reopened = journal()
                val row = reopened.describe(panel, at / 1000).getJSONObject(0)
                assertNull(reopened.due(feed, at + hour - 1))
                if (offset > 0 || inherited) {
                    assertEquals(name, "ok", row.getString("result"))
                    assertEquals(at, row.getLong("updatedAt"))
                    assertEquals(90_000L, reopened.due(feed, at + hour))
                    assertEquals(panel.withAddresses(mapOf(0 to mapOf(key to replacement))).digest,
                        reopened.project(panel, at / 1000).digest)
                } else {
                    assertEquals(name, retained, row.getString("result"))
                    assertEquals(start, row.getLong("updatedAt"))
                    assertEquals(deadline, reopened.due(feed, at + hour))
                    assertEquals(name, allowed, reopened.project(panel, at / 1000).digest)
                }
            }
        }

        scenario("expired", expired, accessReply("v1;quota=unknown;expires=$expired", 204).withAge("0"),
            "expired", "expired")
        scenario("outage", future, accessReply("v1;quota=unknown;expires=$future", 503).withAge("37"),
            "failed", "panel_stale", expiryAgeMs = 37)
        // The quota may predate the original addresses or independently block them.
        // In both cases the later expiry observation sets the renewal boundary.
        fun combined(quotaAge: Long): Reply {
            val reply = accessReply("v1;quota=spent;expires=$future", 204).withAge(quotaAge.toString())
            return reply.copy(headers = reply.headers +
                ("SYN443-Feed-Bounds-Ms" to listOf("v1;quota=$quotaAge;expires=11")))
        }
        scenario("stale-quota", future, combined(hour + 1), "exhausted", "panel_stale", expiryAgeMs = 11)
        scenario("fresh-quota", future, combined(100), "exhausted", "exhausted", expiryAgeMs = 11)
        // No explicit deadline or ceiling. The previous deadline still blocks the old
        // addresses, but the reply supplies no new evidence against an earlier renewal.
        scenario("inherited", expired, accessReply("v1;quota=ok;expires=0").withAge("0"),
            "expired", "expired", inherited = true)
    }

    @Test fun sameBootIntervalsFollowElapsedAcrossWallJumpsAndProcessRestarts() {
        val panel = twoSources(60, 1440)
        val hour = 3_600_000L
        val day = 24 * hour
        val start = 1_800_000_000_123L
        val firstTick = 7_000_000L
        var tick = firstTick
        fun open() = LocalSubscriptionJournal(folder.root, { 17 }, { tick }) { secret }

        val update = LocalSubscriptionRefresh.observe(panel, panel.subscriptions[0], panelReply(key),
            start, 0L, receivedElapsedMs = tick)
        assertEquals("ok", update.result)
        assertNull(update.usage)
        assertEquals(firstTick, checkNotNull(update.attemptElapsedMs))
        open().record(panel, 0, update)
        assertEquals(hour, checkNotNull(open().poll(panel.subscriptions[0], start + day)).timing.delayMs)
        tick += 375L
        open().record(panel, 1, "failed", start + 375L, attemptElapsedMs = tick)

        fun verify(wall: Long, hourly: Long, daily: Long) {
            val schedule = open().schedule(panel, wall)
            val rows = open().describeAt(panel, wall)
            assertEquals(start, rows.getJSONObject(0).getLong("updatedAt"))
            for ((index, remaining) in listOf(hourly, daily).withIndex()) {
                val source = panel.subscriptions[index]
                val expected = LocalSubscriptionTiming(index, source.minutes.toLong(), remaining, false)
                assertEquals(expected, schedule[index])
                assertEquals(expected, checkNotNull(open().poll(source, wall)).timing)
                val row = rows.getJSONObject(index)
                if (remaining > 0) {
                    assertEquals(wall + remaining, row.getLong("nextAttemptAtMs"))
                    assertFalse(open().admit(panel, index, wall, dispatchElapsedMs = tick))
                } else assertEquals(0L, row.getLong("nextAttemptAtMs"))
            }
        }

        // Reopening never restarts either interval, even if the device date is corrected twice.
        verify(start + 3 * day, hour - 375L, day)
        tick = firstTick + hour - 1
        verify(start + 3 * day, 1L, day - hour + 376L)
        tick++
        verify(start - day, 0L, day - hour + 375L)
        tick++
        verify(start - day + 1, 0L, day - hour + 374L)
        tick = firstTick + 375L + day - 1
        verify(start + 4 * day, 0L, 1L)
        tick++
        verify(start - day, 0L, 0L)
        assertTrue(open().admit(panel, 1, start - day, dispatchElapsedMs = tick))
    }

    @Test fun interruptedDirectRefreshAndRollbackCompletionKeepModeSpecificDeadlines() {
        val panel = plan()
        val direct = panel.subscription(0, LocalSubscription.DIRECT)
        val provider = direct.subscriptions.single()
        val cache = panel.subscriptions.single()
        val hour = 3_600_000L
        val start = 1_800_000_000_123L
        val firstTick = 7_000_000L
        var tick = firstTick
        fun open() = LocalSubscriptionJournal(folder.root, { 19 }, { tick }) { secret }
        fun status(wall: Long) = open().describeAt(direct, wall).getJSONObject(0)

        // The direct request was sent, then the process died before recording its result.
        assertTrue(open().admit(direct, 0, start, dispatchElapsedMs = tick))
        tick += 60_000L
        assertTrue(checkNotNull(open().poll(cache, start + 60_000L)).timing.firstAttempt)
        open().record(panel, 0, "failed", start + 60_000L, attemptElapsedMs = tick)
        tick = firstTick + hour - 1
        val ahead = start + 5 * hour
        val pending = status(ahead)
        assertEquals(start, pending.getLong("unconfirmedAtMs"))
        assertEquals(ahead + 1L, pending.getLong("nextAttemptAtMs"))
        assertFalse(pending.has("attemptedAtMs"))
        assertFalse(open().admit(direct, 0, ahead, dispatchElapsedMs = tick))

        // A new dispatch succeeds exactly at its own deadline. Its response is received
        // after another wall-clock correction, while elapsed time keeps increasing.
        tick++
        assertTrue(open().admit(direct, 0, ahead, dispatchElapsedMs = tick))
        val completed = start - hour
        tick += 250L
        val completedTick = tick
        open().record(direct, 0, "failed", completed, attemptElapsedMs = tick)
        val received = status(completed)
        assertFalse(received.has("unconfirmedAtMs"))
        assertEquals(completed, received.getLong("attemptedAtMs"))
        assertEquals(completed + hour, received.getLong("nextAttemptAtMs"))
        assertEquals(hour, checkNotNull(open().poll(provider, completed)).timing.delayMs)

        // The panel is immediately eligible after a completed direct request.
        // Its response must not erase the provider's independent deadline.
        tick += 10L
        assertTrue(checkNotNull(open().poll(cache, completed + 10L)).timing.firstAttempt)
        assertTrue(open().admit(panel, 0, completed + 10L, dispatchElapsedMs = tick))
        open().record(panel, 0, "failed", completed + 10L, attemptElapsedMs = tick)
        val waiting = status(ahead)
        assertFalse(waiting.has("unconfirmedAtMs"))
        assertFalse(waiting.has("attemptedAtMs"))
        assertEquals(ahead + hour - 10L, waiting.getLong("directAllowedAtMs"))
        assertEquals(waiting.getLong("directAllowedAtMs"), waiting.getLong("nextAttemptAtMs"))
        tick = completedTick + hour - 1L
        assertEquals(1L, checkNotNull(open().poll(provider, ahead)).timing.delayMs)
        assertFalse(open().admit(direct, 0, ahead, dispatchElapsedMs = tick))
        tick++
        val due = status(completed)
        assertFalse(due.has("directAllowedAtMs"))
        assertEquals(0L, due.getLong("nextAttemptAtMs"))
        assertTrue(open().admit(direct, 0, completed, dispatchElapsedMs = tick))
    }

    @Test fun legacyAndRebootedAttemptsUseWallWhileNewFailuresUseElapsed(): Unit = runBlocking {
        val panel = twoSources(60, 1440)
        val source = panel.subscriptions.first()
        val hour = 3_600_000L
        val day = 24 * hour
        val start = 1_800_000_000_123L
        var boot = 20
        var tick = 7_000_000L
        fun open() = LocalSubscriptionJournal(folder.root, { boot }, { tick }) { secret }

        // The original journal had only wall times for completed and interrupted attempts.
        open().record(panel, 0, "failed", start)
        assertTrue(open().admit(panel, 1, start))
        tick += 2 * day
        val legacy = open().schedule(panel, start + hour - 1)
        assertEquals(listOf(1L, day - hour + 1L), legacy.map { it.delayMs })
        val rows = open().describeAt(panel, start + hour - 1)
        for (i in 0..1) assertFalse(rows.getJSONObject(i).has("nextAttemptAtMs"))
        assertEquals(start, rows.getJSONObject(1).getLong("unconfirmedAtMs"))

        // A transport failure before HTTP dispatch still has its own completion time.
        val failureAt = start + hour + 250L
        val failureTick = tick + 250L
        val completed = LocalSubscriptionRefresh.refreshDue(source, { true },
            { open().poll(source, start + hour) },
            { slot, update ->
                assertEquals("failed", update.result)
                assertEquals(failureAt, update.at)
                assertEquals(failureTick, checkNotNull(update.attemptElapsedMs))
                open().save(panel, slot, update)
            }, { throw AssertionError("Legacy interval did not end") }, { emptySet() },
            failureTimeMs = { failureAt }, failureElapsedMs = { tick },
        ) { _, _, _ ->
            tick = failureTick
            throw DeliveryException(DeliveryFailure.TLS)
        }
        assertEquals(true, completed)
        val forward = failureAt + day
        tick += hour - 1
        assertEquals(1L, checkNotNull(open().poll(source, forward)).timing.delayMs)
        assertEquals(forward + 1L, open().describeAt(panel, forward).getJSONObject(0).getLong("nextAttemptAtMs"))
        assertTrue(open().admit(panel, 1, forward, dispatchElapsedMs = tick))

        // Elapsed values from another boot are incomparable, even if the new uptime is greater.
        boot++
        tick += 2 * day
        val wall = failureAt + hour - 1
        assertEquals(listOf(1L, day), open().schedule(panel, wall).map { it.delayMs })
        val rebooted = open().describeAt(panel, wall)
        for (i in 0..1) assertFalse(rebooted.getJSONObject(i).has("nextAttemptAtMs"))
        assertEquals(forward, rebooted.getJSONObject(1).getLong("unconfirmedAtMs"))
        assertEquals(0L, checkNotNull(open().poll(source, wall + 1)).timing.delayMs)
        assertFalse(open().admit(panel, 1, forward + day - 1, dispatchElapsedMs = tick))
        assertTrue(open().admit(panel, 1, forward + day, dispatchElapsedMs = tick))
    }

    @Test fun currentBootDispatchSupersedesElapsedLegacyAndRebootedAttempts() {
        val panel = plan()
        val hour = 3_600_000L
        val old = 1_800_000_000_123L
        val sent = old + hour
        for (legacy in listOf(true, false)) for (direct in listOf(false, true)) {
            val directory = folder.newFolder()
            val active = if (direct) panel.subscription(0, LocalSubscription.DIRECT) else panel
            val source = active.subscriptions.single()
            var boot = 21
            var tick = 2 * hour
            fun open() = LocalSubscriptionJournal(directory, { boot }, { tick }) { secret }

            open().record(active, 0, "failed", old, attemptElapsedMs = if (legacy) null else tick)
            if (direct) {
                // A panel result hides the previous direct attempt but keeps its provider interval.
                tick += 10L
                open().record(panel, 0, "failed", old + 10L, attemptElapsedMs = if (legacy) null else tick)
            }
            if (!legacy) boot++
            val dispatchedTick = if (legacy) 3 * hour else 60_000L
            tick = dispatchedTick - 1
            assertEquals(1L, checkNotNull(open().poll(source, sent - 1)).timing.delayMs)
            assertFalse(open().admit(active, 0, sent - 1, dispatchElapsedMs = tick))
            tick++
            assertTrue(open().admit(active, 0, sent, dispatchElapsedMs = tick))

            // No response survived the process. The older wall-only attempt was
            // already due at dispatch, even if the date now precedes that attempt.
            val rewound = old - 2 * hour
            fun verify(age: Long, remaining: Long) {
                tick = dispatchedTick + age
                val wall = rewound + age
                val expected = LocalSubscriptionTiming(0, 60L, remaining, false)
                assertEquals(expected, checkNotNull(open().poll(source, wall)).timing)
                assertEquals(expected, open().schedule(active, wall).single())
                val row = open().describeAt(active, wall).getJSONObject(0)
                assertEquals(sent, row.getLong("unconfirmedAtMs"))
                assertEquals(if (remaining > 0) wall + remaining else 0L, row.getLong("nextAttemptAtMs"))
                if (direct && remaining > 0) {
                    assertEquals(row.getLong("nextAttemptAtMs"), row.getLong("directAllowedAtMs"))
                } else assertFalse(row.has("directAllowedAtMs"))
            }
            verify(0L, hour)
            verify(hour - 1, 1L)
            assertFalse(open().admit(active, 0, rewound + hour - 1, dispatchElapsedMs = tick))
            verify(hour, 0L)
            verify(hour + 1, 0L)
            assertTrue(open().admit(active, 0, rewound + hour + 1, dispatchElapsedMs = tick))
        }
    }

    @Test fun dispatchedReadKeepsItsIntervalAcrossProcessDeathAndSiblings() {
        val panel = twoSources(60, 1440)
        val direct = panel.subscription(0, LocalSubscription.DIRECT)
        val hourly = panel.subscriptions[0]
        val daily = panel.subscriptions[1]
        val hour = 3_600_000L
        val accepted = 1_800_000_000_123L
        val until = accepted / 1000 + 172_800
        val dispatched = accepted + hour
        val due = dispatched + hour
        val patches = mapOf(0 to mapOf(key to address()))

        fun retained(plan: LocalRoutePlan, now: Long, pending: Long?) {
            val row = journal().describe(plan, now / 1000).getJSONObject(0)
            if (pending == null) assertFalse(row.has("unconfirmedAtMs"))
            else assertEquals(pending, row.getLong("unconfirmedAtMs"))
            assertEquals(accepted, row.getLong("updatedAt"))
            assertEquals(until, row.getLong("effectiveUntilSeconds"))
            assertEquals(plan.withAddresses(patches).digest, journal().project(plan, now / 1000).digest)
        }

        scheduledObservation(panel, accepted, accessReply("v1;quota=ok;expires=$until").withAge("0"))
        assertFalse(journal().admit(panel, 0, dispatched - 1))
        assertTrue(journal().admit(panel, 0, dispatched))
        // Reopen after dispatch without a response. Even a clock rollback cannot make it a first read.
        val reopened = checkNotNull(journal().poll(hourly, dispatched))
        assertEquals(LocalSubscriptionTiming(0, 60, hour, false), reopened.timing)
        assertEquals(until, reopened.previousSeconds)
        val rolledBack = checkNotNull(journal().poll(hourly, dispatched - 1)).timing
        assertFalse(rolledBack.firstAttempt)
        assertTrue(rolledBack.delayMs >= hour)
        assertFalse(journal().admit(panel, 0, dispatched - 1))
        retained(panel, dispatched, dispatched)
        retained(direct, dispatched, null)

        val sibling = dispatched + 1
        assertTrue(journal().admit(panel, 1, sibling))
        assertTrue(checkNotNull(journal().poll(direct.subscriptions[0], sibling)).timing.firstAttempt)
        assertTrue(journal().admit(direct, 0, sibling + 1))
        retained(direct, sibling + 1, sibling + 1)
        journal().record(direct, 0, "failed", sibling + 100)
        retained(direct, sibling + 100, null)
        // Finishing the other mode must not consume the interrupted panel read.
        retained(panel, due - 1, dispatched)
        assertEquals(1L, checkNotNull(journal().poll(hourly, due - 1)).timing.delayMs)
        assertFalse(journal().admit(panel, 0, due - 1))
        assertEquals(0L, checkNotNull(journal().poll(hourly, due)).timing.delayMs)
        assertTrue(journal().admit(panel, 0, due))
        retained(panel, due, due)
        val completed = due + 250
        journal().record(panel, 0, "failed", completed)
        retained(panel, completed, null)
        assertEquals(completed, journal().describe(panel, completed / 1000).getJSONObject(0).getLong("attemptedAtMs"))
        assertEquals(250L, checkNotNull(journal().poll(hourly, due + hour)).timing.delayMs)
        assertFalse(journal().admit(panel, 0, completed + hour - 1))

        // Returning through the cache cannot restart the provider interval.
        val nextDirect = completed + 500L
        check(journal().admit(direct, 0, nextDirect))
        journal().record(direct, 0, "failed", nextDirect)
        journal().record(panel, 0, "failed", nextDirect + 1)
        val waiting = journal().describe(direct, nextDirect / 1000).getJSONObject(0)
        assertEquals(nextDirect + hour, waiting.getLong("directAllowedAtMs"))
        assertFalse(waiting.has("attemptedAtMs"))
        assertFalse(journal().admit(direct, 0, nextDirect + hour - 1))
        assertEquals(1L, checkNotNull(journal().poll(direct.subscriptions[0], nextDirect + hour - 1)).timing.delayMs)
        assertEquals(0L, checkNotNull(journal().poll(direct.subscriptions[0], nextDirect + hour)).timing.delayMs)

        val last = nextDirect + 1 + hour
        assertTrue(journal().admit(panel, 0, last))
        val deniedAt = last + 500
        val denial = LocalSubscriptionRefresh.observe(panel, hourly, Reply(410, emptyMap(), byteArrayOf()),
            deniedAt, until, last)
        assertEquals("denied", denial.result)
        journal().save(panel, hourly, denial)
        val rows = journal().describe(panel, deniedAt / 1000)
        assertEquals("denied", rows.getJSONObject(0).getString("result"))
        assertFalse(rows.getJSONObject(0).has("unconfirmedAtMs"))
        assertEquals(sibling, rows.getJSONObject(1).getLong("unconfirmedAtMs"))
        assertEquals(panel.digest, journal().project(panel, deniedAt / 1000).digest)
        assertNull(journal().poll(hourly, deniedAt))
        assertFalse(journal().admit(panel, 0, deniedAt + hour))
        assertFalse(journal().admit(direct, 0, deniedAt + hour))
        val dailyDue = sibling + 24 * hour
        assertEquals(1L, checkNotNull(journal().poll(daily, dailyDue - 1)).timing.delayMs)
        assertFalse(journal().admit(panel, 1, dailyDue - 1))
        assertTrue(journal().admit(panel, 1, dailyDue))
    }

    @Test fun independentPeriodsSurviveModeChangeAndColdStart() {
        val minute = 60_000L
        val start = 1_000L
        for (longer in listOf(90, 1440)) {
            val base = twoSources(60, longer)
            val store = journal()
            val changeAt = start + 59 * minute
            store.record(base, 0, "failed", start)
            store.record(base, 1, "exhausted", start)
            val expected = listOf(LocalSubscriptionTiming(0, 60, minute, false),
                LocalSubscriptionTiming(1, longer.toLong(), (longer - 59) * minute, false))
            assertEquals(expected, journal().schedule(base, changeAt))
            val slot = if (longer == 90) 1 else 0
            val other = 1 - slot
            val switched = base.subscription(slot, "direct")
            val restored = journal().schedule(switched, changeAt)
            assertEquals(expected[other], restored[other])
            assertTrue(restored[slot].firstAttempt)
            assertEquals(0L, restored[slot].delayMs)
            store.record(switched, slot, "failed", changeAt)
            val resumed = journal().schedule(switched, changeAt)
            assertEquals(expected[other], resumed[other])
            assertEquals(expected[slot].minutes * minute, resumed[slot].delayMs)
            assertFalse(resumed[slot].firstAttempt)
            for (row in resumed) {
                val source = switched.subscriptions[row.slot]
                val dueAt = changeAt + row.delayMs
                assertNull(store.due(source, dueAt - 1))
                assertEquals(0L, store.due(source, dueAt))
                val rewound = journal().schedule(switched, start - 1L)[row.slot]
                assertFalse(rewound.firstAttempt)
                assertEquals(row.minutes * minute, rewound.delayMs)
                assertFalse(journal().admit(switched, row.slot, start - 1L))
            }
        }
    }

    @Test fun siblingModeSwitchPreservesCompletedAddressAndRevocation() = runBlocking {
        val reads = LocalSubscriptionReads()
        val generation = 7L
        val hour = 3_600_000L
        val start = 100_000L
        var live = twoSources(60, 1440).select(6, 1)
        val other = mapOf(live.subscriptions[1].expected.single() to listOf(8, 8, 8, 8).joinToString("."))
        journal().record(live, 1, "ok", start, 200_000L, other)
        for ((status, mode) in listOf(200 to "direct", 410 to "panel")) {
            val now = if (status == 200) start else start + hour
            val before = live
            val source = before.subscriptions[0]
            val request = checkNotNull(reads.capture(before, generation, 0))
            val schedule = checkNotNull(reads.capture(before, generation))
            val release = CompletableDeferred<Unit>()
            var staged: String? = null
            val pending = async(start = CoroutineStart.UNDISPATCHED) {
                LocalSubscriptionRefresh.refreshDue(source,
                    { reads.owns(request, generation, live.digest) },
                    { journal().poll(source, now) },
                    { current, update ->
                        val owner = reads.forRecord(request, current.index, generation, live.raw)
                        assertEquals(live.digest, owner.digest)
                        journal().save(owner, current, update)
                    }, { throw AssertionError("Unexpected early poll") }, { emptySet() },
                ) { current, previous, _ ->
                    val reply = if (status == 200) panelReply(key) else Reply(410, emptyMap(), byteArrayOf())
                    val ready = LocalSubscriptionRefresh.observe(before, current, reply, now, previous)
                    staged = ready.result
                    release.await()
                    ready
                }
            }
            // The download is complete. Edit the sibling before allowing the final ownership check.
            val expected = if (status == 200) "ok" else "denied"
            assertEquals(expected, staged)
            assertFalse(pending.isCompleted)
            assertTrue(reads.owns(schedule, generation, before.digest))
            live = before.subscription(1, mode)
            reads.saved(before.digest, live, 1)
            assertFalse(reads.owns(schedule, generation, live.digest))
            assertThrows(IllegalArgumentException::class.java) { reads.forRecord(schedule, 0, generation, live.raw) }
            assertTrue(reads.owns(request, generation, live.digest))
            val siblingTiming = journal().schedule(live, now).single { it.slot == 1 }
            release.complete(Unit)
            val outcome = pending.await()
            val reopened = journal()
            val rows = reopened.describe(live, now / 1000)
            assertEquals(expected, rows.getJSONObject(0).getString("result"))
            assertEquals(mode, rows.getJSONObject(1).getString("mode"))
            assertEquals(start, rows.getJSONObject(1).getLong("updatedAt"))
            assertEquals(siblingTiming, reopened.schedule(live, now).single { it.slot == 1 })
            val addresses = mutableMapOf(1 to other)
            if (status == 200) {
                assertEquals(true, outcome)
                assertEquals(now, rows.getJSONObject(0).getLong("updatedAt"))
                assertEquals(hour, reopened.schedule(live, now).single { it.slot == 0 }.delayMs)
                addresses[0] = mapOf(key to address())
            } else {
                assertNull(outcome)
                assertNull(reopened.poll(live.subscriptions[0], Long.MAX_VALUE))
            }
            assertEquals(live.withAddresses(addresses).digest, reopened.project(live, now / 1000).digest)
        }
    }

    @Test fun overlappingReadsRemainScopedUntilTheirOwnSlotIsRetired() = runBlocking {
        val reads = LocalSubscriptionReads()
        var live = twoSources(60, 1440)
        var generation = 7L
        val writes = mutableListOf<Int>()
        val start = 100_000L
        val day = 86_400_000L
        val denied = Reply(410, emptyMap(), byteArrayOf())
        val dailyKey = live.subscriptions[1].expected.single()
        val alternate = listOf(8, 8, 8, 8).joinToString(".")

        fun paused(slot: Int, at: Long) = run {
            val target = checkNotNull(reads.capture(live, generation, slot))
            val source = target.plan.subscriptions[slot]
            val reply = CompletableDeferred<Reply?>()
            var downloading = false
            val result = async(start = CoroutineStart.UNDISPATCHED) {
                try {
                    LocalSubscriptionRefresh.refreshDue(source,
                        { reads.owns(target, generation, live.digest) },
                        { journal().poll(source, at) },
                        { current, update ->
                            val owner = reads.forRecord(target, current.index, generation, live.raw)
                            assertEquals(live.digest, owner.digest)
                            journal().save(owner, current, update)
                            writes += current.index
                        }, { throw AssertionError("Unexpected early poll") }, { emptySet() },
                    ) { current, previous, _ ->
                        downloading = true
                        val received = reply.await() ?: throw DeliveryException(DeliveryFailure.TRANSPORT)
                        LocalSubscriptionRefresh.observe(target.plan, current, received, at, previous)
                    }
                } finally { reads.finish(target) }
            }
            assertTrue(downloading)
            assertFalse(result.isCompleted)
            Triple(target, reply, result)
        }
        fun retired(target: LocalSubscriptionTarget, slot: Int) {
            assertFalse(reads.owns(target, generation, live.digest))
            assertThrows(IllegalArgumentException::class.java) {
                reads.forRecord(target, slot, generation, live.raw)
            }
        }

        // Retiring a superseded request cannot remove either live reader.
        val (obsolete, oldReply, oldResult) = paused(1, start)
        val (hourly, firstReply, firstResult) = paused(0, start + 2)
        val (daily, secondReply, secondResult) = paused(1, start + 1)
        retired(obsolete, 1)
        oldReply.complete(denied)
        assertEquals(false, oldResult.await())
        assertTrue(writes.isEmpty())
        assertTrue(reads.owns(hourly, generation, live.digest))
        assertTrue(reads.owns(daily, generation, live.digest))
        assertThrows(IllegalArgumentException::class.java) { reads.forRecord(hourly, 1, generation, live.raw) }

        // Complete the second capture first. Each commit reopens the same encrypted journal.
        secondReply.complete(accessReply("v1;quota=ok;expires=300000", slot = dailyKey)
            .withPanelServer(alternate).withAge("0"))
        assertEquals(true, secondResult.await())
        retired(daily, 1)
        assertTrue(reads.owns(hourly, generation, live.digest))
        assertFalse(firstResult.isCompleted)
        firstReply.complete(accessReply("v1;quota=ok;expires=400000").withAge("0"))
        assertEquals(true, firstResult.await())
        retired(hourly, 0)
        assertEquals(listOf(1, 0), writes)
        val patches = mapOf(0 to mapOf(key to address()), 1 to mapOf(dailyKey to alternate))
        val reopened = journal()
        assertEquals(live.withAddresses(patches).digest, reopened.project(live, start / 1000).digest)
        val rows = reopened.describe(live, start / 1000)
        assertEquals(start + 2, rows.getJSONObject(0).getLong("updatedAt"))
        assertEquals(start + 1, rows.getJSONObject(1).getLong("updatedAt"))

        val next = start + day + 2
        val (edited, editReply, editResult) = paused(0, next)
        val (unchanged, otherReply, otherResult) = paused(1, next)
        val previous = live
        live = live.subscription(0, LocalSubscription.DIRECT)
        reads.saved(previous.digest, live, 0)
        retired(edited, 0)
        editReply.complete(denied)
        assertEquals(false, editResult.await())
        assertTrue(reads.owns(unchanged, generation, live.digest))
        otherReply.complete(accessReply("v1;quota=unknown;expires=250000", 503, dailyKey).withAge("0"))
        assertEquals(true, otherResult.await())
        retired(unchanged, 1)
        val failed = journal().describe(live, next / 1000).getJSONObject(1)
        assertEquals("failed", failed.getString("result"))
        assertEquals(next, failed.getLong("attemptedAtMs"))
        assertEquals(start + 1, failed.getLong("updatedAt"))
        assertEquals(250_000L, failed.getLong("effectiveUntilSeconds"))

        // Identical replacement bytes and a retired generation both invalidate every slot.
        for (replace in listOf(true, false)) {
            val (a, aReply, aResult) = paused(0, next + day)
            val (b, bReply, bResult) = paused(1, next + day)
            if (replace) reads.saved(live.digest, LocalRoutePlan.parse(live.raw), null) else generation++
            retired(a, 0)
            retired(b, 1)
            aReply.complete(denied)
            bReply.complete(null)
            assertEquals(false, aResult.await())
            assertEquals(false, bResult.await())
            assertEquals(listOf(1, 0, 1), writes)
            assertEquals(live.withAddresses(patches).digest, journal().project(live, (next + day) / 1000).digest)
        }
    }

    @Test fun activeReadRejectsOwnModeRoundTripAndReplacedOwner() {
        val reads = LocalSubscriptionReads()
        val generation = 7L
        // Make panel explicit so the round trip restores the exact original digest.
        val panel = twoSources().subscription(0, "direct").subscription(0, "panel")
        fun capture() = checkNotNull(reads.capture(panel, generation, 0))
        fun rejected(request: LocalSubscriptionTarget, current: LocalRoutePlan, owner: Long = generation) {
            assertFalse(reads.owns(request, owner, current.digest))
            assertThrows(IllegalArgumentException::class.java) { reads.forRecord(request, 0, owner, current.raw) }
        }
        val original = capture()
        val direct = panel.subscription(0, "direct")
        reads.saved(panel.digest, direct, 0)
        assertFalse(reads.owns(original, generation, direct.digest))
        val restored = direct.subscription(0, "panel")
        assertEquals(panel.digest, restored.digest)
        reads.saved(direct.digest, restored, 0)
        rejected(original, restored)

        val older = capture()
        val latest = capture()
        rejected(older, panel)
        assertTrue(reads.owns(latest, generation, panel.digest))
        reads.saved(panel.digest, LocalRoutePlan.parse(panel.raw), null)
        rejected(latest, panel)
        rejected(capture(), panel, generation + 1)
        rejected(capture(), panel.subscription(1, "direct")) // uncommitted sibling edit
        val scoped = capture()
        assertThrows(IllegalArgumentException::class.java) { reads.forRecord(scoped, 1, generation, panel.raw) }
    }

    @Test fun earlyLateAndRevokedRunsStayWithinTheirSlot() = runBlocking {
        val base = twoSources(60, 90)
        val store = journal()
        val minute = 60_000L
        val start = 10_000L
        store.record(base, 0, "expired", start, 8)
        store.record(base, 1, "exhausted", start)
        val attempts = mutableListOf<Int>()
        val early = mutableListOf<Int>()
        var grants = 0
        suspend fun refresh(slot: Int, at: Long, result: String): Boolean? {
            val selected = base.subscriptions[slot]
            return LocalSubscriptionRefresh.refreshDue(selected, { true }, { store.poll(selected, at) },
                { source, update -> store.save(base, source, update) }, { early += slot },
                { grants++; emptySet() }
            ) { source, previous, _ ->
                assertEquals(if (slot == 0) 8L else 0L, previous)
                attempts += source.index
                LocalSubscriptionRefresh.Observation(result, at)
            }
        }
        assertEquals(false, refresh(0, start + 60 * minute - 1, "failed"))
        assertEquals(listOf(0), early)
        assertEquals(0, grants)
        assertTrue(attempts.isEmpty())
        val late = start + 301 * minute
        assertEquals(true, refresh(0, late, "failed"))
        assertEquals(false, refresh(0, late + 1, "failed"))
        assertEquals(listOf(0), attempts)
        assertEquals(listOf(0, 0), early)
        assertEquals(60 * minute, journal().schedule(base, late).first().delayMs)
        assertEquals(0L, journal().schedule(base, late).last().delayMs)
        assertNull(refresh(1, late, "denied"))
        assertNull(refresh(1, late + 90 * minute, "failed"))
        assertEquals(listOf(0), journal().schedule(base.subscription(1, "direct"), late).map { it.slot })
        assertNull(refresh(0, late + 60 * minute, "denied"))
        assertEquals(listOf(0, 1, 0), attempts)
        assertEquals(3, grants)
        assertTrue(journal().schedule(base, late + 60 * minute).isEmpty())
    }

    private class TestNetwork : HttpRoute {
        var available = true
        override fun check() {
            if (!available) throw DeliveryException(DeliveryFailure.TRANSPORT)
        }
        override fun resolve(host: String): List<InetAddress> = throw AssertionError("Unexpected DNS lookup")
        override fun bind(socket: Socket) { throw AssertionError("Unexpected socket") }
    }

    private suspend fun refreshOnNetwork(
        plan: LocalRoutePlan, slot: Int, at: Long, select: () -> HttpRoute,
        request: suspend (HttpRoute, () -> Unit) -> LocalSubscriptionRefresh.Observation,
    ): Pair<Boolean?, LocalSubscriptionRefresh.Observation?> {
        val source = plan.subscriptions[slot]
        var recorded: LocalSubscriptionRefresh.Observation? = null
        val completed = LocalSubscriptionRefresh.refreshDue(source, { true }, { journal().poll(source, at) },
            { current, update ->
                assertNull(recorded)
                journal().save(plan, current, update)
                recorded = update
            }, { throw AssertionError("Source was not due") }, { emptySet() }, failureElapsedMs = { null },
        ) { _, _, _ -> LocalSubscriptionRefresh.onPhysicalNetwork(select, request) }
        return completed to recorded
    }

    @Test fun missingNetworkAndHandoverLeaveDailySourceDueWithoutDelayingHourlyPoll() = runBlocking {
        val minute = 60_000L
        val start = 10_000L
        val at = start + 59 * minute
        val panel = twoSources(60, 1440)
        val direct = panel.subscription(1, "direct")
        val daily = direct.subscriptions[1]
        val slotKey = daily.expected.single()
        val deadline = 200_000L
        journal().record(panel, 0, "failed", start)
        journal().record(panel, 1, "ok", start, deadline, mapOf(slotKey to address()))
        val confirmed = journal().project(direct, at / 1000).digest
        assertNotEquals(direct.digest, confirmed)
        val before = listOf(LocalSubscriptionTiming(0, 60, minute, false), LocalSubscriptionTiming(1, 1440, 0, true))
        assertEquals(before, journal().schedule(direct, at))

        // An executor refusal before dispatch leaves the last success and
        // both schedules alone, even though the route is still healthy.
        var lateAdmission: (() -> Unit)? = null
        assertEquals(false to null, refreshOnNetwork(direct, 1, at, { TestNetwork() }) { _, admit ->
            lateAdmission = admit
            throw DeliveryException(DeliveryFailure.CAPACITY)
        })
        assertThrows(IllegalStateException::class.java) { checkNotNull(lateAdmission).invoke() }
        assertEquals(before, journal().schedule(direct, at))
        assertEquals(confirmed, journal().project(direct, at / 1000).digest)
        val deferred = journal().describe(direct, at / 1000).getJSONObject(1)
        assertEquals(start, deferred.getLong("updatedAt"))
        assertFalse(deferred.has("attemptedAtMs"))
        val afterAdmission = DeliveryException(DeliveryFailure.CAPACITY)
        assertSame(afterAdmission, runCatching {
            LocalSubscriptionRefresh.onPhysicalNetwork<Unit>({ TestNetwork() }) { _, admit ->
                admit()
                throw afterAdmission
            }
        }.exceptionOrNull())

        val noRoute = refreshOnNetwork(direct, 1, at, {
            throw DeliveryException(DeliveryFailure.TRANSPORT)
        }) { _, _ -> throw AssertionError("No route selected") }
        assertEquals(false to null, noRoute)
        assertEquals(before, journal().schedule(direct, at))
        val wifi = TestNetwork()
        assertEquals(false to null, refreshOnNetwork(direct, 1, at, { wifi }) { route, _ ->
            wifi.available = false
            route.check()
            throw AssertionError("Lost Wi-Fi was still usable")
        })
        wifi.available = true
        lateinit var lateWrite: () -> Unit
        assertEquals(false to null, refreshOnNetwork(direct, 1, at, { wifi }) { route, admit ->
            route.check()
            lateWrite = admit
            wifi.available = false
            // A lookup can fail before the transport reports that its network disappeared.
            throw DeliveryException(DeliveryFailure.DNS)
        })
        wifi.available = true
        assertThrows(IllegalStateException::class.java) { lateWrite() }
        assertEquals(before, journal().schedule(direct, at))
        assertEquals(deadline, journal().due(daily, at))
        assertEquals(confirmed, journal().project(direct, at / 1000).digest)

        val mobile = TestNetwork()
        val hourlyAt = start + 60 * minute
        val hourly = refreshOnNetwork(direct, 0, hourlyAt, { mobile }) { route, admit ->
            route.check()
            admit()
            LocalSubscriptionRefresh.observe(direct, direct.subscriptions[0], panelReply(key), hourlyAt, 0)
        }
        assertEquals(true, hourly.first)
        assertEquals("ok", hourly.second?.result)
        val retryAt = at + 15 * minute
        val rotated = listOf(8, 8, 8, 8).joinToString(".")
        val retry = refreshOnNetwork(direct, 1, retryAt, { mobile }) { route, admit ->
            assertSame(mobile, route)
            route.check()
            admit()
            LocalSubscriptionRefresh.Observation("ok", retryAt, deadline, mapOf(slotKey to rotated))
        }
        assertEquals(true, retry.first)
        assertEquals(rotated, JSONObject(journal().project(direct, retryAt / 1000).raw)
            .getJSONArray("outbounds").getJSONObject(3).getString("server"))
        assertEquals(listOf(LocalSubscriptionTiming(0, 60, 46 * minute, false),
            LocalSubscriptionTiming(1, 1440, 1440 * minute, false)), journal().schedule(direct, retryAt))
    }

    @Test fun stableDnsTlsFailuresAndLossAfterAdmissionConsumeOnlyTheirOwnInterval() = runBlocking {
        val panel = twoSources(60, 1440)
        for (failure in listOf(DeliveryFailure.DNS, DeliveryFailure.TLS, DeliveryFailure.TRANSPORT)) {
            val afterWrite = failure == DeliveryFailure.TRANSPORT
            val plan = if (afterWrite) panel.subscription(1, "direct") else panel
            val slot = if (failure == DeliveryFailure.DNS) 0 else 1
            val source = plan.subscriptions[slot]
            val network = TestNetwork()
            val (completed, update) = refreshOnNetwork(plan, slot, System.currentTimeMillis(), { network }) { route, admit ->
                route.check()
                if (afterWrite) {
                    admit()
                    network.available = false
                }
                throw DeliveryException(failure)
            }
            assertEquals(true, completed)
            assertEquals("failed", update?.result)
            val next = checkNotNull(update).at + source.minutes * 60_000L
            assertNull(journal().due(source, next - 1))
            assertEquals(0L, journal().due(source, next))
        }
    }

    @Test fun cancellationDuringNetworkSelectionOrDispatchNeverRecordsAnAttempt() = runBlocking {
        val base = plan()
        val cancelled = CancellationException()
        for (stage in listOf("selection", "before", "after")) {
            val network = TestNetwork()
            val failure = runCatching {
                refreshOnNetwork(base, 0, 10_000, {
                    if (stage == "selection") throw cancelled
                    network
                }) { _, admit ->
                    if (stage == "after") admit()
                    network.available = false
                    throw cancelled
                }
            }.exceptionOrNull()
            assertSame(cancelled, failure)
            assertEquals(0L, journal().due(base.subscriptions.single(), 10_000))
            assertEquals("waiting", journal().describe(base).getJSONObject(0).getString("result"))
        }
    }

    @Test fun scheduleAndResponseLimitsFollowTheSelectedSources() {
        val schedules = journal()
        assertEquals(listOf(720L, 120L), schedules.schedule(twoSources(), 1L).map { it.minutes })
        assertEquals(60L, schedules.schedule(plan(), 1L).single().minutes)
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

    @Test fun directRejectedResponsesCanOnlyTightenConfirmedExpiry() {
        fun link(host: String) = "vless://" + UUID(2, 2) + "@" + host + ":443?security=tls#hop2"
        val slot = LocalRoutePlan.sha256(link("_"))
        val panel = LocalRoutePlan.parse(document { it.getJSONArray("slots").getJSONObject(0).put("key", slot) }.toString())
        val direct = panel.subscription(0, LocalSubscription.DIRECT)
        val source = direct.subscriptions.single()
        val info = "upload=1;download=2;total=10;expire=1000"
        val headers = mapOf("subscription-userinfo" to listOf(info))
        val noContent = Reply(204, headers, byteArrayOf())
        val uri = link(address()).toByteArray()
        fun observe(reply: Reply, previous: Long = 2_000L) =
            LocalSubscriptionRefresh.observe(direct, source, reply, 900_000L, previous)
        for (reply in listOf(noContent, noContent.copy(status = 200),
            Reply(200, headers, " \r\n\t".toByteArray()),
            Reply(200, headers + ("content-type" to listOf("Text/Html; charset=utf-8")), uri),
            Reply(200, headers, " \r\n<html>\n".toByteArray() + uri))) {
            val update = observe(reply)
            assertEquals("failed", update.result)
            assertEquals(1_000L, update.expiry)
            assertEquals(1_000L, observe(reply, 0).expiry)
            assertEquals(950L, observe(reply, 950).expiry)
            assertFalse(update.quotaVerified)
            assertNull(update.patch)
        }
        val store = journal()
        store.record(direct, 0, "ok", 500_000L, 2_000L, mapOf(slot to address()))
        store.save(direct, source, observe(noContent))
        val feed = panel.subscriptions.single()
        assertEquals(1_000L, journal().due(feed, 901_000L))
        val older = accessReply("v1;quota=ok;expires=2000", slot = slot).withAge("2000")
        store.save(panel, feed, LocalSubscriptionRefresh.observe(panel, feed, older, 901_000L, 1_000L))
        assertEquals("panel_stale", journal().describe(panel, 999).getJSONObject(0).getString("result"))
        assertNotEquals(panel.digest, journal().project(panel, 999).digest)
        assertEquals(panel.digest, journal().project(panel, 1000).digest)
        assertEquals("exhausted", observe(noContent.copy(headers = mapOf(
            "subscription-userinfo" to listOf(info.replace("total=10", "total=3"))))).result)
        assertEquals("expired", observe(noContent.copy(headers = mapOf(
            "subscription-userinfo" to listOf(info.replace("expire=1000", "expire=900"))))).result)
        for (bad in listOf(noContent.copy(status = 401), noContent.copy(status = 403),
            noContent.copy(status = 503), noContent.copy(body = uri),
            noContent.copy(headers = headers + ("Subscription-Userinfo" to listOf(info))),
            noContent.copy(headers = mapOf("subscription-userinfo" to listOf(info, info))),
            noContent.copy(headers = mapOf("subscription-userinfo" to listOf(info + ";expire=999"))),
            noContent.copy(headers = headers + ("SYN443-Feed-Access" to listOf("v1;quota=ok;expires=999"))))) {
            assertThrows(IllegalArgumentException::class.java) { observe(bad) }
        }

        // Reopen the journal after two unsuccessful direct polls. Only an explicit
        // confirmation of the effective deadline should move the renewal boundary.
        val hour = 3_600_000L
        val initialAt = 1_000_000L
        val lastDirect = initialAt + 2 * hour
        val replacement = listOf(8, 8, 8, 8).joinToString(".")
        val renewal = accessReply("v1;quota=ok;expires=24000", slot = slot).withPanelServer(replacement)
        fun partial(expires: Long?): Reply {
            val value = info.substringBefore(";expire") + (expires?.let { ";expire=$it" } ?: "")
            return Reply(204, mapOf("subscription-userinfo" to listOf(value)), byteArrayOf())
        }
        fun roundTrip(name: String, reply: Reply, result: String, reported: Long, known: Long = 12_000L) {
            val initial = LocalRoutePlan.parse(document {
                it.getJSONObject("direct").put("url", "$path/$name")
                it.getJSONArray("slots").getJSONObject(0).put("key", slot)
            }.toString())
            val device = initial.subscription(0, LocalSubscription.DIRECT)
            val restored = device.subscription(0, LocalSubscription.PANEL)
            val upstream = device.subscriptions.single()
            val cache = restored.subscriptions.single()
            scheduledObservation(initial, initialAt, accessReply("v1;quota=ok;expires=$known", slot = slot).withAge("0"))
            for (at in listOf(initialAt + hour, lastDirect)) {
                val previous = checkNotNull(journal().due(upstream, at))
                assertEquals(known, previous)
                val update = LocalSubscriptionRefresh.observe(device, upstream, reply, at, previous)
                assertEquals(name, result, update.result)
                assertEquals(name, reported, update.reportedExpiry)
                assertNull(update.patch)
                if (result == "failed") assertEquals(known, update.expiry)
                journal().save(device, upstream, update)
                val reopened = journal()
                assertNull(reopened.due(upstream, at + hour - 1))
                assertEquals(known, reopened.due(upstream, at + hour))
                val row = reopened.describe(device, at / 1000).getJSONObject(0)
                assertEquals(name, result, row.getString("result"))
                assertEquals(initialAt, row.getLong("updatedAt"))
                val expected = if (result == "expired") device else device.withAddresses(mapOf(0 to mapOf(slot to address())))
                assertEquals(name, expected.digest, reopened.project(device, at / 1000).digest)
            }

            val offsets = if (reported == known) listOf(-1L, 0L, 1L) else listOf(-1L)
            for ((period, offset) in offsets.withIndex()) {
                val at = lastDirect + 1000 + period * hour
                assertEquals(known, journal().due(cache, at))
                scheduledObservation(restored, at, renewal.withAge((at - (lastDirect + offset)).toString()))
                val reopened = journal()
                val row = reopened.describe(restored, at / 1000).getJSONObject(0)
                assertNull(reopened.due(cache, at + hour - 1))
                if (reported == known && offset <= 0) {
                    val expired = known <= at / 1000
                    assertEquals(name, if (expired) "expired" else "panel_stale", row.getString("result"))
                    assertEquals(initialAt, row.getLong("updatedAt"))
                    assertEquals(known, reopened.due(cache, at + hour))
                    val expected = if (expired) restored else restored.withAddresses(mapOf(0 to mapOf(slot to address())))
                    assertEquals(name, expected.digest, reopened.project(restored, at / 1000).digest)
                } else {
                    assertEquals(name, "ok", row.getString("result"))
                    assertEquals(at, row.getLong("updatedAt"))
                    assertEquals(24_000L, reopened.due(cache, at + hour))
                    val expected = restored.withAddresses(mapOf(0 to mapOf(slot to replacement)))
                    assertEquals(name, expected.digest, reopened.project(restored, at / 1000).digest)
                    assertEquals(restored.digest, reopened.project(restored, 24_000).digest)
                }
            }
        }
        val html = "<html></html>".toByteArray()
        val changed = link(address()).replace("#hop2", "#other").toByteArray()
        roundTrip("empty", partial(12_000), "failed", 12_000)
        roundTrip("html", partial(12_000).copy(status = 200, body = html), "failed", 12_000)
        roundTrip("changed", partial(12_000).copy(status = 200, body = changed), "changed", 12_000)
        roundTrip("omitted", partial(null), "failed", 0)
        roundTrip("zero", partial(0).copy(status = 200, body = html), "failed", 0)
        roundTrip("longer", partial(18_000), "failed", 18_000)
        roundTrip("expired", partial(4600), "expired", 4600, known = 4600)
        roundTrip("inherited", noContent.copy(headers = emptyMap()), "expired", 0, known = 4600)
        roundTrip("inherited-zero", partial(0), "expired", 0, known = 4600)
    }

    @Test fun transientFailuresPreserveAddressesAndDoNotDelayOtherSources() = runBlocking {
        val base = twoSources()
        val store = journal()
        val target = LocalSubscriptionTarget(base, 1L)
        val saved = mutableListOf<Int>()
        fun selectDirect(index: Int, at: Long) = target.editSubscriptionMode(base, index, "direct",
            poll = { journal().poll(it, at) }, save = { saved += index; it })
        store.record(base, 0, "ok", 1_000L, patch = mapOf(key to address()))
        for ((iteration, status) in listOf(401, 403, 404, 503, 0).withIndex()) {
            val attempts = mutableListOf<Int>()
            val at = 1_000L + (iteration + 1) * 720 * 60_000L
            for (slot in base.subscriptions) {
                val completed = LocalSubscriptionRefresh.refreshDue(slot, { true },
                    { store.poll(slot, at) },
                    { source, update -> store.save(base, source, update) },
                    { throw AssertionError("A full source interval has passed") }, { emptySet() },
                    // Failed responses and transport errors must use the same
                    // clock as both the poll and the next interval boundary.
                    failureTimeMs = { at }, failureElapsedMs = { null },
                ) { source, previous, _ ->
                    attempts += source.index
                    val reply = if (source.index == 0) {
                        if (status == 0) throw java.io.IOException()
                        panelReply(key).copy(status = status)
                    } else panelReply("b".repeat(64))
                    LocalSubscriptionRefresh.observe(base, source, reply, at, previous)
                }
                assertEquals(true, completed)
            }
            assertEquals(listOf(0, 1), attempts)
            val items = store.describe(base)
            val failedSource = base.subscriptions[0]
            val nextDue = at + failedSource.minutes * 60_000L
            assertEquals("failed", items.getJSONObject(0).getString("result"))
            assertEquals(at, items.getJSONObject(0).getLong("attemptedAtMs"))
            assertEquals(1_000L, items.getJSONObject(0).getLong("updatedAt"))
            assertNull(journal().due(failedSource, at - 1))
            assertNull(journal().due(failedSource, nextDue - 1))
            assertEquals(0L, journal().due(failedSource, nextDue))
            assertEquals("ok", items.getJSONObject(1).getString("result"))
            val outputs = JSONObject(store.project(base).raw).getJSONArray("outbounds")
            for (i in 2..3) assertEquals(address(), outputs.getJSONObject(i).getString("server"))
            // Includes an HTTP 403 and a network exception. Neither can retire a source.
            assertFalse(checkNotNull(selectDirect(0, at)).subscriptions[0].isPanel)
            assertEquals(iteration + 1, saved.size)
        }
        val first = base.subscriptions.first()
        store.record(base, 0, "failed", 1_000L)
        assertNull(store.due(first, 1_000L + 15 * 60_000L))
        assertEquals(0L, store.due(first, 1_000L + first.minutes * 60_000L))
        assertEquals(0L, store.due(base.subscription(0, "direct").subscriptions.first(), 1_001L))
        // The UI's earlier snapshot still allows editing and its digest has not
        // changed. A subsequent 410 must win before the write, even on a cold read.
        val before = store.describe(base).getJSONObject(0)
        val revokedAt = 1_000L + 6 * 720 * 60_000L
        val gone = LocalSubscriptionRefresh.observe(base, first, panelReply(key).copy(status = 410), revokedAt, 0)
        store.save(base, first, gone)
        assertEquals("failed", before.getString("result"))
        assertEquals("denied", journal().describe(base).getJSONObject(0).getString("result"))
        saved.clear()
        assertNull(selectDirect(0, revokedAt + 1))
        assertTrue(saved.isEmpty())
        assertFalse(checkNotNull(journal().poll(base.subscriptions[1], revokedAt + 2)).timing.firstAttempt)
        val edited = checkNotNull(selectDirect(1, revokedAt + 2))
        assertEquals(listOf(1), saved)
        assertTrue(edited.subscriptions[0].isPanel)
        assertFalse(edited.subscriptions[1].isPanel)
        assertNull(journal().poll(edited.subscriptions[0], revokedAt + 3))
        assertTrue(checkNotNull(journal().poll(edited.subscriptions[1], revokedAt + 3)).timing.firstAttempt)
    }

    @Test fun observedExpirySurvivesRollbackAndColdStartForEveryReadPath() {
        val file = File(folder.root, "vpn-local-addresses.enc")
        for (observedBy in listOf("launch", "status", "poll", "response", "schedule")) {
            val base = LocalRoutePlan.parse(document {
                it.getJSONObject("direct").put("url", "$path/$observedBy")
            }.toString())
            val feed = base.subscriptions.single()
            val direct = base.subscription(0, LocalSubscription.DIRECT)
            fun accept(at: Long, expiry: Long, previous: Long, server: String = address()) {
                val reply = accessReply("v1;quota=ok;expires=$expiry").withAge("0").withPanelServer(server)
                val update = LocalSubscriptionRefresh.observe(base, feed, reply, at * 1000, previous)
                // Parsing the response alone cannot know about the observed clock rollback.
                assertEquals("ok", update.result)
                journal().save(base, feed, update)
            }
            accept(10, 100, 0)
            val before = file.readBytes()
            val launched = journal().project(base, 99)
            assertNotEquals(base.digest, launched.digest)
            assertEquals("ok", journal().describe(base, 99).getJSONObject(0).getString("result"))
            assertEquals(100L, journal().due(feed, Long.MAX_VALUE))
            assertTrue(before.contentEquals(file.readBytes()))
            when (observedBy) {
                "launch" -> assertEquals(base.digest, journal().project(base, 100).digest)
                "status" -> {
                    val row = journal().describe(base, 100, running = true, activePlan = launched).getJSONObject(0)
                    assertEquals("expired", row.getString("result"))
                    assertEquals("pending", row.getString("vpnAddresses"))
                }
                "poll" -> assertEquals(100L, checkNotNull(journal().poll(feed, 100_000)).previousSeconds)
                "response" -> journal().record(base, 0, "failed", 100_000)
                "schedule" -> assertEquals(1, journal().schedule(base, 100_000).size)
            }
            val retired = file.readBytes()
            assertFalse(before.contentEquals(retired))
            for (plan in listOf(base, direct)) {
                assertEquals(plan.digest, journal().project(plan, 99).digest)
                val row = journal().describe(plan, 99, running = true, activePlan = launched).getJSONObject(0)
                assertEquals("expired", row.getString("result"))
                assertEquals(10_000L, row.getLong("updatedAt"))
                assertEquals("pending", row.getString("vpnAddresses"))
                assertFalse(row.has("expiredThrough"))
            }
            assertTrue(retired.contentEquals(file.readBytes()))
            // An undated body, a repeated term and a merely inherited ceiling
            // cannot renew the source after the clock moves backwards.
            for (expiry in listOf(0L, 100L)) {
                accept(91 + expiry / 100, expiry, 100)
                assertEquals(base.digest, journal().project(base, 99).digest)
            }
            val ceiling = accessReply("v1;quota=ok;expires=0;ceiling=150").withAge("0")
            journal().save(base, feed, LocalSubscriptionRefresh.observe(base, feed, ceiling, 93_000, 100))
            assertEquals(base.digest, journal().project(base, 99).digest)
            val server = listOf(8, 8, 8, 8).joinToString(".")
            accept(101, 200, 100, server)
            assertEquals(base.withAddresses(mapOf(0 to mapOf(key to server))).digest, journal().project(base, 101).digest)
            assertEquals("ok", journal().describe(base, 101).getJSONObject(0).getString("result"))
        }
    }

    @Test fun siblingAndLegacyAttemptsRetireOnlyElapsedCopies() {
        val base = twoSources(60, 1440)
        val first = base.subscriptions.first()
        val second = base.subscriptions.last()
        val a = mapOf(first.expected.single() to address())
        val b = mapOf(second.expected.single() to listOf(9, 9, 9, 9).joinToString("."))
        val onlyFirst = base.withAddresses(mapOf(0 to a)).digest
        val both = base.withAddresses(mapOf(0 to a, 1 to b)).digest
        journal().record(base, 0, "ok", 10_000, 200, a)
        journal().record(base, 1, "ok", 10_000, 100, b)
        val before = journal().schedule(base, 99_000).last()
        assertEquals(both, journal().project(base, 99).digest)
        journal().record(base, 0, "failed", 100_000)
        assertEquals(onlyFirst, journal().project(base, 99).digest)
        assertEquals(before, journal().schedule(base, 99_000).last())
        val status = journal().describe(base, 99)
        assertEquals("failed", status.getJSONObject(0).getString("result"))
        assertEquals("expired", status.getJSONObject(1).getString("result"))

        // Legacy encrypted rows can still hold an address after a failed poll
        // at the deadline. The latest stored attempt is an observed instant.
        fun legacy(at: Long): LocalSubscriptionJournal {
            val directory = folder.newFolder()
            val row = JSONObject().put("mode", first.mode).put("result", "failed").put("until", 100L)
                .put("attempt", at).put("addresses", JSONObject(a)).put("updatedAt", 10_000L)
            val payload = JSONObject().put(first.id, row).toString().toByteArray()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, secret)
                updateAAD("syn443/approved-addresses/v1".toByteArray())
            }
            File(directory, "vpn-local-addresses.enc").writeBytes(cipher.iv + cipher.doFinal(payload))
            return LocalSubscriptionJournal(directory) { secret }
        }
        assertEquals(onlyFirst, legacy(99_999).project(base, 99).digest)
        val elapsed = legacy(100_000)
        assertEquals(base.digest, elapsed.project(base, 99).digest)
        assertEquals("expired", elapsed.describe(base, 99).getJSONObject(0).getString("result"))
    }

    @Test fun changedModeFollowsRenewalWithoutClearingActiveRestrictions() {
        for (result in listOf("expired", "exhausted", "denied")) {
            val base = LocalRoutePlan.parse(document {
                it.getJSONObject("direct").put("url", "$path/$result")
            }.toString())
            val direct = base.subscription(0, LocalSubscription.DIRECT)
            val source = base.subscriptions.single()
            journal().record(direct, 0, result, 10_000, if (result == "expired") 10 else 0)
            assertFalse(localSubscriptionRefreshPending(journal().describe(direct, 11)))
            val pending = journal().describe(base, 11)
            val row = pending.getJSONObject(0)
            assertEquals(result, row.getString("result"))
            assertEquals(result != "denied", row.has("pendingRefresh"))
            assertEquals(result != "denied", localSubscriptionRefreshPending(pending))
            if (result == "denied") {
                assertNull(journal().poll(source, 11_000))
                continue
            }
            val poll = checkNotNull(journal().poll(source, 11_000))
            assertTrue(poll.timing.firstAttempt)
            val reply = accessReply("v1;quota=ok;expires=200").withAge("0")
            journal().save(base, source, LocalSubscriptionRefresh.observe(base, source, reply, 12_000, poll.previousSeconds))
            val current = journal().describe(base, 12)
            assertEquals("ok", current.getJSONObject(0).getString("result"))
            assertFalse(current.getJSONObject(0).has("pendingRefresh"))
            assertFalse(localSubscriptionRefreshPending(current))
            assertNotEquals(base.digest, journal().project(base, 12).digest)
        }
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
        assertEquals("expired", status(99))
        assertEquals(base.digest, journal().project(base, 99).digest)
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
            base.subscriptions.single(), { owned }, { store.poll(base.subscriptions.single(), 10_000L) },
            { source, update -> store.save(base, source, update) }, { error("unexpected delay") }, { emptySet() }
        ) { source, previous, _ -> LocalSubscriptionRefresh.observe(base, source, read(source), 10_000L, previous) }
        assertEquals(false, refresh { owned = false; panelReply(key) })
        owned = true
        assertTrue(runCatching { refresh { throw CancellationException() } }.exceptionOrNull() is CancellationException)
        assertEquals("waiting", store.describe(base).getJSONObject(0).getString("result"))
        assertNull(refresh { panelReply(key).copy(status = 410) })
        assertNull(refresh { error("Revoked source must not be fetched") })
        assertNull(store.due(base.subscription(0, "direct").subscriptions.single(), Long.MAX_VALUE))
    }
}
