package io.syn443.android

import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.RuntimeObservationCapture
import io.syn443.android.vpn.RuntimeObservationDisk
import io.syn443.identity.Identity
import io.syn443.identity.RuntimeObservation
import io.syn443.identity.TimeWindow
import io.syn443.identity.TrustedTime
import io.syn443.android.vpn.RuntimeRouteEvidence
import io.syn443.android.vpn.RuntimeSelection
import io.syn443.recovery.RouteObservation
import io.syn443.recovery.RouteScope
import java.io.File
import java.util.UUID
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class RuntimeObservationDiskTest {
    private val context get()=InstrumentationRegistry.getInstrumentation().targetContext
    private fun namespace()="test-runtime-"+UUID.randomUUID().toString().replace("-","")
    private val owner=Identity.hash("synthetic runtime key".toByteArray())
    private fun queue()=RuntimeObservation.empty(owner).offer(owner,
        RuntimeObservation.Report(1,1,75,"online",4,true,true,"wifi",1_800_000_000_000))
    @Test fun encryptedRuntimeRetrySurvivesRestartAndConsentWithdrawalRetainsOnlyItsCursor() {
        val namespace=namespace();val disk=RuntimeObservationDisk(context,namespace)
        try {
            assertEquals(RuntimeObservation.empty(owner),disk.read(owner))
            val queued=queue();disk.write(owner,queued)
            val raw=File(context.noBackupFilesDir,"$namespace.bin").readBytes()
            assertFalse(raw.decodeToString().contains("online"));assertFalse(raw.decodeToString().contains(owner))
            val restored=RuntimeObservationDisk(context,namespace);assertEquals(queued,restored.read(owner))
            restored.clearPending();val cleared=restored.read(owner)
            assertNull(cleared.pending);assertEquals(queued.cursor,cleared.cursor)
            assertTrue(cleared.offer(owner,queued.pending!!).cursor>queued.cursor)
            val again = cleared.offer(owner, checkNotNull(queued.pending))
            restored.write(owner, again)
            assertEquals(again, restored.read(owner))
            val selection = RuntimeObservation.Selection(2, 0, 1_799_999_999_999)
            val chosen = again.offer(owner, checkNotNull(queued.pending).copy(version = 2, selectedRoute = selection))
            val sent = chosen.attempted(owner, checkNotNull(chosen.pending),
                TimeWindow(1_800_000_000_000, 1_800_000_001_000), 60_000)
            restored.write(owner, sent)
            val fresh = RuntimeObservationDisk(context, namespace)
            assertEquals(sent.discard(owner), fresh.read(owner))
            assertEquals(sent.acknowledged(owner, checkNotNull(sent.pending)), fresh.read(owner))
            val encrypted = File(context.noBackupFilesDir, "$namespace.bin").readBytes()
            assertFalse(encrypted.decodeToString().contains("selectedRoute"))
            assertFalse(encrypted.decodeToString().contains("memberIndex"))
            val revoked = restored.read(owner)
            assertNull(revoked.pending)
            assertEquals(sent.cursor, revoked.cursor)
            assertEquals(sent.notBeforeMs, revoked.notBeforeMs)
            val ordinary = revoked.offer(owner, checkNotNull(queued.pending))
            assertTrue(ordinary.cursor > sent.cursor)
            assertNull(requireNotNull(ordinary.pending).selectedRoute)
            assertFalse(ordinary.ready(owner, sent.notBeforeMs - 1))
            restored.write(owner, ordinary)
            val other=Identity.hash("other runtime key".toByteArray())
            assertEquals(RuntimeObservation.empty(other),restored.read(other))
            assertThrows(IllegalArgumentException::class.java){restored.write(other,queued)}
        }finally {disk.erase()}
    }
    @Test fun runtimeQueueRejectsCiphertextSubstitutionTruncationAndOversizeWithoutReplacingIt() {
        val first=namespace();val second=namespace()
        val disk=RuntimeObservationDisk(context,first);val other=RuntimeObservationDisk(context,second)
        val file=File(context.noBackupFilesDir,"$first.bin");val foreign=File(context.noBackupFilesDir,"$second.bin")
        try {
            disk.write(owner,queue());other.write(owner,queue())
            val original=file.readBytes()
            for(raw in listOf(original.copyOf(12),ByteArray(4097),foreign.readBytes(),original.copyOf().also {it[it.lastIndex]=(it.last().toInt() xor 1).toByte()})) {
                file.writeBytes(raw)
                assertThrows(Exception::class.java){disk.read(owner)}
                assertArrayEquals(raw,file.readBytes())
            }
            file.writeBytes(original);assertEquals(queue(),disk.read(owner))
        }finally {disk.erase();other.erase()}
    }
    @Test fun runtimeCaptureNeverTurnsCachedOnlineOrAnUnboundEngineIntoPositiveEvidence() {
        fun state(phase:String,known:Boolean,active:Boolean)=JSONObject().put("phase",phase)
            .put("engineStateKnown",known).put("engineActive",active)
        fun sample(s:JSONObject,revision:Long=4)=RuntimeObservationCapture.sample(s,revision,"wifi",1_800_000_000_000,75)
        val cached=sample(state("Online",false,true));assertEquals("unknown",cached.phase);assertFalse(cached.engineActive)
        val unbound=sample(state("Online",true,true),0);assertEquals("unknown",unbound.phase);assertFalse(unbound.engineKnown)
        assertEquals("online",sample(state("Online",true,true)).phase)
        assertEquals("recovering",sample(state("Recovering",true,false)).phase)
        assertEquals("recovering",sample(state("Degraded",true,true)).phase)
        assertEquals("no_network",sample(state("NoNetwork",true,false)).phase)
        assertEquals("blocked",sample(state("Blocked",false,false)).phase)
        assertEquals("blocked",sample(state("BlockedByPolicy",false,false)).phase)
        assertEquals("starting",sample(state("Starting",false,false)).phase)
        assertEquals("starting",sample(state("Connecting",true,false)).phase)
        assertEquals("off",sample(state("Off",true,false)).phase)
        assertEquals("unknown",sample(state("Off",false,false)).phase)
        assertEquals("unknown",sample(state("future",false,false)).phase)
        val scope = RouteScope(3, 5, 9, "engine", "config")
        val evidence = RuntimeRouteEvidence("group", "selected", RouteObservation(scope, 2_000, true, true))
        val engine = """{"outbounds":[{"type":"socks","tag":"selected"},{"type":"selector","tag":"group","outbounds":["selected"]}]}"""
        val start = 1_800_000_000_000L
        val time = TrustedTime(10, 1_000, start, start + 1_000)
        val current = sample(state("Online", true, true)).copy(sampledAtMs = RuntimeObservation.sampleTime(time.window(10, 3_000)))
        fun capture(
            report: RuntimeObservation.Report = current, config: String = engine, measured: RuntimeRouteEvidence = evidence,
            since: Long = 1_999, clock: TrustedTime = time, boot: Int = 10, elapsed: Long = 3_000,
        ) = RuntimeSelection.capture(report, config, measured, since, clock, boot, elapsed)
        val selected = requireNotNull(capture())
        assertEquals(RuntimeObservation.Selection(1, 0, start + 999), selected)
        assertEquals(selected, capture(current.copy(network = "cellular")))
        assertNull(capture(current.copy(network = "unknown")))
        assertNull(capture(unbound))
        assertNull(capture(cached))
        assertNull(capture(current.copy(phase = "recovering")))
        assertNull(capture(current.copy(sampledAtMs = start)))
        assertNull(capture(config = "{}"))
        assertNull(capture(since = -1))
        assertNull(capture(since = 2_000))
        assertNull(capture(boot = 11))
        assertNull(capture(elapsed = 1_999))
        assertNull(capture(clock = time.copy(elapsedMs = 2_001)))
        assertNull(capture(clock = time.copy(upperMs = start + 51_000)))
        assertNull(capture(current.copy(sampledAtMs = RuntimeObservation.sampleTime(time.window(10, 61_500))), elapsed = 61_500))
        assertNull(capture(current.copy(sampledAtMs = RuntimeObservation.sampleTime(time.window(10, 62_000))), elapsed = 62_000))
        val stamp = selected.observedAtMs
        assertTrue(RuntimeSelection.fresh(selected, TimeWindow(stamp, stamp + 59_999)))
        assertFalse(RuntimeSelection.fresh(selected, TimeWindow(stamp, stamp + 60_000)))
        assertFalse(RuntimeSelection.fresh(selected, TimeWindow(stamp - 1, stamp)))
        assertFalse(RuntimeSelection.fresh(selected, TimeWindow(stamp + 1, stamp)))
    }
    @Test fun runtimeQueueRejectsMainThreadStorageAccess() {
        val disk=RuntimeObservationDisk(context,namespace())
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            assertThrows(IllegalStateException::class.java){disk.read(owner)}
            assertThrows(IllegalStateException::class.java){disk.write(owner,queue())}
            assertThrows(IllegalStateException::class.java){disk.clearPending()}
            assertThrows(IllegalStateException::class.java){disk.erase()}
        }
    }
    @Test fun runtimeAttemptBudgetSurvivesEncryptedRestartAndCannotBeResetByConsentOrRetry() {
        val namespace=namespace();val disk=RuntimeObservationDisk(context,namespace)
        try {
            val queued=queue();val report=checkNotNull(queued.pending);val at=report.sampledAtMs
            val attempted=queued.attempted(owner,report,io.syn443.identity.TimeWindow(at,at+1000),60_000)
            disk.write(owner,attempted)
            val restarted=RuntimeObservationDisk(context,namespace)
            assertFalse(restarted.read(owner).ready(owner,at+60_999))
            restarted.clearPending();val withdrawn=restarted.read(owner)
            assertNull(withdrawn.pending);assertFalse(withdrawn.offer(owner,report).ready(owner,at+60_999))
            assertTrue(withdrawn.ready(owner,at+61_000))
            val unavailable=withdrawn.deferred(owner,io.syn443.identity.TimeWindow(at,at),3_600_000)
            restarted.write(owner,unavailable)
            val restored=RuntimeObservationDisk(context,namespace).read(owner)
            assertFalse(restored.ready(owner,at+3_599_999));assertTrue(restored.ready(owner,at+3_600_000))
        }finally {disk.erase()}
    }
}
