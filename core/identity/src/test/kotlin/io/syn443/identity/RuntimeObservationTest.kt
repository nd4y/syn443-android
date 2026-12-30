package io.syn443.identity

import io.syn443.policy.Canonical
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.*
import org.junit.Test

class RuntimeObservationTest {
    private val owner=Identity.hash("synthetic device and key".toByteArray())
    private fun sample(at:Long=1_800_000_000_000)=RuntimeObservation.Report(1,1,75,"online",4,true,true,"wifi",at)
    @Test fun wireIsClosedSmallRedactedAndCompatibleWithAllSupportedPhases() {
        val report=sample();val obj=Identity.objectJSON(report.body().decodeToString())
        assertEquals(setOf("version","sequence","build","phase","policyRevision","engineKnown","engineActive","network","sampledAtMs"),obj.keys)
        assertEquals("wifi",obj.getValue("network").jsonPrimitive.content)
        assertEquals("""{"build":75,"engineActive":true,"engineKnown":true,"network":"wifi","phase":"online","policyRevision":4,"sampledAtMs":1800000000000,"sequence":1,"version":1}""",
            report.body().decodeToString())
        val choice=RuntimeObservation.Selection(0,255,report.sampledAtMs-60_000)
        val extended=report.copy(version=2,selectedRoute=choice)
        assertEquals("""{"build":75,"engineActive":true,"engineKnown":true,"network":"wifi","phase":"online","policyRevision":4,"sampledAtMs":1800000000000,"selectedRoute":{"memberIndex":255,"observedAtMs":1799999940000,"selectorIndex":0},"sequence":1,"version":2}""",
            extended.body().decodeToString())
        assertEquals(extended,Canonical.json.decodeFromString<RuntimeObservation.Report>(extended.body().decodeToString()))
        assertEquals("RuntimeObservationSelection([redacted])",choice.toString())
        assertEquals("RuntimeObservation([redacted])",extended.toString())
        extended.copy(selectedRoute=RuntimeObservation.Selection(255,0,report.sampledAtMs)).validate()
        val maximum=9_007_199_254_740_991L
        assertTrue(extended.copy(sequence=maximum,build=2_100_000_000,policyRevision=maximum,sampledAtMs=maximum,
            selectedRoute=choice.copy(observedAtMs=maximum)).body().size<=1024)
        // Same ordered projection as the control plane. The configured default
        // is not the measured member, and fixture-only rows have no public index.
        val head = """{"type":"future","tag":"not_in_public_view"}"""
        val a = """{"type":"http","tag":"chosen","server":"one.example.invalid"}"""
        val b = """{"type":"socks","tag":"fallback","detour":"chosen"}"""
        val group = """{"type":"selector","tag":"group","outbounds":["chosen","fallback"],"default":"fallback"}"""
        fun doc(vararg rows: String) = """{"outbounds":[${rows.joinToString(",")}]}"""
        val valid = doc(head, a, b, group)
        fun select(raw: String, selector: String = "group", member: String = "chosen", stamp: Long = report.sampledAtMs) =
            RuntimeObservation.selection(raw, selector, member, stamp)
        val actual = requireNotNull(select(valid))
        assertEquals(RuntimeObservation.Selection(2, 0, report.sampledAtMs), actual)
        val encoded = report.copy(version = 2, selectedRoute = actual).body().decodeToString()
        listOf("chosen", "fallback", "example.invalid", "group", "outbounds").forEach { assertFalse(encoded.contains(it)) }
        assertEquals(1, requireNotNull(select(valid, member = "fallback")).memberIndex)
        val types = listOf("direct", "block", "http", "socks", "ssh", "vless", "netbird", "urltest", "dns", "syn443-adaptive")
        val prefix = types.mapIndexed { i, type -> """{"type":"$type","tag":"row_$i"}""" }
        assertEquals(RuntimeObservation.Selection(12, 10, report.sampledAtMs),
            select(doc(*prefix.toTypedArray(), a, b, group)))
        val filled = List(125) { i -> """{"type":"direct","tag":"row_$i"}""" }.toTypedArray()
        assertEquals(127, requireNotNull(select(doc(*filled, a, b, group))).selectorIndex)
        assertNull(select(doc(*filled, head, a, b, group)))
        assertNull(select(valid, member = "group"))
        assertNull(select(valid, selector = "missing"))
        assertNull(select(valid, member = "not_in_public_view"))
        assertNull(select(valid, stamp = 0))
        assertNull(select(valid, stamp = maximum + 1))
        for (invalid in listOf(
            "", "{}", doc(), doc(a, group, a), doc(a, group, group),
            doc(head, b, group), doc(a, b), doc(a, b, group.replace("selector", "urltest")),
            doc(a, b, group.replace("\"chosen\",", "")), doc(a, b, group.replace("fallback", "chosen")),
            doc(a, b, group.replace("\"fallback\"]", "42]")), doc(a, b, group.replace("\"fallback\"]", "\"bad tag\"]")),
            doc(a, b, group.replace("\"default\":\"fallback\"", "\"default\":\"bad tag\"")),
            doc(a, b.replace(":\"chosen\"", ":\"bad tag\""), group),
            doc(a, b.replace("socks", "ssh").replace("fallback", "bad tag"), group),
            doc(a, b, group, """{"type":"block"}"""),
            doc(a, b, group, """{"type":"block","tag":1}"""),
            doc(a, b, group, """{"type":"direct","tag":"dup","tag":"dup"}"""),
            doc(a, b, group, """{"type":"unknown","Type":"block","tag":"hidden"}"""),
            valid.replace("outbounds", "Outbounds"), valid.replace("\"tag\":", "\"Tag\":"),
            doc(a, b, """{"type":"selector","tag":"group","outbounds":["group"]}"""),
        )) assertNull(select(invalid))
        assertTrue(report.body().size<=1024);assertFalse(report.toString().contains("online"))
        for(phase in listOf("starting","recovering","no_network","blocked","unknown"))report.copy(phase=phase).validate()
        report.copy(phase="off",engineActive=false,policyRevision=0,network="none").validate()
        report.copy(phase="unknown",engineKnown=false,engineActive=false,network="cellular").validate()
        report.copy(network="unknown").validate()
    }
    @Test fun invalidNumbersPhasesAndContradictoryEvidenceNeverProduceARequest() {
        for(bad in listOf(sample().copy(version=2),sample().copy(sequence=0),sample().copy(sequence=9_007_199_254_740_992),
            sample().copy(build=0),sample().copy(build=2_100_000_001),sample().copy(policyRevision=-1),sample().copy(policyRevision=0),
            sample().copy(sampledAtMs=0),sample().copy(phase="connected"),sample().copy(network="ethernet"),
            sample().copy(engineKnown=false),sample().copy(engineActive=false),sample().copy(phase="off")))
            assertThrows(IllegalArgumentException::class.java){bad.body()}
        val at=sample().sampledAtMs
        val choice=RuntimeObservation.Selection(0,255,at)
        val extended=sample().copy(version=2,selectedRoute=choice)
        for(bad in listOf(extended.copy(version=1),extended.copy(version=3),extended.copy(selectedRoute=null),
            extended.copy(policyRevision=0),extended.copy(engineKnown=false),extended.copy(engineActive=false),
            extended.copy(phase="off",engineActive=false),extended.copy(phase="starting"),extended.copy(phase="recovering"),
            extended.copy(phase="no_network"),extended.copy(phase="blocked"),extended.copy(phase="unknown")))
            assertThrows(IllegalArgumentException::class.java){bad.body()}
        for(bad in listOf(choice.copy(selectorIndex=-1),choice.copy(selectorIndex=256),choice.copy(memberIndex=-1),
            choice.copy(memberIndex=256),choice.copy(memberIndex=0),choice.copy(observedAtMs=0),
            choice.copy(observedAtMs=at+1),choice.copy(observedAtMs=at-60_001)))
            assertThrows(IllegalArgumentException::class.java){extended.copy(selectedRoute=bad).body()}
    }
    @Test fun exactPendingRetrySurvivesSerializationWithoutRefreshingItsTimestamp() {
        val first=RuntimeObservation.empty(owner).offer(owner,sample())
        val restored=Canonical.json.decodeFromString<RuntimeObservation.Snapshot>(Canonical.json.encodeToString(first))
        val retry=restored.offer(owner,sample(sample().sampledAtMs+89_999))
        assertEquals(first,retry);assertArrayEquals(first.pending!!.body(),retry.pending!!.body())
        assertEquals(sample().sampledAtMs,retry.cursor)
        // The old nine-field payload can be restored and saved byte-for-byte
        // even with encodeDefaults and explicitNulls enabled on the disk codec.
        val legacy="""{"version":1,"scope":"$owner","cursor":1800000000000,"pending":{"version":1,"sequence":1800000000000,"build":75,"phase":"online","policyRevision":4,"engineKnown":true,"engineActive":true,"network":"wifi","sampledAtMs":1800000000000},"notBeforeMs":0}"""
        assertEquals(first,Canonical.json.decodeFromString<RuntimeObservation.Snapshot>(legacy))
        assertEquals(legacy,Canonical.json.encodeToString(retry))
        val at=sample().sampledAtMs
        val routed=sample().copy(version=2,selectedRoute=RuntimeObservation.Selection(2,0,at))
        val pending=first.offer(owner,routed)
        val reopened=Canonical.json.decodeFromString<RuntimeObservation.Snapshot>(Canonical.json.encodeToString(pending))
        reopened.validate()
        val exact=reopened.offer(owner,routed.copy(sampledAtMs=at+59_999))
        assertEquals(pending,exact)
        assertArrayEquals(checkNotNull(pending.pending).body(),checkNotNull(exact.pending).body())
    }
    @Test fun oldOrChangedFactsReserveANewSequenceBeforeTheNextUpload() {
        val first=RuntimeObservation.empty(owner).offer(owner,sample())
        val old=first.offer(owner,sample(sample().sampledAtMs+90_000))
        assertTrue(old.cursor>first.cursor);assertEquals(sample().sampledAtMs+90_000,old.pending!!.sampledAtMs)
        val changed=first.offer(owner,sample().copy(phase="recovering"))
        assertEquals(first.cursor+1,changed.cursor);assertEquals("recovering",changed.pending!!.phase)
        val cleared=changed.discard(owner);assertNull(cleared.pending);assertEquals(changed.cursor,cleared.cursor)
        val at=sample().sampledAtMs
        val choice=RuntimeObservation.Selection(2,0,at-1)
        val routed=sample().copy(version=2,selectedRoute=choice)
        val charged=first.attempted(owner,checkNotNull(first.pending),TimeWindow(at,at),60_000)
        var queue=charged
        for(observation in listOf(routed,routed.copy(selectedRoute=choice.copy(memberIndex=1)),
            routed.copy(selectedRoute=choice.copy(selectorIndex=3,memberIndex=1)),
            routed.copy(selectedRoute=choice.copy(selectorIndex=3,memberIndex=1,observedAtMs=at)),sample())) {
            val prior=checkNotNull(queue.pending)
            val next=queue.offer(owner,observation)
            assertEquals(queue.cursor+1,next.cursor)
            assertEquals(observation.copy(sequence=next.cursor),next.pending)
            assertFalse(prior.body().contentEquals(checkNotNull(next.pending).body()))
            assertThrows(IllegalArgumentException::class.java){next.acknowledged(owner,prior)}
            assertEquals(charged.notBeforeMs,next.notBeforeMs)
            assertFalse(next.ready(owner,at+59_999));assertTrue(next.ready(owner,at+60_000))
            queue=next
        }
        assertFalse(checkNotNull(queue.pending).body().decodeToString().contains("selectedRoute"))
    }
    @Test fun acknowledgmentAndConsentWithdrawalKeepTheCursorAndRejectSubstitution() {
        val first=RuntimeObservation.empty(owner).offer(owner,sample())
        val done=first.acknowledged(owner,first.pending!!)
        assertNull(done.pending);assertEquals(first.cursor,done.cursor)
        assertTrue(done.offer(owner,sample()).cursor>done.cursor)
        val other=Identity.hash("other key".toByteArray())
        for(action in listOf<()->Unit>({first.offer(other,sample())},{first.acknowledged(other,first.pending!!)},
            {first.discard(other)},{first.acknowledged(owner,sample())},{first.copy(cursor=0).validate()},
            {RuntimeObservation.empty("not-a-scope")},{first.copy(cursor=9_007_199_254_740_991,pending=null).offer(owner,sample())}))
            assertThrows(IllegalArgumentException::class.java,action)
    }
    @Test fun samplesUseOnlyTheTrustedTimeWindowAndRefuseUnboundedUncertainty() {
        assertEquals(1_800_000_010_000,RuntimeObservation.sampleTime(TimeWindow(1_800_000_000_000,1_800_000_020_000)))
        assertEquals(1L,RuntimeObservation.sampleTime(TimeWindow(1,1)))
        for(window in listOf(TimeWindow(0,1),TimeWindow(10,9),TimeWindow(1,50_002)))
            assertThrows(IllegalArgumentException::class.java){RuntimeObservation.sampleTime(window)}
    }
    @Test fun durableAttemptAndErrorBudgetsSurviveRestartAcknowledgmentConsentAndClockUncertainty() {
        val at=sample().sampledAtMs
        val offered=RuntimeObservation.empty(owner).offer(owner,sample())
        assertTrue(offered.ready(owner,at))
        val consumed=offered.attempted(owner,offered.pending!!,TimeWindow(at,at+20_000),60_000)
        val reopened=Canonical.json.decodeFromString<RuntimeObservation.Snapshot>(Canonical.json.encodeToString(consumed))
        val acknowledged=reopened.acknowledged(owner,reopened.pending!!).discard(owner)
        assertFalse(acknowledged.ready(owner,at+79_999))
        assertTrue(acknowledged.ready(owner,at+80_000))
        assertFalse(acknowledged.offer(owner,sample(at+1)).ready(owner,at+1))
        assertThrows(IllegalArgumentException::class.java){reopened.attempted(owner,reopened.pending!!,TimeWindow(at+1,at+2),60_000)}
        for(delay in listOf(300_000L,3_600_000L)) {
            val delayed=reopened.deferred(owner,TimeWindow(at+1,at+2),delay).discard(owner)
            val restored=Canonical.json.decodeFromString<RuntimeObservation.Snapshot>(Canonical.json.encodeToString(delayed))
            assertFalse(restored.ready(owner,at+delay+1));assertTrue(restored.ready(owner,at+delay+2))
        }
        val metered=offered.attempted(owner,offered.pending!!,TimeWindow(at,at),300_000)
        assertFalse(metered.ready(owner,at+299_999));assertTrue(metered.ready(owner,at+300_000))
        for(action in listOf<()->Unit>({offered.attempted(owner,offered.pending!!,TimeWindow(at,at),1)},
            {offered.attempted(owner,sample(),TimeWindow(at,at),60_000)},
            {offered.deferred(owner,TimeWindow(at,at),2)},
            {offered.deferred(owner,TimeWindow(9_007_199_254_740_991,9_007_199_254_740_991),60_000)},
            {offered.ready(owner,0)},{offered.copy(notBeforeMs=-1).validate()}))
            assertThrows(IllegalArgumentException::class.java,action)
        assertEquals("RuntimeObservationQueue([redacted])",offered.toString())
    }
}
