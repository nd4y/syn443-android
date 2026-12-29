package io.syn443.android

import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.TelemetryWork
import io.syn443.android.vpn.TechnicalTelemetryDisk
import io.syn443.android.vpn.ProbeMeasurement
import io.syn443.android.vpn.StateStore
import io.syn443.decision.NetworkMode
import io.syn443.android.vpn.TelemetryCapture
import io.syn443.identity.Identity
import io.syn443.identity.TechnicalTelemetry
import io.syn443.policy.Canonical
import java.io.File
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class TechnicalTelemetryDiskTest {
    // Strict queue schema from the APK before local source-gap accounting.
    @Serializable private data class V1Losses(
        val overflow: Long = 0, val expired: Long = 0, val future: Long = 0,
    )
    @Serializable private data class V1Snapshot(
        val version: Int, val scope: String, val entries: List<TechnicalTelemetry.Queued>,
        val losses: V1Losses = V1Losses(), val capturedThrough: Long = 0,
    ) {
        override fun toString() = "V1Snapshot([redacted])"
    }
    private fun v1Cipher(namespace: String, frame: ByteArray? = null): Cipher {
        val secret = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            .getKey("syn443-$namespace", null) as SecretKey
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            if (frame == null) init(Cipher.ENCRYPT_MODE, secret)
            else init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(128, frame, 1, 12))
            updateAAD("syn443/technical-telemetry/$namespace".toByteArray(Charsets.US_ASCII))
        }
    }
    private fun readV1(namespace: String): V1Snapshot {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val frame = File(context.noBackupFilesDir, "$namespace.bin").readBytes()
        require(frame.size in 30..65_536 && frame[0] == 1.toByte())
        val plain = v1Cipher(namespace, frame).doFinal(frame, 13, frame.size - 13)
        return try { Canonical.json.decodeFromString<V1Snapshot>(plain.decodeToString()) }
        finally { plain.fill(0) }
    }
    @Test fun consentFenceDropsPriorEventsAndRawDiagnosticStrings() {
        val context=InstrumentationRegistry.getInstrumentation().targetContext
        val capture=TelemetryCapture(context,"test-consent-"+UUID.randomUUID().toString().replace("-",""))
        val owner=Identity.hash("synthetic enrollment".toByteArray())
        try {
            capture.enable(owner,1)
            val consent=checkNotNull(capture.consent(owner))
            val rows=JSONArray(listOf(1L,2L).map {sequence->JSONObject().put("sequence",sequence)
                .put("at",1_800_000_000_000).put("elapsed",10).put("networkEpoch",1)
                .put("phase","Online").put("code","synthetic endpoint.example.invalid")})
            val (entries,through)=capture.sample(JSONObject().put("events",rows),consent,52)
            assertEquals(2L,through)
            assertEquals("online",entries.single().event.code)
            assertNull(entries.single().event.path)
            // A claim code also fits the wire format of a path ID. Compare the
            // actual upload bodies before and after adding untrusted fields.
            val clean=checkNotNull(TechnicalTelemetry.Snapshot(1,owner,entries).peek(owner)).body()
            val code=Identity.random()
            val link="syn443://enroll/v1?service=fixture&origin=https%3A%2F%2Fapi.example.invalid&code=$code&bootstrap=x.y.z"
            val note="synthetic-abandon-"+Identity.random()
            rows.getJSONObject(1).put("path",code).put("link",link).put("code",note)
                .put("message","$note $link").put("invitationCode",code)
            val observed=capture.sample(JSONObject().put("events",rows),consent,52).first
            val body=checkNotNull(TechnicalTelemetry.Snapshot(1,owner,observed).peek(owner)).body()
            assertTrue(clean.contentEquals(body))
            val wire=body.decodeToString()
            assertEquals("online",JSONObject(wire).getJSONArray("events").getJSONObject(0).getString("code"))
            for(marker in listOf(code,"syn443://enroll/",note))assertFalse(wire.contains(marker))
            assertTrue(capture.recorded(consent,through))
            assertTrue(capture.sample(JSONObject().put("events",rows),checkNotNull(capture.consent(owner)),52).first.isEmpty())
            capture.disable()
            assertFalse(capture.recorded(consent,3))
            assertNull(capture.consent(owner))
        }finally {capture.disable()}
    }
    @Test fun requiredProbeMeasurementStaysOnItsCommittedTransition() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val capture = TelemetryCapture(context, "test-consent-" + UUID.randomUUID().toString().replace("-", ""))
        val owner = Identity.random()
        fun row(sequence: Int, phase: String, code: String) = JSONObject()
            .put("sequence", sequence).put("at", 1_800_000_000_000L).put("elapsed", 50_000)
            .put("networkEpoch", 12).put("intentGeneration", 8).put("phase", phase).put("code", code)
        val old = row(1, "Online", "required_https_ok")
        val success = row(2, "Online", "required_https_ok")
        val dns = row(3, "Recovering", "dns_timeout")
        val tcp = row(4, "Degraded", "tcp_timeout")
        val tls = row(5, "Recovering", "tls_failed")
        ProbeMeasurement(15, NetworkMode.WIFI).attach(old, 8, 12)
        ProbeMeasurement(0, NetworkMode.WIFI).attach(success, 8, 12)
        ProbeMeasurement(721, NetworkMode.CELLULAR).attach(dns, 8, 12)
        ProbeMeasurement(1700, NetworkMode.HOME_WIFI).attach(tcp, 8, 12)
        ProbeMeasurement(3000, NetworkMode.CELLULAR_RESTRICTED).attach(tls, 8, 12)
        val state = JSONObject().put("events", JSONArray(listOf(old, success, dns, tcp, tls)))
        try {
            capture.enable(owner, 1)
            val consent = checkNotNull(capture.consent(owner))
            val (entries, cursor) = capture.sample(JSONObject(state.toString()), consent, 178)
            assertEquals(5L, cursor)
            assertEquals(listOf("online", "dns_timeout", "tcp_timeout", "tls_failure"), entries.map { it.event.code })
            assertEquals(listOf("wifi", "cellular", "home_wifi", "cellular_restricted"), entries.map { it.event.mode })
            assertEquals(listOf(0, 721, 1700, 3000), entries.map { it.event.durationMs })
            assertTrue(entries.all { it.key.policyRevision == 0L && it.event.path == null })
            val body = checkNotNull(TechnicalTelemetry.Snapshot(1, owner, entries).peek(owner)).body()
            val wire = JSONObject(String(body, Charsets.UTF_8)).getJSONArray("events")
            assertEquals(4, wire.length())
            assertEquals(0, wire.getJSONObject(0).getInt("durationMs"))
            assertEquals(3000, wire.getJSONObject(3).getInt("durationMs"))
            assertTrue(capture.recorded(consent, cursor))
            assertTrue(capture.sample(state, checkNotNull(capture.consent(owner)), 178).first.isEmpty())
        } finally { capture.disable() }
    }

    @Test fun malformedProbeMeasurementsDoNotChangeOrdinaryEvents() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val capture = TelemetryCapture(context, "test-consent-" + UUID.randomUUID().toString().replace("-", ""))
        val owner = Identity.random()
        val rows = JSONArray()
        fun row(code: String = "tls_timeout", phase: String = "Recovering") = JSONObject()
            .put("sequence", rows.length() + 1).put("at", 1_800_000_000_000L).put("elapsed", 9876)
            .put("intentGeneration", 7).put("networkEpoch", 4).put("phase", phase).put("code", code)
            .also { rows.put(it) }
        val measure = ProbeMeasurement(88, NetworkMode.CELLULAR)
        measure.attach(row(), 6, 4)
        measure.attach(row(), 7, 3)
        measure.attach(row(), null, 4)
        measure.attach(row("network_changed"), 7, 4)
        measure.attach(row("required_https_ok"), 7, 4)
        measure.copy(mode = NetworkMode.UNKNOWN).attach(row(), 7, 4)
        measure.copy(durationMs = -1).attach(row(), 7, 4)
        measure.copy(durationMs = 600_001).attach(row(), 7, 4)
        for (i in 0 until rows.length()) {
            assertFalse(rows.getJSONObject(i).has("probeDurationMs"))
            assertFalse(rows.getJSONObject(i).has("networkMode"))
        }
        for (bad in listOf<Any>("33", 1.5, true, -1, 600_001, Long.MAX_VALUE)) {
            row().put("probeDurationMs", bad).put("networkMode", "wifi")
        }
        row().put("probeDurationMs", 10).put("networkMode", "sensitive-example")
        row("network_changed").put("probeDurationMs", 10).put("networkMode", "wifi")
        row("required_https_ok", "Degraded").put("probeDurationMs", 10).put("networkMode", "wifi")
        try {
            capture.enable(owner, 0)
            val consent = checkNotNull(capture.consent(owner))
            val entries = capture.sample(JSONObject().put("events", rows), consent, 178).first
            assertEquals(rows.length(), entries.size)
            assertTrue(entries.all { it.event.mode == "unknown" && it.event.durationMs == null && it.event.path == null })
            val batch = checkNotNull(TechnicalTelemetry.Snapshot(1, owner, entries).peek(owner))
            val wire = String(batch.body(), Charsets.UTF_8)
            assertFalse(wire.contains("sensitive-example"))
            assertFalse(wire.contains("durationMs"))
        } finally { capture.disable() }
    }

    @Test fun adaptiveAcknowledgementKeepsLifecycleAndAttributesOnlyCurrentSignedEvents() {
        val state = JSONObject().put("desiredOn", true).put("generation", 7L).put("networkEpoch", 9L)
            .put("phase", "Online").put("reason", "required_https_ok")
        val pristine = state.toString()
        fun record(generation: Long, epoch: Long, revision: Long) =
            StateStore.recordAdaptiveReselection(state, generation, epoch, revision, NetworkMode.HOME_WIFI)
        assertFalse(record(6, 9, 43))
        assertFalse(record(7, 8, 43))
        assertFalse(record(7, 9, 0))
        assertEquals(pristine, state.toString())
        state.put("desiredOn", false)
        assertFalse(record(7, 9, 43))
        state.put("desiredOn", true)
        assertTrue(record(7, 9, 43))
        assertEquals("Online", state.getString("phase"))
        assertEquals("required_https_ok", state.getString("reason"))
        val row = state.getJSONArray("events").getJSONObject(0)
        assertEquals(setOf("sequence","at","elapsed","phase","code","intentGeneration","networkEpoch","policyRevision","algorithmRevision","networkMode"), row.keys().asSequence().toSet())
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val capture = TelemetryCapture(context, "test-consent-" + UUID.randomUUID().toString().replace("-",""))
        val owner = Identity.hash("synthetic adaptive sample".toByteArray())
        try {
            capture.enable(owner, 0)
            val consent = checkNotNull(capture.consent(owner))
            val queued = capture.sample(state, consent, 128).first.single()
            assertEquals(43L, queued.key.policyRevision)
            assertEquals(3, queued.key.algorithmRevision)
            assertEquals("route", queued.event.kind)
            assertEquals("reselected", queued.event.code)
            assertEquals("home_wifi", queued.event.mode)
            assertNull(queued.event.path)
            assertEquals(0L, capture.sample(state, consent, 127).first.single().key.policyRevision)
            row.put("policyRevision", "43")
            assertEquals(0L, capture.sample(state, consent, 128).first.single().key.policyRevision)
            row.put("policyRevision", 43).put("algorithmRevision", "synthetic-other")
            assertEquals(0L, capture.sample(state, consent, 128).first.single().key.policyRevision)
        } finally { capture.disable() }
    }

    @Test fun onlyConfirmedRouteSelectionCarriesItsPolicyAndAlgorithmRevisions() {
        val context=InstrumentationRegistry.getInstrumentation().targetContext
        val capture=TelemetryCapture(context,"test-consent-"+UUID.randomUUID().toString().replace("-",""))
        val owner=Identity.hash("synthetic enrollment".toByteArray())
        fun row(sequence:Long,code:String,revision:Long,algorithm:String)=JSONObject().put("sequence",sequence)
            .put("at",1_800_000_000_000).put("elapsed",10).put("networkEpoch",1).put("phase","Degraded")
            .put("code",code).put("policyRevision",revision).put("algorithmRevision",algorithm)
        try {
            capture.enable(owner,0)
            val consent=checkNotNull(capture.consent(owner))
            val events=JSONArray(listOf(
                row(1,"managed_route_recheck",41,"m4-confirmed-v1"),
                row(2,"other",41,"m4-confirmed-v1"),
                row(3,"managed_route_recheck",42,"m1-local-v1"),
                row(4,"managed_route_recheck",-1,"m4-confirmed-v1"),
                row(5,"managed_route_recheck",43,"unknown-local-version")))
            val (entries,through)=capture.sample(JSONObject().put("events",events),consent,62)
            assertEquals(5L,through)
            assertEquals(listOf(41L to 2, 0L to 1, 42L to 1, 0L to 1, 0L to 1),
                entries.map {it.key.policyRevision to it.key.algorithmRevision})
            assertEquals(listOf("wifi","unknown","wifi","unknown","unknown"),entries.map {it.event.mode})
            assertTrue(entries.all {it.event.path==null})
        } finally {capture.disable()}
    }

    @Test fun criticalAndFullTelemetryBatchesUseOnlyCurrentConsentedEvents() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val capture = TelemetryCapture(context, "test-pressure-" + UUID.randomUUID().toString().replace("-", ""))
        val owner = Identity.random()
        val start = 1_800_000_000_000L
        fun row(seq: Int, code: String) = JSONObject().put("sequence",seq).put("code",code)
            .put("phase","Recovering").put("elapsed",100).put("at",start).put("networkEpoch",1)
            .put("message","unrelated diagnostic detail")
        try {
            capture.enable(owner, 1)
            val consent = checkNotNull(capture.consent(owner))
            fun verify(rows: List<JSONObject>, expected: Boolean): List<String> {
                val snapshot = JSONObject().put("events", JSONArray(rows))
                assertEquals(expected, TelemetryCapture.hasNewPressure(snapshot, consent.through))
                val entries = capture.sample(snapshot, consent, 132).first
                assertTrue(entries.all { it.event.path == null && it.event.mode == "unknown" })
                assertEquals(expected, TelemetryCapture.isUrgent(TechnicalTelemetry.Snapshot(1,owner,entries)))
                return entries.map { it.event.kind + "/" + it.event.code }
            }
            assertEquals(listOf("vpn/recovering"), verify(listOf(row(1,"native_disconnected"),row(2,"native_binding_died")),false))
            assertEquals(listOf("engine/unexpected_exit","policy/rolled_back","vpn/permission_revoked"), verify(listOf(
                row(2,"native_disconnected"),row(3,"policy_rollback"),row(4,"vpn_permission_revoked")),true))
            verify((2..32).map { row(it,"ordinary") },false)
            verify((2..33).map { row(it,"ordinary") },true)
            val rows = (2..65).map { row(it,"ordinary") }
            val entries = capture.sample(JSONObject().put("events",JSONArray(rows)),consent,132).first
            val full = TechnicalTelemetry.Snapshot(1,owner,entries)
            val second = full.acknowledged(owner,checkNotNull(full.peek(owner)))
            assertTrue(TelemetryCapture.isUrgent(second))
            assertFalse(TelemetryCapture.isUrgent(second.acknowledged(owner,checkNotNull(second.peek(owner)))))
        } finally { capture.disable() }
    }

    @Test fun firstOrdinaryEventAfterEmptyOptInUsesTheExistingTickAndKeepsRetryLimits() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val capture = TelemetryCapture(context, "test-first-" + UUID.randomUUID().toString().replace("-", ""))
        val owner = Identity.random()
        val now = 1_800_000_000_000L
        try {
            capture.enable(owner, 8)
            val consent = checkNotNull(capture.consent(owner))
            val snapshot = JSONObject().put("eventSequence", 8).put("events", JSONArray())
            assertFalse(TelemetryCapture.needsEarlyCollection(snapshot, consent, null))
            val event = JSONObject().put("sequence", 9).put("code", "ordinary").put("phase", "Online")
                .put("at", now).put("elapsed", 41).put("networkEpoch", 1)
            snapshot.put("eventSequence", 9).getJSONArray("events").put(event)
            assertTrue(TelemetryCapture.needsEarlyCollection(snapshot, consent, null))
            val (entries, through) = capture.sample(snapshot, consent, 137)
            val batch = checkNotNull(TechnicalTelemetry.Snapshot(1, owner, entries).peek(owner))
            assertEquals("online", batch.events.single().code)
            assertTrue(capture.recorded(consent, through))
            val sampled = checkNotNull(capture.consent(owner))
            assertFalse(TelemetryCapture.needsEarlyCollection(snapshot, sampled, "foreign"))
            assertTrue(TelemetryCapture.needsEarlyCollection(snapshot, sampled, sampled.session))
            assertTrue(capture.attempted(sampled, now, batch, urgent = false))
            val attempted = checkNotNull(capture.consent(owner))
            snapshot.put("eventSequence", 10)
            assertFalse(TelemetryCapture.needsEarlyCollection(snapshot, attempted, null))
            assertFalse(capture.attempted(attempted, now + 60_000, batch, urgent = true))
            assertTrue(capture.attempted(attempted, now + TelemetryCapture.ROUTINE_MS, batch, urgent = false))
        } finally { capture.disable() }
    }

    @Test fun stoppedTelemetryRequiresPositiveObservationThatEngineAndIntentAreOff() {
        val off = JSONObject().put("desiredOn",false).put("engineActive",false).put("generation",2).put("engineStateKnown",true)
        fun observation(field: String, value: Any) =
            TelemetryWork.vpnState(JSONObject(off.toString()).put(field, value))
        assertEquals(TelemetryWork.VpnState.STOPPED, TelemetryWork.vpnState(off))
        assertEquals(TelemetryWork.VpnState.ACTIVE, observation("engineActive", true))
        assertEquals(TelemetryWork.VpnState.ACTIVE, observation("desiredOn", true))
        for ((field, value) in listOf("engineStateKnown" to false, "engineActive" to JSONObject.NULL,
                "engineActive" to "false", "generation" to -1, "desiredOn" to JSONObject.NULL)) {
            assertEquals(TelemetryWork.VpnState.UNKNOWN, observation(field, value))
        }
    }

    @Test fun serverQuotaSurvivesRecreationAndCannotDelayAnotherConsentSession() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val namespace = "test-quota-" + UUID.randomUUID().toString().replace("-", "")
        val capture = TelemetryCapture(context, namespace)
        val owner = Identity.random()
        val now = 1_800_000_000_000L
        try {
            capture.enable(owner, 0)
            val consent = checkNotNull(capture.consent(owner))
            fun batch() = TechnicalTelemetry.Batch(1, consent.session, 132, 0, 1, listOf(
                TechnicalTelemetry.Event(Identity.random(), now, 1, 1, "engine", "unexpected_exit", "unknown")))
            val first = batch()
            val next = batch()
            assertTrue(capture.attempted(consent, now, first, false))
            assertFalse(capture.deferUpload(consent, next, now, now, 3600))
            assertFalse(capture.deferUpload(consent, first, now - 1, now, 3600))
            assertFalse(capture.deferUpload(consent, first, now, now, 3601))
            assertTrue(capture.deferUpload(consent, first, now, now + 1000, 3600))
            val reopened = TelemetryCapture(context, namespace)
            // The pre-existing technical consent has no route grant. The
            // optional choice must preserve its session, cursor and backoff.
            assertFalse(consent.routeSelection)
            assertFalse(reopened.chooseRouteSelection(consent.copy(scope = Identity.random()), true))
            assertFalse(reopened.chooseRouteSelection(consent.copy(session = Identity.random()), true))
            assertTrue(capture.recorded(consent, 7))
            val sampled = consent.copy(through = 7, attemptedAt = now)
            assertEquals(sampled, reopened.activeConsent())
            assertTrue(capture.chooseRouteSelection(consent, true))
            val granted = sampled.copy(routeSelection = true)
            assertEquals(granted, TelemetryCapture(context, namespace).consent(owner))
            assertFalse(reopened.chooseRouteSelection(granted.copy(scope = Identity.random()), false))
            assertEquals(granted, capture.activeConsent())
            assertTrue(reopened.chooseRouteSelection(granted, false))
            assertEquals(sampled, capture.consent(owner))
            assertTrue(reopened.chooseRouteSelection(sampled, true))
            val boundary = now + 3_601_000
            assertEquals(1L, reopened.routineDelay(consent, boundary + 100, boundary - 1))
            assertFalse(reopened.attempted(consent, boundary + 100, next, true, boundary - 1))
            assertFalse(reopened.attempted(consent, boundary + 100, first, false, boundary - 1))
            assertTrue(reopened.attempted(consent, boundary + 101, first, false, boundary))
            assertTrue(checkNotNull(capture.activeConsent()).routeSelection)
            reopened.disable()
            assertFalse(capture.chooseRouteSelection(granted, true))
            assertNull(capture.activeConsent())
            reopened.enable(owner, 0)
            val replacement = checkNotNull(reopened.consent(owner))
            assertNotEquals(consent.session, replacement.session)
            assertFalse(replacement.routeSelection)
            assertFalse(capture.chooseRouteSelection(granted, true))
            assertEquals(replacement, capture.activeConsent())
            assertFalse(capture.deferUpload(consent, first, now, now, 3600))
            assertEquals(0L, reopened.retryDelay(replacement, now))
        } finally { capture.disable() }
    }

    @Test fun urgentAttemptHonorsPersistentSpacingExactHeadAndConsent() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val namespace = "test-spacing-" + UUID.randomUUID().toString().replace("-", "")
        val capture = TelemetryCapture(context, namespace)
        val owner = Identity.random()
        val now = 1_800_000_000_000L
        try {
            capture.enable(owner, 0)
            val consent = checkNotNull(capture.consent(owner))
            fun batch() = TechnicalTelemetry.Batch(1,consent.session,132,0,1,
                listOf(TechnicalTelemetry.Event(Identity.random(),now,1,1,"engine","unexpected_exit","unknown")))
            val first = batch()
            val next = batch()
            assertTrue(capture.attempted(consent,now,first,false))
            val reopened = TelemetryCapture(context, namespace)
            assertEquals(120_000L,reopened.routineDelay(consent,now+180_000))
            assertFalse(reopened.attempted(consent,now-1,next,true))
            assertFalse(reopened.attempted(consent,now+59_999,next,true))
            assertFalse(reopened.attempted(consent,now+60_000,next,false))
            assertFalse(reopened.attempted(consent,now+60_000,first,true))
            assertTrue(reopened.attempted(consent,now+60_000,next,true))
            assertEquals(60_000L,capture.routineDelay(consent,now+300_000))
            assertEquals(0L,capture.routineDelay(consent,now+360_000))
            assertFalse(capture.attempted(consent,now+359_999,next,true))
            assertTrue(capture.attempted(consent,now+360_000,next,false))
            assertFalse(reopened.attempted(consent,now+660_000,next.copy(session=Identity.random()),true))
            capture.disable()
            assertNull(reopened.routineDelay(consent,now+360_000))
            assertFalse(reopened.attempted(consent,now+660_000,next,true))
            capture.enable(owner,0)
            assertFalse(reopened.attempted(consent,now+660_000,next,true))
        } finally { capture.disable() }
    }

    @Test fun encryptedQueueRestartsWithoutExposingAnotherEnrollment() {
        val context=InstrumentationRegistry.getInstrumentation().targetContext
        val namespace="test-telemetry-"+UUID.randomUUID().toString().replace("-","")
        val first=TechnicalTelemetryDisk(context,namespace)
        val owner=Identity.hash("synthetic owner".toByteArray())
        val other=Identity.hash("another synthetic owner".toByteArray())
        val entry=TechnicalTelemetry.Queued(TechnicalTelemetry.Key(Identity.random(),52,1,1),
            TechnicalTelemetry.Event(Identity.random(),1_800_000_000_000,1,1,"probe","dns_timeout","wifi"))
        val queue=TechnicalTelemetry.Snapshot(1,owner,listOf(entry))
        try {
            assertTrue(first.read(owner).entries.isEmpty())
            first.write(owner,queue)
            val file=File(context.noBackupFilesDir,"$namespace.bin")
            assertFalse(file.readBytes().decodeToString().contains("dns_timeout"))
            assertFalse(file.readBytes().decodeToString().contains(entry.event.id))
            val reopened=TechnicalTelemetryDisk(context,namespace)
            assertEquals(queue,reopened.read(owner))
            assertTrue(reopened.read(other).entries.isEmpty())
            assertThrows(IllegalArgumentException::class.java){reopened.write(other,queue)}
            reopened.erase()
            assertTrue(reopened.read(owner).entries.isEmpty())
        }finally {first.erase()}
    }

    @Test fun sourceGapNeedsAnIntactRingAndCurrentConsentAcrossRestart() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val namespace = "test-gap-" + UUID.randomUUID().toString().replace("-", "")
        val capture = TelemetryCapture(context, namespace)
        val disk = TechnicalTelemetryDisk(context, namespace)
        val owner = Identity.random()
        val now = 1_800_000_000_000L
        fun ring(last: Int, count: Int = 64): JSONObject {
            val rows = JSONArray()
            for (n in last - count + 1..last) rows.put(JSONObject().put("sequence", n).put("at", now)
                .put("elapsed", 50).put("networkEpoch", 1).put("code", "network_changed"))
            return JSONObject().put("eventSequence", last).put("events", rows)
        }
        try {
            capture.enable(owner, 100)
            val consent = checkNotNull(capture.consent(owner))
            val scope = Identity.hash(("syn443/telemetry-queue/" + owner + "/" + consent.session).toByteArray())
            fun gap(state: JSONObject) = capture.sample(state, consent, 52).third
            assertEquals(0L, gap(ring(99)))
            assertEquals(0L, gap(ring(164)))
            assertEquals(0L, gap(ring(169, 63)))
            assertEquals(0L, gap(ring(169, 65)))
            assertEquals(0L, gap(ring(169).apply { remove("eventSequence") }))
            assertEquals(0L, gap(ring(169).put("eventSequence", 170)))
            assertEquals(0L, gap(ring(169).apply { getJSONArray("events").getJSONObject(3).put("sequence", 108) }))
            assertEquals(0L, gap(ring(169).apply { getJSONArray("events").getJSONObject(0).put("sequence", "106") }))

            val previous = TechnicalTelemetry.Snapshot(1, scope, emptyList(), TechnicalTelemetry.Losses(overflow = 2), 97)
            val encoded = Canonical.json.encodeToJsonElement(TechnicalTelemetry.Snapshot.serializer(), previous)
            assertFalse("sourceGap" in encoded.jsonObject.getValue("losses").jsonObject)
            disk.write(scope, previous)
            assertEquals(previous, disk.read(scope))
            val state = ring(169)
            state.getJSONArray("events").getJSONObject(0).put("code", "filtered")
            val (items, through, skipped) = capture.sample(state, consent, 52)
            assertEquals(63, items.size)
            assertEquals(5L, skipped)
            val captured = previous.capture(scope, items, through, now, skipped)
            assertEquals(TechnicalTelemetry.Losses(overflow = 2, sourceGap = 5), captured.losses)
            disk.write(scope, captured)
            assertEquals(V1Snapshot(1, scope, captured.entries, V1Losses(overflow = 2), through), readV1(namespace))
            // Process death before SharedPreferences advanced must not recount the missing prefix.
            val restored = TechnicalTelemetryDisk(context, namespace).read(scope)
            assertEquals(captured, restored)
            val cursor = consent.copy(through = maxOf(consent.through, restored.capturedThrough))
            val (again, end, missed) = TelemetryCapture(context, namespace).sample(state, cursor, 52)
            assertEquals(0L, missed)
            assertEquals(restored, restored.capture(scope, again, end, now, missed))
            assertEquals(1L, capture.sample(ring(234), cursor, 52).third)
            assertTrue(capture.recorded(consent, through))
            assertEquals(0L, gap(ring(234))) // stale cursor
            capture.disable()
            assertEquals(0L, capture.sample(ring(234), cursor, 52).third)
            capture.enable(Identity.random(), 234)
            assertEquals(0L, capture.sample(ring(300), cursor, 52).third)
            capture.enable(owner, 300)
            val fresh = checkNotNull(capture.consent(owner))
            assertNotEquals(consent.session, fresh.session)
            assertEquals(0L, capture.sample(ring(365), cursor, 52).third)
            assertEquals(0L, capture.sample(ring(364), fresh, 52).third)
            assertEquals(1L, capture.sample(ring(365), fresh, 52).third)
            context.getSharedPreferences(namespace, android.content.Context.MODE_PRIVATE).edit().remove("through").apply()
            assertEquals(0L, capture.sample(ring(365), fresh, 52).third)
            capture.disable()
            capture.enable(owner, 0)
            assertEquals(1L, capture.sample(ring(65), checkNotNull(capture.consent(owner)), 52).third)
        } finally {
            capture.disable()
            disk.erase()
        }
    }

    @Test fun sourceGapSurvivesLegacyAcknowledgmentAndInterruptedQueueReplacement() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val namespace = "test-downgrade-" + UUID.randomUUID().toString().replace("-", "")
        val disk = TechnicalTelemetryDisk(context, namespace)
        val file = File(context.noBackupFilesDir, "$namespace.bin")
        val gaps = File(context.noBackupFilesDir, "$namespace.bin.gaps")
        val scope = Identity.random()
        val now = 1_800_000_000_000L
        val key = TechnicalTelemetry.Key(Identity.random(), 52, 0, 1)
        val entries = (1..33).map {
            TechnicalTelemetry.Queued(key, TechnicalTelemetry.Event(Identity.random(), now, it.toLong(),
                1, "network", "changed", "wifi"))
        }
        fun reopen() = TechnicalTelemetryDisk(context, namespace).read(scope)
        fun writeV1(snapshot: V1Snapshot) {
            val plain = Canonical.json.encodeToString(snapshot).toByteArray()
            try {
                val cipher = v1Cipher(namespace)
                file.writeBytes(byteArrayOf(1) + cipher.iv + cipher.doFinal(plain))
            } finally { plain.fill(0) }
        }
        try {
            val initial = TechnicalTelemetry.Snapshot(1, scope, emptyList(), TechnicalTelemetry.Losses(3, 2, 1))
            val captured = initial.capture(scope, entries, 69, now, 5)
            assertThrows(SerializationException::class.java) {
                Canonical.json.decodeFromString<V1Snapshot>(Canonical.json.encodeToString(captured))
            }
            disk.write(scope, captured)
            assertEquals(5L, reopen().losses.sourceGap)
            assertTrue(gaps.length() in 30L..512L)
            assertFalse(gaps.readBytes().decodeToString().contains(scope))
            val old = readV1(namespace)
            assertEquals(V1Snapshot(1, scope, entries, V1Losses(3, 2, 1), 69), old)
            val sent = checkNotNull(captured.peek(scope))
            assertEquals(32, sent.events.size)
            // Downgrade, acknowledge the first batch in the old format, then upgrade.
            writeV1(old.copy(entries = old.entries.drop(sent.events.size)))
            val acknowledged = captured.acknowledged(scope, sent)
            assertEquals(acknowledged, reopen())
            val committed = file.readBytes()
            val next = acknowledged.recordSourceGap(scope, 140, 7)
            disk.write(scope, next)
            assertEquals(12L, reopen().losses.sourceGap)
            // Crash after the counter rename but before the main AtomicFile rename.
            file.writeBytes(committed)
            assertEquals(acknowledged, reopen())
            disk.write(scope, reopen().recordSourceGap(scope, 140, 7))
            assertEquals(next, reopen())
            assertEquals(old.copy(entries = entries.takeLast(1), capturedThrough = 140), readV1(namespace))
            val other = Identity.random()
            assertEquals(TechnicalTelemetry.Snapshot(1, other, emptyList()), disk.read(other))
            // Simulate an old client purging and replacing the key and its queue:
            // an orphaned encrypted counter must not affect a new readable main file.
            val orphan = gaps.readBytes()
            disk.erase()
            val replacement = initial.copy(capturedThrough = 140, entries = entries.takeLast(1))
            disk.write(scope, replacement)
            gaps.writeBytes(orphan)
            assertEquals(replacement, reopen())
            disk.write(scope, replacement)
            assertFalse(gaps.exists())
            disk.write(scope, replacement.recordSourceGap(scope, 205, 1))
            assertEquals(1L, reopen().losses.sourceGap)
            disk.erase()
            assertFalse(gaps.exists())
            assertEquals(TechnicalTelemetry.Snapshot(1, scope, emptyList()), reopen())
        } finally { disk.erase() }
    }

    @Test fun legacyEncryptedQueueUpgradesAndPersistsLossesAfterRestartAndAcknowledgment() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val namespace = "test-loss-" + UUID.randomUUID().toString().replace("-", "")
        val scope = Identity.hash("synthetic queue scope".toByteArray())
        val other = Identity.hash("synthetic different queue scope".toByteArray())
        val key = TechnicalTelemetry.Key(Identity.random(), 52, 0, 1)
        val now = 1_800_000_000_000L
        val week = 7 * 24 * 60 * 60 * 1000L
        fun queued(sequence: Int, kind: String, code: String, time: Long = now): TechnicalTelemetry.Queued {
            val id = Identity.hash("synthetic frame event $sequence".toByteArray())
            return TechnicalTelemetry.Queued(key, TechnicalTelemetry.Event(id, time, sequence.toLong(), 1, kind, code, "wifi"))
        }
        val crash = queued(1, "engine", "native_crash")
        val changes = (2..TechnicalTelemetry.MAX_QUEUE).map { queued(it, "network", "changed") }
        val original = TechnicalTelemetry.Snapshot(1, scope, listOf(crash) + changes)
        val disk = TechnicalTelemetryDisk(context, namespace)
        val file = File(context.noBackupFilesDir, "$namespace.bin")
        try {
            // Let the real storage path create its own key, then write the exact pre-upgrade v1 plaintext shape.
            disk.write(scope, original)
            val oldFields = Canonical.json.encodeToJsonElement(TechnicalTelemetry.Snapshot.serializer(), original).jsonObject
            val plaintext = JsonObject(oldFields.filterKeys { it in setOf("version", "scope", "entries") }).toString()
            val secret = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey("syn443-$namespace", null) as SecretKey
            val frame = Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, secret)
                updateAAD("syn443/technical-telemetry/$namespace".toByteArray(Charsets.US_ASCII))
                byteArrayOf(1) + iv + doFinal(plaintext.toByteArray(Charsets.UTF_8))
            }
            file.writeBytes(frame)
            assertEquals(original, TechnicalTelemetryDisk(context, namespace).read(scope))

            val routine = queued(500, "probe", "ok")
            val stale = queued(501, "engine", "java_crash", now - week - 1)
            val captured = disk.read(scope).capture(scope, listOf(routine, stale), 250, now)
            assertEquals(original.entries, captured.entries)
            assertEquals(TechnicalTelemetry.Losses(overflow = 1, expired = 1), captured.losses)
            disk.write(scope, captured)
            val reopened = TechnicalTelemetryDisk(context, namespace)
            val loaded = reopened.read(scope)
            assertEquals(captured, loaded)
            assertEquals(loaded, loaded.capture(scope, listOf(routine, stale), 250, now))
            assertEquals(TechnicalTelemetry.Snapshot(1, other, emptyList()), reopened.read(other))
            assertFalse(file.readBytes().decodeToString().contains("capturedThrough"))
            assertFalse(file.readBytes().decodeToString().contains(crash.event.id))

            val batch = checkNotNull(loaded.peek(scope))
            val acknowledged = loaded.acknowledged(scope, batch)
            assertEquals(loaded.losses, acknowledged.losses)
            val emptyWithLosses = acknowledged.expired(scope, now + week + 1)
            assertTrue(emptyWithLosses.entries.isEmpty())
            reopened.write(scope, emptyWithLosses)
            assertEquals(emptyWithLosses, disk.read(scope))
            reopened.erase()
            assertFalse(file.exists())
            assertEquals(TechnicalTelemetry.Snapshot(1, scope, emptyList()), disk.read(scope))
        } finally { disk.erase() }
    }

    @Test fun productionNetworkTransitionsUseThePriorityEventVocabulary() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val capture = TelemetryCapture(context, "test-network-" + UUID.randomUUID().toString().replace("-", ""))
        val owner = Identity.random()
        try {
            capture.enable(owner, 0)
            val consent = checkNotNull(capture.consent(owner))
            val rows = listOf("network_changed", "network_capabilities_changed", "policy_rollback").mapIndexed { index, code ->
                JSONObject().put("sequence", index + 1).put("at", 1_800_000_000_000L).put("elapsed", 10)
                    .put("networkEpoch", 1).put("phase", "Recovering").put("code", code)
            }
            val state = JSONObject().put("events", JSONArray(rows))
            val events = capture.sample(state, consent, 132).first.map { it.event.kind to it.event.code }
            assertEquals(listOf("network" to "changed", "network" to "changed", "policy" to "rolled_back"), events)
        } finally { capture.disable() }
    }
}
