package io.syn443.android

import io.syn443.android.vpn.NetworkApplyTiming
import io.syn443.android.vpn.PolicyCheckSnapshot
import io.syn443.android.vpn.internetCheckFailures
import io.syn443.health.*
import org.junit.Assert.*
import org.junit.Test

/** Isolated RAM object only; never changes the phone's VPN, policy or authentication. */
class PolicyCheckSnapshotTest {
    private val observations = listOf(CheckObservation(Outcome.FAIL, Failure.DNS, Stage.RESOLVE), CheckObservation(Outcome.PASS, null, Stage.RESPONSE))
    private val batch get() = Batch(observations.map { it.outcome }, observations)
    @Test fun diagnosticsArePositionalBoundedAndReturnedAsIndependentCopies() {
        val state = PolicyCheckSnapshot { 1_000 }
        assertTrue(state.read(1,2,3,true).isNull("lastBatch"))
        state.record(batch,1,2,3)
        val first = state.read(1,2,3,true)
        assertTrue(first.getBoolean("current"));assertEquals(0L,first.getLong("ageMs"))
        val rows = first.getJSONObject("lastBatch").getJSONArray("checks")
        assertEquals(2,rows.length())
        assertEquals(setOf("index","outcome","stage","failure"),rows.getJSONObject(0).keys().asSequence().toSet())
        assertEquals("DNS",rows.getJSONObject(0).getString("failure"));assertEquals("RESOLVE",rows.getJSONObject(0).getString("stage"))
        assertTrue(rows.getJSONObject(1).isNull("failure"))
        rows.getJSONObject(0).put("outcome","PASS")
        assertEquals("FAIL",state.read(1,2,3,true).getJSONObject("lastBatch").getJSONArray("checks").getJSONObject(0).getString("outcome"))
        for (count in listOf(0,9)) assertThrows(IllegalArgumentException::class.java) {
            val values = List(count) { CheckObservation(Outcome.PASS) }
            state.record(Batch(values.map { it.outcome },values),1,2,3)
        }
        assertThrows(IllegalArgumentException::class.java) { state.record(Batch(listOf(Outcome.PASS)),1,2,3) }
        assertThrows(IllegalArgumentException::class.java) { state.record(batch,-1,2,3) }
    }
    @Test fun changedOwnerIntentNetworkActivationOrStoppedVpnCannotRelabelEvidenceAsCurrent() {
        val state = PolicyCheckSnapshot { 1_000 };state.record(batch,1,2,3)
        for (scope in listOf(Triple(9L,2L,3L),Triple(1L,9L,3L),Triple(1L,2L,9L)))
            assertFalse(state.read(scope.first,scope.second,scope.third,true).getBoolean("current"))
        assertFalse(state.read(1,2,3,false).getBoolean("current"))
        state.invalidate()
        assertFalse(state.read(1,2,3,true).getBoolean("current"))
        assertFalse(state.read(1,2,3,true).isNull("lastBatch"))
        state.record(batch,1,2,3);assertTrue(state.read(1,2,3,true).getBoolean("current"))
    }
    @Test fun staleOrBackwardClockKeepsHistoryWithoutClaimingCurrentHealth() {
        var clock = 1_000L;val state = PolicyCheckSnapshot { clock };state.record(batch,1,2,3)
        clock=31_000;assertTrue(state.read(1,2,3,true).getBoolean("current"))
        clock=31_001;assertFalse(state.read(1,2,3,true).getBoolean("current"))
        clock=999;assertFalse(state.read(1,2,3,true).getBoolean("current"));assertTrue(state.read(1,2,3,true).isNull("ageMs"))
        assertFalse(PolicyCheckSnapshot { clock }.read(1,2,3,true).getBoolean("current"))
    }
    @Test fun currentInternetDiagnosticsDistinguishDnsTcpTlsAndResponseFailures() {
        var clock = 1_000L
        val samples = listOf(
            CheckObservation(Outcome.FAIL, Failure.DNS, Stage.RESOLVE, DnsResult.SERVFAIL),
            CheckObservation(Outcome.FAIL, Failure.TIMEOUT, Stage.CONNECT),
            CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS),
            CheckObservation(Outcome.FAIL, Failure.TIMEOUT, Stage.TLS),
            CheckObservation(Outcome.FAIL, Failure.TRANSPORT, Stage.REQUEST),
            CheckObservation(Outcome.FAIL, null, Stage.RESPONSE),
            CheckObservation(Outcome.FAIL, Failure.TIMEOUT, Stage.RESPONSE),
            CheckObservation(Outcome.UNAVAILABLE, Failure.WORKER_REJECTED),
        )
        val state = PolicyCheckSnapshot { clock }
        state.record(Batch(samples.map { it.outcome }, samples), 1, 2, 3)
        val snapshot = state.read(1, 2, 3, true)
        val rows = snapshot.getJSONObject("lastBatch").getJSONArray("checks")
        rows.getJSONObject(0).put("url", "private-field")
        val details = internetCheckFailures(snapshot)
        assertEquals(listOf(
            "DNS, проверка 1 - сбой DNS-сервера (SERVFAIL)",
            "TCP, проверка 2 - истекло время установки соединения",
            "TLS, проверка 3 - ошибка защищённого рукопожатия",
            "TLS, проверка 4 - истекло время защищённого рукопожатия",
            "HTTPS, проверка 5 - запрос не удалось отправить",
            "HTTPS, проверка 6 - ответ не подтвердил доступность",
            "HTTPS, проверка 7 - истекло время ожидания ответа",
        ), details)
        assertTrue(internetCheckFailures(state.read(1, 9, 3, true)).isEmpty())
        clock = 31_001L
        assertTrue(internetCheckFailures(state.read(1, 2, 3, true)).isEmpty())
    }
    @Test fun reserveAdmissionIsCurrentSingleUseAndNeverAHealthSuccess() {
        var clock = 1_000L
        val state = PolicyCheckSnapshot(includeHandshakeRetry = true) { clock }
        val owner = NetworkApplyTiming.Owner("session-marker", 1L, 7L)
        val request = PolicyCheckSnapshot.ReserveRequest(owner, clock)
        val eof = CheckObservation(Outcome.FAIL, Failure.EOF, Stage.TLS,
            tlsDetail = TlsFailureDetail.EOF, transientTlsTransport = true,
            handshakeRetried = true, repeatedTlsEof = true)
        val failed = Batch(listOf(Outcome.FAIL), listOf(eof))
        fun current() = state.read(1, 2, 3, true)
        fun row() = current().getJSONObject("lastBatch").getJSONArray("checks").getJSONObject(0)
        fun absent(view: org.json.JSONObject) {
            assertFalse(view.toString().contains("reserveAdmission"))
            assertFalse(view.toString().contains(owner.session))
        }
        state.record(failed, 1, 2, 3, request)
        for (other in listOf(owner.copy(session = "previous"), owner.copy(generation = 2), owner.copy(epoch = 2)))
            state.reserveAdmission(other, 1_000, true)
        state.reserveAdmission(owner, 999, true)
        clock = 999
        state.reserveAdmission(owner, 1_000, true)
        // A clock regression hides the whole live projection. The rejected
        // acknowledgement must still be absent when the sample is current.
        assertFalse(current().getBoolean("current"))
        absent(current())
        clock = 1_000
        assertTrue(current().getBoolean("current"))
        assertEquals("unknown", row().getString("reserveAdmission"))
        clock = 3_000
        state.reserveAdmission(owner, 1_000, true)
        state.reserveAdmission(owner, 1_000, false)
        assertEquals("accepted", row().getString("reserveAdmission"))
        assertEquals("FAIL", row().getString("outcome"))
        assertFalse(current().toString().contains(owner.session))
        absent(state.passiveSnapshot())
        absent(state.read(1, 7, 3, true))
        absent(state.read(1, 2, 4, true))
        absent(state.read(1, 2, 3, false))

        state.record(failed, 1, 2, 3, PolicyCheckSnapshot.ReserveRequest(owner, clock))
        state.reserveAdmission(owner, 1_000, true)
        state.reserveAdmission(owner, 3_000, false)
        state.reserveAdmission(owner, 3_000, true)
        assertEquals("declined", row().getString("reserveAdmission"))
        assertEquals("FAIL", row().getString("outcome"))
        state.invalidate()
        state.reserveAdmission(owner, 3_000, true)
        absent(current())

        state.record(failed, 1, 2, 3, PolicyCheckSnapshot.ReserveRequest(owner, clock))
        clock = 5_001
        state.reserveAdmission(owner, 3_000, false)
        assertEquals("unknown", row().getString("reserveAdmission"))
        clock = 33_001
        absent(current())
        state.record(failed, 1, 2, 3)
        state.reserveAdmission(owner, 3_000, true)
        absent(current())
        state.record(batch, 1, 2, 3, request)
        absent(current())
        val ordinary = PolicyCheckSnapshot { clock }
        ordinary.record(failed, 1, 2, 3, request)
        ordinary.reserveAdmission(owner, 1_000, true)
        absent(ordinary.read(1, 2, 3, true))
    }

    @Test fun handshakeRetryIsVisibleOnlyInCurrentInternetChecks() {
        var clock = 1_000L
        val internet = PolicyCheckSnapshot(includeHandshakeRetry = true) { clock }
        val ordinary = PolicyCheckSnapshot { clock }
        val eof = CheckObservation(Outcome.FAIL, Failure.EOF, Stage.TLS,
            tlsDetail = TlsFailureDetail.EOF, transientTlsTransport = true, handshakeRetried = true)
        val checks = listOf(
            CheckObservation(Outcome.PASS, stage = Stage.RESPONSE, handshakeRetried = true,
                firstHandshakeFailure = HandshakeFailure.EOF),
            CheckObservation(Outcome.PASS, stage = Stage.RESPONSE),
            CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS,
                tlsDetail = TlsFailureDetail.CERTIFICATE, handshakeRetried = true),
            eof, // A retry followed by EOF does not prove the first failure was EOF.
            eof.copy(handshakeRetried = false),
            eof.copy(repeatedTlsEof = true),
            eof.copy(failure = Failure.TLS, repeatedTlsEof = true),
            CheckObservation(Outcome.PASS, stage = Stage.RESPONSE, handshakeRetried = true),
        )
        val retried = Batch(checks.map { it.outcome }, checks)
        fun rows(view: org.json.JSONObject) = view.getJSONObject("lastBatch").getJSONArray("checks")
        fun absent(view: org.json.JSONObject) {
            val values = rows(view)
            for (i in 0 until values.length()) {
                assertFalse(values.getJSONObject(i).has("handshakeRetried"))
                assertFalse(values.getJSONObject(i).has("firstHandshakeFailure"))
                assertFalse(values.getJSONObject(i).has("repeatedTlsEof"))
            }
        }

        internet.record(retried, 1, 2, 3)
        ordinary.record(retried, 1, 2, 3)
        val current = rows(internet.read(1, 2, 3, true))
        assertEquals("PASS", current.getJSONObject(0).getString("outcome"))
        assertTrue(current.getJSONObject(0).opt("handshakeRetried") == true)
        assertEquals("EOF", current.getJSONObject(0).getString("firstHandshakeFailure"))
        for (i in 1 until current.length()) assertFalse(current.getJSONObject(i).has("firstHandshakeFailure"))
        assertFalse(current.getJSONObject(1).has("handshakeRetried"))
        assertTrue(current.getJSONObject(2).opt("handshakeRetried") == true)
        assertEquals("CERTIFICATE", current.getJSONObject(2).getString("tlsDetail"))
        assertTrue(current.getJSONObject(3).opt("handshakeRetried") == true)
        for (i in 0..4) assertFalse(current.getJSONObject(i).has("repeatedTlsEof"))
        for (i in 5..6) assertTrue(current.getJSONObject(i).opt("repeatedTlsEof") == true)
        current.getJSONObject(5).remove("repeatedTlsEof")
        assertTrue(rows(internet.read(1, 2, 3, true)).getJSONObject(5).opt("repeatedTlsEof") == true)
        current.getJSONObject(0).remove("handshakeRetried")
        current.getJSONObject(0).remove("firstHandshakeFailure")
        assertTrue(rows(internet.read(1, 2, 3, true)).getJSONObject(0).opt("handshakeRetried") == true)
        assertEquals("EOF", rows(internet.read(1, 2, 3, true)).getJSONObject(0).opt("firstHandshakeFailure"))
        absent(ordinary.read(1, 2, 3, true))
        absent(internet.passiveSnapshot())
        absent(internet.read(2, 2, 3, true))
        absent(internet.read(1, 3, 3, true))
        absent(internet.read(1, 2, 4, true))
        absent(internet.read(1, 2, 3, false))
        clock = 999L
        absent(internet.read(1, 2, 3, true))
        clock = 31_000L
        assertTrue(rows(internet.read(1, 2, 3, true)).getJSONObject(0).opt("handshakeRetried") == true)
        assertEquals("EOF", rows(internet.read(1, 2, 3, true)).getJSONObject(0).opt("firstHandshakeFailure"))
        assertTrue(rows(internet.read(1, 2, 3, true)).getJSONObject(5).opt("repeatedTlsEof") == true)
        clock++
        absent(internet.read(1, 2, 3, true))

        internet.record(retried, 1, 3, 4)
        internet.invalidate()
        absent(internet.read(1, 3, 4, true))
        internet.record(retried, 1, 3, 4)
        internet.record(batch, 1, 3, 4)
        absent(internet.read(1, 3, 4, true))

        val recovered = HandshakeFailure.entries.map { checks.first().copy(firstHandshakeFailure = it) }
        internet.record(Batch(recovered.map { it.outcome }, recovered), 1, 3, 4)
        val view = internet.read(1, 3, 4, true)
        assertTrue(internetCheckFailures(view).isEmpty())
        assertEquals(setOf("EOF", "TIMEOUT", "TRANSPORT"), recovered.indices.map {
            val row = rows(view).getJSONObject(it)
            assertTrue(row.isNull("failure") && !row.has("tlsDetail") && !row.has("repeatedTlsEof"))
            row.getString("firstHandshakeFailure")
        }.toSet())
        absent(internet.passiveSnapshot())
    }
    @Test fun tlsFailureDetailsRemainLocalToCurrentOwnedSnapshot() {
        var clock = 1_000L
        val state = PolicyCheckSnapshot { clock }
        val samples = listOf(
            CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS, tlsDetail = TlsFailureDetail.TRUST),
            CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS, tlsDetail = TlsFailureDetail.CERTIFICATE),
            CheckObservation(Outcome.FAIL, Failure.EOF, Stage.TLS, tlsDetail = TlsFailureDetail.EOF),
            CheckObservation(Outcome.FAIL, Failure.TRANSPORT, Stage.TLS, tlsDetail = TlsFailureDetail.TRANSPORT),
            CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS, tlsDetail = TlsFailureDetail.HANDSHAKE),
        )
        state.record(Batch(samples.map { it.outcome }, samples), 1, 2, 3)
        val current = state.read(1, 2, 3, true)
        val currentRows = current.getJSONObject("lastBatch").getJSONArray("checks")
        assertEquals(listOf("TRUST", "CERTIFICATE", "EOF", "TRANSPORT", "HANDSHAKE"),
            (0 until currentRows.length()).map { currentRows.getJSONObject(it).getString("tlsDetail") })
        assertEquals(listOf(
            "TLS, проверка 1 - не удалось подтвердить доверие к сертификату",
            "TLS, проверка 2 - не удалось проверить сертификат узла",
            "TLS, проверка 3 - соединение закрыто до завершения рукопожатия",
            "TLS, проверка 4 - ошибка транспорта при рукопожатии",
            "TLS, проверка 5 - ошибка защищённого рукопожатия",
        ), internetCheckFailures(current))
        currentRows.getJSONObject(0).put("tlsDetail", "unrecognized detail")
        assertEquals("TLS, проверка 1 - ошибка защищённого рукопожатия", internetCheckFailures(current).first())
        assertEquals("TRUST", state.read(1, 2, 3, true)
            .getJSONObject("lastBatch").getJSONArray("checks").getJSONObject(0).getString("tlsDetail"))

        val exported = state.passiveSnapshot().getJSONObject("lastBatch").getJSONArray("checks")
        for (i in 0 until exported.length()) {
            assertEquals(setOf("index", "outcome", "stage", "failure"), exported.getJSONObject(i).keys().asSequence().toSet())
        }
        val wrongNetwork = state.read(1, 3, 3, true)
        assertFalse(wrongNetwork.getJSONObject("lastBatch").getJSONArray("checks").getJSONObject(0).has("tlsDetail"))
        assertTrue(internetCheckFailures(wrongNetwork).isEmpty())
        clock = 31_001L
        assertFalse(state.read(1, 2, 3, true).getJSONObject("lastBatch").getJSONArray("checks")
            .getJSONObject(0).has("tlsDetail"))
        state.invalidate()
        assertFalse(state.read(1, 2, 3, true).getJSONObject("lastBatch").getJSONArray("checks")
            .getJSONObject(0).has("tlsDetail"))
        state.record(batch, 1, 2, 4)
        assertFalse(state.read(1, 2, 4, true).getJSONObject("lastBatch").getJSONArray("checks")
            .getJSONObject(0).has("tlsDetail"))
    }
}
