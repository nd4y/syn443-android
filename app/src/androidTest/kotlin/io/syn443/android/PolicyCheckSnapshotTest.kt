package io.syn443.android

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
}
