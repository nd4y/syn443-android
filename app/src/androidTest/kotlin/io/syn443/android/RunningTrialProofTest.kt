package io.syn443.android

import android.os.RemoteException
import io.syn443.android.LocalTrialSessionTest.Fixture
import io.syn443.android.LocalTrialSessionTest.Owner
import io.syn443.android.vpn.ITrialServiceCheck
import io.syn443.android.vpn.LocalTrialPreflight.Request
import io.syn443.android.vpn.LocalTrialSession
import io.syn443.android.vpn.LocalTrialServiceView.Point
import io.syn443.decision.AdaptiveProbeBudget
import io.syn443.recovery.Checkpoint
import io.syn443.android.vpn.RunningTrialDispatch
import io.syn443.identity.BootstrapTrust
import io.syn443.identity.TrustedTime
import io.syn443.recovery.LocalTrialLifecycle.End
import io.syn443.recovery.LocalTrialLifecycle.Phase
import io.syn443.recovery.LocalTrialLifecycle.Record
import io.syn443.recovery.LocalTrialLifecycle.Report
import io.syn443.recovery.LocalTrialRestoreCheck.Result
import org.junit.Assert.*
import org.junit.Test

/** In-process engine Binder. Keep the actual reply buffer to check erasure. */
private class RunningCheck(private val f: Fixture, private val session: LocalTrialSession<Owner>) :
    ITrialServiceCheck.Stub() {
    private lateinit var request: Request
    private lateinit var dispatch: RunningTrialDispatch
    val trialDeadline = session.trialWindow.trialDeadlineMs
    private var startConfirmed = false
    private var dispatches = 0
    private var starts = 0
    private var takes = 0
    private var cancels = 0
    private var returned: ByteArray? = null
    var confirmed = true
    var live = true
    var observe: ((RunningTrialDispatch) -> LocalTrialSession.Frame<Owner>)? = null
    var reserve: (Request) -> Unit = {}
    var receive: (Request) -> ByteArray? = { f.service.reply().body }
    var onCancel: () -> Unit = {}

    override fun take(): ByteArray? {
        takes++
        return receive(request).also { returned = it }
    }

    override fun cancel() {
        cancels++
        onCancel()
    }

    fun exchange() = session.checkRunningForTest(f.testing, observe) { r ->
        dispatches++
        request = r
        assertSame(f.testing, r.owner)
        assertEquals(f.boot, r.boot)
        assertEquals(f.epoch, r.networkEpoch)
        assertEquals(f.testing.generation, r.generation)
        assertEquals(f.service.assignment.activationGeneration, r.activation)
        assertTrue(r.candidateHash == f.evidence.candidateContentHash && r.baselineHash == f.evidence.baselineContentHash)
        assertTrue(r.trialHash == f.permit.trialHash && r.permitHash == f.permit.permitHash && r.intentHash == f.intent)
        assertEquals("GET", r.method)
        assertEquals(TrialService.API + "/.well-known/syn443/bootstrap/fixture-service", r.url)
        assertEquals(mapOf("Accept" to "application/jose", "Cache-Control" to "no-store"), r.headers)
        assertEquals(f.elapsed, r.startedMs)
        assertTrue(r.deadlineMs - r.startedMs in 1L..20_000L && r.deadlineMs <= trialDeadline)
        reserve(r)
        RunningTrialDispatch.isolatedForTest(r,
            begin = {
                assertTrue(startConfirmed)
                starts++
                this
            },
            current = { live },
            latestStartMs = minOf(r.deadlineMs - 1L, f.elapsed + AdaptiveProbeBudget.MAX_HANDOFF_MS),
            confirmed = {
                if (starts == 0) startConfirmed = true
                confirmed
            },
            elapsed = { f.elapsed },
            pause = {
                assertTrue(it in 1L..100L)
                f.elapsed += it
            },
        ).also { dispatch = it }
    }

    fun checkCalls(expected: Int = 1, expectedTakes: Int = expected, expectedStarts: Int = expected) {
        assertEquals(expected, dispatches)
        if (expected > 0) {
            var consulted = false
            assertNull(dispatch.exchange(request) {
                consulted = true
                true
            })
            assertFalse(consulted)
        }
        assertEquals(expectedStarts, starts)
        assertEquals(expectedTakes, takes)
        assertEquals(expectedStarts, cancels)
        returned?.let { bytes -> assertTrue(bytes.isNotEmpty() && bytes.all { it == 0.toByte() }) }
    }
}

internal fun Fixture.confirmRunning(s: LocalTrialSession<Owner>): Boolean {
    service.runningHash = evidence.candidateContentHash
    val check = RunningCheck(this, s)
    return check.exchange().also { check.checkCalls() }
}

class RunningTrialProofTest {
    private fun noRetry(f: Fixture, session: LocalTrialSession<Owner>) {
        val retry = RunningCheck(f, session)
        assertFalse(retry.exchange())
        retry.checkCalls(0)
    }

    private fun rollback(f: Fixture, session: LocalTrialSession<Owner>, expected: End) {
        assertEquals(Phase.RETIRING, session.phase)
        assertEquals(expected, session.end)
        assertEquals(Record.CANDIDATE_CLAIMED, f.journal().read()?.record)
        assertFalse(session.report(f.testing, Report.MANAGEMENT_REACHABLE))
        noRetry(f, session)
        assertFalse(session.claimRestore())
        f.owner = null
        f.binding = null
        assertFalse(session.released(f.testing.copy(), true, true, true))
        assertTrue(session.released(f.testing, true, true, true))
        assertEquals(Phase.RESTORE_PENDING, session.phase)
        assertEquals(expected, session.end)
    }

    private fun reject(expected: End, configure: RunningCheck.(Fixture) -> Unit) {
        Fixture().use { f ->
            val session = f.start()
            f.service.runningHash = f.evidence.candidateContentHash
            val check = RunningCheck(f, session)
            check.configure(f)
            assertFalse(check.exchange())
            check.checkCalls()
            rollback(f, session, expected)
        }
    }

    @Test fun signedDescriptorConfirmsRunningCandidateOnlyOnce() {
        Fixture().use { f ->
            val session = f.start()
            f.service.runningHash = f.evidence.candidateContentHash
            f.elapsed += 1_000
            var polls = 0
            val check = RunningCheck(f, session).apply {
                receive = { if (++polls == 1) null else f.service.reply().body }
            }
            assertTrue(check.exchange())
            check.checkCalls(expectedTakes = 2)
            assertEquals(Phase.TESTING, session.phase)
            assertNull(session.end)
            assertEquals(Record.CANDIDATE_CLAIMED, f.journal().read()?.record)
            noRetry(f, session)
            f.elapsed = session.trialWindow.trialDeadlineMs - 1
            assertEquals(Phase.TESTING, session.tick())
            assertNull(session.end)
            f.elapsed++
            assertEquals(Phase.RETIRING, session.tick())
            rollback(f, session, End.COMPLETED)
            assertTrue(session.claimRestore())
            f.owner = f.restored
            assertTrue(session.dispatchBaseline(f.restored))
            f.service.runningHash = f.evidence.baselineContentHash
            val batch = checkNotNull(session.ready(f.restored))
            assertEquals(Result.PASSED, session.complete(batch, booleanArrayOf(true, true)))
            assertEquals(Phase.RESTORED, session.phase)
            f.assertClosed()
        }
    }

    @Test fun prepaidProofUsesTwoLivePointsWithoutSpendingTheGrantOnControllerQueues() {
        Fixture().use { f ->
            val session = f.start()
            f.service.runningHash = f.evidence.candidateContentHash
            val cp = Checkpoint(desiredOn = true, generation = f.testing.generation)
            val original = f.elapsed
            var points = 0
            var reads = 0
            var queued = 0
            lateinit var active: RunningTrialDispatch
            val check = RunningCheck(f, session).apply {
                reserve = { f.elapsed += 6_000L }
                observe = { transport ->
                    active = transport
                    repeat(2) {
                        val point = transport.controllerPoint({ reads++; cp }) { state ->
                            points++
                            Point(state.generation, f.epoch, state.desiredOn, f.owner, f.evidence.candidateContentHash)
                        }
                        if (point == null) {
                            // Two otherwise legal main-queue waits exceed a one second handoff.
                            queued++
                            f.elapsed += 510L
                        }
                    }
                    f.elapsed += 125L
                    f.fresh()
                }
            }
            assertTrue(check.exchange())
            check.checkCalls()
            assertEquals(2, points)
            assertEquals(4, reads)
            assertEquals(0, queued)
            assertEquals(original + 6_125L, f.elapsed)
            assertNull(active.controllerPoint<Owner>({ error("read after use") }) { error("used transport") })
            assertEquals(Phase.TESTING, session.phase)
            noRetry(f, session)
        }
    }

    @Test fun prepaidPointRejectsStaleOwnersNetworksAndMidReadRevocation() {
        Fixture().use { f ->
            val session = f.start()
            f.service.runningHash = f.evidence.candidateContentHash
            val cp = Checkpoint(desiredOn = true, generation = f.testing.generation)
            val check = RunningCheck(f, session).apply {
                observe = { transport ->
                    fun point(owner: Owner? = f.owner, epoch: Long = f.epoch, state: Checkpoint = cp,
                              hash: String = f.evidence.candidateContentHash) =
                        Point(state.generation, epoch, state.desiredOn, owner, hash)
                    for (invalid in listOf(
                        point(f.testing.copy()), point(null), point(epoch = f.epoch + 1L),
                        point(state = cp.copy(desiredOn = false)), point(state = cp.copy(generation = cp.generation + 1)),
                        point(hash = f.evidence.baselineContentHash),
                    )) assertNull(transport.controllerPoint({ cp }) { invalid })
                    for (changed in listOf(cp.copy(generation = cp.generation + 1), cp.copy(desiredOn = false))) {
                        var reads = 0
                        assertNull(transport.controllerPoint({ if (++reads == 1) cp else changed }) { point() })
                        assertEquals(2, reads)
                        assertNull(transport.controllerPoint<Owner>({ changed }) { error("stale intent") })
                    }
                    assertNull(transport.controllerPoint({ cp }) {
                        live = false
                        point()
                    })
                    f.fresh()
                }
            }
            assertFalse(check.exchange())
            check.checkCalls(expectedTakes = 0, expectedStarts = 0)
            rollback(f, session, End.MANAGEMENT_LOST)
        }
    }

    @Test fun prepaidValidationCannotExtendTheOneSecondStartCutoff() {
        for (delay in listOf(1_000L, 1_001L)) Fixture().use { f ->
            val session = f.start()
            f.service.runningHash = f.evidence.candidateContentHash
            val check = RunningCheck(f, session).apply {
                observe = {
                    f.elapsed += delay
                    f.fresh()
                }
            }
            if (delay == 1_000L) {
                assertTrue(check.exchange())
                check.checkCalls()
                noRetry(f, session)
            } else {
                assertFalse(check.exchange())
                check.checkCalls(expectedTakes = 0, expectedStarts = 0)
                rollback(f, session, End.MANAGEMENT_LOST)
            }
        }
    }

    @Test fun anotherSignedRevisionCannotConfirmRunningCandidate() {
        reject(End.MANAGEMENT_LOST) { f ->
            val body = f.service.otherRevision().body
            val installed = f.service.snapshot()
            val (_, newer) = BootstrapTrust.descriptor(body.toString(Charsets.US_ASCII),
                installed.anchor, installed.floor, f.fresh().lowerMs / 1_000)
            assertTrue(newer.revision > installed.floor.revision)
            receive = { body }
        }
        reject(End.MANAGEMENT_LOST) { f ->
            // Preserve the installed payload and compact shape but invalidate the signature.
            val body = f.service.reply().body
            val offset = body.lastIndexOf('.'.code.toByte()) + 1
            assertTrue(offset in 1 until body.size)
            body[offset] = if (body[offset] == 'A'.code.toByte()) 'B'.code.toByte() else 'A'.code.toByte()
            receive = { body }
        }
    }

    @Test fun runningProofAcceptsBoundedClockDrift() {
        Fixture().use { f ->
            val session = f.start()
            f.service.runningHash = f.evidence.candidateContentHash
            val deadline = session.trialWindow.trialDeadlineMs
            f.elapsed = deadline - 20_000L
            val initial = f.fresh()
            val clock = TrustedTime(f.boot, f.elapsed, initial.lowerMs, initial.upperMs)
            fun advance(byMs: Long) {
                f.elapsed = initial.elapsedMs + byMs
                f.clockOffset = clock.window(f.boot, f.elapsed).upperMs - (initial.upperMs + byMs)
            }

            val check = RunningCheck(f, session).apply {
                reserve = { request ->
                    assertEquals(deadline - 4L, request.deadlineMs)
                    advance(5_000L)
                    assertEquals(1L, f.clockOffset)
                }
                receive = { request ->
                    advance(19_995L)
                    assertEquals(4L, f.clockOffset)
                    assertEquals(request.deadlineMs - 1L, f.elapsed)
                    assertEquals(f.permit.trialUntilMs - 1L, f.fresh().upperMs)
                    f.service.reply().body
                }
            }
            assertTrue(check.exchange())
            check.checkCalls()
            assertEquals(Phase.TESTING, session.phase)
            assertNull(session.end)
            assertEquals(deadline, session.trialWindow.trialDeadlineMs)
            noRetry(f, session)
        }
    }

    @Test fun runningProofRejectsEarlierProjectedCutoff() {
        reject(End.MANAGEMENT_LOST) { f ->
            f.elapsed = trialDeadline - 20_000L
            receive = { request ->
                f.elapsed += 5_000L
                f.clockOffset = 5L
                val remaining = f.permit.trialUntilMs - f.fresh().upperMs
                assertTrue(remaining > 0L && f.elapsed < request.deadlineMs)
                assertEquals(request.deadlineMs - 1L, f.elapsed + remaining)
                f.service.reply().body
            }
        }
    }

    @Test fun runningReplyExpiresAtRequestOrTrialDeadline() {
        reject(End.MANAGEMENT_LOST) { f ->
            receive = { request ->
                assertTrue(request.deadlineMs < trialDeadline)
                f.service.reply().body.also { f.elapsed = request.deadlineMs }
            }
        }
        reject(End.DEADLINE) { f ->
            receive = { f.service.reply().body.also { f.elapsed = trialDeadline } }
        }
    }

    @Test fun networkAndServiceLossRetireRunningCandidate() {
        reject(End.NETWORK_CHANGED) { f ->
            receive = { f.service.reply().body.also { f.epoch++ } }
        }
        reject(End.MANAGEMENT_LOST) { receive = { throw RemoteException() } }
        reject(End.MANAGEMENT_LOST) { onCancel = { confirmed = false } }
    }

    @Test fun runningHashMustMatchBeforeAndAfterReply() {
        Fixture().use { f ->
            val session = f.start()
            assertTrue(f.service.runningHash == f.evidence.baselineContentHash)
            val check = RunningCheck(f, session)
            assertFalse(check.exchange())
            check.checkCalls(0)
            f.service.runningHash = f.evidence.candidateContentHash
            rollback(f, session, End.MANAGEMENT_LOST)
        }
        reject(End.MANAGEMENT_LOST) { f ->
            receive = { f.service.reply().body.also { f.service.runningHash = f.evidence.baselineContentHash } }
        }
    }

    @Test fun equalReplacementOwnerDropsSignedRunningReply() {
        reject(End.CANDIDATE_FAILED) { f ->
            val replacement = f.testing.copy()
            assertEquals(f.testing, replacement)
            assertNotSame(f.testing, replacement)
            receive = { f.service.reply().body.also { f.owner = replacement } }
        }
    }

    @Test fun directManagementReportCannotReplaceRunningProof() {
        Fixture().use { f ->
            val session = f.start()
            f.service.runningHash = f.evidence.candidateContentHash
            assertFalse(session.report(f.testing, Report.MANAGEMENT_REACHABLE))
            assertEquals(Phase.TESTING, session.phase)
            f.elapsed = session.trialWindow.trialDeadlineMs
            assertEquals(Phase.RETIRING, session.tick())
            rollback(f, session, End.DEADLINE)
        }
    }
}
