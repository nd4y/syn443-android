package io.syn443.policy

import org.junit.Assert.*
import org.junit.Test

class ActivationObservationTest {
    private fun read(phase:String="applying",candidate:Boolean=true,seconds:Int?=30,applyBoot:Int=1,
                     deadline:Long=31_000,boot:Int=1,now:Long=1000,clock:Boolean=true)=
        checkNotNull(ActivationObservation.capture(phase,candidate,seconds,applyBoot,deadline,boot,now,clock))
    @Test fun preparedRequiresCurrentCandidateAndNoAlreadyStartedWindow() {
        val value=read("prepared",applyBoot = -1,deadline=0)
        assertEquals(ActivationObservation.State.PREPARED,value.state)
        assertEquals(30_000L,value.timeoutMs);assertNull(value.remainingMs)
        for(value in listOf(read("prepared",candidate=false,applyBoot = -1,deadline=0),
            read("prepared",clock=false,applyBoot = -1,deadline=0),read("prepared"))) {
            assertEquals(ActivationObservation.State.UNKNOWN,value.state);assertNull(value.timeoutMs)
        }
    }
    @Test fun currentWindowReportsOnlyBoundedRemainingTime() {
        for((now,left) in listOf(1000L to 30_000L,20_000L to 11_000L,30_999L to 1L)) {
            val value=read(now=now)
            assertEquals(ActivationObservation.State.CURRENT,value.state)
            assertEquals(30_000L,value.timeoutMs);assertEquals(left,value.remainingMs)
        }
    }
    @Test fun exactDeadlineAndLaterAreExpiredWithZeroRemaining() {
        for(now in listOf(31_000L,31_001L,Long.MAX_VALUE)) {
            val value=read(now=now)
            assertEquals(ActivationObservation.State.EXPIRED,value.state)
            assertEquals(0L,value.remainingMs)
        }
    }
    @Test fun otherBootCanNeverHaveCurrentRemainingTime() {
        val value=read(boot=2,clock=false)
        assertEquals(ActivationObservation.State.OTHER_BOOT,value.state)
        assertEquals(30_000L,value.timeoutMs);assertNull(value.remainingMs)
    }
    @Test fun unknownOrReversedClockNeverInventsAnApplyWindow() {
        for(value in listOf(read(now=999),read(now = -1),read(boot = -1),read(clock=false),
            read(applyBoot = -1),read(deadline=0),read(deadline=29_999))) {
            assertEquals(ActivationObservation.State.UNKNOWN,value.state)
            assertNull(value.timeoutMs);assertNull(value.remainingMs)
        }
    }
    @Test fun onlySignedTimeoutRangeCanDescribeAWindow() {
        for(seconds in listOf(null,0,29,121,Int.MAX_VALUE)) {
            val value=read(seconds=seconds)
            assertEquals(ActivationObservation.State.UNKNOWN,value.state);assertNull(value.timeoutMs)
        }
        val maximum=read(seconds=120,deadline=121_000)
        assertEquals(120_000L,maximum.timeoutMs);assertEquals(120_000L,maximum.remainingMs)
    }
    @Test fun completedAndRolledBackPhasesHaveNoPendingWindow() {
        for(phase in listOf("idle","committed","degraded","released","rolled_back","rejected")) {
            val value=read(phase,seconds=null,boot = -1,now = -1)
            assertEquals(ActivationObservation.State.NONE,value.state)
            assertEquals(phase,value.phase.wire);assertNull(value.timeoutMs);assertNull(value.remainingMs)
        }
    }
    @Test fun unknownPhaseIsUnavailableRatherThanEchoed() {
        assertNull(ActivationObservation.capture("synthetic-private-value",true,30,1,31_000,1,1000,true))
    }
}
