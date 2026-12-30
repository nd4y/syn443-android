package io.syn443.identity

import org.junit.Assert.*
import org.junit.Test

class AdminHandoffTest {
    @Test fun handoffUsesOnlyItsOwnAcceptedClockAndRejectsExpiryOrBootChange() {
        fun rejected(client:AdminProtocol) = AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE) {
            client.handoffUntilElapsedMs()
        }
        val f=AdminControlFixture(lifetime=4)
        rejected(f.client)
        f.client.discover(IdentityScope())
        rejected(f.oauth.client) // Same key and issuer, but no signed admission on this protocol.
        val other=AdminControlFixture(lifetime=172_800)
        rejected(other.client)
        other.client.discover(IdentityScope())
        val maxAgeEnd=other.oauth.elapsed+86_400_001L
        assertEquals(maxAgeEnd,other.client.handoffUntilElapsedMs())
        other.oauth.elapsed=maxAgeEnd
        rejected(other.client)

        // Computing the cap consumes only this login's already admitted Date and signed expiry.
        f.enabled=false
        val now=f.oauth.elapsed
        val end=now+2_999L
        assertEquals(end,f.client.handoffUntilElapsedMs())
        f.oauth.boot++
        rejected(f.client)
        f.oauth.boot--
        f.oauth.elapsed=now-1
        rejected(f.client)
        f.oauth.elapsed=end-1
        assertEquals(end,f.client.handoffUntilElapsedMs())
        f.oauth.elapsed=end
        rejected(f.client)
        f.oauth.elapsed++
        rejected(f.client)
        assertEquals(2,f.oauth.calls.size)
        assertTrue(f.calls.isEmpty())
    }

    @Test fun verifiedControlTimeCanOnlyShortenHandoffAndDriftBoundsTheLastMillisecond() {
        val f=AdminControlFixture(lifetime=14)
        val session=f.login()
        val initial=f.client.handoffUntilElapsedMs()
        // The control server's verified clock is two seconds ahead of discovery.
        f.handler={f.reply(f.page(),at=f.oauth.wall+2_000L)}
        f.client.listDevices("",session,IdentityScope())
        val end=f.client.handoffUntilElapsedMs()
        assertTrue(end<initial)
        // A subsequent, still compatible Date cannot buy another second.
        f.handler={f.reply(f.page(),at=f.oauth.wall+1_000L)}
        f.client.listDevices("",session,IdentityScope())
        assertEquals(end,f.client.handoffUntilElapsedMs())
        // 14 s minus 2 s, 1 s of Date precision and 3 ms of oscillator uncertainty.
        assertEquals(f.oauth.elapsed+10_997L,end)
        f.oauth.elapsed=end-1
        assertEquals(end,f.client.handoffUntilElapsedMs())
        f.oauth.elapsed=end
        AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE) { f.client.handoffUntilElapsedMs() }
        assertEquals(2,f.calls.size)
    }
}
