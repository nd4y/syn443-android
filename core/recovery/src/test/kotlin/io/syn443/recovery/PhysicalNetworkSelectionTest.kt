package io.syn443.recovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.assertNull
import org.junit.Test

class PhysicalNetworkSelectionTest {
    private val wifi = PhysicalCandidate(30, PhysicalTransport.WIFI, validated = false, captive = false, metered = false)
    private val cellular = PhysicalCandidate(40, PhysicalTransport.CELLULAR, validated = true, captive = false, metered = true)

    @Test fun liveReadDoesNotRequireAnUpgradeToValidated() {
        for (initial in listOf(wifi, cellular.copy(validated = false))) {
            val selected = checkNotNull(PhysicalNetworkSelection.choose(listOf(initial), null, false))
            assertFalse(PhysicalNetworkSelection.permitsLiveRead(selected, initial, null))
            assertTrue(PhysicalNetworkSelection.permitsLiveRead(selected, initial, initial))
            assertTrue(PhysicalNetworkSelection.permitsLiveRead(selected, initial, initial.copy(validated = true)))
        }
    }

    @Test fun liveReadCannotSelectAPathOrIgnoreLostValidation() {
        for (initial in listOf(wifi.copy(validated = true), cellular)) {
            val selected = initial.handle
            fun allowed(live: PhysicalCandidate?) = PhysicalNetworkSelection.permitsLiveRead(selected, initial, live)
            assertTrue(allowed(initial))
            assertFalse(allowed(null))
            assertFalse(allowed(initial.copy(handle = selected + 1)))
            assertFalse(allowed(initial.copy(captive = true)))
            assertFalse(allowed(initial.copy(validated = false)))
            assertFalse(allowed(initial.copy(transport = PhysicalTransport.OTHER)))
            assertFalse(PhysicalNetworkSelection.permitsLiveRead(selected, null, initial))
            assertFalse(PhysicalNetworkSelection.permitsLiveRead(selected, initial.copy(captive = true), initial))
            assertFalse(PhysicalNetworkSelection.permitsLiveRead(selected + 1, initial, initial))
        }
    }

    @Test fun validatedOrVerifiedPathSurvivesAnUnusableWifiAppearance() {
        for (newWifi in listOf(wifi, wifi.copy(captive = true))) {
            assertEquals(40L, PhysicalNetworkSelection.choose(listOf(newWifi, cellular), 40, false))
            assertEquals(40L, PhysicalNetworkSelection.choose(listOf(cellular.copy(validated = false), newWifi), 40, true))
        }
        assertEquals(30L, PhysicalNetworkSelection.choose(listOf(cellular, wifi.copy(validated = true)), 40, true))
    }

    @Test fun wifiCapabilityChangeDefersTheDecisionButNeverCarriesTheVerdict() {
        val review = PhysicalNetworkSelection.WifiReview()
        val path = PhysicalProbeContext(wifi, "link")
        val verified = path.copy(network = wifi.copy(validated = true))
        assertFalse(review.completed(true, false, false))
        assertFalse(review.completed(true, true, false))
        assertTrue(review.completed(true, false, true))
        assertFalse(review.completed(true, false, false))
        // Wi-Fi lost validation while HTTPS still counted. The ordinary
        // epoch change already cleared internetHealthy before this failure.
        assertFalse(review.completed(true, true, false))
        review.changed(verified, path, true)
        assertTrue(review.completed(true, false, false))
        assertFalse(review.completed(true, false, false))
        for (next in listOf(null, verified, path.copy(linkSignature = "other"),
                path.copy(network = wifi.copy(handle = 71)), path.copy(network = wifi.copy(captive = true)))) {
            assertFalse(review.completed(true, true, false))
            review.changed(verified, next, true)
            assertFalse(review.completed(true, false, false))
        }
        assertFalse(review.completed(false, true, false)) // simulated
        assertFalse(review.completed(true, false, true))
        assertFalse(review.completed(true, true, false))
        review.changed(verified, path, true)
        assertFalse(review.completed(false, false, false))
        assertFalse(review.completed(true, false, false))
        assertFalse(review.completed(true, true, false))
        review.changed(verified, path, true)
        review.reset()
        assertFalse(review.completed(true, false, false))
    }

    @Test fun failedWifiProofReconsidersOnlyAnAlreadyValidatedWinner() {
        val verifiedWifi = wifi.copy(validated = true)
        val otherCell = cellular.copy(handle = 45)
        for (rows in listOf(listOf(wifi, cellular, otherCell), listOf(otherCell, cellular, wifi))) {
            // Both cellular callbacks predate the failed check. No new callback follows it.
            assertEquals(wifi.handle, PhysicalNetworkSelection.choose(rows, wifi.handle, true, otherCell.handle))
            val next = PhysicalNetworkSelection.afterWifiProofLoss(rows, wifi.handle, otherCell.handle)
            assertEquals(cellular.handle, next)
            assertEquals(PhysicalNetworkSelection.choose(rows, wifi.handle, false, otherCell.handle), next)
            assertEquals(wifi.handle, PhysicalNetworkSelection.choose(listOf(verifiedWifi, cellular), next, true))
        }
        for (rows in listOf(
            listOf(wifi), listOf(wifi, cellular.copy(validated = false)), listOf(wifi, cellular.copy(captive = true)),
            listOf(verifiedWifi, cellular), listOf(verifiedWifi, verifiedWifi.copy(handle = 50)),
            listOf(wifi.copy(captive = true), cellular), listOf(cellular),
        )) {
            assertNull(PhysicalNetworkSelection.afterWifiProofLoss(rows, wifi.handle, cellular.handle))
        }
        assertNull(PhysicalNetworkSelection.afterWifiProofLoss(listOf(wifi, cellular), null))
        assertNull(PhysicalNetworkSelection.afterWifiProofLoss(listOf(verifiedWifi, cellular), cellular.handle))
    }

    @Test fun losingTheOwnerDropsItsProofAndEqualRanksDoNotFlap() {
        val a = wifi.copy(handle = 10, validated = true)
        val b = wifi.copy(handle = 20, validated = true)
        assertEquals(20L, PhysicalNetworkSelection.choose(listOf(a, b), 20, false))
        assertEquals(20L, PhysicalNetworkSelection.choose(listOf(b, a), 20, false))
        assertEquals(10L, PhysicalNetworkSelection.choose(listOf(a), 20, true))
        assertNull(PhysicalNetworkSelection.choose(emptyList(), 20, true))
    }

    @Test fun validatedWifiFollowsSystemWinnerBeforeOldWifiIsLost() {
        val old = wifi.copy(validated = true)
        val next = old.copy(handle = 50)
        for (order in listOf(listOf(old, next, cellular), listOf(cellular, next, old))) {
            assertEquals(old.handle, PhysicalNetworkSelection.choose(order, old.handle, true))
            assertEquals(next.handle, PhysicalNetworkSelection.choose(order, old.handle, true, next.handle))
            assertEquals(next.handle, PhysicalNetworkSelection.choose(order, next.handle, true, null))
            assertEquals(old.handle, PhysicalNetworkSelection.choose(order, next.handle, true, old.handle))
        }
    }

    @Test fun wifiHintNeedsObservedValidationAndCannotAuthorizeAPortal() {
        val previous = wifi.copy(validated = true)
        val next = wifi.copy(handle = 50)
        // A winner can be announced before the ordinary link or capabilities callback.
        for (rows in listOf(listOf(previous), listOf(previous, next),
            listOf(previous, next.copy(validated = true, captive = true)))) {
            assertEquals(previous.handle, PhysicalNetworkSelection.choose(rows, previous.handle, true, next.handle))
        }
        assertNull(PhysicalNetworkSelection.choose(emptyList(), previous.handle, true, next.handle))
        assertEquals(cellular.handle, PhysicalNetworkSelection.choose(listOf(cellular, next), cellular.handle, true, next.handle))
    }

    @Test fun bestCellularHintDoesNotChangeWifiPreferenceOrCellularStickiness() {
        val other = cellular.copy(handle = 60)
        val validated = wifi.copy(validated = true)
        assertEquals(cellular.handle, PhysicalNetworkSelection.choose(listOf(cellular, other), cellular.handle, true, other.handle))
        assertEquals(validated.handle, PhysicalNetworkSelection.choose(listOf(cellular, validated), cellular.handle, true, cellular.handle))
    }

    @Test fun capabilityChangesInvalidateProbeContextWithoutChangingPhysicalPath() {
        for (transport in PhysicalTransport.entries) {
            val base = wifi.copy(transport = transport, validated = true)
            val original = PhysicalProbeContext(base, "link-a")
            assertEquals(original, original.copy())
            for (network in listOf(base.copy(validated = false), base.copy(metered = true),
                    base.copy(validated = false, metered = true))) {
                val changed = original.copy(network = network)
                assertNotEquals(original, changed)
                assertFalse(PhysicalProbeContext.pathChanged(original, changed))
                assertFalse(PhysicalProbeContext.pathChanged(changed, original))
            }
            // Hold the handle, link and every capability constant in both directions.
            for (next in PhysicalTransport.entries) {
                val changed = original.copy(network = base.copy(transport = next))
                assertEquals(transport != next, PhysicalProbeContext.pathChanged(original, changed))
            }
            assertTrue(PhysicalProbeContext.pathChanged(original, original.copy(linkSignature = "link-b")))
            assertTrue(PhysicalProbeContext.pathChanged(original, original.copy(network = base.copy(handle = cellular.handle))))
            assertTrue(PhysicalProbeContext.pathChanged(original, null))
            assertTrue(PhysicalProbeContext.pathChanged(null, original))
        }
        assertFalse(PhysicalProbeContext.pathChanged(null, null))
    }

    @Test fun captiveCandidateCannotBeSelectedEvenWithPriorProof() {
        val portal=wifi.copy(captive=true)
        assertNull(PhysicalNetworkSelection.choose(listOf(portal), wifi.handle, true))
        assertNull(PhysicalNetworkSelection.choose(listOf(portal.copy(validated=true)), wifi.handle, true))
        // Unknown reachability alone is not evidence of a portal or allowlist.
        assertEquals(wifi.handle, PhysicalNetworkSelection.choose(listOf(wifi), null, false))
        assertEquals(cellular.handle, PhysicalNetworkSelection.choose(listOf(portal, cellular), wifi.handle, true))
        assertEquals(wifi.handle, PhysicalNetworkSelection.choose(listOf(wifi.copy(validated=true)), null, false))
    }
}
