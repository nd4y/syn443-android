package io.syn443.android

import io.syn443.android.vpn.*
import io.syn443.decision.NetworkMode
import java.io.File
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class RestrictedReplacementTest {
    private class Scenario(restricted: Boolean = true) {
        val f = OverlayHandoffTest.Fixture(restricted)
        val next = f.scope.copy(route = f.route.copy(engine = "new-session"))
        var expireInside = false
        var authorized = true
        var published: OverlayRuntimeMaterial.Stamp? = null
        val permit = checkNotNull(f.offer())
        val replacement = RestrictedReplacement(f.owner, permit, f.material, {
            if (expireInside) f.clock = f.proof.until
            authorized
        }, { f.clock })

        fun release() {
            f.leaseCurrent = false
            f.leaseReleased = true
            f.stopDispatch()
            f.stopHost()
        }

        fun stopped() {
            check(replacement.beginStop())
            release()
            check(replacement.stopped())
        }

        fun render(raw: String = f.raw) = replacement.render(raw, File("/synthetic/state"), {},
            { published = it }, {})
    }

    @Test fun releasedPeerUsesOneStampedRenderAndOneReadyDispatch() {
        with(Scenario()) {
            assertTrue(replacement.targetVless)
            stopped()
            assertTrue(f.detector.frozen)
            val nodes = JSONObject(render()).getJSONArray("outbounds")
            val mesh = (0 until nodes.length()).map(nodes::getJSONObject).single { it.getString("type") == "netbird" }
            assertEquals("Exit", mesh.getString("detour"))
            assertEquals(f.material.namespace, mesh.getString("managed_namespace"))
            assertSame(f.material.stamp, published)
            // A launch necessarily replaces the released dispatch before READY.
            checkNotNull(f.dispatch.reserve(f.route.intent, f.route.network))
            assertTrue(replacement.dispatch())
            assertTrue(replacement.ready(next))
            assertNull(f.detector.proof(f.scope, f.clock))
            assertEquals(f.proof.detection.until, checkNotNull(f.detector.proof(next, f.clock)).until)
            assertNull(f.detector.handoffProof(next, f.clock))
            f.detector.complete(next, f.mode, f.clock)
            assertNull(f.detector.handoffProof(next, f.clock))
            f.detector.complete(next, f.mode, f.clock + 30_000)
            assertNotNull(f.detector.handoffProof(next, f.clock + 30_000))
            assertFalse(replacement.ready(next))
            assertFalse(replacement.dispatch())
        }
    }

    @Test fun confirmedOrdinaryCellularRestartsDirectOnceWithOriginalPeer() {
        with(Scenario(restricted = false)) {
            assertFalse(replacement.targetVless)
            stopped()
            assertTrue(f.detector.frozen)
            val nodes = JSONObject(render()).getJSONArray("outbounds")
            val mesh = (0 until nodes.length()).map(nodes::getJSONObject).single { it.getString("type") == "netbird" }
            assertEquals("direct", mesh.getString("connection_mode"))
            assertEquals(f.origin, mesh.getString("management_url"))
            assertEquals(8, mesh.getInt("direct_ice_timeout_seconds"))
            assertFalse(mesh.has("detour") || mesh.has("restricted_detour") || mesh.has("direct_return_ipv4"))
            assertFalse(mesh.has("setup_key") || mesh.has("managed"))
            assertEquals(f.material.namespace, mesh.getString("managed_namespace"))
            assertSame(f.material.stamp, published)
            checkNotNull(f.dispatch.reserve(f.route.intent, f.route.network))
            assertTrue(replacement.dispatch())
            assertTrue(replacement.ready(next))
            assertFalse(f.detector.frozen)
            assertNull(f.detector.proof(f.scope, f.clock))
            val resumed = checkNotNull(f.detector.proof(next, f.clock))
            assertEquals(NetworkMode.CELLULAR, resumed.mode)
            assertEquals(f.proof.detection.until, resumed.until)
            assertNotSame(f.proof.detection, resumed)
            assertNull(f.detector.handoffProof(next, f.clock))
            assertFalse(replacement.ready(next))
            assertFalse(replacement.beginStop())
            assertThrows(OverlayLaunchPending::class.java) { render() }
        }
    }

    @Test fun directRestartRejectsMissingGrantStaleVoteAndWifi() {
        assertNull(OverlayHandoffTest.Fixture(restricted = false, allowReturn = false).offer())
        with(OverlayHandoffTest.Fixture(restricted = false)) {
            assertNull(offer(proof.copy(target = plan.restrictedDetour)))
            assertNull(owner.prepare(policy, material, detector, false, proof))
            for (invalid in listOf(choice.copy(source = "manual"), choice.copy(effective = NetworkMode.WIFI),
                choice.copy(effective = NetworkMode.HOME_WIFI), choice.copy(effective = NetworkMode.UNKNOWN))) {
                val fence = proof.fence.copy(choice = invalid)
                live = fence
                assertNull(offer(proof.copy(fence = fence)))
            }
        }
        for (result in listOf(null, NetworkMode.CELLULAR_RESTRICTED)) {
            with(Scenario(restricted = false)) {
                f.detector.complete(f.scope, result, f.clock)
                assertSame(f.proof.detection, f.detector.proof(f.scope, f.clock))
                assertFalse(replacement.beginStop())
                assertFalse(f.detector.frozen)
                assertNull(published)
            }
        }
        with(Scenario(restricted = false)) {
            stopped()
            render()
            assertTrue(replacement.dispatch())
            f.live = f.proof.fence.copy(choice = f.choice.copy(effective = NetworkMode.WIFI))
            assertFalse(replacement.ready(next))
            f.live = f.proof.fence
            assertFalse(replacement.ready(next))
            assertNull(f.detector.proof(next, f.clock))
        }
    }

    @Test fun uncertainExitOrCancellationCannotPublishOrResume() {
        for (kind in listOf("still-running", "no-exit", "cancelled", "lost", "rotation", "renewed", "replay")) {
            for (restricted in listOf(true, false)) with(Scenario(restricted)) {
                assertTrue(replacement.beginStop())
                when (kind) {
                    "still-running" -> Unit
                    "no-exit" -> f.stopDispatch()
                    else -> release()
                }
                when (kind) {
                    "cancelled" -> replacement.cancel()
                    "lost" -> authorized = false
                    "rotation" -> f.ticket = null
                    "renewed" -> f.detector.observe(null)
                    "replay" -> assertFalse(replacement.beginStop())
                }
                assertFalse(kind, replacement.stopped())
                assertThrows(OverlayLaunchPending::class.java) { render() }
                assertNull(published)
            }
        }
    }

    @Test fun delayedBindAndReadyRequireOriginalPathAndObservationDeadline() {
        for (ready in listOf(false, true)) {
            for (kind in listOf("expired", "inside", "rewind", "material", "underlay", "detection", "cancel")) {
                for (restricted in listOf(true, false)) with(Scenario(restricted)) {
                    stopped()
                    render()
                    if (ready) assertTrue(replacement.dispatch())
                    when (kind) {
                        "expired" -> f.clock = f.proof.until
                        "inside" -> expireInside = true
                        "rewind" -> f.clock--
                        "material" -> f.material.close()
                        "underlay" -> authorized = false
                        "detection" -> f.detector.observe(null)
                        "cancel" -> replacement.cancel()
                    }
                    assertFalse(kind, if (ready) replacement.ready(next) else replacement.dispatch())
                    authorized = true
                    assertFalse(replacement.ready(next))
                }
            }
        }
    }

    @Test fun badLaunchBytesAndStaleMaterialFailClosedBeforeBinding() {
        for (kind in listOf("changed", "lost", "ticket", "too-early")) {
            for (restricted in listOf(true, false)) with(Scenario(restricted)) {
                if (kind != "too-early") stopped()
                when (kind) {
                    "lost" -> authorized = false
                    "ticket" -> f.ticket = null
                }
                assertThrows(OverlayLaunchPending::class.java) { render(if (kind == "changed") f.raw + " " else f.raw) }
                assertNull(published)
                assertFalse(replacement.dispatch())
            }
        }
    }

    @Test fun replacementCannotMoveTheVoteAcrossAnUnrelatedNetworkOrLease() {
        for (kind in listOf("owner", "engine", "handle", "network", "physical", "grant", "lease", "revision", "authority")) {
            for (restricted in listOf(true, false)) with(Scenario(restricted)) {
                stopped()
                render()
                assertTrue(replacement.dispatch())
                val other = when (kind) {
                    "owner" -> next.copy(route = next.route.copy(intent = next.route.intent + 1))
                    "engine" -> f.scope
                    "handle" -> next.copy(handle = next.handle + 1)
                    "network" -> next.copy(route = next.route.copy(network = next.route.network + 1))
                    "physical" -> next.copy(physical = PhysicalPathToken())
                    "grant" -> next.copy(grantHash = "other")
                    "lease" -> next.copy(lease = next.lease + 1)
                    "revision" -> next.copy(policyRevision = next.policyRevision + 1)
                    else -> next.copy(policyAuthority = "other")
                }
                assertFalse(kind, replacement.ready(other))
                assertFalse(replacement.ready(next))
                assertNull(f.detector.proof(next, f.clock))
            }
        }
    }
}
