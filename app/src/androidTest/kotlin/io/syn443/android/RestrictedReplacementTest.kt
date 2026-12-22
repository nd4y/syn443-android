package io.syn443.android

import io.syn443.android.vpn.*
import java.io.File
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class RestrictedReplacementTest {
    private class Scenario {
        val f = OverlayHandoffTest.Fixture()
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

    @Test fun uncertainExitOrCancellationCannotPublishOrResume() {
        for (kind in listOf("still-running", "no-exit", "cancelled", "lost", "rotation", "renewed", "replay")) {
            with(Scenario()) {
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
                with(Scenario()) {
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
        for (kind in listOf("changed", "lost", "ticket", "too-early", "direct")) {
            with(Scenario()) {
                if (kind != "too-early") stopped()
                when (kind) {
                    "lost" -> authorized = false
                    "ticket" -> f.ticket = null
                    "direct" -> {
                        val ordinary = OverlayHandoffTest.Fixture(false)
                        val reverse = RestrictedReplacement(ordinary.owner, checkNotNull(ordinary.offer()),
                            ordinary.material, { true }, { ordinary.clock })
                        assertFalse(reverse.beginStop())
                        replacement.cancel()
                    }
                }
                assertThrows(OverlayLaunchPending::class.java) { render(if (kind == "changed") f.raw + " " else f.raw) }
                assertNull(published)
                assertFalse(replacement.dispatch())
            }
        }
    }

    @Test fun replacementCannotMoveTheVoteAcrossAnUnrelatedNetworkOrLease() {
        for (kind in listOf("owner", "engine", "handle", "network", "physical", "grant", "lease", "revision", "authority")) {
            with(Scenario()) {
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
