package io.syn443.android

import android.content.Intent
import android.os.IBinder
import android.os.ParcelFileDescriptor
import io.syn443.android.vpn.*
import io.syn443.decision.AdaptiveProbeBudget
import io.syn443.decision.NetworkMode
import io.syn443.policy.HomeWiFiProof
import io.syn443.policy.Policy
import io.syn443.recovery.PhysicalTransport
import java.io.Closeable
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketAddress
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** A signed target is checked at the socket boundary, then redirected to an
 * in-process listener. Only the synthetic management host can acknowledge it. */
class WifiReturnAdmissionTest {
    private class Trial(val mode: NetworkMode, allowReturn: Boolean = true, homeGrant: Boolean = true) : Closeable {
        val f = OverlayHandoffTest.Fixture(restricted = false, allowReturn = allowReturn)
        val scope = f.scope.copy(transport = PhysicalTransport.WIFI, requireHandoffConfirmation = true,
            homeUntil = if (mode == NetworkMode.HOME_WIFI) f.clock + 7_500L else 0L)
        val next = scope.copy(route = f.route.copy(engine = "next-owner"))
        val evidence = WifiReturnEvidence()
        val started = f.clock - 250L
        val expiry = if (mode == NetworkMode.HOME_WIFI) scope.homeUntil else started + 30_000L
        private val policy = if (mode == NetworkMode.HOME_WIFI && homeGrant) {
            val address = listOf(10, 51, 1, 6).joinToString(".")
            val pin = "A".repeat(43)
            val home = HomeWiFiProof.parse(Policy.json.parseToJsonElement(
                """{"hostname":"home.example.invalid","address":"$address","port":443,"spkiSha256":"$pin"}"""))
            AdaptivePolicyBinding(f.policy.revision, f.hash, f.policy.semanticAuthority, scope.lease,
                scope.boot, homeProof = home, cellularDetection = f.grantPlan, restrictedNetBird = f.plan)
        } else f.policy

        init {
            f.live = OverlayHandoff.Fence(scope, f.choice.copy(effective = mode))
            evidence.observe(scope)
        }

        fun verify(success: Boolean = true) {
            evidence.record(scope, mode, started, f.clock, success)
        }

        private val listener = lazy { ServerSocket(0, 1, InetAddress.getLoopbackAddress()) }
        private val tasks = ArrayDeque<() -> Unit>()
        var charges = 0
        var requests = 0
        var cancellations = 0
        var answer = 1
        var onTake: () -> Unit = {}
        var permit: OverlayHandoff.Permit? = null
        private val budget = object : AdaptiveStartAdmission by ImmediateAdaptiveStartAdmission(AdaptiveProbeBudget()) {
            override fun request(nowMs: Long, routine: Boolean, callback: (AdaptiveStartAdmission.Result) -> Unit): Boolean {
                check(routine)
                charges++
                callback(AdaptiveStartAdmission.Result(true, nowMs, nowMs + 1_000L))
                return true
            }
        }
        private val scheduler = RestrictedManagementScheduler(budget, { job -> tasks.addLast { job.run() } },
            { delay, task -> if (delay != 30_000L) tasks.addLast(task); true }, { f.clock }, { false })

        private val stub = IEngineHost.Stub.asInterface(EngineHostService().onBind(Intent()))
        private val host = object : IEngineHost by stub {
            override fun beginRestrictedManagement(token: String, owner: IBinder, tag: String, namespace: String,
                                                    detour: String, nativeEpoch: Long, scope: String, deadline: Long,
                                                    latestStartMs: Long): IRestrictedManagementCheck? =
                throw AssertionError("Wi-Fi cannot request the restricted path")

            override fun beginDirectReturn(token: String, owner: IBinder, tag: String, namespace: String,
                                           origin: String, address: String, nativeEpoch: Long, scope: String,
                                           deadline: Long, latestStartMs: Long,
                                           connected: ParcelFileDescriptor): IRestrictedManagementCheck {
                assertEquals(1, ++requests)
                assertEquals(f.route.engine, token)
                assertEquals(f.material.namespace, namespace)
                assertEquals(f.plan.overlayTag, tag)
                assertEquals(f.origin, origin)
                assertEquals(f.plan.directReturnIPv4, address)
                assertEquals(expiry, deadline)
                assertTrue(connected.fileDescriptor.valid())
                return object : IRestrictedManagementCheck.Stub() {
                    override fun take(): Int { onTake(); return answer }
                    override fun cancel() { cancellations++ }
                }
            }
        }

        fun dial() = DirectManagementSocket(scope.handle, { true }, {}, { f.clock }) {
            object : Socket(Proxy.NO_PROXY) {
                private var signed: InetSocketAddress? = null
                override fun connect(endpoint: SocketAddress, timeout: Int) {
                    val target = endpoint as InetSocketAddress
                    assertArrayEquals(byteArrayOf(8, 8, 4, 4), target.address.address)
                    assertEquals(443, target.port)
                    super.connect(listener.value.localSocketAddress, timeout)
                    signed = target
                }
                override fun getInetAddress(): InetAddress? = signed?.address ?: super.getInetAddress()
                override fun getPort() = signed?.port ?: super.getPort()
            }
        }

        fun schedule(detector: CellularHandoffEvidence = evidence, viaVless: Boolean = true,
                     direct: DirectManagementSocket? = dial()) =
            scheduler.schedule(policy, f.material, detector, f.owner, {
                f.live?.let { RestrictedManagementAdmission.Owner(host, it, 5L, "c".repeat(64), viaVless) }
            }, direct) { check(permit == null); permit = it }

        fun drain() {
            repeat(12) {
                if (tasks.isEmpty()) return
                tasks.removeFirst().invoke()
            }
            fail("Wi-Fi management request did not finish")
        }

        fun dispatch(): RestrictedReplacement {
            verify()
            assertTrue(schedule())
            assertNull(permit)
            drain()
            assertEquals(1, charges)
            assertEquals(1, requests)
            assertEquals(1, cancellations)
            val replacement = RestrictedReplacement(f.owner, checkNotNull(permit), f.material, { true }, { f.clock })
            assertSame(scope, replacement.sourceScope)
            assertEquals(mode, replacement.targetMode)
            assertFalse(replacement.targetVless)
            assertTrue(replacement.beginStop())
            f.leaseCurrent = false
            f.leaseReleased = true
            f.stopDispatch()
            f.stopHost()
            assertTrue(replacement.stopped())
            val raw = replacement.render(f.raw, File("/synthetic/state"), {}, { assertSame(f.material.stamp, it) }, {})
            val nodes = JSONObject(raw).getJSONArray("outbounds")
            val peer = (0 until nodes.length()).map(nodes::getJSONObject).single { it.getString("type") == "netbird" }
            assertEquals("direct", peer.getString("connection_mode"))
            assertEquals(f.material.namespace, peer.getString("managed_namespace"))
            assertFalse(peer.has("detour") || peer.has("direct_return_ipv4") || peer.has("setup_key"))
            checkNotNull(f.dispatch.reserve(f.route.intent, f.route.network))
            assertTrue(replacement.dispatch())
            return replacement
        }

        override fun close() {
            scheduler.cancel()
            if (listener.isInitialized()) listener.value.close()
        }
    }

    private val modes = listOf(NetworkMode.WIFI, NetworkMode.HOME_WIFI)

    @Test fun bothWifiModesRequireDirectReceiptAndConfirmedExit() {
        for (mode in modes) Trial(mode).use { trial ->
            val replacement = trial.dispatch()
            assertTrue(replacement.ready(trial.next))
            assertNull(trial.evidence.handoffProof(trial.scope, trial.f.clock))
            assertNull(trial.evidence.handoffProof(trial.next, trial.f.clock))
            assertFalse(replacement.ready(trial.next))
        }
    }

    @Test fun wifiCannotBorrowMissingStaleOrCellularEvidence() {
        for (mode in modes) {
            for (kind in listOf("missing", "negative", "expired", "target", "already", "socket", "manual",
                "choice", "deadline", "cellular", "forged", "transport", "grant", "home")) {
                if (kind == "home" && mode != NetworkMode.HOME_WIFI) continue
                Trial(mode, allowReturn = kind != "target", homeGrant = kind != "home").use { trial ->
                    with(trial) {
                        if (kind != "missing") verify(kind != "negative")
                        val fence = checkNotNull(f.live)
                        var source: CellularHandoffEvidence = evidence
                        when (kind) {
                            "expired" -> f.clock = expiry
                            "manual" -> f.live = fence.copy(choice = fence.choice.copy(source = "manual"))
                            "choice" -> f.live = fence.copy(choice = fence.choice.copy(effective = NetworkMode.CELLULAR))
                            "deadline" -> f.live = fence.copy(choice = fence.choice.copy(validUntil = scope.lease - 1))
                            "cellular" -> source = f.detector
                            "forged" -> source = object : CellularHandoffEvidence {
                                override fun handoffProof(scope: CellularModeScope?, now: Long) =
                                    evidence.handoffProof(scope, now)
                            }
                            "transport" -> f.live = fence.copy(scope = scope.copy(transport = PhysicalTransport.CELLULAR))
                            "grant" -> f.live = fence.copy(scope = scope.copy(grantHash = "other"))
                        }
                        assertFalse(kind, schedule(source, viaVless = kind != "already",
                            direct = if (kind == "socket") null else dial()))
                        assertEquals(kind, 0, charges)
                        assertEquals(kind, 0, requests)
                        assertNull(kind, permit)
                    }
                }
            }
        }
    }

    @Test fun wifiLossAndHomeExpiryRetirePendingDirectReceipt() {
        for (mode in modes) for (kind in listOf("negative", "expired", "lost", "changed")) {
            Trial(mode).use { trial ->
                with(trial) {
                    verify()
                    onTake = {
                        when (kind) {
                            "negative" -> answer = -1
                            "expired" -> f.clock = expiry
                            "lost" -> evidence.observe(null)
                            "changed" -> f.live = null
                            else -> Unit
                        }
                    }
                    assertTrue(schedule())
                    drain()
                    assertEquals(1, requests)
                    assertEquals(1, cancellations)
                    assertNull(kind, permit)
                    assertFalse(f.detector.frozen)
                }
            }
        }
    }

    @Test fun wifiReadyCannotResumeOnAnotherLinkOrLease() {
        for (mode in modes) for (kind in listOf("expired", "physical", "lease", "transport", "home")) {
            Trial(mode).use { trial ->
                val replacement = trial.dispatch()
                val next = trial.next
                val invalid = when (kind) {
                    "expired" -> next.also { trial.f.clock = trial.expiry }
                    "physical" -> next.copy(physical = PhysicalPathToken())
                    "lease" -> next.copy(lease = next.lease + 1)
                    "transport" -> next.copy(transport = PhysicalTransport.CELLULAR)
                    else -> next.copy(homeUntil = next.homeUntil + 1)
                }
                assertFalse(kind, replacement.ready(invalid))
                assertFalse(replacement.ready(next))
            }
        }
    }
}
