package io.syn443.identity

import io.syn443.policy.Check
import io.syn443.policy.Gate
import io.syn443.policy.Payload
import io.syn443.policy.Policy
import io.syn443.policy.Verified
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** AC76, control-plane HTTP only. One caller, like LoginController, can still
 * leave both workers occupied by platform DNS after cancelling their scopes. */
class ControlPlaneAdmissionTest {
    private class Route(private val blocked: Boolean = false) : HttpRoute {
        val entered = CountDownLatch(1)
        val release = CompletableFuture<Unit>()
        val resolutions = AtomicInteger()
        val binds = AtomicInteger()

        override fun check() = Unit
        override fun resolve(host: String): List<InetAddress> {
            resolutions.incrementAndGet()
            entered.countDown()
            if (!blocked) return emptyList() // Observable DNS dispatch without external I/O.
            release.join() // Intentionally insensitive to Future.cancel(true).
            return listOf(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)))
        }
        override fun bind(socket: Socket) {
            binds.incrementAndGet()
            error("no socket may outlive its cancelled request")
        }
    }

    private fun policy(f: SupportStatusTransportFixture): Verified {
        val config = """{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"""
        val payload = Payload(2, 1, 0, 0, f.current.session.deviceId, "syn443-device", f.now - 1_000, f.now - 1_000,
            f.now + 300_000, f.now + 600_000, IdentityOperation.requiredCapabilities, "m1-local-v1",
            Identity.encode(config.toByteArray()), Policy.hash(config),
            Gate(30, false, listOf(Check("internet", "https_204", "https://health.example.invalid/generate_204"))),
            keyThumbprint = f.current.keyThumbprint)
        val envelope = f.sign(Policy.json.encodeToJsonElement(payload).jsonObject, buildJsonObject {
            put("alg", "ES256"); put("kid", "test-root"); put("typ", "syn443-policy+jws")
        })
        return Policy.verifyBound(envelope, f.bootstrap.roots, f.current.session.deviceId, f.current.keyThumbprint, f.now)
    }

    private fun awaitQueued(http: BoundedHttp) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (http.waitingRequests == 0 && System.nanoTime() < deadline) Thread.sleep(1)
        assertEquals(1, http.waitingRequests)
    }

    @Test fun cancelledOverlayFreesTheQueueForPolicyWhileTelemetryAndDiagnosticDnsRetire() {
        val f = SupportStatusTransportFixture()
        val current = f.current
        val active = policy(f)
        val batch = TechnicalTelemetry.Batch(1, Identity.random(), 1, 1, 1, listOf(
            TechnicalTelemetry.Event(Identity.random(), f.now, 1, 1, "network", "changed", "wifi")))
        val address = OverlayAddress(f.bootstrap.serviceId, Identity.random(), current.session.deviceId,
            "home", "netbird", "resource", "tenant", 1, "https://overlay.example.invalid")
        val binding = OverlayCredentialBinding(address, current.keyThumbprint, Identity.random(), 1, 0, f.now + 120_000)
        val operation = OverlayOperation(Identity.random(), ManagedOverlay.namespace(address), binding.reference, 1)

        val telemetry = Route(blocked = true)
        val diagnostic = Route(blocked = true)
        val overlay = Route()
        val recovery = Route()
        val caller = Executors.newSingleThreadExecutor()
        val uploadScope = IdentityScope()
        val windowScope = IdentityScope()
        val fetchScope = IdentityScope()
        val refreshScope = IdentityScope()
        BoundedHttp().use { http ->
            val client = f.protocol(IdentityExchange { method, url, headers, body, scope, limit ->
                val route = when (url.removePrefix(f.bootstrap.apiOrigin)) {
                    TechnicalTelemetry.PATH -> telemetry
                    "/v1/device/overlay/fetch" -> overlay
                    "/v1/device/policy" -> if (headers["X-SYN443-Accept-Diagnostic-Window"] == "1") diagnostic else recovery
                    else -> error("unexpected control request")
                }
                try {
                    http.exchange(method, url, headers, body, scope, maxBody = limit, route = route)
                } catch (failure: DeliveryException) {
                    if (route === recovery) assertEquals(DeliveryFailure.DNS, failure.reason)
                    throw failure
                }
            })
            fun request(block: () -> Unit) = caller.submit<AuthFailure> {
                assertThrows(AuthException::class.java) { block() }.reason
            }
            try {
                val upload = request { client.uploadTechnicalTelemetry(batch, current, uploadScope) }
                assertTrue(telemetry.entered.await(5, TimeUnit.SECONDS))
                uploadScope.cancel()
                assertEquals(AuthFailure.CANCELLED, upload.get(2, TimeUnit.SECONDS))

                val window = request { client.diagnosticWindow(current, active, windowScope) }
                assertTrue(diagnostic.entered.await(5, TimeUnit.SECONDS))
                windowScope.cancel()
                assertEquals(AuthFailure.CANCELLED, window.get(2, TimeUnit.SECONDS))

                val fetch = request { client.overlay(operation, false, binding, current, fetchScope) }
                awaitQueued(http)
                assertEquals(0, overlay.resolutions.get())
                // A fourth submission at the shared transport boundary cannot
                // bypass either retiring worker or enlarge the single queue.
                val overflow = Route()
                val rejected = assertThrows(DeliveryException::class.java) {
                    http.exchange("GET", f.bootstrap.apiOrigin + "/v1/device/policy", timeoutMs = 1_000, route = overflow)
                }
                assertEquals(DeliveryFailure.CAPACITY, rejected.reason)
                assertEquals(0, overflow.resolutions.get())
                fetchScope.cancel()
                assertEquals(AuthFailure.CANCELLED, fetch.get(2, TimeUnit.SECONDS))
                assertEquals(0, http.waitingRequests)

                val refresh = request { client.policy(current, refreshScope) }
                awaitQueued(http)
                assertEquals(0, recovery.resolutions.get())
                // Exactly one retiring DNS worker returns. Its late answer must
                // not reach bind, and the pending policy read must reach DNS.
                telemetry.release.complete(Unit)
                assertTrue(recovery.entered.await(5, TimeUnit.SECONDS))
                assertEquals(AuthFailure.TRANSPORT, refresh.get(2, TimeUnit.SECONDS))
                assertFalse(diagnostic.release.isDone)
                assertEquals(0, telemetry.binds.get())
                assertEquals(0, overlay.resolutions.get())
                assertEquals(1, recovery.resolutions.get())
                assertEquals(0, http.waitingRequests)
            } finally {
                listOf(uploadScope, windowScope, fetchScope, refreshScope).forEach { it.cancel() }
                telemetry.release.complete(Unit)
                diagnostic.release.complete(Unit)
                caller.shutdownNow()
                assertTrue(caller.awaitTermination(5, TimeUnit.SECONDS))
            }
        }
    }
}
