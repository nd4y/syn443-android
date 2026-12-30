package io.syn443.android

import io.syn443.android.vpn.HomeProofScope
import io.syn443.android.vpn.HomeWiFiHandshake
import io.syn443.android.vpn.HomeWiFiMonitor
import io.syn443.android.vpn.LocalHomeProjection
import io.syn443.android.vpn.PhysicalDnsQueries
import io.syn443.policy.HomeWiFiProof
import io.syn443.policy.Policy
import io.syn443.recovery.RouteScope
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketAddress
import java.security.MessageDigest
import java.util.Base64
import mockwebserver3.MockWebServer
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.Assert.*
import org.junit.Test

class HomeWiFiProofTest {
    @Test fun actualTLSRequiresBoundSocketTrustedHostnameAndMatchingLeafPin(){
        val hostname="proof.example.invalid"
        val cert=HeldCertificate.Builder().addSubjectAlternativeName(hostname).build()
        val serverTLS=HandshakeCertificates.Builder().heldCertificate(cert).build()
        val trust=HandshakeCertificates.Builder().addTrustedCertificate(cert.certificate).build()
        val pin=Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(cert.certificate.publicKey.encoded))
        val address=listOf(10,51,1,6).joinToString(".")
        MockWebServer().use { server ->
            server.useHttps(serverTLS.sslSocketFactory())
            server.start(InetAddress.getLoopbackAddress(),0)
            fun check(name:String,hash:String,binding:Boolean=true,systemRoots:Boolean=false):Boolean {
                val proof=HomeWiFiProof.parse(Policy.json.parseToJsonElement(
                    """{"hostname":"$name","port":443,"address":"$address","spkiSha256":"$hash"}"""))
                var bound=false
                // Route exactly this assigned synthetic IP/port to the loopback TLS fixture.
                val socket=object:Socket(){
                    override fun connect(endpoint:SocketAddress,timeout:Int){
                        kotlin.check(bound && endpoint==InetSocketAddress(proof.socketAddress(),443))
                        super.connect(InetSocketAddress(InetAddress.getLoopbackAddress(),server.port),timeout)
                    }
                }
                return HomeWiFiHandshake(proof,{ kotlin.check(binding && !it.isConnected);bound=true },
                    if(systemRoots)null else trust.sslSocketFactory(),socket).verify()
            }
            assertTrue(check(hostname,pin))
            assertFalse(check("other.example.invalid",pin))
            assertFalse(check(hostname,Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32))))
            assertFalse(check(hostname,pin,binding=false))
            assertFalse(check(hostname,pin,systemRoots=true))
            assertEquals(0,server.requestCount)
        }
    }

    @Test fun staleHomeProofCannotCrossLinkAuthorityTimeOrRetryBudget(){
        var now=500L
        val state=HomeWiFiMonitor{now}
        val scope=HomeProofScope(RouteScope(1,2,3,"engine","config"),4,5,"authority",1)
        val next=scope.copy(networkHandle=7)
        state.observe(scope)
        // Synchronous socket or executor setup failure must also respect retry backoff.
        val failing = HomeWiFiMonitor { now }.apply { observe(scope) }
        val setupFailure = checkNotNull(failing.begin(scope))
        failing.finish(setupFailure, false, now)
        assertNull(failing.begin(scope))
        val old=checkNotNull(state.begin(scope))
        var canceled=false
        old.cancel={canceled=true}
        state.observe(next);state.observe(scope)
        assertTrue(canceled);assertNull(state.begin(scope))
        state.finish(old,true,now);assertEquals(0L,state.deadline(scope))
        val active=checkNotNull(state.begin(scope));active.cancel={}
        state.finish(active,true,now)
        assertEquals(180500L,state.deadline(scope));assertEquals(0L,state.deadline(next))
        now=120499;assertNull(state.begin(scope));now++
        val refresh=checkNotNull(state.begin(scope));refresh.cancel={}
        now=180500;assertEquals(0L,state.deadline(scope))
        state.finish(refresh,true,now);assertEquals(0L,state.deadline(scope));assertNull(state.begin(scope))
        now+=30000;val retry=checkNotNull(state.begin(scope));retry.cancel={}
        state.observe(scope.copy(revision=6));state.finish(retry,true,now)
        assertEquals(0L,state.deadline(scope));assertEquals(0L,state.deadline(scope.copy(revision=6)))
    }

    @Test fun localTlsExpiryRetiresLateSuccessBeforeTimerAndAllowsFreshFallback() {
        val scope = HomeProofScope(RouteScope(1, 2, 0, "local", "config"), 4, 0, "local", 0)
        for (first in listOf("callback", "binder", "tick")) {
            var uptime = 500L
            var sleep = 0L
            val elapsed = { uptime + sleep }
            val projection = LocalHomeProjection(elapsed)
            val home = projection.monitor
            home.observe(scope)
            projection.finish(checkNotNull(home.begin(scope)), true, elapsed())
            assertTrue(projection.launch(home.deadline(scope)))
            val deadline = projection.captureDeadline()
            uptime += HomeWiFiMonitor.REFRESH_MS
            val pending = checkNotNull(home.begin(scope))
            val observed = elapsed() // successful handshake, delivery still queued
            val nextTimer = uptime + 1_000L
            sleep = deadline - observed
            assertEquals(deadline, elapsed())
            assertTrue(uptime < nextTimer)
            when (first) {
                "binder" -> assertFalse(projection.allows())
                "tick" -> assertTrue(projection.expired())
            }
            // This observation would still be young enough for the monitor alone.
            projection.finish(pending, true, observed)
            assertTrue(pending.retired)
            assertEquals(0L, home.deadline(scope))
            assertFalse(projection.retain(observed + HomeWiFiMonitor.VALID_MS))
            assertFalse(projection.allows())

            // Same handle, new fallback projection. A fresh check can promote
            // it only by requesting another render after the worker exits.
            home.observe(scope)
            val fresh = checkNotNull(home.begin(scope))
            assertFalse(projection.launch(home.deadline(scope)))
            assertTrue(projection.allows())
            assertFalse(projection.allows(deadline))
            projection.finish(fresh, true, elapsed())
            assertFalse(projection.retain(home.deadline(scope)))
            assertTrue(projection.launch(home.deadline(scope)))
            assertTrue(projection.allows())
        }
    }

    @Test fun localDnsUsesOriginalDeadlineAcrossRenewalAndIgnoresUnscopedModes() {
        var uptime = 500L
        var sleep = 0L
        val elapsed = { uptime + sleep }
        val projection = LocalHomeProjection(elapsed)
        val home = projection.monitor
        val scope = HomeProofScope(RouteScope(1, 2, 0, "local", "config"), 4, 0, "local", 0)
        val dns = PhysicalDnsQueries(elapsedMillis = elapsed)
        val answer = ByteArray(12)
        fun exchange(captured: Long, onCleanup: () -> Unit = {}) =
            dns.exchange({ projection.allows(captured) }) { signal, result ->
                signal.setOnCancelListener { onCleanup() }
                result.complete(answer)
            }

        // SSID-only has no TLS deadline even after a long suspend.
        assertFalse(projection.launch(0L))
        val unrestricted = projection.captureDeadline()
        sleep += 2 * HomeWiFiMonitor.VALID_MS
        assertTrue(projection.retain(0L))
        assertArrayEquals(answer, exchange(unrestricted))

        home.observe(scope)
        projection.finish(checkNotNull(home.begin(scope)), true, elapsed())
        assertTrue(projection.launch(home.deadline(scope)))
        uptime += HomeWiFiMonitor.VALID_MS - 1
        val original = projection.captureDeadline()
        assertArrayEquals(answer, exchange(original))
        assertThrows(IllegalStateException::class.java) {
            exchange(original) {
                projection.finish(checkNotNull(home.begin(scope)), true, elapsed())
                assertTrue(projection.retain(home.deadline(scope)))
                sleep++ // only one millisecond of the DNS budget, exactly the old TLS deadline
            }
        }
        assertEquals(original, elapsed())
        assertFalse(projection.allows(original))
        assertTrue(projection.captureDeadline() > original)
        assertArrayEquals(answer, exchange(projection.captureDeadline()))

        // An ordinary negative result still preserves the monitor's retry delay.
        uptime += HomeWiFiMonitor.REFRESH_MS
        projection.finish(checkNotNull(home.begin(scope)), false, elapsed())
        assertFalse(projection.retain(home.deadline(scope)))
        assertTrue(projection.expired())
        home.observe(scope)
        assertNull(home.begin(scope))
        assertFalse(projection.launch(home.deadline(scope)))
        sleep += 2 * HomeWiFiMonitor.VALID_MS
        assertArrayEquals(answer, exchange(projection.captureDeadline()))
    }
}
