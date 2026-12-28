package io.syn443.android

import io.syn443.android.vpn.LocalRouteEnvelope
import java.security.KeyFactory
import java.security.SecureRandom
import java.security.interfaces.RSAPublicKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalRouteEnvelopeTest {
    private val sample = """{"route":"Тест 🌐"}""".toByteArray()

    // Independent sender using the Android provider and the public SPKI only.
    internal fun seal(recipient: String, raw: ByteArray = sample): ByteArray {
        require(recipient.matches(Regex("[A-Za-z0-9_-]+")))
        val der = Base64.getUrlDecoder().decode(recipient)
        val key = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(der)) as RSAPublicKey
        require(key.modulus.bitLength() == 3072 && key.publicExponent.toInt() == 65537)
        val material = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val wrapped = Cipher.getInstance("RSA/ECB/OAEPPadding").run {
            init(Cipher.ENCRYPT_MODE, key, OAEPParameterSpec("SHA-256", "MGF1",
                MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT))
            doFinal(material.encoded)
        }
        val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val header = "SYN443R1".toByteArray() + wrapped + nonce
        return header + Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, material, GCMParameterSpec(128, nonce))
            updateAAD(header + der)
            doFinal(raw)
        }
    }

    private fun denied(receiver: LocalRouteEnvelope, blob: ByteArray) {
        val failure = assertThrows(IllegalArgumentException::class.java) { receiver.open(blob) }
        assertEquals("invalid_local_route_envelope", failure.message)
        assertNull(failure.cause)
    }

    @Test fun opensMaximumOnceAndPreservesOnlyPublicIdentity() {
        var elapsed = 7L
        LocalRouteEnvelope { elapsed }.use { receiver ->
            val original = ByteArray(262_144) { 32 }.also { sample.copyInto(it) }
            val recipient = receiver.publicKey
            val blob = seal(recipient, original)
            assertEquals(262_564, blob.size)
            assertEquals(blob.size, LocalRouteEnvelope.MAX_BLOB_BYTES)
            elapsed += 599_999L
            val opened = receiver.open(blob)
            try { assertTrue(opened.contentEquals(original)) } finally { opened.fill(0) }
            assertEquals(recipient, receiver.publicKey)
            denied(receiver, blob)
        }
    }

    @Test fun rejectsForeignOrTamperedEnvelopeWithoutDetail() {
        LocalRouteEnvelope().use { receiver ->
            val file = seal(receiver.publicKey)
            LocalRouteEnvelope().use { other -> denied(other, file) }
            val damaged = file.clone()
            damaged[damaged.lastIndex] = (damaged.last().toInt() xor 1).toByte()
            denied(receiver, damaged)
            denied(receiver, file)
        }
    }

    @Test fun enforcesBoundsClosureAndMonotonicExpiry() {
        LocalRouteEnvelope().use { receiver ->
            val file = seal(receiver.publicKey)
            denied(receiver, file.copyOf(420))
            denied(receiver, file)
        }
        LocalRouteEnvelope().use { receiver ->
            denied(receiver, ByteArray(LocalRouteEnvelope.MAX_BLOB_BYTES + 1))
        }
        LocalRouteEnvelope().use { receiver ->
            val file = seal(receiver.publicKey)
            receiver.close()
            receiver.close()
            denied(receiver, file)
        }
        var now = 5L
        LocalRouteEnvelope { now }.use { receiver ->
            val file = seal(receiver.publicKey)
            now += 600_000L
            denied(receiver, file)
        }
        // Even a request admitted just before the deadline must finish within it.
        val clock = listOf(10L, 600_009L, 600_010L).iterator()
        LocalRouteEnvelope { clock.next() }.use { receiver ->
            denied(receiver, seal(receiver.publicKey))
            assertTrue(!clock.hasNext())
        }
    }

    @Test fun admitsOnlyOneConcurrentOpen() {
        LocalRouteEnvelope().use { receiver ->
            val file = seal(receiver.publicKey)
            val start = CountDownLatch(1)
            val pool = Executors.newFixedThreadPool(2)
            try {
                val attempts = List(2) {
                    pool.submit<Boolean> {
                        check(start.await(10, TimeUnit.SECONDS))
                        try {
                            val bytes = receiver.open(file)
                            try { check(bytes.contentEquals(sample)) } finally { bytes.fill(0) }
                            true
                        } catch (failure: IllegalArgumentException) {
                            check(failure.message == "invalid_local_route_envelope" && failure.cause == null)
                            false
                        }
                    }
                }
                start.countDown()
                assertEquals(1, attempts.count { it.get(30, TimeUnit.SECONDS) })
            } finally {
                pool.shutdownNow()
            }
        }
    }
}
