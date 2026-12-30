package io.syn443.identity

import org.junit.Assert.*
import org.junit.Test

class LocalTrialDeliveryTest {
    private val permit = "e30.e30.AA"
    private val headers = mapOf("content-type" to listOf("application/json"), "cache-control" to listOf("no-store"))

    private fun document(compact: String = permit, encoded: String = "Zg") =
        """{"schemaVersion":1,"permit":"$compact","candidate":"$encoded"}"""

    private fun reply(raw: String = document(), fields: Map<String, List<String>> = headers) =
        Reply(200, fields, raw.toByteArray(Charsets.UTF_8))

    private fun rejected(reply: Reply) {
        val failure = assertThrows(AuthException::class.java) {
            LocalTrialDelivery.read(reply) { _, _ -> fail("Invalid reply reached the verifier") }
        }
        assertEquals(AuthFailure.INVALID_REPLY, failure.reason)
        assertEquals("INVALID_REPLY", failure.message)
        assertNull(failure.cause)
        assertTrue(reply.body.all { it == 0.toByte() })
    }

    @Test fun readsBoundedHttpFramingAndClearsBuffers() {
        val sample = byteArrayOf(-5, -1, -64, 0, 97)
        val raw = document(encoded = Identity.encode(sample))
        val head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n" +
            "Date: Wed, 30 Dec 2026 10:00:00 GMT\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n"
        for (frame in listOf(
            "Content-Length: " + raw.length + "\r\n\r\n" + raw,
            "Content-Encoding: identity\r\n\r\n" + raw,
            "Transfer-Encoding: chunked\r\n\r\n" + raw.length.toString(16) + "\r\n" + raw + "\r\n0\r\n\r\n",
        )) {
            val actual = response((head + frame).byteInputStream(Charsets.US_ASCII), LocalTrialDelivery.MAX_REPLY)
            var borrowed: ByteArray? = null
            val result = LocalTrialDelivery.read(actual) { compact, bytes ->
                assertEquals(permit, compact)
                assertArrayEquals(sample, bytes)
                assertTrue(actual.body.all { it == 0.toByte() })
                borrowed = bytes
                bytes.size
            }
            assertEquals(sample.size, result)
            assertTrue(checkNotNull(borrowed).all { it == 0.toByte() })
        }
    }

    @Test fun acceptsExactLimitsAndRejectsOversizeFields() {
        assertEquals(353_718, LocalTrialDelivery.MAX_REPLY)
        val longest = "AA.AA." + "A".repeat(4090)
        val maximum = ByteArray(262_144) { it.toByte() }
        val raw = document(longest, Identity.encode(maximum))
        assertEquals(353_668, raw.length)
        for (candidate in listOf(byteArrayOf(102), byteArrayOf(1, 2), byteArrayOf(1, 2, 3), maximum)) {
            val input = reply(document(longest, Identity.encode(candidate)))
            val returned = LocalTrialDelivery.read(input) { token, value ->
                assertEquals(longest, token)
                assertArrayEquals(candidate, value)
                value
            }
            assertTrue(returned.all { it == 0.toByte() })
            assertTrue(input.body.all { it == 0.toByte() })
        }
        // Both fields can exceed their individual limit within the transport budget.
        rejected(reply(document(longest + "A")))
        rejected(reply(document(encoded = Identity.encode(ByteArray(262_145)))))
        rejected(reply("a".repeat(LocalTrialDelivery.MAX_REPLY + 1)))
        rejected(reply(""))
    }

    @Test fun rejectsAmbiguousHeadersBeforeUse() {
        val length = document().length.toString()
        for (status in listOf(202, 302, 401, 403, 503)) rejected(reply().copy(status = status))
        for (name in headers.keys) rejected(reply(fields = headers - name))
        for (extra in listOf(
            "Content-Type" to listOf("application/json"),
            "content-type" to listOf("application/json; charset=utf-8"),
            "cache-control" to listOf("private"),
            "cache-control" to listOf("no-store", "no-store"),
            "date" to listOf("same", "same"),
            "server" to emptyList<String>(),
            "Bad Name" to listOf("value"),
            "server" to listOf("value\r\nLocation: /other"),
            "content-length" to listOf(length, length),
            "content-length" to listOf("0$length"),
            "content-length" to listOf("1"),
            "transfer-encoding" to listOf("gzip, chunked"),
            "content-encoding" to listOf("gzip"),
        )) rejected(reply(fields = headers + extra))
        for (name in listOf("Location", "Set-Cookie", "WWW-Authenticate", "authorization", "Proxy-Authenticate",
            "X-Auth-Token", "DPoP-Nonce", "X-SYN443-Subscription-Expiry", "Trailer")) {
            rejected(reply(fields = headers + (name to listOf("synthetic"))))
        }
        rejected(reply(fields = headers + mapOf("content-length" to listOf(length), "transfer-encoding" to listOf("chunked"))))
    }

    @Test fun rejectsNoncanonicalBodyAndCandidate() {
        val good = document()
        for (bad in listOf(
            " " + good, good + "\n", good.dropLast(1), good + good, good.replace(":1,", ":2,"),
            good.replace(":1,", ":1, "), good.replace(":1,", ":1,\"schemaVersion\":1,"),
            good.replace("\"candidate\":", "\"extra\":0,\"candidate\":"),
            good.replace("\"candidate\":", "\"candidate\":\"Zg\",\"candidate\":"),
            """{"schemaVersion":1,"candidate":"Zg","permit":"$permit"}""",
            """{"schemaVersion":1,"permit":"$permit""",
        )) rejected(reply(bad))
        for (bad in listOf("", "A.B", ".B.C", "A..C", "A.B.", "A.B.C.D", "A.B.C=", "A B.C.D", "A.B.é")) {
            rejected(reply(document(compact = bad)))
        }
        for (bad in listOf("", "A", "Zg==", "Zg=", "Zh", "Zm9", "+w", "/w", "Z g", "Zg\n", "\\u005ag")) {
            rejected(reply(document(encoded = bad)))
        }
    }

    @Test fun sanitizesCallbackFailuresAndPreservesInterruption() {
        val expired = AuthException(AuthFailure.SESSION_EXPIRED, 9).apply {
            initCause(IllegalStateException(permit))
        }
        for (error in listOf(expired, IllegalArgumentException(permit), InterruptedException(permit))) {
            val input = reply()
            var borrowed: ByteArray? = null
            try {
                val failure = assertThrows(AuthException::class.java) {
                    LocalTrialDelivery.read<Unit>(input) { _, bytes -> borrowed = bytes; throw error }
                }
                assertNotSame(error, failure)
                val expected = if (error === expired) AuthFailure.SESSION_EXPIRED else AuthFailure.INVALID_REPLY
                assertEquals(expected, failure.reason)
                assertEquals(expected.name, failure.message)
                assertNull(failure.cause)
                assertNull(failure.retryAfterSeconds)
                assertEquals(error is InterruptedException, Thread.currentThread().isInterrupted)
                assertTrue(input.body.all { it == 0.toByte() })
                assertTrue(checkNotNull(borrowed).all { it == 0.toByte() })
            } finally {
                if (error is InterruptedException) Thread.interrupted()
            }
        }
        val input = reply()
        var borrowed: ByteArray? = null
        val fatal = AssertionError("synthetic")
        assertSame(fatal, assertThrows(AssertionError::class.java) {
            LocalTrialDelivery.read<Unit>(input) { _, bytes -> borrowed = bytes; throw fatal }
        })
        assertTrue(input.body.all { it == 0.toByte() })
        assertTrue(checkNotNull(borrowed).all { it == 0.toByte() })
    }
}
