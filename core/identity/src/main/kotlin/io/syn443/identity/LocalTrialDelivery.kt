package io.syn443.identity

import java.util.Base64

/** Transport framing only. The caller must independently verify the POLICY
 * compact and exact candidate within the lifetime of the borrowed bytes. */
internal object LocalTrialDelivery {
    const val MAX_REPLY = 353_718
    private const val PREFIX = "{\"schemaVersion\":1,\"permit\":\""
    private const val SEPARATOR = "\",\"candidate\":\""
    private const val END = "\"}"
    private val headerName = Regex("[A-Za-z0-9-]{1,64}")

    fun headers(reply: Reply, limit: Int = MAX_REPLY) {
        require(limit in 1..MAX_REPLY && reply.status == 200 && reply.body.size in 1..limit)
        val seen = HashSet<String>()
        for ((key, values) in reply.headers) {
            require(headerName.matches(key) && values.size == 1)
            val name = key.lowercase()
            val value = values.single()
            require(seen.add(name) && value.all { it == '\t' || it in ' '..'~' })
            when (name) {
                "content-type" -> require(value == "application/json")
                "cache-control" -> require(value == "no-store")
                "content-length" -> require(value == reply.body.size.toString())
                "content-encoding" -> require(value.equals("identity", ignoreCase = true))
                // BoundedHttp removes chunk framing but retains this header.
                "transfer-encoding" -> require(value.equals("chunked", ignoreCase = true))
                "date", "server", "connection", "vary", "via", "strict-transport-security",
                "x-content-type-options", "x-frame-options", "content-security-policy",
                "referrer-policy", "permissions-policy" -> Unit
                else -> throw AuthException(AuthFailure.INVALID_REPLY)
            }
        }
        require("content-type" in seen && "cache-control" in seen &&
            !("content-length" in seen && "transfer-encoding" in seen))
    }

    private fun expect(body: ByteArray, offset: Int, literal: String) {
        require(offset >= 0 && offset <= body.size - literal.length)
        for (i in literal.indices) require(body[offset + i].toInt() == literal[i].code)
    }

    private fun permitEnd(body: ByteArray): Int {
        expect(body, 0, PREFIX)
        var at = PREFIX.length
        var start = at
        var dots = 0
        while (at < body.size && body[at].toInt() != '"'.code) {
            require(at - PREFIX.length < 4096)
            when (body[at].toInt().toChar()) {
                '.' -> {
                    require(at > start && dots < 2)
                    dots++
                    start = at + 1
                }
                in 'A'..'Z', in 'a'..'z', in '0'..'9', '_', '-' -> Unit
                else -> throw AuthException(AuthFailure.INVALID_REPLY)
            }
            at++
        }
        require(dots == 2 && at > start)
        expect(body, at, SEPARATOR)
        return at
    }

    private fun decode(body: ByteArray, start: Int, candidate: ByteArray) {
        val scratch = body.copyOfRange(start, body.size - END.length)
        try {
            require(Base64.getUrlDecoder().decode(scratch, candidate) == candidate.size)
            // Reuse the scratch space to reject padding and nonzero unused bits.
            require(Base64.getUrlEncoder().withoutPadding().encode(candidate, scratch) == scratch.size)
            for (i in scratch.indices) require(scratch[i] == body[start + i])
        } finally {
            scratch.fill(0)
        }
    }

    fun <T> read(reply: Reply, use: (String, ByteArray) -> T): T {
        val body = reply.body
        var decoded: ByteArray? = null
        try {
            headers(reply)
            val end = permitEnd(body)
            expect(body, body.size - END.length, END)
            val start = end + SEPARATOR.length
            val length = body.size - END.length - start
            require(length > 0 && length % 4 != 1 && length * 3 / 4 in 1..262_144)
            val candidate = ByteArray(length * 3 / 4)
            decoded = candidate
            decode(body, start, candidate)
            val permit = String(body, PREFIX.length, end - PREFIX.length, Charsets.US_ASCII)
            body.fill(0)
            return use(permit, candidate)
        } catch (failure: AuthException) {
            throw AuthException(failure.reason)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw AuthException(AuthFailure.INVALID_REPLY)
        } catch (_: Exception) {
            throw AuthException(AuthFailure.INVALID_REPLY)
        } finally {
            body.fill(0)
            decoded?.fill(0)
        }
    }
}
