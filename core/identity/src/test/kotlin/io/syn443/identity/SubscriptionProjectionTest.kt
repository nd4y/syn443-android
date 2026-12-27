package io.syn443.identity

import io.syn443.policy.Policy
import java.util.Base64
import java.util.UUID
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SubscriptionProjectionTest {
    // Same synthetic slot as the control plane. No URL parser may normalize its bytes.
    private val uuid = UUID(0x0123456789ab4defL, Long.MIN_VALUE or 0x0123456789abcdefL).toString()
    private val tail = "443?security=tls&path=%2Fa#Lab%20X"
    private val vectorSha256 = "35bad21a0a8e9c9994b173c859f086111fdffa340aaa17f2d9c458dcee16f6d0"
    private val key = vectorSha256
    private val expected = setOf(key)
    private fun link(host: String, suffix: String = tail) = "vless://" + uuid + "@" + host + ":" + suffix
    private fun body(vararg exits: Pair<String, String>) = buildJsonObject {
        put("version", 1)
        putJsonArray("exits") {
            for ((id, host) in exits) add(buildJsonObject {
                put("key", id)
                put("server", host)
            })
        }
    }.toString().toByteArray()

    private fun rejected(block: () -> Unit) {
        val error = assertThrows(IllegalArgumentException::class.java) { block() }
        assertEquals("invalid_subscription_projection", error.message)
        assertNull(error.cause)
        assertTrue(error.suppressed.isEmpty())
    }

    @Test fun directKeepsAllNonHostBytesAndSupportsBothBase64Alphabets() {
        assertEquals(key, Policy.hash(link("_")))
        val other = link("_", "65535/next").replace(uuid, uuid.uppercase())
        val slots = mapOf(key to "edge-1.eu.example", Policy.hash(other) to "8.8.8.8")
        val raw = "~~~???\r\n" + link("127.0.0.1", "80#unrelated") + "\n" +
            other.replace("@_:", "@8.8.8.8:") + "\r" + link("edge-1.eu.example") + "\n"
        val bytes = (if (raw.length % 3 == 0) raw + "\n" else raw).toByteArray()
        val direct = SubscriptionProjection.direct(bytes, slots.keys)
        assertEquals(slots, direct)
        assertEquals(slots.keys.toList(), direct.keys.toList())
        for (encoder in listOf(Base64.getEncoder(), Base64.getUrlEncoder())) {
            val encoded = encoder.encodeToString(bytes)
            assertTrue(encoded.endsWith('='))
            for (wire in listOf(encoded, encoded.trimEnd('='))) {
                val wrapped = wire.chunked(17).joinToString("\r\n").toByteArray()
                assertEquals(slots, SubscriptionProjection.direct(wrapped, slots.keys))
            }
        }
        assertEquals(mapOf(key to "new.example"), SubscriptionProjection.direct(link("new.example").toByteArray(), expected))
        val single = link("edge.example", "1#x")
        assertEquals("edge.example", SubscriptionProjection.direct(single.toByteArray(),
            setOf(Policy.hash(link("_", "1#x")))).values.single())
    }

    @Test fun directRejectsMissingChangedOrDuplicateSlots() {
        val valid = link("edge.example")
        for (changed in listOf(valid.replace(uuid, uuid.uppercase()), valid.replace("%2F", "%2f"),
            valid.replace("443?", "8443?"), valid.replace("%20", "+"),
            link("edge.example", "443?path=%2Fa&security=tls#Lab%20X"), " " + valid, valid + " ",
            valid + "\n" + valid, valid + "\r" + link("other.example"), valid + "\n" + link("127.0.0.1"))) {
            rejected { SubscriptionProjection.direct(changed.toByteArray(), expected) }
        }
        for (suffix in listOf("0#x", "0443#x", "65536#x", "123456#x", "443", "443?", "443/а", "443#x y")) {
            val bad = link("edge.example", suffix)
            rejected { SubscriptionProjection.direct(bad.toByteArray(), setOf(Policy.hash(link("_", suffix)))) }
        }
        rejected { SubscriptionProjection.direct(valid.toByteArray(), expected + "0".repeat(64)) }
        var plain = "~~~???\r\n" + valid + "\n"
        while (plain.length % 3 != 1) plain += "\n"
        val encoded = Base64.getEncoder().encodeToString(plain.toByteArray())
        // The JVM decoder accepts non-zero unused bits in the last group.
        val dirty = encoded.dropLast(3) + (encoded[encoded.length - 3] + 1) + "=="
        for (bad in listOf(encoded + "!", " " + encoded, encoded + "===", encoded.drop(1),
            encoded.replaceFirst('+', '-'), dirty, dirty.trimEnd('='))) {
            rejected { SubscriptionProjection.direct(bad.toByteArray(), expected) }
        }
    }

    @Test fun cachedRequiresExactTypedUniqueExitSet() {
        val value = "edge.example"
        val another = "a".repeat(64)
        val good = body(key to value)
        assertEquals(mapOf(key to value), SubscriptionProjection.cached(good, expected))
        val two = body(another to "1.1.1.1", key to value)
        val cached = SubscriptionProjection.cached(two, expected + another)
        assertEquals(mapOf(key to value, another to "1.1.1.1"), cached)
        assertEquals(listOf(key, another), cached.keys.toList())
        rejected { SubscriptionProjection.cached(two, expected) }
        rejected { SubscriptionProjection.cached(good, expected + another) }
        rejected { SubscriptionProjection.cached(body(key to value, key to value), expected + another) }
        rejected { SubscriptionProjection.cached(body(another to value), expected) }
        val text = good.decodeToString()
        for (bad in listOf(text + "{}", text.replaceFirst("{", "{\"extra\":1,"),
            text.replaceFirst("{", "{\"version\":1,"), text.replaceFirst("{", "{\"\\u0076ersion\":1,"),
            text.replace(":1,", ":\"1\","), text.replace(":1,", ":1.0,"), text.replace(":1,", ":2,"),
            text.replace("\"server\":", "\"path\":\"/\",\"server\":"),
            text.replace("\"server\":", "\"server\":\"alt.example\",\"server\":"),
            text.replace("\"server\":", "\"Server\":"), text.replace("\"key\":", "\"id\":"),
            text.replace("\"edge.example\"", "true"), text.replace("\"edge.example\"", "null"),
            text.replace("\"" + key + "\"", "1"), text.replace(key, key.uppercase()),
            "{\"version\":1,\"exits\":[]}", "{\"version\":1,\"exits\":{}}")) {
            rejected { SubscriptionProjection.cached(bad.toByteArray(), expected) }
        }
    }

    @Test fun bothRejectPrivateAddressesAndAmbiguousNames() {
        fun ip(vararg octets: Int) = octets.joinToString(".")
        val special = listOf("localhost", "local", "internal", "lan", "home", "corp", "private",
            "localdomain", "arpa", "onion", "test", "invalid", "alt", "example.com", "example.net", "example.org")
        val blocked = listOf(ip(0, 0, 0, 1), ip(10, 0, 0, 1), ip(100, 64, 0, 1), ip(100, 127, 255, 255),
            ip(127, 0, 0, 1), ip(169, 254, 0, 1), ip(172, 16, 0, 1), ip(172, 31, 255, 255),
            ip(192, 0, 0, 9), ip(192, 0, 2, 1), ip(192, 88, 99, 1), ip(192, 168, 0, 1),
            ip(198, 18, 0, 1), ip(198, 19, 255, 255), ip(198, 51, 100, 1), ip(203, 0, 113, 1),
            ip(224, 0, 0, 1), ip(240, 0, 0, 1), ip(255, 255, 255, 255), ip(256, 0, 0, 1),
            "08.8.8.8", "127.1", "2130706433", "0x7f.0.0.1", "[::1]", "::1", "host", "a.1",
            ".example", "upper.EXAMPLE", "bad..example", "a.example.", "edge_.example", "a.example:443",
            "-bad.example", "bad-.example", "é.example", "%31.example", "a".repeat(64) + ".example",
            ("a".repeat(63) + ".").repeat(4) + "example")
        for (server in blocked + special + special.map { "edge." + it }) {
            rejected { SubscriptionProjection.direct(link(server).toByteArray(), expected) }
            rejected { SubscriptionProjection.cached(body(key to server), expected) }
        }
        val longest = ("a".repeat(63) + ".").repeat(3) + "b".repeat(61)
        for (server in listOf("8.8.4.4", "1.host.example", "edge-1.example", longest)) {
            val pair = mapOf(key to server)
            assertEquals(pair, SubscriptionProjection.direct(link(server).toByteArray(), expected))
            assertEquals(pair, SubscriptionProjection.cached(body(key to server), expected))
        }
    }

    @Test fun projectionBoundsUtf8AndSlotCountWithoutLeakingInput() {
        val lines = (1..64).map { link("entry.example", it.toString() + "#entry") }
        val keys = lines.map { Policy.hash(it.replace("entry.example", "_")) }.toSet()
        val raw = lines.joinToString("\n").toByteArray()
        val json = body(*keys.map { it to "entry.example" }.toTypedArray())
        assertEquals(64, SubscriptionProjection.direct(raw, keys).size)
        assertEquals(64, SubscriptionProjection.cached(json, keys).size)
        for (bad in listOf(emptySet(), keys + "0".repeat(64), setOf(key.uppercase()), setOf(key.drop(1)))) {
            rejected { SubscriptionProjection.direct(raw, bad) }
            rejected { SubscriptionProjection.cached(json, bad) }
        }
        val invalid = byteArrayOf(0xc3.toByte(), 0x28, 10)
        rejected { SubscriptionProjection.direct(invalid + raw, keys) }
        rejected { SubscriptionProjection.direct(Base64.getEncoder().encode(invalid + raw), keys) }
        rejected { SubscriptionProjection.cached(invalid + json, keys) }
        val maximum = ByteArray(8 * 1024 * 1024) { 120 }
        (link("entry.example") + "\n").toByteArray().copyInto(maximum)
        assertEquals("entry.example", SubscriptionProjection.direct(maximum, expected).getValue(key))
        rejected { SubscriptionProjection.direct(maximum + 10.toByte(), expected) }
        val over = ByteArray(65_537) { 32 }
        json.copyInto(over)
        rejected { SubscriptionProjection.cached(over, keys) }
    }
}
