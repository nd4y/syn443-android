package io.syn443.identity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class SubscriptionLimitsTest {
    private val name = "subscription-userinfo"
    private val usageHeader = "SYN443-Feed-Usage"
    private val quota = "upload=1;download=2;total=10"
    private fun reply(raw: String?, status: Int = 200) = Reply(
        status, if (raw == null) emptyMap() else mapOf(name to listOf(raw)), byteArrayOf()
    )

    private fun invalid(reply: Reply, now: Long = 100, previous: Long = 0) {
        val failure = assertThrows(IllegalArgumentException::class.java) {
            SubscriptionLimits.expires(reply, now, previous)
        }
        assertEquals("invalid_subscription_limits", failure.message)
        assertNull(failure.cause)
    }

    private fun denied(reply: Reply, previous: Long = 0) {
        val failure = assertThrows(SubscriptionLimits.Denied::class.java) {
            SubscriptionLimits.expires(reply, 100, previous)
        }
        assertEquals("subscription_denied", failure.message)
        assertNull(failure.cause)
    }

    @Test fun missingOrZeroExpiryKeepsTheLastDeadlineUntilExplicitRenewal() {
        for (status in listOf(200, 204, 304)) {
            for (raw in listOf(null, "", quota, "$quota;expire=0")) {
                val current = reply(raw, status)
                assertEquals(0L, SubscriptionLimits.expires(current, 100, 0))
                assertEquals(200L, SubscriptionLimits.expires(current, 100, 200))
                val retained = SubscriptionLimits.inspect(current, 100, 200)
                assertEquals(0L, retained.reportedExpiry)
                assertEquals(!raw.isNullOrEmpty(), retained.quotaVerified)
                if (raw.isNullOrEmpty()) assertNull(retained.usage) else {
                    val usage = requireNotNull(retained.usage)
                    assertEquals(3uL, usage.used)
                    assertEquals(10uL, usage.total)
                    assertEquals(7uL, usage.remaining)
                    assertEquals(false, usage.spent)
                }
                assertEquals(0L, assertThrows(SubscriptionLimits.Denied::class.java) {
                    SubscriptionLimits.inspect(current, 100, 100)
                }.reportedExpiry)
                denied(current, 100)
                denied(current, 99)
            }
            val renewed = reply("expire=300; total=10;\tdownload=2; upload=1", status)
            assertEquals(300L, SubscriptionLimits.expires(renewed, 100, 99))
            assertEquals(300L, SubscriptionLimits.expires(renewed, 100, 400))
            val same = SubscriptionLimits.inspect(renewed, 100, 300)
            assertEquals(300L, same.reportedExpiry)
            assertEquals(true, same.quotaVerified)
            for (limit in listOf("$quota;expire=100", "upload=1;download=2;total=3;expire=100")) {
                val denied = assertThrows(SubscriptionLimits.Denied::class.java) {
                    SubscriptionLimits.inspect(reply(limit, status), 100, 100)
                }
                assertEquals(100L, denied.reportedExpiry)
                assertEquals(100L, denied.deadline)
                val usage = requireNotNull(denied.usage)
                assertEquals(3uL, usage.used)
                assertEquals(denied.exhausted, usage.spent)
                assertEquals(if (limit.startsWith(quota)) 7uL else 0uL, usage.remaining)
            }
            denied(reply("$quota;expire=100", status), 400)
            denied(reply("$quota;expire=99", status), 400)
        }
    }

    @Test fun confirmedExhaustionUsesUnsignedCountersAndZeroMeansUnlimited() {
        val max = "18446744073709551615"
        val almost = "18446744073709551614"
        val latest = 9_007_199_254_740_991L
        for (status in listOf(200, 204, 304)) {
            denied(reply("upload=3;download=7;total=10", status))
            denied(reply("upload=3;download=8;total=10;expire=400", status))
            denied(reply("upload=$almost;download=1;total=$max", status))
            denied(reply("upload=0;download=1;total=0;expire=1", status))
        }
        val exceeded = assertThrows(SubscriptionLimits.Denied::class.java) {
            SubscriptionLimits.inspect(reply("upload=$almost;download=1;total=42"), 100, 400)
        }
        val spent = requireNotNull(exceeded.usage)
        assertEquals(400L, exceeded.deadline)
        assertEquals(ULong.MAX_VALUE, spent.used)
        assertEquals(42uL, spent.total)
        assertEquals(true, spent.spent)
        assertEquals(0uL, spent.remaining)
        assertEquals("SubscriptionLimits.Usage([redacted])", spent.toString())
        assertNull(SubscriptionLimits.Denied().usage)
        val unlimited = reply("upload=$max;download=0;total=0;expire=$latest")
        assertEquals(latest, SubscriptionLimits.expires(unlimited, 100, 0))
        val usage = requireNotNull(SubscriptionLimits.inspect(unlimited, 100, 0).usage)
        assertEquals(ULong.MAX_VALUE, usage.used)
        assertEquals(0uL, usage.total)
        assertEquals(false, usage.spent)
        assertNull(usage.remaining)
        assertEquals(0L, SubscriptionLimits.expires(reply("upload=$almost;download=0;total=$max"), 100, 0))
        assertEquals(0L, SubscriptionLimits.expires(reply("upload=00;download=01;total=02"), 100, 0))

        fun panel(status: Int, raw: String) = requireNotNull(SubscriptionLimits.panelUsage(
            Reply(status, mapOf("unrelated" to listOf("1"), usageHeader.lowercase() to listOf(raw)), byteArrayOf())
        ))
        val (near, age) = panel(200, "v1;used=$almost;total=$max;ageMs=604799999")
        assertEquals(604_799_999L, age)
        assertEquals(ULong.MAX_VALUE - 1uL, near.used)
        assertEquals(ULong.MAX_VALUE, near.total)
        assertEquals(1uL, near.remaining)
        val (full, fresh) = panel(204, "v1;used=$max;total=$max;ageMs=0")
        assertEquals(0L, fresh)
        assertEquals(true, full.spent)
        assertEquals(0uL, full.remaining)
        val zero = panel(200, "v1;used=0;total=0;ageMs=1").first
        assertEquals(false, zero.spent)
        assertNull(zero.remaining)
        assertEquals("SubscriptionLimits.Usage([redacted])", near.toString())
    }

    @Test fun ambiguousMalformedAndOverflowingLimitsNeverDiscloseInput() {
        for (raw in listOf("expire=1", "upload=1;download=2", "download=2;total=10", "upload=1;total=10",
            "$quota;unknown=1", "$quota;upload=1", "$quota;expire=1;expire=2", "$quota;", ";$quota",
            "$quota, $quota", "$quota;Expire=1", "$quota;expire==1", "$quota;expire =1", "$quota;expire= 1",
            "$quota;expire=", "$quota;expire=-1", "$quota;expire=+1", "$quota;expire=1.0", "$quota;expire=２",
            "$quota;expire=9007199254740992", "$quota;expire=000000000000000000001",
            "upload=18446744073709551616;download=0;total=0",
            "upload=18446744073709551615;download=1;total=1;expire=1",
            "upload=1;\r\ndownload=2;total=10", " ".repeat(1024) + quota)) {
            invalid(reply(raw))
        }
        for (headers in listOf(mapOf(name to emptyList<String>()), mapOf(name to listOf(quota, quota)),
            mapOf(name to listOf(""), name.uppercase() to listOf("$quota;expire=1")))) {
            invalid(Reply(200, headers, byteArrayOf()))
        }
        invalid(reply("$quota;expire=1", 403))
        invalid(reply(null), now = -1)
        invalid(reply(null), previous = -1)
        invalid(reply(null), previous = 9_007_199_254_740_992L)

        val sample = "v1;used=1;total=2;ageMs=3"
        val headers = mapOf(usageHeader to listOf(sample))
        fun absent(values: Map<String, List<String>>, status: Int = 200) {
            assertNull(SubscriptionLimits.panelUsage(Reply(status, values, byteArrayOf())))
        }
        absent(emptyMap())
        for (status in listOf(201, 304, 403, 410, 503)) absent(headers, status)
        absent(mapOf(usageHeader to emptyList()))
        absent(mapOf(usageHeader to listOf(sample, sample)))
        absent(headers + (usageHeader.lowercase() to listOf(sample)))
        absent(headers + (name.uppercase() to listOf("")))
        absent(mapOf(name to listOf(quota)) + headers)
        for (bad in listOf("", " $sample", "$sample ", "$sample\n", "$sample,$sample", "$sample;used=1",
            "v2;used=1;total=2;ageMs=3", "v1;total=2;used=1;ageMs=3", "v1;used=1;total=2",
            "v1;used=1; total=2;ageMs=3", "v1;used=1;total=2;agems=3")) {
            absent(mapOf(usageHeader to listOf(bad)))
        }
        for (bad in listOf("", "00", "01", "-1", "+1", "1.0", "1e1", "４", "18446744073709551616",
            "1".repeat(21))) {
            for (field in listOf("used=1", "total=2", "ageMs=3")) {
                val malformed = sample.replace(field, field.dropLast(1) + bad)
                absent(mapOf(usageHeader to listOf(malformed)))
            }
        }
        for (age in listOf("604800000", "999999999", "1000000000")) {
            absent(mapOf(usageHeader to listOf("v1;used=1;total=2;ageMs=$age")), 204)
        }
    }
}
