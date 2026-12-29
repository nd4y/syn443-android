package io.syn443.identity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class SubscriptionLimitsTest {
    private val name = "subscription-userinfo"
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
        val unlimited = reply("upload=$max;download=0;total=0;expire=$latest")
        assertEquals(latest, SubscriptionLimits.expires(unlimited, 100, 0))
        assertEquals(0L, SubscriptionLimits.expires(reply("upload=$almost;download=0;total=$max"), 100, 0))
        assertEquals(0L, SubscriptionLimits.expires(reply("upload=00;download=01;total=02"), 100, 0))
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
    }
}
