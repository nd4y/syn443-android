package io.syn443.android

import io.syn443.android.vpn.IngressDependencyCooldown
import io.syn443.android.vpn.IngressDependencyProjection
import io.syn443.decision.Decision
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class IngressDependencyProjectionTest {
    @Test fun immutableCooldownHonorsExactExpiryClockAndNumericBounds() {
        val value = checkNotNull(IngressDependencyCooldown.create(1000, 31000))
        assertNull(value.at(999))
        assertEquals(30000, checkNotNull(value.at(1000)).getInt("retryInMs"))
        assertEquals(1, checkNotNull(value.at(30999)).getInt("retryInMs"))
        assertNull(value.at(31000))
        assertNull(value.at(Long.MAX_VALUE))
        assertEquals("IngressDependencyCooldown([redacted])", value.toString())
        for ((sampled, until) in listOf(-1L to 1000L, 1000L to 1000L, 1000L to 31001L,
            Decision.MAX_TIME to Long.MAX_VALUE, Long.MIN_VALUE to Long.MAX_VALUE))
            assertNull(IngressDependencyCooldown.create(sampled, until))
        val copy = checkNotNull(value.at(1000)); copy.put("retryInMs", 1)
        assertEquals(30000, checkNotNull(value.at(1000)).getInt("retryInMs"))
    }

    @Test fun localProjectionRejectsUnknownFieldsReasonsAndCoercedNumbersWithoutWalkingThem() {
        fun source() = JSONObject().put("reason", "ingress_tcp_refused").put("retryInMs", 30000)
        val trap = object : JSONObject() { override fun toString(): String = error("unknown subtree serialized") }
        for (value in listOf(source().put("reason", "synthetic-private-value"), source().put("host", trap),
            source().put("retryInMs", "1"), source().put("retryInMs", 1.0), source().put("retryInMs", true),
            source().put("retryInMs", 0), source().put("retryInMs", 30001), source().put("retryInMs", Long.MAX_VALUE))) {
            assertNull(IngressDependencyProjection.copy(value))
            assertNull(IngressDependencyProjection.label(value))
        }
        val input = source()
        val safe = checkNotNull(IngressDependencyProjection.copy(input))
        assertEquals(setOf("reason", "retryInMs"), safe.keys().asSequence().toSet())
        input.put("retryInMs", 1)
        assertEquals(30000, safe.getInt("retryInMs"))
        assertEquals("Вход кандидата временно недоступен · повторная проверка возможна через 1 с",
            IngressDependencyProjection.label(source().put("retryInMs", 1)))
        assertEquals("Вход кандидата временно недоступен · повторная проверка возможна через 30 с",
            IngressDependencyProjection.label(source()))
    }
}
