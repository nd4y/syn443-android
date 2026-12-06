package io.syn443.android.vpn

import io.syn443.decision.Decision
import org.json.JSONObject

/** Immutable local diagnostics, never evidence or authority for route selection. */
internal class IngressDependencyCooldown private constructor(private val sampledAt: Long, private val retryAt: Long) {
    fun at(now: Long): JSONObject? = if (now in sampledAt until retryAt)
        JSONObject().put("reason", IngressDependencyProjection.REASON).put("retryInMs", retryAt - now)
    else null

    override fun toString() = "IngressDependencyCooldown([redacted])"

    companion object {
        fun create(sampledAt: Long, until: Long): IngressDependencyCooldown? =
            if (sampledAt in 0..Decision.MAX_TIME && until in 0..Decision.MAX_TIME &&
                until - sampledAt in 1..IngressDependencyProjection.MAX_RETRY_MS)
                IngressDependencyCooldown(sampledAt, until) else null
    }
}

/** Closed target-free allowlist shared by the local screen and granted operator read. */
internal object IngressDependencyProjection {
    const val REASON = "ingress_tcp_refused"
    const val MAX_RETRY_MS = 30_000L

    fun copy(value: JSONObject?): JSONObject? {
        if (value == null || value.length() != 2 || !value.has("reason") || !value.has("retryInMs") ||
            value.opt("reason") != REASON) return null
        val remaining = when (val number = value.opt("retryInMs")) {
            is Int -> number.toLong()
            is Long -> number
            else -> return null
        }
        if (remaining !in 1..MAX_RETRY_MS) return null
        return JSONObject().put("reason", REASON).put("retryInMs", remaining)
    }

    fun label(value: JSONObject?): String? = copy(value)?.let {
        val seconds = (it.getLong("retryInMs") + 999) / 1000
        "Вход кандидата временно недоступен · повторная проверка возможна через $seconds с"
    }
}
