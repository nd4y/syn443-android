package io.syn443.identity

/** Quota evidence belongs to one source. Check it before parsing a response
 * body, including a provider's empty response or an error page with HTTP 200. */
object SubscriptionLimits {
    // Both conditions can be true in a single header. Keep the validated
    // deadline even when exhausted quota also prevents using the response.
    class Denied(val deadline: Long = 0, val exhausted: Boolean = false, val reportedExpiry: Long = 0) :
        Exception("subscription_denied")

    class Checked internal constructor(val deadline: Long, val reportedExpiry: Long, val quotaVerified: Boolean)

    private const val MAX_EXPIRY = 9_007_199_254_740_991L
    private val fields = setOf("upload", "download", "total", "expire")

    private fun invalid(): Nothing = throw IllegalArgumentException("invalid_subscription_limits")

    // BoundedHttp collects repeated headers in a list. Also reject ambiguity
    // across differently cased keys in a Reply supplied by another transport.
    internal fun userInfo(reply: Reply): String {
        var value: String? = null
        for ((key, values) in reply.headers) {
            if (!key.equals("subscription-userinfo", ignoreCase = true)) continue
            if (value != null || values.size != 1) invalid()
            value = values.single()
        }
        return value.orEmpty()
    }

    /** Returns Unix seconds, or zero when no deadline has ever been observed.
     * Only a valid, explicit positive expiry can replace a known deadline. */
    fun expires(reply: Reply, nowSeconds: Long, previousSeconds: Long): Long =
        inspect(reply, nowSeconds, previousSeconds).deadline

    /** Keep a positive provider expiry separate from the effective deadline.
     * An inherited value carries no evidence about when it was last confirmed. */
    fun inspect(reply: Reply, nowSeconds: Long, previousSeconds: Long): Checked {
        if (nowSeconds < 0 || previousSeconds !in 0L..MAX_EXPIRY) invalid()
        if (reply.status != 200 && reply.status != 204 && reply.status != 304) invalid()
        val raw = userInfo(reply)
        var reportedExpiry = 0L
        if (raw.isNotEmpty()) {
            if (raw.length > 1024 || raw.any { it != '\t' && it.code !in 32..126 }) invalid()
            val values = mutableMapOf<String, ULong>()
            for (part in raw.split(';')) {
                val pair = part.trim(' ', '\t')
                val name = pair.substringBefore('=')
                val text = pair.substringAfter('=', "")
                if (name !in fields || name in values || text.length !in 1..20 || text.any { it !in '0'..'9' }) invalid()
                values[name] = text.toULongOrNull() ?: invalid()
            }
            val up = values["upload"] ?: invalid()
            val down = values["download"] ?: invalid()
            val total = values["total"] ?: invalid()
            val expiry = values["expire"] ?: 0uL
            if (up > ULong.MAX_VALUE - down || expiry > MAX_EXPIRY.toULong()) invalid()
            reportedExpiry = expiry.toLong()
            if (total > 0uL && up + down >= total)
                throw Denied(if (reportedExpiry > 0L) reportedExpiry else previousSeconds, true, reportedExpiry)
        }
        val deadline = if (reportedExpiry > 0L) reportedExpiry else previousSeconds
        if (deadline > 0 && deadline <= nowSeconds) throw Denied(deadline, reportedExpiry = reportedExpiry)
        return Checked(deadline, reportedExpiry, raw.isNotEmpty())
    }
}
