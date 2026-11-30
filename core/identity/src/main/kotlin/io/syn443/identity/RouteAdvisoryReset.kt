package io.syn443.identity

import io.syn443.identity.AdminIdentity.Companion.integer
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.util.concurrent.atomic.AtomicBoolean

/** Only the live route/controller owner may supply an assignment and its exact route digest. */
class RouteAdvisoryResetScope(
    internal val screen: Any,
    internal val administrator: AdminSession,
    private val assignment: Any,
    internal val device: String,
    internal val jkt: String,
    internal val contextDigest: String,
    private val boot: Int,
) {
    init {
        require(device.matches(Regex("[A-Za-z0-9_-]{1,128}")))
        require(jkt.length == 43 && Policy.decode64(jkt).size == 32)
        require(contextDigest.length == 43 && Policy.decode64(contextDigest).size == 32)
        require(boot >= 0)
    }

    internal fun current(currentBoot: Int, elapsed: Long): Boolean =
        boot == currentBoot && administrator.bootCount == currentBoot && administrator.available() &&
            administrator.time.isCurrent(currentBoot, elapsed) &&
            elapsed < minOf(administrator.accessUntilElapsedMs, administrator.sessionUntilElapsedMs)

    internal fun matches(other: RouteAdvisoryResetScope): Boolean =
        screen === other.screen && administrator === other.administrator && assignment === other.assignment &&
            device == other.device && jkt == other.jkt && contextDigest == other.contextDigest && boot == other.boot

    override fun toString() = "RouteAdvisoryResetScope([redacted])"
}

class RouteAdvisoryResetRequest internal constructor(
    internal val scope: RouteAdvisoryResetScope,
    private val expiresAtElapsed: Long,
) {
    internal val nonce = Identity.random()
    private val live = AtomicBoolean(true)
    private val dispatched = AtomicBoolean()

    internal fun current(admin: AdminSession, boot: Int, elapsed: Long): Boolean =
        live.get() && admin === scope.administrator && elapsed < expiresAtElapsed && scope.current(boot, elapsed)

    internal fun dispatch(): Boolean = live.get() && dispatched.compareAndSet(false, true) && live.get()
    internal fun retire() = live.set(false)

    internal fun bytes() = Canonical.encode(buildJsonObject {
        put("version", 1)
        put("action", "route.health.advisory-reset.authorize")
        put("requestId", nonce)
        put("payload", buildJsonObject {
            put("id", scope.device)
            put("jkt", scope.jkt)
            put("contextDigest", scope.contextDigest)
        })
    }).toByteArray(Charsets.UTF_8)

    override fun toString() = "RouteAdvisoryResetRequest([redacted])"
}

/** The original HTTP response is accepted only by the authenticated AdminProtocol. */
class RouteAdvisoryResetAuthorization private constructor(
    internal val request: RouteAdvisoryResetRequest,
    private val time: TrustedTime,
    private val expiresAtMs: Long,
) {
    internal fun current(boot: Int, elapsed: Long): Boolean =
        time.isCurrent(boot, elapsed) && time.window(boot, elapsed).upperMs < expiresAtMs

    override fun toString() = "RouteAdvisoryResetAuthorization([redacted])"

    internal companion object {
        const val MAX_BYTES = 1024
        const val TTL_MS = 30_000L

        fun verify(request: RouteAdvisoryResetRequest, bodyHash: String, raw: String, time: TrustedTime,
                   boot: Int, elapsed: Long): RouteAdvisoryResetAuthorization {
            val reply = Identity.objectJSON(raw)
            require(reply.keys == setOf("device", "jkt", "contextDigest", "nonce", "bodyHash", "issuedAtMs", "expiresAtMs"))
            require(reply.getValue("device") == JsonPrimitive(request.scope.device))
            require(reply.getValue("jkt") == JsonPrimitive(request.scope.jkt))
            require(reply.getValue("contextDigest") == JsonPrimitive(request.scope.contextDigest))
            require(reply.getValue("nonce") == JsonPrimitive(request.nonce))
            require(reply.getValue("bodyHash") == JsonPrimitive(bodyHash))
            val issued = reply.getValue("issuedAtMs").integer()
            val expires = reply.getValue("expiresAtMs").integer()
            require(issued > 0 && expires > issued && expires - issued <= TTL_MS)
            val now = time.window(boot, elapsed)
            require(issued <= now.upperMs && expires > now.upperMs)
            return RouteAdvisoryResetAuthorization(request, time, expires)
        }
    }
}

/** One preview and one confirmation. Finishing returns a claim to the same live effect owner. */
class RouteAdvisoryResetMailbox {
    class Preview internal constructor(internal val scope: RouteAdvisoryResetScope, internal val expiresAt: Long) {
        internal fun current(now: Long) =
            now >= 0 && now < expiresAt && expiresAt - now <= RouteAdvisoryResetAuthorization.TTL_MS
        override fun toString() = "RouteAdvisoryResetPreview([redacted])"
    }

    private var preview: Preview? = null
    private var request: RouteAdvisoryResetRequest? = null

    @Synchronized
    fun prepare(scope: RouteAdvisoryResetScope, boot: Int, elapsed: Long): Preview? {
        val ttl = RouteAdvisoryResetAuthorization.TTL_MS
        if (elapsed !in 0..Long.MAX_VALUE - ttl || !scope.current(boot, elapsed) ||
            preview?.current(elapsed) == true) return null
        clear()
        return Preview(scope, elapsed + ttl).also { preview = it }
    }

    @Synchronized
    fun confirm(expected: Preview, current: RouteAdvisoryResetScope, boot: Int, elapsed: Long): RouteAdvisoryResetRequest? {
        if (preview !== expected || request != null || !expected.current(elapsed) ||
            !expected.scope.matches(current) || !current.current(boot, elapsed)) return null
        return RouteAdvisoryResetRequest(expected.scope, expected.expiresAt).also { request = it }
    }

    /** Consumer verifies the live assignment again and applies on the current route's handler turn. */
    @Synchronized
    fun consume(result: RouteAdvisoryResetAuthorization, current: RouteAdvisoryResetScope, boot: Int, elapsed: Long): Boolean {
        val active = preview ?: return false
        if (request !== result.request) return false
        clear()
        return active.scope.matches(current) && active.current(elapsed) &&
            current.current(boot, elapsed) && result.current(boot, elapsed)
    }

    @Synchronized
    fun revoke(screen: Any) {
        if (preview?.scope?.screen !== screen) return
        clear()
    }

    @Synchronized
    fun abandon(expected: RouteAdvisoryResetRequest) {
        if (request === expected) clear()
    }

    private fun clear() {
        request?.retire()
        preview = null
        request = null
    }
}
