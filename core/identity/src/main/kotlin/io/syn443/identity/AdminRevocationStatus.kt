package io.syn443.identity

/** One audited snapshot of the registration and peer records.
 * Cached VPN configurations and third-party credentials can outlive control access. */
class AdminRevocationStatus internal constructor(
    val device: String,
    val controlAccess: String,
    val netbirdPeer: String,
    val proxyRevocation: String,
    val observedAtMs: Long,
    private val wire: String,
) {
    fun wireJson(): String = wire
    override fun toString() = "AdminRevocationStatus([redacted])"
}
