package io.syn443.android.vpn

/** A RAM-only view of one keyless launch. A released lease is valid only
 * between its exact owner's confirmed exit and the next start or revocation.
 * The VPN supervisor still owns process-exit and network verification. */
internal class OverlayOwnerLease(
    private val session: String,
    val material: OverlayRuntimeMaterial,
    private val owns: (released: Boolean) -> Boolean,
) {
    init { require(material.launchMode == "keyless") }

    internal fun matches(expected: String): Boolean = session.isNotBlank() && session == expected
    fun current(): Boolean = owns(false)
    fun released(): Boolean = owns(true)
    override fun toString() = "OverlayOwnerLease([redacted])"
}
