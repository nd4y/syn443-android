package io.syn443.recovery

enum class PhysicalTransport { WIFI, CELLULAR, OTHER }

data class PhysicalCandidate(
    val handle: Long,
    val transport: PhysicalTransport,
    val validated: Boolean,
    val captive: Boolean,
    val metered: Boolean,
)

data class PhysicalProbeContext(val network: PhysicalCandidate, val linkSignature: String) {
    companion object {
        // A transport change needs a fresh native acknowledgement even if
        // Android kept the handle and link properties. Validation and metering
        // invalidate the probe context without replacing the physical path.
        fun pathChanged(previous: PhysicalProbeContext?, current: PhysicalProbeContext?): Boolean =
            previous?.network?.handle != current?.network?.handle ||
                previous?.network?.transport != current?.network?.transport ||
                previous?.linkSignature != current?.linkSignature
    }
}

/** Rank only physical Network capabilities. No home identity or LTE allowlist is inferred. */
object PhysicalNetworkSelection {
    const val MAX_CANDIDATES = 32

    /**
     * A synchronous read can veto the network chosen by callbacks. It cannot
     * select a different path, restore lost validation or authorize a portal.
     * A path initially chosen without VALIDATED may legitimately stay that way.
     */
    fun permitsLiveRead(selected: Long, ordered: PhysicalCandidate?, live: PhysicalCandidate?): Boolean =
        ordered != null && live != null && selected == ordered.handle && selected == live.handle &&
            ordered.transport == live.transport && !ordered.captive && !live.captive &&
            (!ordered.validated || live.validated)

    fun choose(
        candidates: List<PhysicalCandidate>,
        current: Long?,
        currentVpnVerified: Boolean,
        bestPhysical: Long? = null,
    ): Long? {
        require(candidates.size <= MAX_CANDIDATES)
        return candidates.asSequence().filterNot { it.captive }.minWithOrNull(compareBy<PhysicalCandidate>(
            { if (it.validated || (it.handle == current && currentVpnVerified)) 0 else 1 },
            {
                when {
                    it.transport == PhysicalTransport.WIFI -> 0
                    !it.metered -> 1
                    it.transport == PhysicalTransport.CELLULAR -> 2
                    else -> 3
                }
            },
            // Android can keep two validated Wi-Fi networks while retiring the old one.
            // Only break a Wi-Fi tie. A hint is never validation, a route or proof of home.
            { !(it.transport == PhysicalTransport.WIFI && it.validated && it.handle == bestPhysical) },
            { it.handle != current },
            { it.handle },
        ))?.handle
    }
}
