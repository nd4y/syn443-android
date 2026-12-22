package io.syn443.android.vpn

/** Worker-prepared metadata, never a replacement for an assignment permit.
 * Readers must recheck their current ticket, exact envelope, boot and time. */
internal class AdaptivePolicyBinding(
    val revision: Long,
    val contentHash: String,
    val semanticAuthority: String,
    val leaseDeadlineElapsed: Long,
    internal val boot: Int,
    val homeProof: io.syn443.policy.HomeWiFiProof? = null,
    val modeSelection: io.syn443.policy.NetworkModePolicy? = null,
    val cellularDetection: io.syn443.policy.CellularDetectionPolicy? = null,
    val restrictedNetBird: io.syn443.policy.RestrictedNetBirdPolicy? = null,
) {
    init {
        require(revision in 1..9_007_199_254_740_991L && contentHash.matches(Regex("[a-f0-9]{64}")) &&
            semanticAuthority.matches(Regex("[a-f0-9]{64}")) && leaseDeadlineElapsed>0 && boot>=0)
    }
    override fun toString()="AdaptivePolicyBinding([redacted])"

    companion object {
        /** Worker-prepared metadata; the caller still owns permit/lease validation. */
        fun fromVerified(value: io.syn443.policy.Verified, authority: String, deadline: Long, boot: Int): AdaptivePolicyBinding {
            require(value.payload.algorithmRevision == io.syn443.policy.Policy.ADAPTIVE_ALGORITHM &&
                io.syn443.policy.Policy.ROUTE_ADAPTIVE_TCP in value.payload.requiredCapabilities)
            require((value.cellularDetection != null) ==
                (io.syn443.policy.Policy.CELLULAR_DETECTION in value.payload.requiredCapabilities))
            require((value.restrictedNetBird != null) ==
                (io.syn443.policy.Policy.NETBIRD_RESTRICTED in value.payload.requiredCapabilities))
            return AdaptivePolicyBinding(value.payload.revision, value.payload.contentHash, authority, deadline, boot,
                value.homeProof, value.modeSelection, value.cellularDetection, value.restrictedNetBird)
        }
    }
}
