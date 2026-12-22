package io.syn443.identity

/** A peer path needs evidence from the peer itself. Neither the control
 * transport nor an available relay server proves how traffic is flowing. */
enum class NetBirdPeerPath {
    P2P, RELAY, INACTIVE, UNKNOWN;

    companion object {
        private val directCandidates = setOf("host", "srflx", "prflx")

        fun classify(
            mode: String?, state: String?, relayed: Boolean?, localIce: String?, remoteIce: String?,
        ): NetBirdPeerPath {
            if ((mode != "direct" && mode != "vless") || relayed == null ||
                localIce == null || remoteIce == null) return UNKNOWN
            val noIce = localIce == "" && remoteIce == ""
            return when (state) {
                "connected" -> when {
                    relayed && noIce -> RELAY
                    !relayed && mode == "direct" && localIce in directCandidates && remoteIce in directCandidates -> P2P
                    else -> UNKNOWN
                }
                "connecting", "disconnected" -> if (!relayed && noIce) INACTIVE else UNKNOWN
                else -> UNKNOWN
            }
        }
    }
}
