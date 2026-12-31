package io.syn443.android.vpn

import io.syn443.recovery.PhysicalCandidate
import io.syn443.recovery.PhysicalNetworkSelection

/** A restore is single-use. A just-arrived physical path often changes its
 * validation bit on the next callback. Wait without consuming the restore.
 * Restricted networks may never receive system validation, so a stable,
 * non-captive path can still be tried. Only baseline probes prove recovery. */
internal class LocalTrialRestorePath {
    private var observed: PhysicalCandidate? = null
    private var epoch = -1L
    private var since = -1L
    private var previous = -1L

    fun ready(
        handle: Long?, ordered: PhysicalCandidate?, live: PhysicalCandidate?,
        networkEpoch: Long, now: Long, deadline: Long,
    ): Boolean {
        if (handle == null || handle <= 0L || ordered == null || ordered != live ||
            !PhysicalNetworkSelection.permitsLiveRead(handle, ordered, live) ||
            networkEpoch <= 0L || now < 0L || now < previous || now >= deadline) {
            observed = null
            return false
        }
        previous = now
        if (observed != ordered || epoch != networkEpoch) {
            observed = ordered
            epoch = networkEpoch
            since = now
        }
        return ordered.validated || now - since >= SETTLE_MS
    }

    private companion object {
        const val SETTLE_MS = 3_000L
    }
}
