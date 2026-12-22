package io.syn443.android.vpn

import io.syn443.android.support.EffectiveConfig
import io.syn443.decision.NetworkMode
import java.io.File

/** Controller handler only. The old engine's running address stops being
 * readable during retirement. Keep the original physical path and authority
 * pinned independently until the replacement reports READY. */
internal class RestrictedReplacement(
    private val handoff: OverlayHandoff,
    private val permit: OverlayHandoff.Permit,
    private val material: OverlayRuntimeMaterial,
    private val current: () -> Boolean,
    private val elapsed: () -> Long,
) {
    val targetVless: Boolean get() = permit.targetVless
    val targetMode: NetworkMode get() = permit.targetMode
    val sourceScope: CellularModeScope get() = permit.sourceScope

    private enum class Phase { OFFERED, DRAINING, RELEASED, RENDERING, RENDERED, DISPATCHED, FINISHED }
    private var phase = Phase.OFFERED
    private var observed = -1L

    private fun live(): Boolean {
        val now = elapsed()
        if (now < 0L || now < observed || !permit.validLaunchWindow(now)) return false
        if (!material.available() || !runCatching(current).getOrDefault(false)) return false
        val after = elapsed()
        if (after < now || !permit.validLaunchWindow(after)) return false
        observed = after
        return true
    }

    private fun advance(expected: Phase, next: Phase, accept: () -> Boolean = { true }): Boolean {
        if (phase != expected || !live() || !accept() || phase != expected) {
            cancel()
            return false
        }
        phase = next
        return true
    }

    fun beginStop(): Boolean = advance(Phase.OFFERED, Phase.DRAINING) { handoff.beginStop(permit) }
    fun stopped(): Boolean = advance(Phase.DRAINING, Phase.RELEASED) { handoff.stopped(permit) }

    fun render(raw: String, root: File, routes: (NetBirdWifiRoutes?) -> Unit,
               stamp: (OverlayRuntimeMaterial.Stamp) -> Unit, observe: (EffectiveConfig) -> Unit): String {
        if (!advance(Phase.RELEASED, Phase.RENDERING)) throw OverlayLaunchPending()
        try {
            val rendered = RestrictedOverlayRender.render(raw, root, material, permit, routes, observe)
            check(advance(Phase.RENDERING, Phase.RENDERED))
            stamp(material.stamp)
            check(phase == Phase.RENDERED && live())
            return rendered
        } catch (_: Exception) {
            cancel()
            throw OverlayLaunchPending()
        }
    }

    fun dispatch(): Boolean = advance(Phase.RENDERED, Phase.DISPATCHED)
    fun ready(next: CellularModeScope): Boolean = advance(Phase.DISPATCHED, Phase.FINISHED) {
        permit.resumeRouting(next, elapsed())
    }.also { handoff.invalidate() }

    fun cancel() {
        phase = Phase.FINISHED
        handoff.invalidate()
    }

    override fun toString() = "RestrictedReplacement([redacted])"
}
