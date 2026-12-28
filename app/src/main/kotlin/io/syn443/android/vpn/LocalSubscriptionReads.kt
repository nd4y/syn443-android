package io.syn443.android.vpn

/**
 * The controller serializes downloads, but route edits are allowed while a
 * download is in flight. Under the StateStore monitor keep just an opaque
 * request and its last authorized revision. Never retain a plan or credential.
 * WorkManager reconciliation still belongs to the entire captured document.
 */
internal class LocalSubscriptionReads {
    internal class Request(val slot: Int)

    private var active: Request? = null
    private var accepted: String? = null

    fun capture(plan: LocalRoutePlan, generation: Long, slot: Int? = null): LocalSubscriptionTarget? {
        if (slot == null) return LocalSubscriptionTarget(plan, generation)
        if (slot !in plan.subscriptions.indices) return null
        val request = Request(slot)
        active = request
        accepted = plan.digest
        return LocalSubscriptionTarget(plan, generation, request)
    }

    /** Only a verified single mode edit may carry a sibling request forward.
     * Returning to the original mode or importing identical bytes cannot revive it. */
    fun saved(previous: String, plan: LocalRoutePlan, changedSlot: Int?) {
        val request = active ?: return
        if (changedSlot != null && changedSlot in plan.subscriptions.indices &&
            request.slot != changedSlot && previous == accepted) {
            accepted = plan.digest
        } else {
            active = null
            accepted = null
        }
    }

    fun owns(target: LocalSubscriptionTarget, generation: Long, revision: String): Boolean {
        if (target.generation != generation) return false
        val request = target.request ?: return target.plan.digest == revision
        return active === request && accepted == revision
    }

    /** Use the installed document when rebuilding the journal, including all
     * unrelated source modes. Recheck the real encrypted bytes before commit. */
    fun forRecord(target: LocalSubscriptionTarget, index: Int, generation: Long, raw: String): LocalRoutePlan {
        val original = target.plan
        val request = target.request
        require(request == null || request.slot == index)
        val current = if (original.raw == raw) original else {
            require(request != null)
            LocalRoutePlan.parse(raw)
        }
        require(owns(target, generation, current.digest))
        require(current.subscriptions[index].mode == original.subscriptions[index].mode)
        require(current.subscriptions.size == original.subscriptions.size &&
            current.subscriptions.indices.all { current.subscriptions[it].id == original.subscriptions[it].id })
        return current
    }
}
