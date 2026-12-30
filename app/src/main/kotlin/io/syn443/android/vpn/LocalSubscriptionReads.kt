package io.syn443.android.vpn

/**
 * An independent source or a mode edit can arrive during a download.
 * Under the StateStore monitor keep one opaque request and its last
 * authorized revision per slot. Never retain a plan or credential.
 * WorkManager reconciliation still belongs to the entire captured document.
 */
internal class LocalSubscriptionReads {
    internal class Request(val slot: Int)

    private class Read(val request: Request, var accepted: String)
    private val active = arrayOfNulls<Read>(LocalSubscription.MAX_SOURCES)

    fun capture(plan: LocalRoutePlan, generation: Long, slot: Int? = null): LocalSubscriptionTarget? {
        if (slot == null) return LocalSubscriptionTarget(plan, generation)
        if (slot !in plan.subscriptions.indices) return null
        val request = Request(slot)
        active[slot] = Read(request, plan.digest)
        return LocalSubscriptionTarget(plan, generation, request)
    }

    /** Only a verified single mode edit may carry a sibling request forward.
     * Returning to the original mode or importing identical bytes cannot revive it. */
    fun saved(previous: String, plan: LocalRoutePlan, changedSlot: Int?) {
        for (slot in active.indices) {
            val read = active[slot] ?: continue
            if (changedSlot != null && changedSlot in plan.subscriptions.indices &&
                slot in plan.subscriptions.indices && slot != changedSlot && previous == read.accepted) {
                read.accepted = plan.digest
            } else {
                active[slot] = null
            }
        }
    }

    fun finish(target: LocalSubscriptionTarget) {
        val request = target.request ?: return
        if (active.getOrNull(request.slot)?.request === request) active[request.slot] = null
    }

    fun owns(target: LocalSubscriptionTarget, generation: Long, revision: String): Boolean {
        if (target.generation != generation) return false
        val request = target.request ?: return target.plan.digest == revision
        val read = active.getOrNull(request.slot) ?: return false
        return read.request === request && read.accepted == revision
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
