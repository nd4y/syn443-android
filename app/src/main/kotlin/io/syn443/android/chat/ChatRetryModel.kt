package io.syn443.android.chat

import androidx.lifecycle.ViewModel
import io.syn443.identity.ChatRefreshGate

/**
 * Main-thread scheduling hints for one SupportActivity across configuration changes.
 * No saved state, callbacks, client, database, content or authentication material.
 * The caller must still read the live login before every poll.
 */
internal class ChatRetryModel : ViewModel() {
    private var generation = -1L
    private var active: Schedule? = null

    fun forGeneration(next: Long, available: Boolean = true): Schedule? {
        if (next !in 1L..9_007_199_254_740_991L || next < generation) return null
        if (next != generation) {
            generation = next
            active = null
        }
        // A logout advances the generation even before a replacement signs in.
        // Briefly unavailable phases within a generation must not reset its timers.
        if (!available) return null
        return active ?: Schedule().also { active = it }
    }

    inner class Schedule internal constructor() {
        private val gate = ChatRefreshGate()
        private var automaticAt = 0L
        var problem: ChatRefreshGate.Result? = null
            private set

        fun begin(now: Long, manual: Boolean = false): Long? =
            if (active === this) gate.begin(now, manual) else null

        fun manualReady(now: Long) = active === this && gate.manualReady(now)

        fun complete(ticket: Long, result: ChatRefreshGate.Result, now: Long): Boolean {
            if (active !== this || !gate.complete(ticket, result, now)) return false
            when (result) {
                ChatRefreshGate.Result.SUCCESS -> problem = null
                ChatRefreshGate.Result.CANCELLED -> Unit
                else -> {
                    problem = result
                    deferAutomatic(now)
                }
            }
            return true
        }

        fun tryAutomatic(now: Long): Boolean {
            if (active !== this || now < automaticAt || now > Long.MAX_VALUE - 30_000) return false
            automaticAt = now + 30_000
            return true
        }

        fun deferAutomatic(now: Long) {
            if (active === this && now in 0L..(Long.MAX_VALUE - 60_000))
                automaticAt = maxOf(automaticAt, now + 60_000)
        }
    }
}
