package io.syn443.android.vpn

import android.os.Handler
import android.os.Looper
import org.json.JSONObject

/** One process-local observation. No address, identity, raw symbol or session is retained. */
internal object SlowEngineStop {
    const val SAMPLE_MS = 1_000L
    const val TTL_MS = 600_000L
    private const val SIGNAL_BASE = 700
    private const val MAX_DURATION_MS = 60_000L

    // Same finite codes as native/bridge/retirement_stack.go.
    private val stages = listOf(
        "стек недоступен",
        "отмена операций ядра",
        "отмена проверок маршрутов",
        "остановка автоматического выбора маршрута",
        "закрытие ядра",
        "закрытие sing-box",
        "закрытие NetBird",
        "закрытие соединения gRPC",
    )

    fun signal(stage: Int): Int = SIGNAL_BASE + (if (stage in stages.indices) stage else 0)
    fun isSignal(kind: Int) = kind in SIGNAL_BASE until SIGNAL_BASE + stages.size

    class Window(private val start: Long) {
        private var frame: Int? = null
        private var released = false

        fun accept(owned: Boolean, kind: Int, now: Long) {
            if (owned && !released && frame == null && isSignal(kind) && start >= 0 && now >= start &&
                now - start in SAMPLE_MS until 3_000L) frame = kind - SIGNAL_BASE
        }

        fun release(now: Long, elapsed: Long): Observation? {
            if (released) return null
            released = true
            if (start < 0 || now < start || now - start < SAMPLE_MS || elapsed < 0) return null
            return Observation((now - start).coerceAtMost(MAX_DURATION_MS), frame ?: 0, elapsed)
        }
    }

    class Observation(private val duration: Long, private val stage: Int, private val elapsed: Long) {
        fun view(now: Long): JSONObject? {
            if (now < elapsed || now - elapsed >= TTL_MS) return null
            return JSONObject().put("durationMs", duration).put("stage", stage).put("ageMs", (now - elapsed).toInt())
        }
    }

    @Volatile private var latest: Observation? = null
    private val expiry = Runnable { latest = null }
    private val main by lazy { Handler(Looper.getMainLooper()) }

    // Controller main thread only. Use an independent handler because the
    // service removes its own callbacks as soon as Stop has been reconciled.
    fun remember(observation: Observation) {
        main.removeCallbacks(expiry)
        latest = if (main.postDelayed(expiry, TTL_MS)) observation else null
    }

    fun forDetails(own: Boolean, unlocked: Boolean, now: Long): JSONObject? =
        if (own && unlocked) latest?.view(now) else null

    fun label(row: JSONObject?): String? {
        if (row == null || row.length() != 3) return null
        val age = row.opt("ageMs") as? Int ?: return null
        if (age.toLong() !in 0L until TTL_MS) return null
        val stage = row.opt("stage") as? Int ?: return null
        val duration = when (val value = row.opt("durationMs")) {
            is Long -> value
            is Int -> value.toLong()
            else -> return null
        }
        if (stage !in stages.indices || duration !in SAMPLE_MS..MAX_DURATION_MS) return null
        val time = if (duration == MAX_DURATION_MS) "не менее 60 с" else "$duration мс"
        return "Остановка ядра заняла $time. При проверке - " + stages[stage] + "."
    }
}
