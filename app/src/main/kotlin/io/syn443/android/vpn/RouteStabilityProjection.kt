package io.syn443.android.vpn

import io.syn443.decision.Decision
import io.syn443.decision.PathStabilityHistory
import io.syn443.decision.PathStabilityHistory.Quality
import io.syn443.recovery.RouteEvidence
import org.json.JSONObject

/** Only a fresh selected path has a stability assessment. No path identifier leaves this view. */
internal object RouteStabilityProjection {
    fun json(value: PathStabilityHistory.Assessment?): JSONObject = JSONObject()
        .put("quality", (value?.quality ?: Quality.INSUFFICIENT).name)
        .put("samples", value?.samples ?: 0)

    private fun integer(raw: Any?): Long? = when (raw) {
        is Int -> raw.toLong()
        is Long -> raw
        else -> null
    }

    fun read(row: JSONObject): PathStabilityHistory.Assessment? {
        if (row.opt("state") != "working" || row.optJSONObject("search")?.opt("state") != "VERIFIED") return null
        val age = integer(row.opt("ageMs")) ?: return null
        if (age !in 0..RouteEvidence.DEFAULT_TTL_MS) return null
        val value = row.optJSONObject("stability") ?: return null
        if (value.length() != 2) return null
        val samples = integer(value.opt("samples")) ?: return null
        val quality = Quality.entries.singleOrNull { it.name == value.opt("quality") } ?: return null
        val minimum = when (quality) {
            Quality.INSUFFICIENT -> 0L
            Quality.DEGRADED -> 2L
            Quality.STEADY -> Decision.MIN_STABLE_SAMPLES.toLong()
        }
        if (samples !in minimum..5L) return null
        return PathStabilityHistory.Assessment(quality, samples.toInt())
    }

    fun label(row: JSONObject): String? = read(row)?.let { value ->
        val description = when (value.quality) {
            Quality.INSUFFICIENT -> "Недостаточно данных для оценки стабильности"
            Quality.DEGRADED -> "Маршрут работает нестабильно"
            Quality.STEADY -> "Пять последних проверок успешны"
        }
        if (value.samples == 0) return@let description
        val count = when (value.samples) {
            1 -> "учтена 1 проверка"
            in 2..4 -> "учтены ${value.samples} проверки"
            else -> "учтено ${value.samples} проверок"
        }
        "$description · за 10 мин $count"
    }
}
