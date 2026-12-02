package io.syn443.android.vpn

import org.json.JSONArray
import org.json.JSONObject

/** Formats an owned, redacted rule summary only. Never interprets measurement outcomes. */
internal fun routeCheckRuleLabels(summary: JSONObject?, leafCount: Int): List<String> = try {
    require(summary != null && leafCount in 1..4 && summary.toString().length <= 1024)
    require(summary.keys().asSequence().toSet() == setOf("gates", "stages"))
    val references = mutableSetOf<Int>()
    fun integer(value: Any, range: IntRange): Int {
        require(value is Int || value is Long)
        val number = (value as Number).toLong()
        require(number in range.first.toLong()..range.last.toLong())
        return number.toInt()
    }
    fun reference(value: Any): Int = integer(value, 1..leafCount).also { require(references.add(it)) }
    fun array(value: Any, range: IntRange): JSONArray = (value as JSONArray).also { require(it.length() in range) }
    var nodes = 0
    fun condition(value: JSONObject, depth: Int): String {
        require(++nodes <= 7 && depth <= 4)
        val keys = value.keys().asSequence().toSet()
        if (keys == setOf("leaf")) return "проверка ${reference(value.get("leaf"))}"
        require(keys == setOf("required", "of"))
        val children = array(value.get("of"), 2..4)
        val required = integer(value.get("required"), 1..children.length())
        val label = when (required) {
            1 -> "хотя бы одно из"
            children.length() -> "все из"
            else -> "не менее $required из ${children.length()}"
        }
        return "$label (${(0 until children.length()).joinToString("; ") { condition(children.getJSONObject(it), depth + 1) }})"
    }
    val gates = array(summary.get("gates"), 0..4)
    val stages = array(summary.get("stages"), 0..4)
    require(gates.length() + stages.length() > 0)
    val lines = mutableListOf<String>()
    if (gates.length() > 0) lines += "Сначала обязательны проверки " +
        (0 until gates.length()).joinToString(", ") { reference(gates.get(it)).toString() }
    for (index in 0 until stages.length()) {
        lines += "Этап ${index + 1} - ${condition(stages.getJSONObject(index), 1)}"
    }
    require(references == (1..leafCount).toSet())
    require(lines.size in 1..5 && lines.all { it.length <= 256 } && lines.sumOf { it.length } <= 1024)
    lines.toList()
} catch (_: Exception) { emptyList() }
