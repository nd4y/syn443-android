package io.syn443.android.admin

import io.syn443.identity.RuntimeObservation
import io.syn443.policy.Canonical
import kotlinx.serialization.json.*
import java.text.DateFormat
import java.util.Date

// The controller already checked the trusted time window and access. Recheck
// the bounded wire shape here, without consulting the phone's wall clock.
internal fun runtimeReceiptSummary(raw: String, target: String, startedElapsedMs: Long): Pair<String, Long?> {
    require(startedElapsedMs >= 0 && AdminWire.id.matches(target))
    require(raw.length in 1..4096 && raw.toByteArray(Charsets.UTF_8).size <= 4096)
    val root = Canonical.parse(raw).jsonObject
    require(root["device"] == JsonPrimitive(target))
    val fields = setOf("device", "observedAtMs", "state")
    val observed = root.number("observedAtMs")
    require(observed > 0)
    if (root["state"] == JsonPrimitive("none")) {
        require(root.keys == fields)
        return "Отчёт устройства отсутствует. Текущее состояние неизвестно." to null
    }

    require(root.keys == fields + "report")
    val row = root.getValue("report").jsonObject
    require(row.keys == setOf("version", "sequence", "build", "phase", "policyRevision",
        "engineKnown", "engineActive", "network", "sampledAtMs", "receivedAtMs"))
    val build = row.number("build")
    require(row.number("version") == 1L && build in 1..2_100_000_000L)
    val sample = RuntimeObservation.Report(
        1, row.number("sequence"), build.toInt(), row.text("phase"), row.number("policyRevision"),
        row.flag("engineKnown"), row.flag("engineActive"), row.text("network"), row.number("sampledAtMs")
    ).also { it.validate() }
    val received = row.number("receivedAtMs")
    require(received in 1..observed && sample.sampledAtMs in (received - 120_000)..(received + 30_000))

    // Canonical restricts input integers to 53 bits. Only the local elapsed
    // anchor could overflow Long, and it includes the entire Binder read.
    val remaining = minOf(sample.sampledAtMs, received) + 180_000 - observed
    val deadline = if (remaining > 0) {
        require(root["state"] == JsonPrimitive("recent") && startedElapsedMs <= Long.MAX_VALUE - remaining)
        startedElapsedMs + remaining
    } else {
        require(root["state"] == JsonPrimitive("stale"))
        null
    }
    val phase = when (sample.phase) {
        "off" -> "выключен"
        "starting" -> "запускается"
        "online" -> "подключён"
        "recovering" -> "восстанавливается"
        "no_network" -> "нет сети"
        "blocked" -> "заблокирован"
        else -> "неизвестно"
    }
    val engine = when {
        !sample.engineKnown -> "состояние неизвестно"
        sample.engineActive -> "активен"
        else -> "неактивен"
    }
    val network = when (sample.network) {
        "none" -> "нет сети"
        "wifi" -> "Wi-Fi"
        "cellular" -> "мобильная"
        else -> "неизвестна"
    }
    val policy = if (sample.policyRevision == 0L) "версия политики не указана" else "политика ${sample.policyRevision}"
    val date = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM)
    return buildString {
        if (deadline == null) append("Архивный отчёт. Срок подтверждения истёк. ")
        append("Замер ${date.format(Date(sample.sampledAtMs))}. Получен ${date.format(Date(received))}.\n")
        append("Сборка ${sample.build} · $policy\n")
        append("На момент замера VPN - $phase. Движок - $engine. Сеть - $network.\n")
        append("Текущее соединение не проверялось.")
    } to deadline
}

private fun JsonObject.number(key: String) = requireNotNull(get(key)).jsonPrimitive.let {
    require(!it.isString)
    it.long
}

private fun JsonObject.text(key: String) = getValue(key).jsonPrimitive.let {
    require(it.isString)
    it.content
}

private fun JsonObject.flag(key: String) = getValue(key).jsonPrimitive.let {
    require(!it.isString)
    it.boolean
}
