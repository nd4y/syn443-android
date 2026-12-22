package io.syn443.android.vpn

import io.syn443.health.Batch
import io.syn443.health.HandshakeFailure
import io.syn443.health.TlsFailureDetail
import org.json.JSONArray
import org.json.JSONObject

/** Last fenced batch in RAM. Reading does not run probes or make stale evidence current. */
internal class PolicyCheckSnapshot(
    private val includeHandshakeRetry: Boolean,
    private val clock: () -> Long = { android.os.SystemClock.elapsedRealtime() },
) {
    constructor() : this(false)
    constructor(clock: () -> Long) : this(false, clock)

    private var sample: String? = null
    // Kept outside the serialized sample used by passive support exports.
    private class CurrentTls(val failure: TlsFailureDetail?, val retried: Boolean, val repeatedTlsEof: Boolean,
        val firstHandshakeFailure: HandshakeFailure?)
    private var tlsDetails: List<CurrentTls> = emptyList()
    // The native network epoch can differ from the Android capabilities epoch.
    // Keep the correlation key out of all JSON, including debug replies.
    internal class ReserveRequest(val owner: NetworkApplyTiming.Owner, val issuedAt: Long)
    private var request: ReserveRequest? = null
    private var admission: Boolean? = null
    private var ownerCurrent = false
    @Synchronized fun record(batch: Batch, intent: Long, network: Long, activation: Long,
        reserve: ReserveRequest? = null) {
        require(intent >= 0 && network >= 0 && activation >= 0)
        require(batch.observations.size in 1..8 && batch.observations.map { it.outcome } == batch.outcomes)
        sample = JSONObject().put("sampledElapsedMs", clock()).put("intentGeneration", intent)
            .put("networkEpoch", network).put("activationGeneration", activation)
            .put("checks", JSONArray(batch.observations.mapIndexed { index, value ->
                JSONObject().put("index", index).put("outcome", value.outcome.name)
                    .put("stage", value.stage?.name ?: JSONObject.NULL)
                    .put("failure", value.failure?.name ?: JSONObject.NULL)
                    .also { row -> value.dnsResult?.let { row.put("dnsResult",it.name) } }
            })).toString()
        tlsDetails = batch.observations.map {
            // A timeout on the first address family also spends the handshake retry.
            CurrentTls(it.tlsDetail, includeHandshakeRetry && it.handshakeRetried,
                includeHandshakeRetry && it.repeatedTlsEof, it.firstHandshakeFailure.takeIf { includeHandshakeRetry })
        }
        request = reserve?.takeIf {
            it.owner.generation == intent && batch.complete && tlsDetails.singleOrNull()?.repeatedTlsEof == true
        }
        admission = null
        ownerCurrent = true
    }
    @Synchronized fun reserveAdmission(owner: NetworkApplyTiming.Owner, issuedAt: Long, admitted: Boolean): ReserveRequest? {
        val pending = request ?: return null
        if (!ownerCurrent || admission != null || pending.owner != owner || pending.issuedAt != issuedAt ||
            !FinalTcpRecheck.freshResponse(issuedAt, clock())) return null
        admission = admitted
        return pending.takeIf { admitted }
    }
    @Synchronized fun invalidate() {
        ownerCurrent = false
        request = null
        admission = null
        tlsDetails = emptyList()
    }
    /** Historical export only. No caller-supplied authority can mark it current. */
    @Synchronized internal fun passiveSnapshot(): JSONObject {
        val value = sample?.let(::JSONObject)
        val age = value?.let { clock() - it.getLong("sampledElapsedMs") }
        return JSONObject().put("schemaVersion", 1).put("current", JSONObject.NULL)
            .put("ageMs", age?.takeIf { it >= 0 } ?: JSONObject.NULL)
            .put("lastBatch", value ?: JSONObject.NULL)
    }
    @Synchronized fun read(intent: Long, network: Long, activation: Long, active: Boolean): JSONObject {
        val value = sample?.let(::JSONObject)
        val age = value?.let { clock() - it.getLong("sampledElapsedMs") }
        val current = ownerCurrent && active && value != null && age != null && age in 0L..30_000L && value.getLong("intentGeneration") == intent &&
            value.getLong("networkEpoch") == network && value.getLong("activationGeneration") == activation
        if (current && value != null) {
            val checks = value.getJSONArray("checks")
            tlsDetails.forEachIndexed { index, detail ->
                val row = checks.getJSONObject(index)
                detail.failure?.let { row.put("tlsDetail", it.name) }
                if (detail.retried) {
                    row.put("handshakeRetried", true)
                    detail.firstHandshakeFailure?.let { row.put("firstHandshakeFailure", it.name) }
                }
                if (detail.repeatedTlsEof) row.put("repeatedTlsEof", true)
                if (request != null) row.put("reserveAdmission", when (admission) {
                    true -> "accepted"
                    false -> "declined"
                    null -> "unknown"
                })
            }
        }
        return JSONObject().put("schemaVersion", 1).put("current", current).put("ageMs", age?.takeIf { it >= 0 } ?: JSONObject.NULL)
            .put("lastBatch", value ?: JSONObject.NULL)
    }
}

/** Render fresh, typed failures without endpoints or arbitrary response fields. */
internal fun internetCheckFailures(snapshot: JSONObject?): List<String> {
    if (snapshot == null || snapshot.opt("current") != true) return emptyList()
    val rows=snapshot.optJSONObject("lastBatch")?.optJSONArray("checks") ?: return emptyList()
    if (rows.length() !in 1..8) return emptyList()
    return buildList {
        for (i in 0 until rows.length()) {
            val row=rows.optJSONObject(i) ?: continue
            if (row.opt("outcome") != "FAIL" || !row.has("failure")) continue
            val reason = row.opt("failure")
            val (phase, detail) = when (row.opt("stage")) {
                "RESOLVE" -> "DNS" to when (reason) {
                    "TIMEOUT" -> "истекло время ожидания"
                    "DNS" -> when (row.opt("dnsResult")) {
                        "NXDOMAIN" -> "имя не существует (NXDOMAIN)"
                        "SERVFAIL" -> "сбой DNS-сервера (SERVFAIL)"
                        "REFUSED" -> "DNS-сервер отклонил запрос (REFUSED)"
                        "NO_ADDRESSES" -> "ответ без IP-адресов (NOERROR)"
                        "OTHER_RCODE" -> "сервер вернул другую ошибку DNS"
                        "RESOLVER_ERROR" -> "ошибка системного резолвера"
                        else -> "не удалось разрешить имя"
                    }
                    else -> continue
                }
                "CONNECT" -> "TCP" to when (reason) {
                    "TIMEOUT" -> "истекло время установки соединения"
                    "TRANSPORT" -> "не удалось установить соединение"
                    else -> continue
                }
                "TLS" -> "TLS" to when (reason) {
                    "TIMEOUT" -> "истекло время защищённого рукопожатия"
                    "TLS", "EOF", "TRANSPORT" -> when (row.opt("tlsDetail")) {
                        "TRUST" -> "не удалось подтвердить доверие к сертификату"
                        "CERTIFICATE" -> "не удалось проверить сертификат узла"
                        "EOF" -> "соединение закрыто до завершения рукопожатия"
                        "TRANSPORT" -> "ошибка транспорта при рукопожатии"
                        else -> if (reason == "TLS") "ошибка защищённого рукопожатия"
                            else "соединение прервалось при рукопожатии"
                    }
                    else -> continue
                }
                "REQUEST" -> "HTTPS" to when (reason) {
                    "TIMEOUT" -> "истекло время отправки запроса"
                    "EOF", "TRANSPORT", "TLS" -> "запрос не удалось отправить"
                    else -> continue
                }
                "RESPONSE" -> "HTTPS" to when (reason) {
                    "TIMEOUT" -> "истекло время ожидания ответа"
                    "EOF", "TRANSPORT", "TLS" -> "чтение ответа прервалось"
                    JSONObject.NULL -> "ответ не подтвердил доступность"
                    else -> continue
                }
                else -> continue
            }
            add("$phase, проверка ${i + 1} - $detail")
        }
    }
}
