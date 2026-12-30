package io.syn443.android.vpn

import io.syn443.identity.NetBirdPeerPath
import io.syn443.recovery.RouteEvidence
import java.time.Instant
import org.json.JSONArray
import org.json.JSONObject

/** Bounded display values only. None of these fields establish route health. */
internal object NetBirdPresentation {
    private val diagnosticId = Regex("[0-9a-f]{32}")
    internal fun validDiagnosticId(value: String) = value.length == 32 && diagnosticId.matches(value)
    data class Row(val fqdn: String?, val ip: String?, val state: String,
        val path: NetBirdPeerPath, val rttMs: Long?, val truncated: Boolean,
        val localIce: String?, val remoteIce: String?, val handshake: Instant?, val sent: Long?, val received: Long?) {
        val peerPath: String get() = when (path) {
            NetBirdPeerPath.RELAY -> "relay"
            NetBirdPeerPath.P2P -> if (localIce != null && remoteIce != null) "P2P · ICE $localIce → $remoteIce" else "путь н/д"
            else -> "путь н/д"
        }
        val probeLabel: String get() = when (state) {
            "reply" -> "есть ответ" + (rttMs?.let { " · $it мс" } ?: "")
            "no_reply" -> "нет ответа ICMP"
            "not_sent" -> "не проверен (запрос не отправлен)"
            "invalid_target" -> "не проверен (неверный адрес)"
            "limit" -> "не проверен (лимит)"
            "cancelled" -> "проверка прервана"
            "checking" -> "идёт проверка"
            "queued" -> "в очереди"
            else -> "результат неизвестен"
        }
        override fun toString() = "NetBirdRow([redacted])"
    }
    data class View(val page: Int, val total: Int, val retained: Int, val shown: Int,
        val omitted: Int, val pages: Int, val request: String, val start: Int) {
        override fun toString() = "NetBirdView([redacted])"
    }
    data class Section(val rows: List<Row>, val view: View?, val reported: Int?) {
        override fun toString() = "NetBirdSection([redacted])"
    }
    data class Coverage(val total: Int, val planned: Int, val checked: Int, val unprobed: Int, val omitted: Int) {
        val complete: Boolean get() = total > 0 && checked == total && planned == total && unprobed == 0 && omitted == 0
        override fun toString() = "NetBirdCoverage([redacted])"
    }
    data class ProbePage(val first: Int, val last: Int, val total: Int,
        val replies: Int, val noReply: Int, val withoutResult: Int) {
        val entireRoster: Boolean get() = first == 1 && last == total
        override fun toString() = "NetBirdProbePage([redacted])"
    }

    data class EchoTotals(val total: Int, val retained: Int, val replies: Int, val noReply: Int, val unprobed: Int) {
        override fun toString() = "NetBirdEchoTotals([redacted])"
    }

    const val PEER_SERVICE_NOTICE = "При ручной проверке пиров NetBird приложение также сделает одну попытку " +
        "TCP-подключения к назначенному сервису. Для этого в списке должно быть не больше 1024 пиров."

    enum class PeerService(val wire: String, val label: String?) {
        READY("ready", null),
        PENDING("pending", "Идёт ручная проверка"),
        CONNECTED("connected", "TCP-соединение установлено. Ответ приложения не проверялся"),
        UNCONFIRMED("unconfirmed", "Не удалось подтвердить TCP-соединение"),
        NOT_ASSIGNED("not_assigned", "Не удалось однозначно определить пира для сервиса"),
        UNAVAILABLE("unavailable", "Проверка TCP-соединения недоступна"),
    }

    data class Report(val active: Boolean?, val phase: String, val mode: String?, val proxy: String?,
        val management: Boolean?, val signal: Boolean?, val canDiagnose: Boolean, val stale: Boolean,
        val reason: String?, val failure: String?, val peers: Section, val diagnostics: Section,
        val diagnosticState: String, val coverage: Coverage?, val diagnosticStale: Boolean?, val failureTruncated: Boolean? = null,
        val cancellableJob: String? = null, val relayStatus: String? = null, val hasMore: Boolean = false,
        val recentSnapshot: Boolean = false, val finishedAt: Instant? = null, val tcpPathLabel: String? = null,
        val peerService: PeerService? = null, val echoTotals: EchoTotals? = null) {
        // A fresh SDK connection sample does not date a diagnostic job.
        // Running checks may outlive the network that started them.
        val diagnosticWarning: String? get() = when {
            diagnosticStale == true -> "Результат проверки относится к предыдущей сети"
            diagnosticState == "unknown" -> null
            diagnosticStale == null -> "Сеть, в которой проверяли пиры, неизвестна"
            !recentSnapshot -> "Нет свежего отчёта о проверке"
            else -> null
        }
        val probePage: ProbePage? get() {
            val counts = coverage ?: return null
            val view = diagnostics.view ?: return null
            val rows = diagnostics.rows
            if (diagnosticWarning != null || rows.isEmpty() ||
                diagnosticState !in setOf("running", "completed", "partial", "cancelled") ||
                diagnosticState == "completed" && !counts.complete ||
                rows.any { it.state == "неизвестно" }) return null
            val replies = rows.count { it.state == "reply" }
            val noReply = rows.count { it.state == "no_reply" }
            val offset = view.start + view.page * 16
            return ProbePage(offset + 1, offset + rows.size, view.total, replies, noReply, rows.size - replies - noReply)
        }
        val connection: String get() = "Cloud: ${management?.toString() ?: "н/д"}; signal: ${signal?.toString() ?: "н/д"}"
        val transport: String get() = when (mode) {
            "direct" -> "Подключение напрямую; relay используется как резерв"
            "vless" -> "Через VLESS: ${proxy ?: "ожидание"}"
            else -> "Способ подключения: неизвестно"
        }
        val diagnosticLabel: String get() = when (diagnosticState) {
            "preparing" -> if (diagnosticWarning == null) "Получение списка пиров" else "Статус не подтверждён"
            "no_peers" -> if (coverage?.total == 0) "Нет пиров для проверки. После подключения список может ещё обновляться." else "Нет данных о пирах для проверки"
            "running" -> if (diagnosticWarning == null) "Выполняется" else "Статус не подтверждён"
            "completed" -> if (diagnosticWarning == null && coverage?.complete == true) "Завершена" else "Завершена; полный охват не подтверждён"
            "partial" -> "Частичная"
            "cancelled" -> "Отменена"
            "unavailable" -> "Недоступна"
            else -> "Нет данных"
        }
        override fun toString() = "NetBirdReport([redacted])"
    }
    internal fun validUnicode(value: String): Boolean {
        var index = 0
        while (index < value.length) {
            val char = value[index++]
            if (char.isHighSurrogate()) {
                if (index >= value.length || !value[index++].isLowSurrogate()) return false
            } else if (char.isLowSurrogate()) return false
        }
        return true
    }
    private fun text(raw: Any?, max: Int): String? = (raw as? String)?.takeIf {
        it.toByteArray(Charsets.UTF_8).size <= max && validUnicode(it) && it.none { char -> char < ' ' || char == '\u007f' }
    }
    private fun bool(owner: JSONObject?, field: String) = owner?.opt(field) as? Boolean
    private fun count(owner: JSONObject?, field: String): Int? = when (val value = owner?.opt(field)) {
        is Int -> value.takeIf { it >= 0 }
        is Long -> value.takeIf { it in 0..Int.MAX_VALUE.toLong() }?.toInt()
        else -> null
    }

    private fun proxyName(value: Any?, limit: Int): String? =
        text(value, limit)?.takeIf { it.isNotBlank() && it.none(Char::isISOControl) }

    // The current group choice cannot fill in a missing or ambiguous socket observation.
    private fun tcpPathLabel(peer: JSONObject, limit: Int): String? {
        val path = peer.optJSONObject("tcp_path") ?: return null
        if (path.length() != 3) return null
        val sockets = count(path, "count")?.takeIf { it <= 65_535 } ?: return null
        val proxy = path.opt("proxy") as? String ?: return null
        val state = path.opt("state") as? String ?: return null
        if (state != "single" && proxy.isNotEmpty()) return null
        val detail = when (state) {
            "idle" -> if (sockets == 0) "Ожидание подключения" else return null
            "single" -> {
                if (sockets == 0) return null
                val name = proxyName(proxy, limit) ?: return null
                "Прокси - $name"
            }
            "multiple" -> if (sockets >= 2) "Используются разные прокси" else return null
            "unknown" -> "Данные о прокси недоступны"
            else -> return null
        }
        // Zero in an unknown sample is a missing count, unlike a confirmed idle sample.
        val amount = if (state == "unknown" && sockets == 0) "количество неизвестно" else sockets.toString()
        return "Открытые TCP-соединения NetBird на момент снимка - $amount. $detail"
    }

    private fun boundedLong(owner: JSONObject?, field: String): Long? = when (val value = owner?.opt(field)) {
        is Int -> value.toLong()
        is Long -> value
        else -> null
    }?.takeIf { it in 0L..9_007_199_254_740_991L }

    // Only the controller's separate, scoped route observation can confirm
    // the assigned target. Peer echoes, control and relay are independent.
    fun resourceStatus(health: JSONObject?): String = target(health).label

    private fun assignedRow(health: JSONObject?): JSONObject? {
        val routes = health?.optJSONArray("routes") ?: return null
        if (routes.length() !in 1..64) return null
        return (0 until routes.length()).map { routes.optJSONObject(it) ?: return null }
            .singleOrNull { it.opt("type") == "netbird" }
    }

    fun target(health: JSONObject?): OverlayTarget = resources(health).target

    private fun rowTarget(row: JSONObject?): OverlayTarget {
        val unknown = OverlayTarget.UNKNOWN
        if (row == null) return unknown
        if (row.opt("configured") == false) return OverlayTarget.UNASSIGNED
        if (row.opt("configured") != true) return unknown
        if (row.opt("checkPending") == true || row.opt("state") == "checking") return OverlayTarget.PENDING
        if (row.opt("checkPending") != false) return unknown
        val age = boundedLong(row, "ageMs") ?: return unknown
        if (age > RouteEvidence.DEFAULT_TTL_MS) return unknown
        return when (row.opt("state")) {
            "working" -> OverlayTarget.WORKING
            "failed" -> OverlayTarget.FAILED
            "incomplete" -> OverlayTarget.INCOMPLETE
            else -> unknown
        }
    }

    class ResourceView(
        val target: OverlayTarget, val multiple: Boolean, val lines: List<String>,
        val expiresAtMs: Long? = null, val legacyLifetimeMs: Long? = null,
    ) {
        fun expired() = ResourceView(OverlayTarget.UNKNOWN, multiple, emptyList())
    }

    fun resources(health: JSONObject?, nowElapsedMs: Long = android.os.SystemClock.elapsedRealtime()): ResourceView {
        val row = assignedRow(health)
        val target = rowTarget(row)
        val checks = row?.optJSONArray("resourceChecks")
        val multiple = checks != null && checks.length() in 2..4
        if (target != OverlayTarget.WORKING && target != OverlayTarget.FAILED && target != OverlayTarget.INCOMPLETE)
            return ResourceView(target, multiple, emptyList())
        val age = boundedLong(row, "ageMs") ?: return ResourceView(OverlayTarget.UNKNOWN, multiple, emptyList())
        // All checks in this ordered batch belong to one observation. Match
        // RouteEvidence.classify: at exactly 120000 ms the result is still fresh.
        val lifetime = RouteEvidence.DEFAULT_TTL_MS - age + 1
        val lines = if (multiple) resourceLines(checkNotNull(checks), target) else emptyList()
        if (health?.has("snapshotElapsedMs") != true)
            return ResourceView(target, multiple, lines, legacyLifetimeMs = lifetime)
        val captured = boundedLong(health, "snapshotElapsedMs")
        if (captured == null || captured !in age..nowElapsedMs || nowElapsedMs - captured >= lifetime)
            return ResourceView(OverlayTarget.UNKNOWN, multiple, emptyList())
        return ResourceView(target, multiple, lines, expiresAtMs = captured + lifetime)
    }

    // A complete ordered batch stops at the first failure. Never display a
    // partial prefix, an unrecognized field or a target supplied by the wire.
    private fun resourceLines(checks: JSONArray, target: OverlayTarget): List<String> {
        if (target != OverlayTarget.WORKING && target != OverlayTarget.FAILED) return emptyList()
        val lines = ArrayList<String>(checks.length())
        var failed = false
        for (index in 0 until checks.length()) {
            val check = checks.optJSONObject(index) ?: return emptyList()
            if (check.length() != 2) return emptyList()
            val method = when (check.opt("method")) {
                "tcp" -> "Соединение TCP"
                "ssh_banner" -> "Приветствие SSH"
                "tls" -> "Соединение TLS"
                "https_204" -> "Ответ HTTPS 204"
                "https_status" -> "Код ответа HTTPS"
                "https_body" -> "Содержимое ответа HTTPS"
                "https_exit_ip" -> "IP выхода по HTTPS"
                "https_exit_country" -> "Страна выхода по HTTPS"
                else -> return emptyList()
            }
            val state = when (check.opt("state")) {
                "passed" -> if (!failed) "пройдена" else return emptyList()
                "failed" -> {
                    if (failed) return emptyList()
                    failed = true
                    "не пройдена"
                }
                "skipped" -> if (failed) "пропущена" else return emptyList()
                else -> return emptyList()
            }
            lines.add("${index + 1}. $method · проверка $state")
        }
        return if (failed == (target == OverlayTarget.FAILED)) lines else emptyList()
    }

    internal fun peerView(owner: JSONObject): View? {
        val rows = owner.optJSONArray("peers") ?: return null
        if (rows.length() > 16) return null
        return view(owner, rows.length())
    }

    private fun view(owner: JSONObject?, length: Int?): View? {
        if (owner?.has("metadata_unknown") == true && bool(owner, "metadata_unknown") != false) return null
        val value = owner?.opt("view") as? JSONObject ?: return null
        val fields = value.keys().asSequence().toSet()
        if (fields - "start" != setOf("page", "page_size", "total", "retained", "shown", "omitted", "pages", "request")) return null
        val start = if ("start" in fields) count(value, "start") ?: return null else 0
        val page = count(value, "page") ?: return null
        if (count(value, "page_size") != 16) return null
        val total = count(value, "total") ?: return null
        val retained = count(value, "retained") ?: return null
        val shown = count(value, "shown") ?: return null
        val omitted = count(value, "omitted") ?: return null
        val pages = count(value, "pages") ?: return null
        val request = text(value.opt("request"), 64)?.takeIf { it.all { char -> char.code in 32..126 } } ?: return null
        if ("start" in fields && (start > total || start != 0 && start == total || retained != minOf(1024, total - start))) return null
        if (retained > 1024 || retained > total || omitted != total - retained || pages != (retained + 15) / 16 ||
            page !in 0..63 || (pages == 0 && page != 0) || (pages > 0 && page >= pages) ||
            shown != minOf(16, maxOf(0, retained - page * 16)) || shown != length || shown > 16) return null
        return View(page, total, retained, shown, omitted, pages, request, start)
    }
    internal fun peerPath(row: JSONObject, mode: String?, legacy: Boolean = false): NetBirdPeerPath {
        // Old reports could omit both ICE fields for an explicit relay. A missing
        // relay bit, a partial pair or a mistyped field is never affirmative evidence.
        val noFields = legacy && !row.has("local_ice") && !row.has("remote_ice")
        fun ice(field: String) = if (noFields) "" else row.opt(field) as? String
        return NetBirdPeerPath.classify(mode, row.opt("state") as? String, bool(row, "relayed"),
            ice("local_ice"), ice("remote_ice"))
    }

    private fun legacyPaths(state: JSONObject, mode: String): List<NetBirdPeerPath>? {
        if (state.has("metadata_unknown") && state.opt("metadata_unknown") != false ||
            state.has("view") && peerView(state) == null)
            return null
        val rows = state.optJSONArray("peers") ?: return null
        return List(minOf(16, rows.length())) { index ->
            val row = rows.optJSONObject(index)
            if (row == null || row.has("ip_valid") && row.opt("ip_valid") != true) NetBirdPeerPath.UNKNOWN
            else peerPath(row, mode, legacy = true)
        }
    }

    private fun section(owner: JSONObject?, name: String, diagnostics: Boolean, nowWallMs: Long,
                        paths: List<NetBirdPeerPath>? = null): Section {
        val values = owner?.opt(name) as? JSONArray
        val rows = ArrayList<Row>(16)
        if (values != null) for (index in 0 until minOf(16, values.length())) {
            val row = values.opt(index) as? JSONObject
            val known = if (diagnostics) setOf("queued", "checking", "reply", "no_reply", "cancelled", "invalid_target", "limit", "not_sent")
                else setOf("connected", "connecting", "disconnected")
            // Keep the roster and job history when live facts expire. A current
            // sample can confirm a connection with an unknown ICE path.
            val state = (row?.opt("state") as? String)?.takeIf { (diagnostics || paths != null) && it in known }
                ?: "неизвестно"
            val rtt = if (state == "reply") count(row, "rtt_ms")?.takeIf { it <= 12_000 }?.toLong() else null
            val ip = if (row?.has("ip_valid") == true && bool(row, "ip_valid") != true) null else text(row?.opt("ip"), 64)?.takeIf { it.isNotEmpty() }
            val path = paths?.getOrNull(index) ?: NetBirdPeerPath.UNKNOWN
            fun ice(field: String) = if (path == NetBirdPeerPath.P2P) text(row?.opt(field), 5) else null
            val statsAvailable = !diagnostics && paths != null &&
                (owner?.has("stats_unavailable") != true || bool(owner, "stats_unavailable") == false) &&
                (row?.has("stats_valid") != true || bool(row, "stats_valid") == true)
            val stats = row.takeIf { statsAvailable }
            val handshake = text(stats?.opt("last_handshake"), 64)?.let {
                runCatching { Instant.parse(it) }.getOrNull()?.takeIf { instant ->
                    instant > Instant.EPOCH && instant <= Instant.ofEpochMilli(nowWallMs)
                }
            }
            rows += Row(text(row?.opt("fqdn"), 96)?.takeIf { it.isNotEmpty() }, ip, state,
                path, rtt, bool(row, "fqdn_truncated") == true, ice("local_ice"), ice("remote_ice"),
                handshake, boundedLong(stats, "bytes_tx"), boundedLong(stats, "bytes_rx"))
        }
        val validRows = values != null && values.length() <= 16 && (0 until values.length()).all { values.opt(it) is JSONObject }
        return Section(java.util.Collections.unmodifiableList(rows), if (validRows) view(owner, values?.length()) else null, values?.length())
    }
    private fun coverage(owner: JSONObject?, view: View?): Coverage? {
        val value = owner?.opt("coverage") as? JSONObject ?: return null
        if (view == null || value.keys().asSequence().toSet() != setOf("total", "planned", "checked", "unprobed", "omitted")) return null
        val total = count(value, "total") ?: return null
        val planned = count(value, "planned") ?: return null
        val checked = count(value, "checked") ?: return null
        val unprobed = count(value, "unprobed") ?: return null
        val omitted = count(value, "omitted") ?: return null
        if (total != view.total || omitted != view.omitted || planned > view.retained || checked > planned || unprobed != total - checked) return null
        return Coverage(total, planned, checked, unprobed, omitted)
    }
    internal fun sampledAt(state: JSONObject?): Long? = text(state?.opt("sampled_at"), 64)?.let {
        runCatching { Instant.parse(it).toEpochMilli() }.getOrNull()
    }

    // Jobs are dated by the controller receipt. Peer connections additionally
    // need a current SDK sample. The last millisecond is inclusive for both.
    internal fun snapshotLifetimeMs(overlay: JSONObject): Long {
        val age = boundedLong(overlay, "snapshotAgeMs") ?: return 0
        return (NetBirdConnectionState.FRESH_MS + 1 - age).coerceAtLeast(0L)
    }

    internal fun peerLifetimeMs(overlay: JSONObject, nowWallMs: Long): Long {
        val sampled = sampledAt(overlay.optJSONObject("peer_state")) ?: return 0
        val limit = NetBirdConnectionState.FRESH_MS
        val elapsed = nowWallMs - sampled
        if (sampled > nowWallMs || elapsed !in 0..limit) return 0
        return minOf(snapshotLifetimeMs(overlay), limit + 1 - elapsed)
    }

    private fun finishTime(job: JSONObject?, nowWallMs: Long): Instant? {
        if (job == null || job.opt("state") !in setOf("completed", "partial", "cancelled", "no_peers", "unavailable"))
            return null
        fun timestamp(field: String): Instant? = text(job.opt(field), 64)?.let {
            runCatching { Instant.parse(it) }.getOrNull()?.takeIf { time ->
                time > Instant.EPOCH && time <= Instant.ofEpochMilli(nowWallMs)
            }
        }
        val started = timestamp("started") ?: return null
        return timestamp("finished")?.takeIf { it >= started }
    }

    // The TCP attempt runs at the end of a manual job. Its finish time, independent
    // of a later roster sample or route-health read, bounds all terminal outcomes.
    internal fun peerServiceLifetimeMs(finished: Instant?, nowWallMs: Long): Long {
        if (finished == null || finished <= Instant.EPOCH || finished > Instant.ofEpochMilli(nowWallMs)) return 0
        return (60_001L - (nowWallMs - finished.toEpochMilli())).coerceAtLeast(0L)
    }

    // Coverage includes the omitted part of the roster. Echo outcomes are
    // scoped to this job alone and must also explain every reply on this page.
    private fun echoTotals(job: JSONObject, section: Section, coverage: Coverage?,
                           finished: Instant?, nowWallMs: Long): EchoTotals? {
        val view = section.view ?: return null
        val state = job.opt("state")
        if (coverage == null || coverage.planned == 0 || state !in setOf("completed", "partial") ||
            state == "completed" && !coverage.complete || job.opt("stale") != false ||
            job.opt("metadata_unknown") != false || peerServiceLifetimeMs(finished, nowWallMs) == 0L ||
            section.rows.any { it.state == "неизвестно" }) return null
        val data = job.optJSONObject("echo_counts") ?: return null
        if (data.keys().asSequence().toSet() != setOf("replies", "no_reply")) return null
        val replies = count(data, "replies") ?: return null
        val noReply = count(data, "no_reply") ?: return null
        if (replies > coverage.checked || noReply != coverage.checked - replies ||
            replies < section.rows.count { it.state == "reply" } ||
            noReply < section.rows.count { it.state == "no_reply" }) return null
        return EchoTotals(coverage.total, view.retained, replies, noReply, coverage.unprobed)
    }

    private fun peerService(job: JSONObject, owner: Boolean, controls: Boolean, coverage: Coverage?,
                            finished: Instant?, nowWallMs: Long): PeerService? {
        if (!owner) return null
        val wire = job.opt("peer_service") as? String ?: return null
        val service = PeerService.entries.firstOrNull { it.wire == wire } ?: return null
        if (service == PeerService.READY || job.opt("stale") != false) return PeerService.READY
        val state = job.opt("state")
        if (service == PeerService.PENDING)
            return if (state == "preparing" || state == "running") service else PeerService.READY
        if (!controls || job.opt("metadata_unknown") != false || state !in setOf("completed", "partial") ||
            coverage == null || coverage.total == 0 || state == "completed" && !coverage.complete ||
            coverage.total > 1024 && service != PeerService.UNAVAILABLE ||
            peerServiceLifetimeMs(finished, nowWallMs) == 0L) return PeerService.READY
        return service
    }

    fun read(overlay: JSONObject, nowWallMs: Long = System.currentTimeMillis(), peerExpired: Boolean = false,
             snapshotExpired: Boolean = false): Report {
        val state = overlay.opt("peer_state") as? JSONObject
        val connectionUnknown = state?.has("connection_unknown") == true && bool(state, "connection_unknown") != false
        val diagnostics = overlay.opt("diagnostics") as? JSONObject
        val results = section(diagnostics, "results", true, nowWallMs)
        val modeRaw = if (overlay.has("mode")) overlay.opt("mode") else state?.opt("mode")
        val mode = (modeRaw as? String)?.takeIf { it in setOf("direct", "vless") }?.takeUnless {
            state?.has("mode") == true && state.opt("mode") != it ||
                it == "direct" && (overlay.has("peer_state") && state == null ||
                    NetBirdConnectionState.conflictsWithDirect(state))
        }
        val age = boundedLong(overlay, "snapshotAgeMs")
        val recent = !snapshotExpired && snapshotLifetimeMs(overlay) > 0
        val stale = !recent || peerExpired || peerLifetimeMs(overlay, nowWallMs) == 0L
        val phase = text(overlay.opt("phase"), 48)?.takeIf { it.matches(Regex("[A-Za-z][A-Za-z0-9_]{0,47}")) } ?: "неизвестно"
        val scoped = overlay.has("configuredInRunningProfile") || overlay.has("connectionState")
        val activeSample = !stale && !connectionUnknown && bool(overlay, "active") == true && bool(state, "active") == true
        val paths = when {
            state == null || mode == null || !activeSample -> null
            scoped -> OverlayProviderHealth.currentPeerPaths(overlay, nowWallMs)
            phase == "Started" || phase == "Connected" -> legacyPaths(state, mode)
            else -> null
        }
        val peers = section(state, "peers", false, nowWallMs, paths)
        val reason = text(overlay.opt("reason"), 64)?.takeIf { it.matches(Regex("[a-z][a-z0-9_]{0,63}")) }
        val failure = text(overlay.opt("last_failure"), 512)?.takeIf { it.isNotEmpty() && it.none(Char::isISOControl) }
        // A fresh native sample can still belong to the previous network. The
        // controller's owner check is independent of ICE evidence on this page.
        val currentTransport = when {
            !activeSample || state == null || mode == null -> false
            !scoped -> phase == "Started" || phase == "Connected"
            phase != "Started" || overlay.opt("mode") != mode || state.opt("mode") != mode -> false
            else -> {
                val declared = OverlayProviderHealth.netBirdState(overlay)
                declared != NetBirdConnectionState.UNKNOWN &&
                    declared == NetBirdConnectionState.from(overlay, age ?: -1L, nowWallMs, 0, Long.MAX_VALUE)
            }
        }
        val servers = count(state, "relay_servers")
        val connected = count(state, "relay_connected")
        val relay = if (currentTransport && servers != null && servers > 0 && connected != null && connected <= servers)
            "подключено $connected из $servers" else null
        val progress = coverage(diagnostics, results.view)?.takeIf { coverage ->
            val checkedRows = results.rows.count { it.state == "reply" || it.state == "no_reply" }
            val unseen = (results.view?.retained ?: 0) - results.rows.size
            coverage.checked - checkedRows in 0..unseen && results.rows.none {
                (it.state == "reply" || it.state == "no_reply") && it.ip == null
            }
        }
        // The configured detour can outlive both the selected leaf and its network.
        // Keep the mode visible while waiting for a current, unambiguous selection.
        val upstream = state?.takeIf { currentTransport && mode == "vless" && it.opt("mode") == mode }
        val labelLimit = if (count(upstream, "label_limit") == 256) 256 else 96
        val currentProxy = proxyName(upstream?.opt("selected_proxy"), labelLimit)
        // A sample can accurately report open sockets during a control channel outage.
        // Both channel states must still be explicit and consistent with the controller.
        val tcpPath = upstream?.takeIf {
            overlay.opt("mode") == "vless" && bool(it, "management_connected") != null &&
                bool(it, "signal_connected") != null &&
                (it.opt("metadata_unknown") == false || !scoped && !it.has("metadata_unknown"))
        }?.let { tcpPathLabel(it, labelLimit) }
        val finished = finishTime(diagnostics, nowWallMs)
        val service = diagnostics?.let {
            peerService(it, scoped && currentTransport,
                bool(state, "metadata_unknown") == false && bool(state, "management_connected") == true &&
                    bool(state, "signal_connected") == true &&
                    (!overlay.has("last_failure") || overlay.opt("last_failure") == "") &&
                    (!overlay.has("last_failure_truncated") || bool(overlay, "last_failure_truncated") == false),
                progress, finished, nowWallMs)
        }
        return Report(bool(overlay, "active"), phase, mode, currentProxy,
            if (currentTransport) bool(state, "management_connected") else null,
            if (currentTransport) bool(state, "signal_connected") else null,
            recent && !connectionUnknown && bool(overlay, "active") == true && bool(state, "active") == true,
            stale, reason, failure, peers, results,
            (diagnostics?.opt("state") as? String)?.takeIf { it in setOf("preparing", "no_peers", "running", "completed", "partial", "cancelled", "unavailable") } ?: "unknown",
            progress, if (diagnostics?.opt("state") == "stale") true else bool(diagnostics, "stale"),
            bool(overlay, "last_failure_truncated"),
            (diagnostics?.opt("job_id") as? String)?.takeIf { validDiagnosticId(it) &&
                bool(overlay, "active") == true && bool(diagnostics, "stale") == false &&
                diagnostics?.optString("state") in setOf("preparing", "running") },
            relayStatus = relay, recentSnapshot = recent, finishedAt = finished,
            tcpPathLabel = tcpPath, peerService = service,
            echoTotals = diagnostics?.takeIf { recent && bool(overlay, "active") == true }?.let {
                echoTotals(it, results, progress, finished, nowWallMs)
            },
            hasMore = recent && progress != null && progress.unprobed > 0 && diagnostics?.opt("state") == "partial" &&
                bool(diagnostics, "stale") == false && bool(diagnostics, "has_more") == true)
    }
}
