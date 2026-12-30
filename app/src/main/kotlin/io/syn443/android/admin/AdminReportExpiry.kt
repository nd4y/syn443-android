package io.syn443.android.admin

/** Only the receipt ages out. The page cursor, search and any independent
 * editing operation still belong to this foreground owner. */
internal fun AdminDevicesPage.expireReports(nowMs: Long): AdminDevicesPage {
    if (devices.none { row -> row.validUntilElapsedMs?.let { nowMs < 0L || it <= nowMs } == true }) return this
    return copy(devices = devices.map { it.expire(nowMs) })
}

internal fun AdminUiModel.nextReportDeadline(): Long? {
    var next = listOfNotNull(configuration?.validUntilElapsedMs, configuration?.assignment?.validUntilElapsedMs,
        runtime?.validUntilElapsedMs,
        runtime?.route?.validUntilElapsedMs, diagnostics?.windowDeadline, diagnostics?.resultDeadline).minOrNull()
    for (row in page?.devices.orEmpty()) {
        val deadline = row.validUntilElapsedMs ?: continue
        if (next == null || deadline < next) next = deadline
    }
    return next
}

internal fun AdminUiModel.expireReports(nowMs: Long): AdminUiModel {
    val refreshed = page?.expireReports(nowMs)
    val document = configuration?.expire(nowMs)
    val service = runtime?.expire(nowMs)
    val measured = diagnostics?.takeIf { it.device == selected && document != null && service != null }?.aged(nowMs)
    if (page === refreshed && configuration === document && runtime === service && diagnostics === measured) return this
    if (issuesOnly && selected.isNotEmpty() &&
        page?.devices?.any { it.id == selected && it.hasPolicyIssue } == true &&
        refreshed?.devices?.none { it.id == selected && it.hasPolicyIssue } == true) {
        return copy(page = refreshed, selected = "", configuration = null, runtime = null,
            showConfiguration = false, showRuntime = false, publication = null, publicationDelta = null, historyError = "", cardFilteredOut = true,
            diagnostics = null, diagnosticError = "", access = null)
    }
    return copy(page = refreshed, configuration = document, runtime = service, diagnostics = measured)
}
