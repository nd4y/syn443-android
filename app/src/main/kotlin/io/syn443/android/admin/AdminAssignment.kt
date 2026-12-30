package io.syn443.android.admin

/** Only the current configuration response can relate an issued policy to
 * the desired layers. Neither the list nor an equal revision is proof. */
internal data class AdminAssignment(
    val device: String,
    val revision: Long,
    val issuance: String,
    val application: String?,
    val validUntilElapsedMs: Long?,
    val expired: Boolean,
) {
    val desired: String get() = when {
        revision == 0L -> "Конфигурация не назначена."
        expired -> "Срок назначения версии $revision истёк."
        validUntilElapsedMs == null -> "На момент чтения назначена версия $revision."
        else -> "Назначена конфигурация версии $revision."
    }

    fun expire(nowMs: Long, reportExpired: Boolean): AdminAssignment {
        if (validUntilElapsedMs != null && nowMs !in 0L until validUntilElapsedMs)
            return copy(validUntilElapsedMs = null, expired = true, application = null)
        if (reportExpired && application != null)
            return copy(application = "Подтверждение применения устарело. Обновите карточку.")
        return this
    }

    override fun toString() = "AdminAssignment([redacted])"
}

internal fun AdminUiModel.selectedAssignment(): AdminAssignment? {
    val assignment = configuration?.assignment ?: return null
    if (!hasAccessTarget(assignment.device, fromCard = true) ||
        page?.devices?.singleOrNull { it.id == selected }?.needsRefresh != false) return null
    return assignment
}
