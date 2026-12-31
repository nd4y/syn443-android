package io.syn443.android.vpn

import org.json.JSONObject

internal fun JSONObject.vpnIntentGeneration(): Long? =
    when (val value = opt("generation")) {
        is Int -> value.toLong()
        is Long -> value
        else -> null
    }?.takeIf { it >= 0 }

internal fun JSONObject.vpnNetworkEpoch(): Long? =
    when (val value = opt("networkEpoch")) {
        is Int -> value.toLong()
        is Long -> value
        else -> null
    }?.takeIf { it >= 0 }

/** Intent acknowledgements can change the action immediately, but only a
 * current controller observation supplies live status and diagnostics. */
internal class VpnHomeStatus private constructor(
    val status: JSONObject,
    val available: Boolean?,
    private val generationFloor: Long,
    private val epochFloor: Long,
) {
    constructor() : this(JSONObject(), null, -1, -1)

    fun awaitingPoll(): VpnHomeStatus = VpnHomeStatus(status, null, generationFloor, epochFloor)

    fun afterPoll(reply: JSONObject?): VpnHomeStatus {
        if (reply != null) {
            if (reply.isLockedObservation())
                return VpnHomeStatus(LifecycleAccess.lockedStatus(), true, generationFloor, epochFloor)
            val generation = reply.vpnIntentGeneration()
            val phase = reply.opt("phase")
            // An initial unlocked state may omit phase before the first command.
            if (generation != null && generation >= generationFloor && reply.opt("desiredOn") is Boolean &&
                (phase == null || phase is String) && phase != "NeedsUnlock") {
                val floor = if (generation == generationFloor) epochFloor else -1L
                val epoch = reply.vpnNetworkEpoch()
                // Losing the network must also fence any delayed poll from
                // the previous Wi-Fi, even while the intent stays unchanged.
                if (epoch != null && epoch < floor) return VpnHomeStatus(status, false, generationFloor, epochFloor)
                return VpnHomeStatus(reply, true, generation, epoch ?: floor)
            }
        }
        return VpnHomeStatus(status, false, generationFloor, epochFloor)
    }

    fun afterIntent(reply: JSONObject): VpnHomeStatus {
        val generation = reply.vpnIntentGeneration() ?: return this
        val desiredOn = reply.opt("desiredOn") as? Boolean ?: return this
        if (generation < generationFloor) return this
        val intent = JSONObject().put("generation", generation).put("desiredOn", desiredOn)
        return VpnHomeStatus(intent, null, generation, if (generation == generationFloor) epochFloor else -1L)
    }

    private fun JSONObject.isLockedObservation(): Boolean =
        opt("phase") == "NeedsUnlock" && opt("reason") == "credential_storage_locked" &&
            opt("generation") === JSONObject.NULL && opt("desiredOn") === JSONObject.NULL &&
            opt("desiredOnKnown") == false && opt("engineActive") == false &&
            optJSONObject("osPolicy")?.let { it.opt("unlocked") == false && it.opt("known") == false } == true
}

internal fun JSONObject.hasBlockedAccountPolicy(): Boolean =
    optJSONObject("policy")?.let { it.optString("source") == "account" && it.optString("phase") == "blocked" } == true

internal fun JSONObject.pendingPolicyConnectId(): String? =
    (opt("pendingPolicyConnect") as? String)?.takeIf { it.length == 43 }

internal fun JSONObject.readyPolicyConnectId(activityResumed: Boolean): String? =
    pendingPolicyConnectId()?.takeIf { activityResumed && opt("pendingPolicyConnectReady") == true }

internal fun vpnTileIntent(status: JSONObject?): Boolean? =
    status?.takeUnless { it.optString("phase") == "NeedsUnlock" }?.opt("desiredOn") as? Boolean

internal fun vpnTileCommand(status: JSONObject): String? = vpnTileIntent(status)?.let { on ->
    if (status.pendingPolicyConnectId() != null || on && !status.optBoolean("resumeRequired")) "disconnect" else "connect"
}

private const val CHECKING_VPN = "Проверяем состояние VPN"

/** The service and UI use the same labels. Never show raw controller reasons on the lock screen. */
internal fun vpnPhaseLabel(phase: String, reason: String = ""): String = when (phase) {
    "Starting", "Connecting" -> "Подключаемся"
    "Online" -> "Работает"
    "Degraded" -> "Частично работает"
    "BlockedByPolicy", "Blocked" -> "Доступ ограничен политикой"
    "NoNetwork" -> if (reason == "captive_portal") "Войдите в сеть Wi-Fi" else "Ожидание сети"
    "Recovering" -> "Восстанавливаем соединение"
    "NeedsPermission" -> "Нужно разрешение Android на VPN"
    "NeedsAction" -> if (reason == "os_start_restricted")
        "Android отложил запуск VPN. Возобновите подключение." else "Требуется действие пользователя"
    "NeedsLogin" -> "Требуется вход в аккаунт"
    "NeedsUnlock" -> "Нужно разблокировать телефон"
    else -> CHECKING_VPN
}

internal fun vpnStatusLabel(status: JSONObject, available: Boolean?, accountPolicyBlocked: Boolean): String =
    vpnStatusDetail(status, available, accountPolicyBlocked, showAction = false) ?: "Отключён"

/** An idle engine normally needs no detail. A revoked permission requires a fresh Connect. */
internal fun vpnStatusDetail(
    status: JSONObject, available: Boolean?, accountPolicyBlocked: Boolean, showAction: Boolean = true,
): String? {
    val known = status.optBoolean("engineStateKnown")
    val active = status.optBoolean("engineActive")
    val phase = status.optString("phase")
    return when {
        available == null -> CHECKING_VPN
        !available -> "Состояние VPN временно недоступно"
        phase == "NeedsUnlock" -> vpnPhaseLabel(phase)
        status.opt("desiredOn") == false && status.pendingPolicyConnectId() != null -> "Обновляем политику VPN"
        status.opt("desiredOn") == false -> when {
            known && active -> "Останавливаем VPN"
            !known -> CHECKING_VPN
            accountPolicyBlocked -> "Ожидаем конфигурацию от сервера"
            phase == "Off" && (status.vpnIntentGeneration() ?: 0L) > 0L &&
                status.opt("reason") == io.syn443.observability.EventCode.VPN_PERMISSION_REVOKED.wire ->
                if (showAction) "Android отозвал разрешение VPN. Чтобы вернуться к SYN443, нажмите «Подключиться»."
                else "Разрешение VPN отозвано"
            else -> null
        }
        status.opt("desiredOn") != true -> CHECKING_VPN
        (phase == "Online" || phase == "Degraded") && !(known && active) -> CHECKING_VPN
        else -> vpnPhaseLabel(phase, status.optString("reason"))
    }
}
