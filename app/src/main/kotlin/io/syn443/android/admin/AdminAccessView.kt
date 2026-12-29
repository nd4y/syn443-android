package io.syn443.android.admin

import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** An observation of server records. It confers no right to open an active card. */
internal data class AdminAccessView(
    val device: String,
    val controlAccess: String,
    val netbirdPeer: String,
    val observedAtMs: Long,
) {
    init {
        require(AdminWire.id.matches(device) && observedAtMs in 1..9_007_199_254_740_991L)
        require(controlAccess == "active" || controlAccess == "revoked")
        require(netbirdPeer in setOf("untracked", "never_issued", "managed", "pending", "blocked", "confirmed"))
        require(controlAccess != "revoked" || netbirdPeer != "managed")
    }

    override fun toString() = "AdminAccessView([redacted])"
}

internal fun accessView(raw: ByteArray, target: String): AdminAccessView {
    require(raw.size in 1..1024 && AdminWire.id.matches(target))
    val body = Canonical.parse(Policy.utf8(raw)).jsonObject
    require(body.keys == setOf("device", "controlAccess", "netbirdPeer", "proxyRevocation", "observedAtMs"))
    require(body["device"] == JsonPrimitive(target) && body["proxyRevocation"] == JsonPrimitive("unsupported"))
    val observed = body.getValue("observedAtMs").jsonPrimitive.content.toLong()
    require(body["observedAtMs"] == JsonPrimitive(observed))
    fun text(field: String) = body.getValue(field).jsonPrimitive.let { require(it.isString); it.content }
    return AdminAccessView(target, text("controlAccess"), text("netbirdPeer"), observed)
}

/** A denial does not prove revocation. Never retain an earlier receipt on failure. */
internal class AdminAccessNotice(val view: AdminAccessView? = null, val error: String = "") {
    init { require((view == null) == error.isNotEmpty()) }

    override fun toString() = "AdminAccessNotice([redacted])"
}

/** Unscoped lookup also works after the ID leaves the active inventory.
 * With a user filter, both the displayed page and a fresh lookup must match. */
internal fun AdminUiModel.hasAccessTarget(id: String, fromCard: Boolean): Boolean {
    if (!AdminWire.id.matches(id) || editor != null || status.phase != AdminUiPhase.AUTHENTICATED) return false
    val owner = userFilter.owner
    if (fromCard) {
        if (selected != id || runtime == null || configuration == null) return false
        if (owner.isNotEmpty() && configuration.owner != owner) return false
    } else if (selected.isNotEmpty() || searchText != id) return false
    return owner.isEmpty() || page?.devices?.any { it.id == id } == true
}

internal fun AdminUiModel.withAccessReceipt(view: AdminAccessView): AdminUiModel {
    val result = AdminAccessNotice(view)
    if (view.controlAccess == "active") return copy(access = result)
    // An old inventory row must not leave the editor or cached documents reachable.
    val remaining = page?.copy(devices = page.devices.filterNot { it.id == view.device })
    return withoutFavorite(view.device).copy(
        page = remaining, selected = "", configuration = null, runtime = null, publication = null,
        showConfiguration = false, showRuntime = false, diagnostics = null, diagnosticError = "", access = result,
    )
}
