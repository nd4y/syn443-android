package io.syn443.android.admin

import android.os.Bundle
import io.syn443.identity.BootstrapTrust
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.put

internal class AdminInviteCommand(
    val action: String,
    val owner: String = "",
    val grant: String = "",
    val minutes: Int = 0,
    val id: String = "",
    val handle: String = "",
    val pairCode: String = "",
) {
    override fun toString() = "AdminInviteCommand([redacted])"
}

internal class AdminInviteView(
    val state: String,
    val owner: String,
    val expires: Long,
    val untilElapsedMs: Long,
    val handle: String = "",
    val serviceId: String = "",
    val revision: Long = 0,
    val id: String = "",
    val version: Long = 0,
    val thumbprint: String = "",
    val device: String = "",
    val problem: String = "",
    val link: String = "",
    val grantHash: String = "",
) {
    override fun toString() = "AdminInviteView([redacted])"
}

/** Private UI/controller messages. The controller owns session binding, time and single-use handles. */
internal object AdminInvitationIpc {
    const val MAX_BYTES = 16_384
    private const val MAX_INTEGER = 9_007_199_254_740_991L
    private val handlePattern = Regex("[0-9a-f]{32}")
    private val pairPattern = Regex("[0-9]{6}")
    private val commands = mapOf(
        "resolve" to setOf("action", "owner", "minutes"),
        "prepare" to setOf("action", "owner", "grant", "minutes"),
        "issue" to setOf("action", "handle"),
        "get" to setOf("action", "id"),
        "approve" to setOf("action", "handle", "pairCode"),
        "revoke" to setOf("action", "handle"),
    )
    private val fields = setOf("state", "owner", "expires", "untilElapsedMs", "handle", "serviceId",
        "revision", "id", "version", "thumbprint", "device", "problem", "link", "grantHash")
    private val active = setOf("issued", "pending_approval", "provisioning", "ready")
    private val problems = setOf("authorization_changed", "unsupported_capabilities", "temporarily_unavailable", "unknown")

    // Neither malformed parcels nor JSON/URI parser exceptions may quote input to a caller.
    private fun <T> checked(read: () -> T): T = try {
        read()
    } catch (_: Exception) {
        throw IllegalArgumentException()
    }

    private fun validate(command: AdminInviteCommand) = with(command) {
        val keys = commands.getValue(action)
        require(if ("owner" in keys) editorDigest(owner) else owner.isEmpty())
        require(if ("grant" in keys) editorDigest(grant) else grant.isEmpty())
        require(if ("minutes" in keys) minutes in 1..10 else minutes == 0)
        require(if ("id" in keys) editorDigest(id) else id.isEmpty())
        require(if ("handle" in keys) handlePattern.matches(handle) else handle.isEmpty())
        require(if ("pairCode" in keys) pairPattern.matches(pairCode) else pairCode.isEmpty())
    }

    fun request(command: AdminInviteCommand): Bundle = checked {
        validate(command)
        Bundle().apply {
            putString("action", command.action)
            if (command.owner.isNotEmpty()) putString("owner", command.owner)
            if (command.grant.isNotEmpty()) putString("grant", command.grant)
            if (command.minutes != 0) putInt("minutes", command.minutes)
            if (command.id.isNotEmpty()) putString("id", command.id)
            if (command.handle.isNotEmpty()) putString("handle", command.handle)
            if (command.pairCode.isNotEmpty()) putString("pairCode", command.pairCode)
        }
    }

    @Suppress("DEPRECATION")
    fun parse(input: Bundle): AdminInviteCommand = checked {
        val action = input.get("action") as String
        val keys = commands.getValue(action)
        require(input.keySet() == keys)
        fun text(name: String) = if (name in keys) input.get(name) as String else ""
        AdminInviteCommand(action, text("owner"), text("grant"),
            if ("minutes" in keys) input.get("minutes") as Int else 0,
            text("id"), text("handle"), text("pairCode")).also { validate(it) }
    }

    private fun validate(view: AdminInviteView): Unit = with(view) {
        require(editorDigest(owner) && expires in 1..MAX_INTEGER && untilElapsedMs in 0..MAX_INTEGER)
        require(grantHash.isEmpty() || state == "review" && editorDigest(grantHash))
        if (handle.isNotEmpty()) {
            require(handlePattern.matches(handle) && untilElapsedMs > 0 && (state == "review" || state in active))
        }
        if (state == "review") {
            require(handle.isNotEmpty() && AdminWire.id.matches(serviceId) && revision in 1..MAX_INTEGER)
            require(id.isEmpty() && version == 0L && thumbprint.isEmpty() && device.isEmpty())
            require(problem.isEmpty() && link.isEmpty())
            return@with
        }
        require(serviceId.isEmpty() && revision == 0L && editorDigest(id) && version in 1..MAX_INTEGER)
        require(thumbprint.isEmpty() || editorDigest(thumbprint))
        require(device.isEmpty() || editorDigest(device))
        require(problem.isEmpty() || state == "provisioning" && problem in problems)
        when (state) {
            "issued" -> require(thumbprint.isEmpty() && device.isEmpty())
            "pending_approval" -> require(thumbprint.isNotEmpty() && device.isEmpty())
            "provisioning" -> require(thumbprint.isNotEmpty())
            "ready", "completed" -> require(thumbprint.isNotEmpty() && device.isNotEmpty())
            "expired", "revoked" -> Unit
            else -> throw IllegalArgumentException()
        }
        if (link.isNotEmpty()) {
            require(state == "issued" && version == 1L && handle.isEmpty() && untilElapsedMs > 0)
            // Signature and installation binding were checked by AdminProtocol before delivery.
            BootstrapTrust.parse(link)
        }
    }

    fun encode(view: AdminInviteView): ByteArray = checked {
        validate(view)
        Canonical.encode(buildJsonObject {
            put("state", view.state)
            put("owner", view.owner)
            put("expires", view.expires)
            put("untilElapsedMs", view.untilElapsedMs)
            put("handle", view.handle)
            put("serviceId", view.serviceId)
            put("revision", view.revision)
            put("id", view.id)
            put("version", view.version)
            put("thumbprint", view.thumbprint)
            put("device", view.device)
            put("problem", view.problem)
            put("link", view.link)
            put("grantHash", view.grantHash)
        }).toByteArray(Charsets.UTF_8).also { require(it.size in 1..MAX_BYTES) }
    }

    fun decode(body: ByteArray): AdminInviteView = checked {
        require(body.size in 1..MAX_BYTES)
        val raw = Policy.utf8(body)
        val value = Canonical.parse(raw).jsonObject
        require(value.keys == fields && Canonical.encode(value) == raw)
        fun text(key: String) = value.getValue(key).jsonPrimitive.also { require(it.isString) }.content
        fun number(key: String) = value.getValue(key).jsonPrimitive.also { require(!it.isString) }.long
        AdminInviteView(text("state"), text("owner"), number("expires"), number("untilElapsedMs"),
            text("handle"), text("serviceId"), number("revision"), text("id"), number("version"),
            text("thumbprint"), text("device"), text("problem"), text("link"), text("grantHash")).also { validate(it) }
    }
}
