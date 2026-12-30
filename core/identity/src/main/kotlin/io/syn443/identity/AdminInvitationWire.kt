package io.syn443.identity

import io.syn443.identity.AdminIdentity.Companion.integer
import io.syn443.identity.AdminIdentity.Companion.text
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put

/** Only an authenticated issue reply carries a link. No administrative result carries a pairing code. */
class AdminInvitationResult internal constructor(
    val id: String,
    val owner: String,
    val version: Long,
    val expires: Long,
    val state: String,
    val thumbprint: String,
    val device: String,
    val problem: String,
    val link: String,
) {
    override fun toString() = "AdminInvitationResult([redacted])"
}

internal class AdminInvitationRecipient(
    val owner: String,
    val grantHash: String,
    val observedAt: Long,
    val maximumExpires: Long,
    val serviceId: String,
    val bootstrapRevision: Long,
) {
    override fun toString() = "AdminInvitationRecipient([redacted])"
}

internal object AdminInvitationWire {
    const val RECIPIENT_LIMIT = 1_024
    const val ISSUED_LIMIT = 12_288
    const val VIEW_LIMIT = 2_048
    private val recipientFields = setOf("owner", "grantHash", "observedAt", "maximumExpires", "serviceId", "bootstrapRevision")
    private val viewFields = setOf("id", "owner", "version", "expires", "state", "thumbprint", "device")

    private fun envelope(action: String, requestId: String, payload: JsonObject): ByteArray {
        require(AdminIdentity.digest(requestId))
        return Canonical.encode(buildJsonObject {
            put("version", 1)
            put("action", action)
            put("requestId", requestId)
            put("payload", payload)
        }).toByteArray(Charsets.UTF_8)
    }

    fun recipient(owner: String, requestId: String): ByteArray {
        require(AdminIdentity.digest(owner))
        return envelope("invite.recipient.get", requestId, buildJsonObject {
            put("owner", owner)
        }).also { require(it.size <= RECIPIENT_LIMIT) }
    }

    fun issue(owner: String, grantHash: String, serviceId: String, revision: Long, expires: Long,
              requestId: String): ByteArray {
        require(AdminIdentity.digest(owner) && AdminIdentity.digest(grantHash) && AdminControl.id(serviceId))
        require(revision in 1..AdminControl.MAX_INTEGER && expires in 1..AdminControl.MAX_INTEGER)
        return envelope("invite.issue", requestId, buildJsonObject {
            put("owner", owner)
            put("grantHash", grantHash)
            put("serviceId", serviceId)
            put("bootstrapRevision", revision)
            put("expires", expires)
        })
    }

    // The catalog schema requires a positive version even on an unconditional status read.
    fun get(id: String, requestId: String): ByteArray {
        require(AdminIdentity.digest(id))
        return envelope("invite.get", requestId, buildJsonObject {
            put("id", id)
            put("version", 1)
        })
    }

    fun approve(id: String, version: Long, thumbprint: String, pairCode: String, requestId: String): ByteArray {
        require(AdminIdentity.digest(id) && AdminIdentity.digest(thumbprint))
        require(version in 1..AdminControl.MAX_INTEGER && pairCode.matches(Regex("[0-9]{6}")))
        return envelope("invite.approve", requestId, buildJsonObject {
            put("id", id)
            put("version", version)
            put("thumbprint", thumbprint)
            put("pairCode", pairCode)
        })
    }

    fun revoke(id: String, version: Long, requestId: String): ByteArray {
        require(AdminIdentity.digest(id) && version in 1..AdminControl.MAX_INTEGER)
        return envelope("invite.revoke", requestId, buildJsonObject {
            put("id", id)
            put("version", version)
        })
    }

    private fun parse(bytes: ByteArray, limit: Int): JsonObject {
        require(bytes.size in 1..limit)
        return try {
            Canonical.parse(Policy.utf8(bytes)).jsonObject
        } catch (_: Exception) {
            // Parser exceptions may otherwise quote parts of the response.
            throw IllegalArgumentException("Invalid invitation response")
        }
    }

    fun recipient(bytes: ByteArray, owner: String): AdminInvitationRecipient {
        require(AdminIdentity.digest(owner))
        val reply = parse(bytes, RECIPIENT_LIMIT)
        require(reply.keys == recipientFields)
        require(reply.getValue("owner").text() == owner)
        val grantHash = reply.getValue("grantHash").text()
        val observedAt = reply.getValue("observedAt").integer()
        val maximumExpires = reply.getValue("maximumExpires").integer()
        val serviceId = reply.getValue("serviceId").text()
        val revision = reply.getValue("bootstrapRevision").integer()
        require(AdminIdentity.digest(grantHash) && AdminControl.id(serviceId))
        require(observedAt in 1L..AdminControl.MAX_INTEGER && maximumExpires in 1L..AdminControl.MAX_INTEGER)
        require(maximumExpires - observedAt in 1L..600L && revision in 1L..AdminControl.MAX_INTEGER)
        return AdminInvitationRecipient(owner, grantHash, observedAt, maximumExpires, serviceId, revision)
    }

    fun issued(bytes: ByteArray, owner: String, expires: Long, authenticate: (String) -> Unit): AdminInvitationResult {
        require(AdminIdentity.digest(owner) && expires in 1..AdminControl.MAX_INTEGER)
        val reply = parse(bytes, ISSUED_LIMIT)
        require(reply.keys == setOf("id", "version", "expires", "link"))
        val id = reply.getValue("id").text()
        require(AdminIdentity.digest(id) && reply.getValue("version").integer() == 1L)
        require(reply.getValue("expires").integer() == expires)
        val link = reply.getValue("link").text()
        try {
            BootstrapTrust.parse(link)
        } catch (_: Exception) {
            throw IllegalArgumentException("Invalid invitation link")
        }
        authenticate(link)
        return AdminInvitationResult(id, owner, 1, expires, "issued", "", "", "", link)
    }

    fun view(bytes: ByteArray, id: String): AdminInvitationResult {
        require(AdminIdentity.digest(id))
        val reply = parse(bytes, VIEW_LIMIT)
        require(reply.keys == viewFields || reply.keys == viewFields + "error")
        require(reply.getValue("id").text() == id)
        val owner = reply.getValue("owner").text()
        val version = reply.getValue("version").integer()
        val expires = reply.getValue("expires").integer()
        require(AdminIdentity.digest(owner) && version in 1..AdminControl.MAX_INTEGER && expires in 1..AdminControl.MAX_INTEGER)
        val state = reply.getValue("state").text()
        val thumbprint = reply.getValue("thumbprint").text()
        val device = reply.getValue("device").text()
        require(thumbprint.isEmpty() || AdminIdentity.digest(thumbprint))
        require(device.isEmpty() || AdminIdentity.digest(device))
        when (state) {
            "issued" -> require(thumbprint.isEmpty() && device.isEmpty())
            "pending_approval" -> require(thumbprint.isNotEmpty() && device.isEmpty())
            "provisioning" -> require(thumbprint.isNotEmpty())
            "ready", "completed" -> require(thumbprint.isNotEmpty() && device.isNotEmpty())
            // Expiry and revocation can occur before a claim or after device creation.
            "expired", "revoked" -> Unit
            else -> throw IllegalArgumentException("Invalid invitation state")
        }
        val error = reply["error"]?.text().orEmpty()
        val problem = when {
            state != "provisioning" || error.isEmpty() -> ""
            error in setOf("authorization_changed", "unsupported_capabilities", "temporarily_unavailable") -> error
            else -> "unknown"
        }
        return AdminInvitationResult(id, owner, version, expires, state, thumbprint, device, problem, "")
    }
}
