package io.syn443.android.admin

import io.syn443.identity.AdminDnsStrategy
import io.syn443.identity.AdminPromotionTargetKind
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.*

/** Finite projections and opaque review handles for the app's private mailbox. */
internal object AdminPromotionWire {
    const val MAX_BODY = 16_384

    fun encode(view: AdminPromotionView): ByteArray {
        val document = buildJsonObject {
            put("version", 1)
            when (view) {
                AdminPromotionView.Unsupported -> put("supported", false)
                is AdminPromotionView.Prepared -> {
                    put("supported", true)
                    put("kind", view.kind.wire)
                    put("target", view.target)
                    put("strategy", view.strategy.wire)
                    put("expiresElapsedMs", view.expiresElapsedMs)
                    if(view.saveBinding.isNotEmpty())put("saveBinding",view.saveBinding)
                    put("recipients", buildJsonArray {
                        view.recipients.forEach { row ->
                            add(buildJsonObject {
                                put("device", row.device)
                                put("before", row.before.wire)
                                put("after", row.after.wire)
                            })
                        }
                    })
                }
            }
        }
        return Canonical.encode(document).toByteArray(Charsets.UTF_8).also { require(it.size <= MAX_BODY) }
    }

    fun decode(raw: ByteArray): AdminPromotionView = try {
        require(raw.size in 1..MAX_BODY)
        val wire = Policy.utf8(raw)
        val root = Canonical.parse(wire).jsonObject
        require(Canonical.encode(root) == wire && root["version"] == JsonPrimitive(1))
        if (root["supported"] == JsonPrimitive(false)) {
            require(root.keys == setOf("version", "supported"))
            AdminPromotionView.Unsupported
        } else {
            val required=setOf("version", "supported", "kind", "target", "strategy", "expiresElapsedMs", "recipients")
            require(root["supported"] == JsonPrimitive(true) && (root.keys==required || root.keys==required+"saveBinding"))
            val kind = AdminPromotionTargetKind.entries.single { root["kind"] == JsonPrimitive(it.wire) }
            val target = root.getValue("target").jsonPrimitive.also { require(it.isString) }.content
            val strategy = AdminDnsStrategy.entries.single { root["strategy"] == JsonPrimitive(it.wire) }
            val deadline = root.getValue("expiresElapsedMs").jsonPrimitive
            require(!deadline.isString && deadline.content.matches(Regex("[1-9][0-9]*")))
            val rows = root.getValue("recipients").jsonArray
            require(rows.size in 1..64)
            val saveBinding=root["saveBinding"]?.jsonPrimitive?.also {require(it.isString && editorDigest(it.content))}?.content.orEmpty()
            AdminPromotionView.Prepared(kind, target, strategy, deadline.long, rows.map { value ->
                val row = value.jsonObject
                require(row.keys == setOf("device", "before", "after"))
                val device = row.getValue("device").jsonPrimitive.also { require(it.isString) }.content
                val before = AdminDnsStrategy.entries.single { row["before"] == JsonPrimitive(it.wire) }
                val after = AdminDnsStrategy.entries.single { row["after"] == JsonPrimitive(it.wire) }
                AdminPromotionView.Recipient(device, before, after)
            },saveBinding)
        }
    } catch (_: Exception) {
        throw AdminUiFailure("INVALID_REPLY")
    }

    const val MAX_STATUS_BYTES=64
    fun encode(result:AdminPromotionDraftResult):ByteArray {
        val suffix=if(result.sealBinding.isEmpty()) "" else "."+result.sealBinding
        return (result.status.name+suffix).toByteArray(Charsets.US_ASCII)
    }

    fun decodeStatus(body:ByteArray):AdminPromotionDraftResult = try {
        require(body.size in 1..MAX_STATUS_BYTES)
        val text=Policy.utf8(body)
        val status=AdminPromotionDraftStatus.valueOf(text.substringBefore('.'))
        val binding=if('.' in text)text.substringAfter('.').also {require(it.isNotEmpty())} else ""
        AdminPromotionDraftResult(status,binding)
    } catch (_:Exception) { throw AdminUiFailure("INVALID_REPLY") }
}
