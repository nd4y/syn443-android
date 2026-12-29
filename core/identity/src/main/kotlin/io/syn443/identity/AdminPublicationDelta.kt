package io.syn443.identity

import io.syn443.policy.Policy
import kotlinx.serialization.json.*
import java.util.Collections

/** Read-only summary of two adjacent publications. No setting values or layer documents cross IPC. */
class AdminPublicationDelta internal constructor(
    val device: String, val revision: Long, val hash: String, val owner: String,
    val beforeMode: String, val afterMode: String, val beforeUntilMs: Long, val afterUntilMs: Long,
    val total: Int, rows: List<Row>
) {
    class Row internal constructor(val path: String, val kind: String) {
        override fun toString() = "AdminPublicationDelta.Row([redacted])"
    }

    val rows: List<Row> = Collections.unmodifiableList(ArrayList(rows))

    init {
        require(AdminControl.id(device) && revision in 2..AdminLayerValues.MAX && digest.matches(hash))
        require(owner.length == 43 && Policy.decode64(owner).size == 32)
        require(beforeMode in modes && afterMode in modes)
        require(beforeUntilMs in 1..AdminLayerValues.MAX && afterUntilMs in 1..AdminLayerValues.MAX)
        require(total in 0..MAX_TOTAL && this.rows.size == minOf(total, LIMIT))
        var previous: Row? = null
        for (row in this.rows) {
            AdminLayerControl.effectiveFieldPath(row.path)
            require(row.kind in kinds)
            val last = previous
            require(last == null || last.path < row.path ||
                last.path == row.path && last.kind != "restriction" && row.kind == "restriction")
            previous = row
        }
    }

    override fun toString() = "AdminPublicationDelta([redacted])"

    fun wireJson(): String = buildJsonObject {
        put("device", device)
        put("revision", revision)
        put("hash", hash)
        put("owner", owner)
        put("beforeMode", beforeMode)
        put("afterMode", afterMode)
        put("beforeUntilMs", beforeUntilMs)
        put("afterUntilMs", afterUntilMs)
        put("total", total)
        put("rows", JsonArray(rows.map { row ->
            buildJsonObject {
                put("path", row.path)
                put("kind", row.kind)
            }
        }))
    }.toString()

    companion object {
        private const val LIMIT = 8
        private const val MAX_TOTAL = 2 * (4096 + 256)
        private val v = AdminLayerValues
        private val digest = Regex("[0-9a-f]{64}")
        private val modes = setOf("home_wifi", "wifi", "cellular_restricted", "cellular")
        private val kinds = setOf("added", "removed", "changed", "origin", "changed_origin", "restriction")
        private val keys = setOf("device", "revision", "hash", "owner", "beforeMode", "afterMode",
            "beforeUntilMs", "afterUntilMs", "total", "rows")

        private fun checked(block: () -> AdminPublicationDelta): AdminPublicationDelta = try {
            block()
        } catch (error: AdminException) {
            throw error
        } catch (_: Exception) {
            throw AdminException(AdminFailure.INVALID_REPLY)
        }

        private fun projection(inventory: AdminLayerInventory): AdminLayerProjection {
            val root = inventory.document.root.jsonObject
            val result = AdminLayerProjector.project(inventory.document, root.getValue("layers").jsonArray, inventory.device)
            require(result.wireJson() == v.go(root.getValue("effective")))
            return result
        }

        private fun restrictions(projection: AdminLayerProjection) = projection.restrictions.groupBy {
            v.text(it.getValue("permission").jsonObject.getValue("path"))
        }

        fun compare(head: AdminLayerInventory, prior: AdminLayerInventory): AdminPublicationDelta = checked {
            require(head.historical && prior.historical && head.revision in 2..AdminLayerValues.MAX)
            val previous = requireNotNull(head.previous)
            require(head.device == previous.device && prior.device == head.device)
            require(previous.revision == head.revision - 1 && prior.revision == previous.revision)
            require(prior.hash == previous.hash && digest.matches(prior.hash) && prior.hash != head.hash)
            val owner = v.text(head.document.root.jsonObject.getValue("owner"))
            require(v.text(prior.document.root.jsonObject.getValue("owner")) == owner)
            if (head.currentRevision != head.revision || prior.currentRevision != head.revision) {
                throw AdminException(AdminFailure.CONFLICT)
            }

            val before = projection(prior)
            val after = projection(head)
            val old = AdminLayerProjector.leaves(before.document)
            val next = AdminLayerProjector.leaves(after.document)
            require(before.fields.keys == old.keys && after.fields.keys == next.keys)
            val left = restrictions(before)
            val right = restrictions(after)
            val rows = ArrayList<Row>(LIMIT)
            var total = 0
            // A permission can govern a parent object or multiple layers at the same path.
            for (path in (old.keys + next.keys + left.keys + right.keys).sorted()) {
                val changed = !v.same(old[path], next[path])
                val moved = before.fields[path] != after.fields[path]
                if (changed || moved) {
                    val kind = when {
                        path !in old -> "added"
                        path !in next -> "removed"
                        changed && moved -> "changed_origin"
                        changed -> "changed"
                        else -> "origin"
                    }
                    if (total < LIMIT) rows.add(Row(path, kind))
                    total++
                }
                // Choice permissions accept exact JSON numbers. Sharing a mathematical
                // value does not make two different permitted literals interchangeable.
                if ((path in left || path in right) &&
                    !v.lexicalSame(JsonArray(left[path].orEmpty()), JsonArray(right[path].orEmpty()))) {
                    if (total < LIMIT) rows.add(Row(path, "restriction"))
                    total++
                }
            }
            AdminPublicationDelta(head.device, head.revision, head.hash, owner, prior.mode, head.mode,
                prior.approvalUntilMs, head.approvalUntilMs, total, rows)
        }

        fun decode(raw: ByteArray, device: String, revision: Long, hash: String): AdminPublicationDelta = checked {
            require(raw.size in 1..16_384)
            val root = AdminLayerJson.parse(Policy.utf8(raw)).jsonObject
            require(root.keys == keys)
            fun text(key: String) = v.text(root.getValue(key))
            fun number(key: String): Long {
                val value = root.getValue(key)
                val n = v.n(value)
                require(value.jsonPrimitive.content == n.toString())
                return n
            }
            require(text("device") == device && number("revision") == revision && text("hash") == hash)
            val total = number("total")
            require(total in 0..MAX_TOTAL.toLong())
            val items = root.getValue("rows").jsonArray
            require(items.size <= LIMIT)
            val rows = items.map {
                val row = it.jsonObject
                require(row.keys == setOf("path", "kind"))
                Row(v.text(row.getValue("path")), v.text(row.getValue("kind")))
            }
            AdminPublicationDelta(device, revision, hash, text("owner"), text("beforeMode"), text("afterMode"),
                number("beforeUntilMs"), number("afterUntilMs"), total.toInt(), rows)
        }
    }
}
