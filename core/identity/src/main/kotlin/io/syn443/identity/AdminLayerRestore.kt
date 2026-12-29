package io.syn443.identity

import kotlinx.serialization.json.*

/** Reapply a predecessor's device overrides as a new private draft on the current assignment. */
object AdminLayerRestore {
    private val v = AdminLayerValues
    private val facts = listOf("device", "owner", "revision", "currentRevision", "hash", "state",
        "mode", "approvalUntilMs", "layers", "effective")

    fun device(current: AdminLayerInventory, head: AdminLayerInventory, prior: AdminLayerInventory,
               draftId: String, upperMs: Long): AdminLayerProposal = try {
        require(AdminControl.id(draftId) && upperMs in 1..AdminLayerValues.MAX)
        require(!current.historical && head.historical && prior.historical && head.revision in 2L until AdminLayerValues.MAX)
        val live = current.document.root.jsonObject
        val selected = head.document.root.jsonObject
        val old = prior.document.root.jsonObject
        val previous = checkNotNull(head.previous)
        require(previous.device == head.device && prior.device == head.device && old.getValue("owner") == selected.getValue("owner"))
        require(previous.revision == head.revision - 1 && prior.revision == previous.revision && prior.hash == previous.hash)
        if (head.currentRevision != head.revision || prior.currentRevision != head.revision ||
            current.currentRevision != head.revision || facts.any { !v.lexicalSame(live[it], selected[it]) }) {
            throw AdminException(AdminFailure.CONFLICT)
        }
        require(v.text(live.getValue("state")) == "assigned" && current.approvalUntilMs > upperMs)
        require(v.text(old.getValue("state")) in setOf("assigned", "expired") && current.mode == prior.mode)

        val rows = live.getValue("layers").jsonArray
        val oldRows = old.getValue("layers").jsonArray
        val active = rows.single(::isDevice).jsonObject
        val before = oldRows.singleOrNull(::isDevice)?.jsonObject
        // Everything except device.changes comes from the live assignment, including
        // the immutable spelling of parent layers, local overrides and permissions.
        require(v.lexicalSame(JsonArray(rows.filterNot(::isDevice)), JsonArray(oldRows.filterNot(::isDevice))))
        require(v.lexicalSame(items(active, "permissions"), items(before, "permissions")))
        require(!v.same(changes(active), changes(before)))
        val projected = AdminLayerProjector.project(prior.document, oldRows, current.device)
        require(projected.wireJson() == v.go(old.getValue("effective")))
        val liveDocument = live.getValue("effective").jsonObject.getValue("document").jsonObject
        require(v.lexicalSame(program(liveDocument), program(projected.document)))

        val restored = before?.getValue("changes")?.takeUnless { it == JsonNull }?.let(prior.document::raw) ?: "[]"
        val rawLayers = rows.joinToString(",", "[", "]") { layer ->
            if (layer !== active) current.document.raw(layer)
            else v.rawObject(*active.map { (key, value) ->
                key to if (key == "changes") restored else current.document.raw(value)
            }.toTypedArray())
        }
        val candidate = AdminLayerControl.deviceProposal(current, draftId, 1, current.approvalUntilMs, rawLayers)
        val prepared = AdminLayerControl.prepareDeviceDraft(current, candidate, draftId, 0)
        val diff = AdminLayerComparison.diffPreparedDeviceDraft(current, prepared)
        require(diff.entries.isNotEmpty() && diff.afterJson() == projected.documentJson())
        prepared
    } catch (error: AdminException) {
        throw error
    } catch (_: Exception) {
        throw AdminException(AdminFailure.INVALID_REPLY)
    }

    private fun isDevice(layer: JsonElement) = v.text(layer.jsonObject.getValue("kind")) == "device"

    private fun items(layer: JsonObject?, key: String) = JsonArray(layer?.let { v.rows(it, key) }.orEmpty())

    // Layer paths are unique. Neither a different array order nor a different
    // decimal spelling alone constitutes a change that can be restored.
    private fun changes(layer: JsonObject?) = JsonObject(items(layer, "changes").associateBy {
        v.text(it.jsonObject.getValue("path"))
    })

    private fun program(document: JsonObject) =
        document["network"]?.jsonObject?.get("routeFailover")?.jsonObject?.get("decisionProgram")
}
