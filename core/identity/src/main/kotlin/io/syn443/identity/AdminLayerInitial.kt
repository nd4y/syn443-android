package io.syn443.identity

import kotlinx.serialization.json.*

/** Read-only projection of an explicitly selected first device draft. The controller
 * owns the saved copy, account, time and server preview. No draft is created here. */
object AdminLayerInitial {
    private val v = AdminLayerValues
    private val required = setOf("/schemaVersion", "/graph", "/network", "/activation")

    fun diff(inventory: AdminLayerInventory, proposal: AdminLayerProposal,
             expectedId: String, expectedRevision: Long): AdminLayerDiff = try {
        val head = inventory.document.root.jsonObject
        // An issued policy may predate the first managed assignment.
        require(!inventory.historical && inventory.revision == 0L && inventory.currentRevision == 0L)
        require(inventory.hash.isEmpty() && inventory.mode.isEmpty() && inventory.approvalUntilMs == 0L)
        require(head["state"] == JsonPrimitive("unassigned") && head["device"] == JsonPrimitive(inventory.device))
        require(AdminControl.id(v.text(head.getValue("owner"))))
        require(head.getValue("layers").jsonArray.isEmpty() && "effective" !in head)
        require(proposal.draftId == expectedId && expectedRevision > 0 && proposal.draftRevision == expectedRevision)
        require(proposal.targetKind == "device" && proposal.targetId == inventory.device)
        val bundle = proposal.document.root.jsonObject.getValue("bundles").jsonArray.single().jsonObject
        require(v.text(bundle.getValue("device")) == inventory.device)
        require(v.n(bundle.getValue("baseRevision")) == 0L && v.text(bundle.getValue("baseHash")).isEmpty())

        val layers = bundle.getValue("layers").jsonArray
        val template = layers.single().jsonObject
        require(v.text(template.getValue("kind")) == "template" && v.n(template.getValue("priority")) == 0L)
        require(v.n(template.getValue("revision")) == 1L && template.getValue("permissions").jsonArray.isEmpty())
        val paths = mutableSetOf<String>()
        for (row in template.getValue("changes").jsonArray) {
            val change = row.jsonObject
            val path = v.text(change.getValue("path"))
            require(paths.add(path) && (path in required || path == "/adaptive"))
            require(v.text(change.getValue("operation")) == "set")
            val value = change.getValue("value")
            if (path == "/schemaVersion") require(v.n(value) == 1L) else require(value is JsonObject)
        }
        require(paths.containsAll(required))

        // Keep the original value spans, including numeric lexemes, for the real projector.
        val projected = AdminLayerProjector.project(proposal.document, layers, inventory.device)
        projected.document.getValue("network").jsonObject["routeChecks"]?.let { checkRouteChecks(it.jsonArray) }
        projected.document["adaptive"]?.let { checkAdaptive(it.jsonObject, projected.document.getValue("graph").jsonObject) }
        val leaves = AdminLayerProjector.leaves(projected.document)
        val entries = ArrayList<AdminLayerDifference>(leaves.size + 2)
        for (path in leaves.keys.sorted()) {
            entries += AdminLayerDifference(path, "setting", null, v.go(leaves.getValue(path)),
                null, v.go(projected.fields.getValue(path)))
        }
        entries += AdminLayerDifference("mode", "metadata", v.quote(inventory.mode), v.quote(proposal.mode), null, null)
        entries += AdminLayerDifference("approvalUntilMs", "metadata", inventory.approvalUntilMs.toString(),
            proposal.approvalUntilMs.toString(), null, null)
        AdminLayerDiff(entries, "{}", projected.documentJson())
    } catch (_: Exception) {
        throw AdminException(AdminFailure.INVALID_REPLY)
    }

    // Match routeDraft's structural bounds. The server still validates the plan itself.
    private fun checkRouteChecks(checks: JsonArray) {
        require(checks.size <= 16)
        for (row in checks) {
            val route = row.jsonObject
            v.text(route.getValue("outbound"))
            if ("profile" in route) {
                require("checks" !in route)
                val profile = route.getValue("profile").jsonObject
                require(v.n(profile.getValue("schemaVersion")) == 2L)
                v.text(profile.getValue("id"))
            } else {
                require(route.getValue("checks").jsonArray.size <= 4)
            }
        }
    }

    // The web plan editor admits only distinct adaptive tags outside the supplied graph.
    private fun checkAdaptive(adaptive: JsonObject, graph: JsonObject) {
        require(adaptive.keys == setOf("metadataB64", "bindingsB64", "groups"))
        v.text(adaptive.getValue("metadataB64"))
        v.text(adaptive.getValue("bindingsB64"))
        val groups = adaptive.getValue("groups").jsonObject
        require(groups.size in 1..16)
        val tags = mutableSetOf("direct")
        for (kind in listOf("profiles", "chains", "balancers")) graph[kind]?.let { tags.addAll(it.jsonObject.keys) }
        graph["netbird"]?.jsonObject?.get("tag")?.let { tags.add(v.text(it)) }
        val tagPattern = Regex("[a-z0-9][a-z0-9_-]{0,63}")
        for (value in groups.values) {
            val tag = v.text(value)
            require(tagPattern.matches(tag) && !tag.startsWith("syn443_") && tags.add(tag))
        }
    }
}
