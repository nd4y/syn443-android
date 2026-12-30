package io.syn443.identity

import kotlinx.serialization.json.*
import java.security.MessageDigest
import java.util.HexFormat

/** Three explicit publications against the disposable Actions issuer and control plane. */
internal object AdminKeycloakPublication {
    val DEVICE = Identity.hash("fixture-visible".toByteArray())
    private const val TIMEOUT = "/activation/timeoutSeconds"

    fun exercise(
        client: AdminProtocol, first: AdminSession, origin: String, elapsed: () -> Long,
        device: AdminDeviceDelivery, stage: (String) -> Unit
    ) {
        check(System.getenv("GITHUB_ACTIONS") == "true")
        val match = checkNotNull(Regex("""https://127[.]0[.]0[.]1:([1-9][0-9]{3,4})""").matchEntire(origin))
        check(match.groupValues[1].toInt() in 1024..65535)
        val session = client.layerOwnership(first)
        check(session.apiOrigin == origin && session.actor == client.layerActor(first))
        Run(client, first, session, elapsed, device, stage).exercise()
    }

    private fun initial(untilMs: Long) = AdminLayerControl.proposal(
        """
        {
          "draftId":"mobile-round-1","draftRevision":1,"targetKind":"device","targetId":"$DEVICE",
          "mode":"wifi","approvalUntilMs":$untilMs,
          "bundles":[{"device":"$DEVICE","baseRevision":0,"baseHash":"","layers":[{
            "id":"fixture-template","kind":"template","priority":0,"revision":1,"permissions":[],
            "changes":[
              {"path":"/schemaVersion","operation":"set","value":1},
              {"path":"/graph","operation":"set","value":{"profiles":{},"chains":{},"balancers":{},"final":"direct"}},
              {"path":"/network","operation":"set","value":{
                "schemaVersion":1,"requiredNetworks":["tcp"],"dnsFinal":"system","dnsStrategy":"prefer_ipv4"
              }},
              {"path":"/activation","operation":"set","value":{
                "timeoutSeconds":30,"allowDegraded":false,"checks":[{
                  "id":"internet","type":"https_204","target":"https://health.example.invalid/generate_204",
                  "port":0,"expected":"","required":true
                }]
              }}
            ]
          }]}]
        }
        """.trimIndent()
    )

    private fun sha256(value: String): String =
        HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8)))

    private class Run(
        private val client: AdminProtocol,
        private val first: AdminSession,
        private val session: AdminLayerOwnership,
        private val elapsed: () -> Long,
        private val recipientDevice: AdminDeviceDelivery,
        private val stage: (String) -> Unit
    ) {
        private val AdminLayerInventory.root get() = document.root.jsonObject
        private val AdminLayerInventory.owner get() = root.getValue("owner").jsonPrimitive.content

        private var calls = 0
        private var recipient: Map<String, JsonElement>? = null
        private val hashes = mutableSetOf<String>()

        fun exercise() {
            val empty = inventory()
            check(empty.revision == 0L && empty.root["state"] == JsonPrimitive("unassigned"))
            check(AdminIdentity.digest(empty.owner) && empty.owner != session.actor)
            val untilMs = Math.addExact(current().time.lowerMs, 1_800_000L)
            val original = publishRound(empty, initial(untilMs))
            val edited = AdminLayerControl.editDevice(original, "mobile-round-2", "device", DEVICE,
                TIMEOUT, AdminLayerEdit.SET, "31", untilMs)
            val changed = publishRound(original, edited)

            val head = request(AdminLayerControl.restoreHead(DEVICE, changed.revision, changed.hash, Identity.random()))
                as AdminLayerInventory
            val previous = checkNotNull(head.previous)
            check(previous.device == DEVICE && previous.revision == original.revision && previous.hash == original.hash)
            val prior = request(AdminLayerControl.history(DEVICE, previous.revision, previous.hash, Identity.random()))
                as AdminLayerInventory
            val live = inventory(changed)
            val delta = AdminPublicationDelta.compare(head, prior)
            check(delta.device == DEVICE && delta.owner == empty.owner && delta.revision == 2L && delta.hash == changed.hash)
            check(delta.beforeMode == "wifi" && delta.afterMode == "wifi")
            check(delta.beforeUntilMs == untilMs && delta.afterUntilMs == untilMs)
            check(delta.total == 1 && delta.rows.single().path == TIMEOUT && delta.rows.single().kind == "changed_origin")
            val restore = AdminLayerRestore.device(live, head, prior, "mobile-round-3", current().time.upperMs)
            val restored = publishRound(live, restore)
            check(restored.revision == 3L && restored.root["effective"] == original.root["effective"])
            check(restored.approvalUntilMs == untilMs && hashes.size == 3 && calls == 46)

            // The test server withdraws only draft writes after version negotiation.
            // A valid session and a current base revision must not authorize the save.
            val next = AdminLayerControl.editDevice(restored, "mobile-round-4", "device", DEVICE,
                TIMEOUT, AdminLayerEdit.SET, "32", untilMs)
            val operation = AdminLayerControl.saveDraft(0, next, Identity.random(), version())
            val refused = runCatching { request(operation) }.exceptionOrNull()
            check(refused is AdminException && refused.reason == AdminFailure.ACCESS_DENIED)
            check(first.available() && calls == 48)
        }

        private fun current(): AdminLayerOwnership = client.layerOwnership(first).also {
            check(session.sameLocalSession(it) && first.available() && elapsed() < first.accessUntilElapsedMs)
        }

        private fun version(): Int {
            calls++
            stage("configuration.protocol.get")
            return client.configurationRequestVersion(first, IdentityScope()).also { check(it == 2) }
        }

        private fun request(operation: AdminLayerRequest): AdminLayerReply {
            val version = when (operation.action) {
                AdminLayerAction.DRAFT_PUT, AdminLayerAction.PREVIEW, AdminLayerAction.PUBLISH -> 2
                else -> 1
            }
            val envelope = AdminLayerJson.parse(operation.wireJson()).jsonObject
            check(envelope["version"] == JsonPrimitive(version) && envelope["action"] == JsonPrimitive(operation.action.wire))
            calls++
            stage(operation.action.wire)
            return client.layerAction(operation, first, IdentityScope())
        }

        private fun inventory(expected: AdminLayerInventory? = null): AdminLayerInventory {
            val value = request(AdminLayerControl.inventory(DEVICE, Identity.random())) as AdminLayerInventory
            check(value.device == DEVICE && !value.historical && value.currentRevision == value.revision)
            if (expected != null) {
                check(value.owner == expected.owner && value.revision == expected.revision && value.hash == expected.hash)
                if (value.revision > 0) {
                    check(AdminLayerComparison.configurationBinding(value) == AdminLayerComparison.configurationBinding(expected))
                }
            }
            return value
        }

        private fun readDraft(saved: AdminLayerDraft): AdminLayerDraft {
            val value = request(AdminLayerControl.getDraft(saved.id, "device", DEVICE, Identity.random())) as AdminLayerDraft
            check(value.id == saved.id && value.revision == saved.revision && value.savedAtMs == saved.savedAtMs)
            check(value.proposal.wireJson() == saved.proposal.wireJson())
            return value
        }

        private fun submit(operation: AdminLayerRequest, expected: String): AdminLayerJob {
            val queued = request(operation) as AdminLayerJob
            check(queued.state == "queued" && queued.error.isEmpty())
            val result = request(AdminLayerControl.poll(queued, Identity.random())) as AdminLayerJob
            check(result.id == queued.id && result.state == expected && result.error.isEmpty())
            return result
        }

        private fun publishRound(base: AdminLayerInventory, proposal: AdminLayerProposal): AdminLayerInventory {
            val revision = base.revision + 1
            check(proposal.draftId == "mobile-round-$revision" && proposal.draftRevision == 1L)
            check(proposal.targetKind == "device" && proposal.targetId == DEVICE && proposal.mode == "wifi")
            check(proposal.approvalUntilMs > current().time.upperMs)
            if (base.revision > 0) check(proposal.approvalUntilMs == base.approvalUntilMs)

            val saved = request(AdminLayerControl.saveDraft(0, proposal, Identity.random(), version())) as AdminLayerDraft
            check(saved.id == proposal.draftId && saved.revision == 1L && saved.savedAtMs in 1..current().time.upperMs)
            val list = request(AdminLayerControl.listDrafts("device", DEVICE, Identity.random())) as AdminLayerDraftList
            val selected = list.drafts.single { it.id == saved.id }
            check(selected.revision == saved.revision && selected.savedAtMs == saved.savedAtMs)
            val draft = readDraft(saved)
            val captured = inventory(base)
            val diff = review(captured, draft)
            val previewRequest = AdminLayerControl.preview(draft.proposal, session.actor, session.apiOrigin,
                Identity.random(), version())
            val preview = checkNotNull(submit(previewRequest, "ready").preview)
            val deadline = client.layerReviewDeadline(preview, first)
            checkPreview(preview, draft, diff, captured)

            val verified = inventory(captured)
            val fresh = readDraft(saved)
            check(review(verified, fresh).afterJson() == diff.afterJson())
            val publishVersion = version()
            val now = current().time
            check(elapsed() < deadline && now.upperMs < minOf(preview.expiresAtMs, proposal.approvalUntilMs))
            val publish = AdminLayerControl.publish(preview, session.actor, session.apiOrigin, Identity.random(),
                now, publishVersion)
            val head = submit(publish, "published").heads.single()
            check(head.device == DEVICE && head.revision == revision && head.hash == preview.draftHash)
            recipientDevice.apply(revision)
            val result = inventory()
            check(result.root["policyRevision"] == JsonPrimitive(revision))
            check(result.root["publicationSource"] == JsonPrimitive("matches_desired"))
            val activation = result.root.getValue("activation").jsonObject
            check(activation["state"] == JsonPrimitive("reported") && activation["outcome"] == JsonPrimitive("committed"))
            check(activation["activePolicyRevision"] == JsonPrimitive(revision))
            check(result.owner == base.owner && result.revision == head.revision && result.hash == head.hash)
            check(result.root["state"] == JsonPrimitive("assigned") && result.mode == proposal.mode)
            check(result.approvalUntilMs == proposal.approvalUntilMs && result.approvalUntilMs > current().time.upperMs)
            val layers = result.root.getValue("layers").jsonArray
            check(layers == draft.proposal.document.root.jsonObject.getValue("bundles").jsonArray.single().jsonObject["layers"])
            val projected = AdminLayerProjector.project(result.document, layers, DEVICE)
            check(projected.wireJson() == AdminLayerValues.go(result.root.getValue("effective")))
            check(projected.documentJson() == diff.afterJson())
            return result
        }

        private fun review(base: AdminLayerInventory, draft: AdminLayerDraft): AdminLayerDiff {
            val proposal = draft.proposal
            if (base.revision == 0L) {
                val diff = AdminLayerInitial.diff(base, proposal, draft.id, draft.revision)
                check(diff.entries.single { it.path == TIMEOUT }.afterJson() == "30")
                return diff
            }

            // Go serializes its structs in declaration order. Compare values, then diff the
            // editor's normalized form so the template remains byte-for-byte the live parent.
            val prepared = AdminLayerControl.prepareDeviceDraft(base, proposal, draft.id, draft.revision - 1)
            check(prepared.document.root == proposal.document.root)
            val layers = proposal.document.root.jsonObject.getValue("bundles").jsonArray.single().jsonObject
                .getValue("layers").jsonArray
            check(layers.size == 2 && layers.first() == base.root.getValue("layers").jsonArray.first())
            val device = layers.last().jsonObject
            check(device["kind"] == JsonPrimitive("device") && device["id"] == JsonPrimitive(DEVICE))
            check(device["revision"] == JsonPrimitive(base.revision) && device.getValue("permissions").jsonArray.isEmpty())
            val changes = device.getValue("changes").jsonArray
            val editing = base.revision == 1L
            if (editing) {
                val change = changes.single().jsonObject
                check(change["path"] == JsonPrimitive(TIMEOUT) && change["operation"] == JsonPrimitive("set"))
                check(change["value"] == JsonPrimitive(31))
            } else {
                check(base.revision == 2L && changes.isEmpty())
            }
            val diff = AdminLayerComparison.diffPreparedDeviceDraft(base, prepared)
            val entry = diff.entries.single()
            check(entry.path == TIMEOUT && entry.kind == "setting")
            check(entry.beforeJson() == (if (editing) "30" else "31"))
            check(entry.afterJson() == (if (editing) "31" else "30"))
            check(entry.beforeOriginJson() != entry.afterOriginJson())
            return diff
        }

        private fun checkPreview(
            preview: AdminLayerPreview, draft: AdminLayerDraft, diff: AdminLayerDiff, base: AdminLayerInventory
        ) {
            val value = AdminLayerJson.parse(preview.wireJson()).jsonObject.getValue("preview").jsonObject
            check(value["actor"] == JsonPrimitive(session.actor) && value["origin"] == JsonPrimitive(session.apiOrigin))
            check(preview.issuedAtMs <= current().time.upperMs && preview.expiresAtMs <= draft.proposal.approvalUntilMs)
            // Hash the Go proposal as read back, including the original RawMessage values.
            check(preview.draftHash == sha256(draft.proposal.wireJson()) && hashes.add(preview.draftHash))
            val effective = """[{"Device":"$DEVICE","Hash":"${sha256(diff.afterJson())}"}]"""
            check(value["effectiveHash"] == JsonPrimitive(sha256(effective)))

            val row = value.getValue("recipients").jsonArray.single().jsonObject
            check(row["device"] == JsonPrimitive(DEVICE) && row["owner"] == JsonPrimitive(base.owner))
            check(row["baseRevision"] == JsonPrimitive(base.revision) && row["baseHash"] == JsonPrimitive(base.hash))
            val binding = row.filterKeys { it != "baseRevision" && it != "baseHash" }
            check(binding.keys == setOf("owner", "device", "thumbprint", "grantHash", "capabilitiesHash"))
            check(recipient == null || recipient == binding)
            recipient = binding
        }
    }
}
