package io.syn443.identity

import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class AdminPublicationDeltaTest {
    private val device = "synthetic-phone"
    private val owner = Identity.hash("synthetic-owner".toByteArray())
    private val hash = "b".repeat(64)
    private val oldHash = "a".repeat(64)
    private val now = 1_800_000_000_000L
    private val free = """{"path":"/settings/c","mode":"free"}"""

    private fun fixtureLayers(
        values: String = """{"c":1}""", permissions: String = "[]",
        overrides: String = "[]", ownPermissions: String = "[]", templateRevision: Long = 1
    ) = """[{"id":"synthetic-base","kind":"template","priority":0,"revision":$templateRevision,"changes":[{"path":"/settings","operation":"set","value":$values}],"permissions":$permissions},{"id":"$device","kind":"device","priority":0,"revision":1,"changes":$overrides,"permissions":$ownPermissions}]"""

    private fun history(
        revision: Long, layers: String = fixtureLayers(), mode: String = "wifi", until: Long = now + 60_000,
        current: Long = 2, id: String = device, account: String = owner,
        digest: String = if (revision == 1L) oldHash else hash,
        previous: Boolean = revision == 2L, historical: Boolean = true,
        alterEffective: (String) -> String = { it }
    ): AdminLayerInventory {
        val document = AdminLayerJson.document(layers)
        val effective = AdminLayerProjector.project(document, document.root.jsonArray, id)
        val state = if (until <= now) "expired" else "assigned"
        val marker = if (historical) ""","historical":true""" else ""
        val ref = if (previous) ""","previous":{"revision":1,"hash":"$oldHash"}""" else ""
        val raw = """{"device":"$id","owner":"$account","state":"$state","revision":$revision,"hash":"$digest","policyRevision":0,"mode":"$mode","approvalUntilMs":$until,"layers":$layers,"effective":${alterEffective(effective.wireJson())},"currentRevision":$current$marker$ref}"""
        val request = when {
            !historical -> AdminLayerControl.inventory(id, Identity.random())
            previous -> AdminLayerControl.restoreHead(id, revision, digest, Identity.random())
            else -> AdminLayerControl.history(id, revision, digest, Identity.random())
        }
        return AdminLayerControl.parseReply(request, raw, TimeWindow(now, now + 1000)) as AdminLayerInventory
    }

    private fun invalid(reason: AdminFailure = AdminFailure.INVALID_REPLY, read: () -> Unit) {
        val error = assertThrows(AdminException::class.java, read)
        assertEquals(reason, error.reason)
        assertNull(error.cause)
    }

    private fun decode(wire: String) = AdminPublicationDelta.decode(wire.toByteArray(), device, 2, hash)

    @Test fun comparesAdjacentPublicationsWithoutExposingValues() {
        val prior = history(1, fixtureLayers("""{"z":true,"c":1,"b":1,"d":1}""", "[$free]"), "home_wifi", now - 1)
        val changes = """[{"path":"/settings/d","operation":"set","value":1},{"path":"/settings/c","operation":"set","value":2}]"""
        val locked = """[{"path":"/settings/c","mode":"locked"}]"""
        val head = history(2, fixtureLayers("""{"d":1,"b":2,"c":1,"a":"https://synthetic.example.invalid"}""",
            "[$free]", changes, locked), "cellular_restricted", now + 1)
        val delta = AdminPublicationDelta.compare(head, prior)
        val expected = """{"device":"$device","revision":2,"hash":"$hash","owner":"$owner","beforeMode":"home_wifi","afterMode":"cellular_restricted","beforeUntilMs":${now - 1},"afterUntilMs":${now + 1},"total":6,"rows":[{"path":"/settings/a","kind":"added"},{"path":"/settings/b","kind":"changed"},{"path":"/settings/c","kind":"changed_origin"},{"path":"/settings/c","kind":"restriction"},{"path":"/settings/d","kind":"origin"},{"path":"/settings/z","kind":"removed"}]}"""
        assertEquals(expected, delta.wireJson())
        val copy = decode(expected)
        assertEquals(expected, copy.wireJson())
        assertEquals(device, copy.device)
        assertEquals(hash, copy.hash)
        assertEquals(owner, copy.owner)
        assertEquals(2L, copy.revision)
        assertEquals("home_wifi", copy.beforeMode)
        assertEquals("cellular_restricted", copy.afterMode)
        assertEquals(now - 1, copy.beforeUntilMs)
        assertEquals(now + 1, copy.afterUntilMs)
        assertEquals(6, copy.total)
        assertEquals("AdminPublicationDelta([redacted])", copy.toString())
        assertEquals("AdminPublicationDelta.Row([redacted])", copy.rows.first().toString())
        assertThrows(UnsupportedOperationException::class.java) {
            (copy.rows as MutableList<AdminPublicationDelta.Row>).clear()
        }
    }

    @Test fun separatesModeAndLifetimeFromSemanticChanges() {
        val before = history(1, fixtureLayers("""{"c":1,"v":[{"a":1,"b":2}]}""", "[$free]"), until = 1)
        val same = fixtureLayers("""{"v":[{"b":2.00,"a":1e0}],"c":1.0}""", "[$free]")
        val metadata = AdminPublicationDelta.compare(history(2, same, "cellular", AdminLayerValues.MAX), before)
        assertEquals(0, metadata.total)
        assertTrue(decode(metadata.wireJson()).rows.isEmpty())
        assertEquals(1L, metadata.beforeUntilMs)
        assertEquals(AdminLayerValues.MAX, metadata.afterUntilMs)
        val changed = history(2, fixtureLayers("""{"v":[{"a":1,"b":2}],"c":1.00000000000000001}""", "[$free]"))
        assertEquals("changed", AdminPublicationDelta.compare(changed, before).rows.single().kind)
        val origin = history(2, fixtureLayers(permissions = "[$free]", templateRevision = 2))
        val moved = AdminPublicationDelta.compare(origin, history(1, fixtureLayers(permissions = "[$free]")))
        assertEquals(listOf("origin", "restriction"), moved.rows.map { it.kind })
        val parent = """[{"path":"/settings","mode":"free"},{"path":"/settings","mode":"locked"}]"""
        val restricted = history(2, fixtureLayers(permissions = parent))
        val row = AdminPublicationDelta.compare(restricted, history(1)).rows.single()
        assertEquals("/settings", row.path)
        assertEquals("restriction", row.kind)
        assertEquals("restriction", AdminPublicationDelta.compare(history(2), history(1, fixtureLayers(permissions = parent))).rows.single().kind)
        val choices = """[{"path":"/settings/c","mode":"choice","choices":[30,60]}]"""
        val plain = fixtureLayers("""{"c":30}""", choices)
        val fractional = fixtureLayers("""{"c":30}""", choices.replace("60]", "60.0]"))
        val choiceDelta = AdminPublicationDelta.compare(history(2, fractional), history(1, plain))
        assertEquals(1, choiceDelta.total)
        assertEquals("/settings/c", choiceDelta.rows.single().path)
        assertEquals("restriction", decode(choiceDelta.wireJson()).rows.single().kind)
    }

    @Test fun rejectsStaleOrUnlinkedHistoryAndFalseProjections() {
        val head = history(2)
        val prior = history(1)
        invalid(AdminFailure.CONFLICT) { AdminPublicationDelta.compare(head, history(1, current = 3)) }
        invalid { AdminPublicationDelta.compare(prior, head) }
        invalid { AdminPublicationDelta.compare(history(2, previous = false), prior) }
        invalid { AdminPublicationDelta.compare(history(2, previous = false, historical = false), prior) }
        invalid { AdminPublicationDelta.compare(head, history(1, current = 1, historical = false)) }
        invalid { AdminPublicationDelta.compare(head, history(1, digest = "c".repeat(64))) }
        invalid { AdminPublicationDelta.compare(head, history(1, account = Identity.hash("different".toByteArray()))) }
        invalid { AdminPublicationDelta.compare(history(2, account = "short"), history(1, account = "short")) }
        val foreign = history(1, fixtureLayers().replace(device, "different-device"), id = "different-device")
        invalid { AdminPublicationDelta.compare(head, foreign) }

        // Each reply is well shaped for history but disagrees with its own layers.
        val fakeValue = history(1) { it.replace("\"c\":1", "\"c\":2") }
        val fakeOrigin = history(2) { it.replace("synthetic-base", device).replace("template", "device") }
        val fakeRestriction = history(1, fixtureLayers(permissions = "[$free]")) { it.replace("\"free\"", "\"locked\"") }
        val missing = history(2) { it.replaceAfter("\"fields\":", """{},"restrictions":[]}""") }
        for (old in listOf(fakeValue, fakeRestriction)) invalid { AdminPublicationDelta.compare(head, old) }
        for (current in listOf(fakeOrigin, missing)) invalid { AdminPublicationDelta.compare(current, prior) }
    }

    @Test fun truncatesOnlyAfterCountingFieldsAndRestrictions() {
        val values = (9 downTo 0).joinToString(",", "{", "}") { "\"x$it\":$it" }
        val rules = """[{"path":"/settings/x0","mode":"locked"},{"path":"/settings/x9","mode":"free"}]"""
        val delta = AdminPublicationDelta.compare(history(2, fixtureLayers(values, rules)), history(1, fixtureLayers("""{"z":0}""")))
        assertEquals(13, delta.total)
        assertEquals(listOf("x0", "x0", "x1", "x2", "x3", "x4", "x5", "x6"),
            delta.rows.map { it.path.removePrefix("/settings/") })
        assertEquals("restriction", delta.rows[1].kind)
        assertEquals(delta.wireJson(), decode(delta.wireJson()).wireJson())

        val path = List(16) { "a".repeat(64) }.joinToString("/", prefix = "/")
        val wire = delta.wireJson().replace("\"total\":13", "\"total\":8704")
        val longest = wire.replace("/settings/x6", path.replace('a', 'z'))
        assertEquals(1040, decode(longest).rows.last().path.length)
        assertTrue(longest.toByteArray().size < 16_384)
        assertEquals(8704, decode(longest.padEnd(16_384)).total)
        invalid { decode(longest.padEnd(16_385)) }
        invalid { decode(longest.replace("\"total\":8704", "\"total\":8705")) }
        invalid { decode(longest.replace("\"total\":8704", "\"total\":7")) }
        invalid { decode(longest.replace("\"total\":8704", "\"total\":4294967304")) }
        invalid { decode(wire.replace("/settings/x6", path.replace('a', 'z') + "z")) }
        val ninth = wire.dropLast(2) + """,{"path":"/z","kind":"added"}]}"""
        invalid { decode(ninth) }
    }

    @Test fun rejectsAmbiguousOrUnboundWireRows() {
        val delta = AdminPublicationDelta.compare(history(2, fixtureLayers("""{"c":2}""", "[$free]")), history(1))
        val wire = delta.wireJson()
        val row = """{"path":"/settings/c","kind":"changed"}"""
        val limit = """{"path":"/settings/c","kind":"restriction"}"""
        assertEquals(2, decode(wire).total)
        invalid { AdminPublicationDelta.decode(wire.toByteArray(), "other", 2, hash) }
        invalid { AdminPublicationDelta.decode(wire.toByteArray(), device, 3, hash) }
        invalid { AdminPublicationDelta.decode(wire.toByteArray(), device, 2, oldHash) }
        invalid { AdminPublicationDelta.decode(wire.replace(hash, hash.uppercase()).toByteArray(), device, 2, hash.uppercase()) }
        invalid { AdminPublicationDelta.decode(wire.replace("\"revision\":2", "\"revision\":1").toByteArray(), device, 1, hash) }
        invalid { AdminPublicationDelta.decode(byteArrayOf(0xc0.toByte(), 0x80.toByte()), device, 2, hash) }
        for (bad in listOf(
            "", "null", "$wire{}", wire.replace("\"owner\":\"$owner\",", ""),
            wire.replace(owner, "A".repeat(42) + "B"),
            wire.replace("\"total\":2", """"total":2,"\u0074otal":2"""),
            wire.replace("\"total\":2", """"total":2,"body":{}"""),
            wire.replace("\"beforeMode\":\"wifi\"", """"beforeMode":"auto""""),
            wire.replace("\"afterMode\":\"wifi\"", """"afterMode":false"""),
            wire.replace("\"beforeUntilMs\":${now + 60_000}", """"beforeUntilMs":0"""),
            wire.replace("\"afterUntilMs\":${now + 60_000}", """"afterUntilMs":9007199254740992"""),
            wire.replace("\"revision\":2", """"revision":"2""""),
            wire.replace("\"rows\":[$row,$limit]", """"rows":null"""),
            wire.replace(row, """{"path":"/settings/c","kind":"changed","value":2}"""),
            wire.replace(row, """{"path":"/settings/c","kind":"changed","kind":"origin"}"""),
            wire.replace(row, """{"path":"/settings/c","Kind":"changed"}"""),
            wire.replace(row, """{"path":true,"kind":"changed"}"""),
            wire.replace(row, """{"path":"/settings/c","kind":1}"""),
            wire.replace(row, limit), wire.replace(limit, row), wire.replace("$row,$limit", "$limit,$row"),
            wire.replace(limit, limit.replace("/settings/c", "/a")),
            wire.replace("changed", "metadata"), wire.replace("restriction", "changed_origin")
        )) invalid { decode(bad) }
        for (n in listOf("0", "1", "3", "2e0", "2.0", "02", "-1", "\"2\"", "false", "null")) {
            invalid { decode(wire.replace("\"total\":2", "\"total\":$n")) }
        }
        val empty = AdminPublicationDelta.compare(history(2), history(1)).wireJson()
        invalid { decode(empty.replace("\"total\":0", "\"total\":-0")) }
        for (path in listOf("/", "/9x", "/a//b", "/a/", "a", "/a.b", "/a~1b", "/a+b",
            "/a?b", "/a b", "/a".repeat(17), "/" + "a".repeat(65))) {
            invalid { decode(wire.replace("/settings/c", path)) }
        }
    }
}
