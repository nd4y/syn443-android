package io.syn443.android

import androidx.activity.ComponentActivity
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import io.syn443.android.admin.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.text.DateFormat
import java.util.Date

/** Synthetic receipts only. Exercise the UI projection and authenticated route without an account or VPN. */
class AdminActivationInventoryTest {
    @get:Rule val compose=createAndroidComposeRule<ComponentActivity>()

    @Test fun diagnosticWireRejectsMixedWindowsAndRetiresCountersIndependently() {
        val device = "synthetic-device"
        val id = "A".repeat(43)
        val window = JSONObject().put("device", device).put("state", "requested")
            .put("windowId", id).put("requestedAtMs", 2001L).put("expiresAtMs", 62001L)
        val counters = JSONObject().put("lifecycle", 1).put("recovery", 2).put("network", 3)
            .put("dns", 4).put("transport", 5).put("engine", 6).put("engine_failure", 4075)
        val result = JSONObject().put("device", device).put("windowId", id).put("receivedAtMs", 3001L)
            .put("counters", counters)
        val wire = JSONObject().put("window", window).put("observedAtMs", 4001L)
            .put("outcome", "available").put("result", result)
        fun parse(source: String = wire.toString(), target: String = device, expected: String = id,
                  start: Long = 1100, now: Long = 1175) =
            diagnosticView(source.encodeToByteArray(), target, expected, start, now)
        val view = parse()
        assertEquals(listOf(1,2,3,4,5,6,4075), view.counters)
        assertFalse(view.toString().contains(device))
        assertFalse(view.toString().contains(id))
        val document = AdminDocument(listOf("synthetic"), "synthetic")
        val model = AdminUiModel(selected = device, configuration = document, runtime = document, diagnostics = view)
        assertEquals(59100L, model.nextReportDeadline()!!)
        assertSame(model, model.expireReports(59099))
        val ended = model.expireReports(59100)
        assertEquals("expired", ended.diagnostics!!.state)
        assertEquals(view.counters, ended.diagnostics!!.counters)
        assertEquals(86_400_100L, ended.nextReportDeadline()!!)
        assertSame(ended, ended.expireReports(86_400_099L))
        val retired = ended.expireReports(86_400_100L)
        assertNull(retired.nextReportDeadline())
        assertEquals("retired", retired.diagnostics!!.outcome)
        assertTrue(retired.diagnostics!!.counters.isEmpty())
        assertEquals(0L, retired.diagnostics!!.receivedAtMs)
        assertEquals("retired", parse(now = 86_400_100L).outcome)
        assertTrue(model.expireReports(-1L).diagnostics!!.counters.isEmpty())
        assertNull(model.copy(selected = "other").expireReports(1175).diagnostics)

        fun reject(change: (JSONObject) -> Unit) {
            val invalid = JSONObject(wire.toString()).also(change)
            assertTrue(runCatching { parse(invalid.toString()) }.isFailure)
        }
        reject { it.put("payload", 1) }
        reject { it.put("observedAtMs", "4001") }
        reject { it.put("observedAtMs", 3000) }
        reject { it.put("observedAtMs", 86_403_001L) }
        reject { it.put("outcome", "unavailable") }
        reject { it.getJSONObject("window").put("state", "expired") }
        reject { it.getJSONObject("window").put("state", "canceled") }
        reject { it.getJSONObject("window").put("requestedAtMs", 3002).put("expiresAtMs", 63002) }
        reject { it.getJSONObject("window").put("expiresAtMs", 62002) }
        reject { it.getJSONObject("window").put("expiresAtMs", 903000) }
        reject { it.getJSONObject("window").put("windowId", id.dropLast(1) + "B") }
        reject { it.getJSONObject("result").put("device", "other") }
        reject { it.getJSONObject("result").put("windowId", "w".repeat(43)) }
        reject { it.getJSONObject("result").put("receivedAtMs", 62001); it.put("observedAtMs", 62001) }
        reject { it.getJSONObject("result").getJSONObject("counters").put("dns", "4") }
        reject { it.getJSONObject("result").getJSONObject("counters").put("dns", 5) }
        reject { it.getJSONObject("result").getJSONObject("counters").put("dns", -1) }
        reject { it.getJSONObject("result").getJSONObject("counters").put("other", 0) }
        reject { it.getJSONObject("result").getJSONObject("counters").remove("dns") }
        assertTrue(runCatching { parse(wire.toString().replace("\"dns\":4", "\"dns\":1,\"dns\":4")) }.isFailure)
        assertTrue(runCatching { parse(wire.toString().replace("\"dns\":4", "\"dns\":4.0")) }.isFailure)
        assertTrue(runCatching { parse(start = 1176) }.isFailure)
        assertTrue(runCatching { parse(start = Long.MAX_VALUE, now = Long.MAX_VALUE) }.isFailure)
        assertTrue(runCatching { parse(expected = "") }.isFailure)
        assertTrue(runCatching { parse(target = "other") }.isFailure)
        assertTrue(runCatching { parse(wire.toString().padEnd(4097)) }.isFailure)
        wire.remove("result")
        wire.put("outcome", "unavailable")
        assertTrue(parse().counters.isEmpty())
        wire.put("outcome", "window")
        window.put("expiresAtMs", 6000L)
        assertEquals(3099L, parse(expected = "").windowDeadline!!)
        assertEquals("expired", parse(expected = "", now = 3099L).state)
        window.put("state", "canceled")
        assertNull(parse(expected = "").windowDeadline)
        wire.put("window", JSONObject().put("device", device).put("state", "none"))
        assertEquals("none", parse(expected = "").state)
        assertTrue(runCatching { parse() }.isFailure)
    }

    @Test fun registrationReceiptBindsOneExactDeviceAndSeparatesBrokerFromVpnState() {
        val device = "Example_id-1"
        val raw = JSONObject().put("device", device).put("controlAccess", "active")
            .put("netbirdPeer", "managed").put("proxyRevocation", "unsupported").put("observedAtMs", 2L)
        fun text(value: String = raw.toString(), id: String = device) = accessView(value.encodeToByteArray(), id)
        val active = text(raw.toString().padEnd(1024))
        assertEquals(device, active.device)
        assertFalse(active.toString().contains(device))
        fun invalid(edit: JSONObject.() -> Unit) {
            assertTrue(runCatching { text(JSONObject(raw.toString()).apply(edit).toString()) }.isFailure)
        }
        invalid { put("later", false) }
        invalid { put("device", device.lowercase()) }
        invalid { put("controlAccess", "revoked") }
        invalid { put("controlAccess", "enabled") }
        invalid { put("netbirdPeer", "issued") }
        invalid { put("proxyRevocation", "confirmed") }
        invalid { put("observedAtMs", "2") }
        invalid { put("observedAtMs", true) }
        invalid { put("observedAtMs", 0) }
        invalid { put("observedAtMs", 9_007_199_254_740_992L) }
        invalid { remove("observedAtMs") }
        assertTrue(runCatching { text(raw.toString().padEnd(1025)) }.isFailure)
        assertTrue(runCatching { text(raw.toString().replace("\"observedAtMs\":2", "\"observedAtMs\":2.0")) }.isFailure)
        assertTrue(runCatching { text("{\"netbirdPeer\":\"managed\"," + raw.toString().drop(1)) }.isFailure)
        assertTrue(runCatching { text(id = "Example_id") }.isFailure)
        assertTrue(runCatching { accessView(byteArrayOf(0xc3.toByte()), device) }.isFailure)
        for (access in listOf("active", "revoked")) {
            for (peer in listOf("untracked", "never_issued", "managed", "pending", "blocked", "confirmed")) {
                if (access == "revoked" && peer == "managed") continue
                raw.put("controlAccess", access).put("netbirdPeer", peer)
                assertEquals(AdminAccessView(device, access, peer, 2), text())
            }
        }

        val row = AdminDeviceRow(device, 4L, 5L, "Synthetic")
        val owner = "A".repeat(43)
        val data = AdminDocument(listOf("fixture"), "Synthetic", owner = owner)
        val model = AdminUiModel(status = AdminUiStatus(1, AdminUiPhase.AUTHENTICATED),
            page = AdminDevicesPage(listOf(row, row.copy(id = "Other")), "cursor", 10L),
            configuration = data, runtime = data, selected = device, showConfiguration = true, showRuntime = true,
            favorites = listOf(device, "Other"), favoritesOpen = true, userFilter = AdminUserFilter(owner = owner))
        assertTrue(model.hasAccessTarget(device, true))
        assertFalse(model.hasAccessTarget(device, false))
        assertFalse(model.copy(configuration = data.copy(owner = "Other")).hasAccessTarget(device, true))
        assertFalse(model.copy(page = null).hasAccessTarget(device, true))
        assertSame(data, model.withAccessReceipt(active).configuration)
        val changed = model.withAccessReceipt(AdminAccessView(device, "revoked", "pending", 3L))
        assertTrue(changed.selected.isEmpty())
        assertNull(changed.configuration)
        assertNull(changed.runtime)
        assertFalse(changed.showConfiguration || changed.showRuntime)
        assertEquals(listOf("Other"), changed.favorites)
        assertEquals(listOf("Other"), changed.page!!.devices.map { it.id })
        assertEquals("cursor", changed.page!!.next)
        assertFalse(changed.copy(searchText = device).hasAccessTarget(device, false))
        assertTrue(changed.copy(searchText = device, userFilter = AdminUserFilter()).hasAccessTarget(device, false))
    }

    private fun report(outcome:String,active:Long=4L,state:String="reported")=
        JSONObject().put("state",state).put("policyRevision",4).put("activePolicyRevision",active)
            .put("receivedAtMs",900).put("outcome",outcome)

    private fun id(index:Int)="row-"+index.toString().padStart(2,'0')
    private fun page(reports:List<JSONObject>,start:Int=0,timed:Boolean=true,until:Long=3_601_000L):JSONObject {
        val rows=JSONArray()
        reports.forEachIndexed {offset,receipt->
            val issued=if(receipt.getString("state")=="not_issued")0 else 4
            rows.put(JSONObject().put("device",id(start+offset)).put("policyRevision",issued)
                .put("desiredRevision",5).put("report",receipt).apply {
                    if (timed && receipt.getString("state") == "reported") put("reportValidUntilMs", until)
                })
        }
        return JSONObject().put("devices",rows).put("observedAtMs",1000)
            .put("next",if(reports.size==32)id(start+31) else "").apply { if (timed) put("reportExpiry", true) }
    }
    private fun decode(reports:List<JSONObject>,start:Int=0) =
        AdminWire.page(page(reports, start).toString().toByteArray(), if(start==0)"" else id(start-1))

    private fun card(receipt: JSONObject, timed: Boolean = true) = JSONObject()
        .put("device", id(0)).put("policyRevision", 4).put("revision", 5).put("hash", "d".repeat(64))
        .put("activation", receipt).apply {
            if (timed) put("reportTiming", JSONObject().put("observedAtMs", 1000).put("validUntilMs", 3000))
        }

    private fun rowAt(wire: JSONObject, now: Long = 2199) = AdminWire.page(
        wire.toString().toByteArray(), "", startedElapsedMs = 200, nowElapsedMs = now).devices.single()
    private fun cardAt(wire: JSONObject, now: Long = 2199) = AdminWire.document(
        wire.toString().toByteArray(), AdminReadAction.CONFIGURATION, id(0), startedElapsedMs = 200, nowElapsedMs = now)
    private fun user(index:Int)="Z_a-"+index.toString().padStart(2,'0')+"x".repeat(36)+"A"
    private fun users(owners:List<String>,next:String="")=JSONObject()
        .put("users",JSONArray().apply { owners.forEach { put(JSONObject().put("owner",it)) } })
        .put("next",next).put("observedAtMs",1_000)

    private fun assignmentCard(receipt: JSONObject = report("committed"), timed: Boolean = true) =
        card(receipt, timed).put("state", "assigned").put("currentRevision", 5)
            .put("approvalUntilMs", 4000L).put("publicationSource", "matches_desired").put("owner", user(0))

    private fun checkAssignmentEvidence() {
        val document = cardAt(assignmentCard())
        val row = AdminDeviceRow(id(0), 4, 5, "Synthetic")
        val model = AdminUiModel(status = AdminUiStatus(1, AdminUiPhase.AUTHENTICATED), selected = id(0),
            page = AdminDevicesPage(listOf(row), "", 1000), userFilter = AdminUserFilter(owner = user(0)),
            configuration = document, runtime = AdminDocument(emptyList(), "Synthetic"))
        val view = checkNotNull(model.selectedAssignment())
        assertEquals("Назначена конфигурация версии 5.", view.desired)
        assertEquals("Политика 4 выдана по этой версии.", view.issuance)
        assertEquals("Устройство подтвердило применение этой версии.", view.application)
        assertEquals("AdminAssignment([redacted])", view.toString())
        assertNull(model.copy(status = AdminUiStatus(2, AdminUiPhase.SIGNED_OUT)).selectedAssignment())
        assertNull(model.copy(selected = id(1)).selectedAssignment())
        assertNull(model.copy(userFilter = AdminUserFilter(owner = user(1))).selectedAssignment())
        assertNull(model.copy(page = model.page!!.withRow(row.withoutReport())).selectedAssignment())
        assertNull(model.copy(runtime = null).selectedAssignment())
        assertNull(model.withAccessReceipt(AdminAccessView(id(0), "revoked", "pending", 1001L)).selectedAssignment())

        // Report and approval have separate deadlines on the same monotonic clock.
        assertEquals(2200L, model.nextReportDeadline())
        val stale = model.expireReports(2200)
        assertEquals(3200L, stale.nextReportDeadline())
        assertTrue(checkNotNull(stale.selectedAssignment()?.application).contains("устарело"))
        val retired = stale.expireReports(3200)
        assertTrue(checkNotNull(retired.selectedAssignment()).expired)
        assertNull(retired.selectedAssignment()?.application)
        assertNull(retired.nextReportDeadline())
        assertSame(retired, retired.expireReports(200))
        val sooner = assignmentCard().put("approvalUntilMs", 2500)
        val active = model.copy(configuration = cardAt(sooner, 1699))
        assertEquals(1700L, active.nextReportDeadline())
        val ended = active.expireReports(1700)
        assertNull(ended.selectedAssignment()?.application)
        assertTrue(checkNotNull(ended.selectedAssignment()).desired.contains("Срок назначения версии 5 истёк"))
        assertEquals(2200L, ended.nextReportDeadline())
        assertEquals(ended.configuration, cardAt(sooner, 1700))

        fun viewOf(raw: JSONObject) = checkNotNull(cardAt(raw).assignment)
        assertTrue(viewOf(assignmentCard().put("state", "expired")).expired)
        assertTrue(viewOf(assignmentCard().put("approvalUntilMs", 1000)).expired)
        assertEquals("Устройство применило эту версию с ограничениями.",
            viewOf(assignmentCard(report("degraded"))).application)
        assertEquals("Откат на устройстве. Активна политика 3.",
            viewOf(assignmentCard(report("rolled_back", 3))).application)
        assertEquals("Откат на устройстве. Активной политики нет.",
            viewOf(assignmentCard(report("rolled_back", 0))).application)
        val unrelated = viewOf(assignmentCard().put("revision", 4).put("currentRevision", 4)
            .put("publicationSource", "different_revision"))
        assertTrue(unrelated.issuance.contains("другой версии"))
        assertNull(unrelated.application)
        val unassigned = viewOf(assignmentCard().put("revision", 0).put("currentRevision", 0)
            .put("hash", "").put("state", "unassigned").put("approvalUntilMs", 0).put("publicationSource", "unlinked"))
        assertEquals("Конфигурация не назначена.", unassigned.desired)
        assertTrue(unassigned.issuance.contains("Источник не зафиксирован"))
        assertNull(unassigned.application)
        val waiting = JSONObject().put("state", "awaiting_report").put("activePolicyRevision", 0)
        val notIssued = JSONObject().put("state", "not_issued").put("activePolicyRevision", 0)
        assertEquals("Политика ещё не выдана.", viewOf(assignmentCard(notIssued, false)
            .put("policyRevision", 0).put("publicationSource", "not_issued")).issuance)
        for (raw in listOf(assignmentCard(waiting, false), assignmentCard(report("committed"), false),
            assignmentCard(report("committed", 4, "historical"), false),
            assignmentCard(report("committed").put("receivedAtMs", 1001)))) {
            assertEquals("Применение этой версии пока не подтверждено.", viewOf(raw).application)
        }
        val legacy = cardAt(assignmentCard(timed = false).apply { remove("activation"); remove("publicationSource") })
        assertEquals(4L, legacy.issuedRevision)
        assertTrue(checkNotNull(legacy.assignment).issuance.contains("Связь с назначением неизвестна"))
        assertNull(legacy.assignment?.application)
        assertEquals("На момент чтения назначена версия 5.", legacy.assignment?.desired)
        val explicit = cardAt(assignmentCard(timed = false).apply { remove("activation") })
        assertEquals("Применение этой версии пока не подтверждено.", explicit.assignment?.application)
        assertNull(explicit.assignment?.validUntilElapsedMs)
        assertSame(explicit, explicit.expire(Long.MAX_VALUE))
    }

    @Test fun currentReportsDistinguishDegradationAndRollbackFromHistoricalEvidence():Unit=runBlocking(Dispatchers.IO) {
        checkAssignmentEvidence()
        val rows=decode(listOf(
            report("committed"),report("degraded"),report("rolled_back",3),report("rolled_back",0),
            report("rolled_back",3,"historical"),
            JSONObject().put("state","awaiting_report").put("activePolicyRevision",0),
            JSONObject().put("state","not_issued").put("activePolicyRevision",0)
        )).devices
        assertEquals(listOf(AdminPolicyOutcome.COMMITTED,AdminPolicyOutcome.DEGRADED,AdminPolicyOutcome.ROLLED_BACK,
            AdminPolicyOutcome.ROLLED_BACK,null,null,null),rows.map {it.currentOutcome})
        assertEquals(listOf(4L,4L,3L,0L,null,null,null),rows.map {it.activePolicyRevision})
        assertEquals(listOf("row-01","row-02","row-03"),rows.filter {it.hasPolicyIssue}.map {it.id})
        assertTrue(rows.take(4).all {it.receivedAtMs==900L})
        assertTrue(rows.drop(4).all {it.receivedAtMs==null})
        assertTrue(rows[4].report.contains("исторический"))
        assertTrue(rows.all {it.toString()=="AdminDeviceRow([redacted])"})
        assertTrue(rows.take(4).all { it.validUntilElapsedMs != null })
        assertTrue(rows.drop(4).all { it.validUntilElapsedMs == null })

        val rollback = report("rolled_back", 0)
        val pageWire = page(listOf(rollback), until = 3000)
        val cardWire = card(rollback)
        val row = rowAt(pageWire)
        val document = cardAt(cardWire)
        assertEquals(2200L, row.validUntilElapsedMs)
        assertEquals(2200L, document.validUntilElapsedMs)
        assertTrue(row.hasPolicyIssue)
        assertSame(row, row.expire(2199))
        assertSame(document, document.expire(2199))
        assertTrue(document.summary.contains("активной политики не было"))
        assertTrue(document.summary.contains("не подтверждает текущее соединение"))
        val expired = row.expire(2200)
        val archived = document.expire(2200)
        assertSame(expired, expired.expire(0))
        assertSame(archived, archived.expire(0))
        assertFalse(expired.hasPolicyIssue)
        assertNull(expired.currentOutcome)
        assertNull(expired.activePolicyRevision)
        assertNull(expired.validUntilElapsedMs)
        assertNull(archived.validUntilElapsedMs)
        for (text in listOf(expired.report, archived.summary)) {
            assertTrue(text.contains("Архивный отчёт"))
            assertTrue(text.contains("активной политики не было"))
            assertTrue(text.contains("неизвестно"))
        }
        assertEquals(cardWire.toString(), archived.chunks.joinToString(""))
        assertSame(document.chunks, archived.chunks)
        assertEquals(AdminPublicationRef(id(0), 5, "d".repeat(64)), archived.publicationRef)
        // The entire interval can elapse before the first Binder reply arrives.
        assertEquals(expired, rowAt(pageWire, 2200))
        assertEquals(archived, cardAt(cardWire, 2201))
        val mixed = page(listOf(rollback, report("degraded")), until = 3000)
        mixed.getJSONArray("devices").getJSONObject(1).put("reportValidUntilMs", 4000)
        val atBoundary = AdminWire.page(mixed.toString().toByteArray(), "", startedElapsedMs = 200, nowElapsedMs = 2200)
        assertEquals(listOf("row-01"), atBoundary.devices.filter { it.hasPolicyIssue }.map { it.id })
        assertEquals(3200L, atBoundary.devices.last().validUntilElapsedMs)
        for (timed in listOf(false, true)) {
            val received = if (timed) 1001L else 900L
            val receipt = report("degraded").put("receivedAtMs", received)
            val snapshot = rowAt(page(listOf(receipt), timed = timed))
            val detail = cardAt(card(receipt, timed))
            assertFalse(snapshot.hasPolicyIssue)
            assertNull(snapshot.currentOutcome)
            assertNull(snapshot.activePolicyRevision)
            assertNull(snapshot.validUntilElapsedMs)
            assertNull(detail.validUntilElapsedMs)
            val date = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM).format(Date(received))
            for (text in listOf(snapshot.report, detail.summary)) {
                assertTrue(text.contains("Снимок от $date"))
                assertTrue(text.contains("с ограничениями"))
                assertTrue(text.contains("неизвестно"))
            }
        }
        val history = cardAt(card(report("rolled_back", 3, "historical"), false))
        assertNull(history.validUntilElapsedMs)
        assertTrue(history.summary.contains("исторический отчёт"))
        assertTrue(history.summary.contains("действовала политика 3"))
        val waiting = JSONObject().put("state", "awaiting_report").put("activePolicyRevision", 0)
            .put("policyRevision", 0).put("receivedAtMs", 0).put("outcome", "")
        assertFalse(rowAt(page(listOf(waiting))).hasPolicyIssue)
        assertTrue(cardAt(card(waiting, false)).summary.contains("Ожидается отчёт"))
        assertTrue(cardAt(card(waiting, false).apply { remove("activation") }).summary.contains("Статус применения неизвестен"))
        val synthetic = AdminDeviceRow(id(0), 4, 5, "", AdminPolicyOutcome.DEGRADED, 4)
        assertSame(synthetic, synthetic.expire(Long.MAX_VALUE))
        assertTrue(synthetic.hasPolicyIssue)
        val plain = AdminDocument(emptyList(), "synthetic")
        assertSame(plain, plain.expire(Long.MAX_VALUE))
        val owners=List(32,::user)
        val first=AdminWire.users(users(owners,owners.last()).toString().toByteArray(),"","z_A-")
        assertEquals(owners,first.owners);assertEquals(owners.last(),first.next)
        assertEquals(1_000L,first.observedAtMs)
        assertEquals("AdminUsersPage([redacted])",first.toString())
        val last=AdminWire.users(users(listOf(user(32))).toString().toByteArray(), first.next,user(32).uppercase())
        assertEquals(listOf(user(32)),last.owners);assertEquals("",last.next)
        assertTrue(AdminWire.users(users(emptyList()).toString().toByteArray(),user(32)).owners.isEmpty())
        assertTrue(AdminWire.users(users(owners).toString().toByteArray(),"").next.isEmpty())
        assertEquals("",plain.owner)
        assertEquals("",document.owner)
        val owned=cardAt(card(rollback).put("owner",first.owners.first()))
        assertEquals(user(0),owned.owner);assertEquals(user(0),owned.expire(2200).owner)
        assertFalse(owned.toString().contains(user(0)));assertFalse(owned.summary.contains(user(0)))
        assertEquals("",cardAt(card(rollback).put("owner","synthetic-owner")).owner)
        assertEquals("",cardAt(card(rollback).put("effective",JSONObject().put("owner",user(0)))).owner)
        val scoped=AdminWire.page(pageWire.toString().toByteArray(),"","ROW-",200,2199,requireExpiry=true)
        assertEquals(row,scoped.devices.single())
    }

    @Test fun malformedReceiptsCannotClaimSuccessfulActivation():Unit=runBlocking(Dispatchers.IO) {
        for (invalid in listOf(assignmentCard().put("currentRevision", 6), assignmentCard().put("historical", true),
            assignmentCard().put("state", "unexpected"), assignmentCard().put("approvalUntilMs", "4000"),
            assignmentCard().put("publicationSource", "not_issued"), assignmentCard().put("publicationSource", "unknown"),
            assignmentCard().put("publicationSource", JSONObject.NULL), assignmentCard().put("policyRevision", "4"))) {
            assertThrows(IllegalArgumentException::class.java) { cardAt(invalid) }
        }
        val malformed=listOf(
            report("committed").put("outcome",JSONObject.NULL),report("committed").put("policyRevision",3),
            report("committed").put("receivedAtMs",0),report("committed").put("activePolicyRevision","4"),
            report("committed",0),report("degraded",3),report("rolled_back",4),report("unknown"),
            report("committed").apply {remove("activePolicyRevision")}
        )
        for(receipt in malformed)assertThrows(IllegalArgumentException::class.java) {decode(listOf(receipt))}
        fun timedPage() = page(listOf(report("degraded")))
        fun timedCard() = card(report("degraded"))
        fun JSONObject.row() = getJSONArray("devices").getJSONObject(0)
        fun JSONObject.timing() = getJSONObject("reportTiming")
        for (invalid in listOf(false, "true", 1, JSONObject.NULL)) {
            assertThrows(IllegalArgumentException::class.java) { rowAt(timedPage().put("reportExpiry", invalid)) }
        }
        for (invalid in listOf(0, 999, 1000, "3000", true, JSONObject.NULL, 9_007_199_254_740_992L)) {
            assertThrows(IllegalArgumentException::class.java) { rowAt(timedPage().apply { row().put("reportValidUntilMs", invalid) }) }
            assertThrows(IllegalArgumentException::class.java) { cardAt(timedCard().apply { timing().put("validUntilMs", invalid) }) }
        }
        val history = report("rolled_back", 3, "historical")
        val waiting = JSONObject().put("state", "awaiting_report").put("activePolicyRevision", 0)
        assertThrows(IllegalArgumentException::class.java) {
            rowAt(page(listOf(JSONObject(waiting.toString()).put("receivedAtMs", 1))))
        }
        for (bad in listOf(timedPage().apply { remove("reportExpiry") },
            timedPage().apply { row().remove("reportValidUntilMs") },
            timedPage().apply { row().put("report", history) }, timedPage().apply { row().put("report", waiting) },
            timedPage().put("observedAtMs", 0))) {
            assertThrows(IllegalArgumentException::class.java) { rowAt(bad) }
        }
        for (bad in listOf(card(history), card(waiting), card(report("rolled_back", 4)),
            timedCard().apply { remove("activation") }, timedCard().put("reportTiming", JSONObject.NULL),
            timedCard().apply { timing().remove("validUntilMs") },
            timedCard().apply { timing().put("observedAtMs", "1000") },
            timedCard().apply { timing().put("observedAtMs", 0) },
            timedCard().apply { timing().put("extra", 1) })) {
            assertThrows(IllegalArgumentException::class.java) { cardAt(bad) }
        }
        assertThrows(IllegalArgumentException::class.java) { rowAt(timedPage(), 199) }
        assertThrows(IllegalArgumentException::class.java) { cardAt(timedCard(), 199) }
        assertThrows(IllegalArgumentException::class.java) {
            AdminWire.page(timedPage().toString().toByteArray(), "", startedElapsedMs = Long.MAX_VALUE, nowElapsedMs = Long.MAX_VALUE)
        }
        assertThrows(IllegalArgumentException::class.java) {
            AdminWire.document(timedCard().toString().toByteArray(), AdminReadAction.RUNTIME, id(0))
        }
        fun reject(page:JSONObject,after:String="",prefix:String="") {
            assertThrows(IllegalArgumentException::class.java) {
                AdminWire.users(page.toString().toByteArray(),after,prefix)
            }
        }
        val first=user(0);val second=user(1)
        fun one()=users(listOf(first))
        reject(one(),after=first);reject(one(),after=second)
        reject(one(),after="bad");reject(one(),prefix="Zxa-")
        reject(one(),prefix="Z%");reject(one(),prefix="z".repeat(44))
        reject(users(listOf(first,first)));reject(users(listOf(second,first)))
        reject(users(List(33,::user)));reject(users(List(32,::user),first))
        reject(users(listOf(first),first));reject(one().put("next",JSONObject.NULL))
        reject(one().put("owner",first));reject(one().apply {remove("observedAtMs")})
        reject(one().apply {getJSONArray("users").getJSONObject(0).put("device",id(0))})
        for(invalid in listOf(0L,"1000",9_007_199_254_740_992L,JSONObject.NULL)) {
            reject(one().put("observedAtMs",invalid))
        }
        for(invalid in listOf(1,JSONObject.NULL,"","A".repeat(42)+"B",first+"=",first.dropLast(1))) {
            reject(one().apply {getJSONArray("users").getJSONObject(0).put("owner",invalid)})
        }
        assertThrows(IllegalArgumentException::class.java) {
            AdminWire.users(one().toString().padEnd(4097).toByteArray(),"")
        }
        assertThrows(IllegalArgumentException::class.java) {cardAt(timedCard().put("owner",1))}
        assertThrows(IllegalArgumentException::class.java) {
            AdminWire.page(page(emptyList(),timed=false).toString().toByteArray(),"",requireExpiry=true)
        }
    }

    private class Inventory(val first:AdminDevicesPage,val second:AdminDevicesPage,
                            val assigned:AdminDocument):AdminUiBridge {
        var session=8L
        val cursors=mutableListOf<String>()
        val refreshed=mutableListOf<String>()
        val documents=mutableListOf<AdminReadAction>()
        override suspend fun status()=AdminUiStatus(session,AdminUiPhase.AUTHENTICATED)
        override suspend fun devices(generation:Long,after:String,prefix:String):AdminDevicesPage {
            check(generation==session)
            if (prefix.isNotEmpty()) {
                check(after.isEmpty() && prefix == "row-32")
                refreshed += prefix
                val outcome = when (refreshed.size) {
                    1 -> AdminPolicyOutcome.DEGRADED
                    2 -> AdminPolicyOutcome.ROLLED_BACK
                    3 -> AdminPolicyOutcome.COMMITTED
                    else -> error("unexpected_card_refresh")
                }
                val row = AdminDeviceRow(prefix, 4, 5, outcome.label, outcome,
                    if (outcome == AdminPolicyOutcome.ROLLED_BACK) 2L else 4L, 1100L)
                return AdminDevicesPage(listOf(row, row.copy(id = "row-32-neighbour")), "", 1200L)
            }
            cursors+=after
            return when(after) {
                ""->first
                first.next->second
                else->error("unexpected_cursor")
            }
        }
        override suspend fun document(generation:Long,action:AdminReadAction,target:String):AdminDocument {
            val expected = if (cursors.last() == first.next) "row-32" else "row-00"
            check(generation == session && target == expected)
            documents+=action
            if (action == AdminReadAction.CONFIGURATION && target == "row-00") return assigned
            return AdminDocument(listOf("synthetic"),action.name+"-"+refreshed.size)
        }
        override suspend fun login(generation:Long):Boolean=error("unexpected_login")
        override suspend fun logout(generation:Long):Boolean=error("unexpected_logout")
        override suspend fun browser(generation:Long):AdminBrowserLaunch=error("unexpected_browser")
        override suspend fun callback(raw:String):Unit=error("unexpected_callback")
        override suspend fun webPanel():String=error("unexpected_panel")
    }

    private fun reveal(tag:String):SemanticsNodeInteraction {
        compose.onNodeWithTag("admin-content").performScrollToNode(hasTestTag(tag))
        return compose.onNodeWithTag(tag)
    }
    private fun absentFromList(vararg tags: String) {
        val matcher = tags.map { hasTestTag(it) }.reduce { left, right -> left or right }
        val error=assertThrows(AssertionError::class.java) {
            compose.onNodeWithTag("admin-content").performScrollToNode(matcher)
        }
        assertTrue(error.message?.contains("No node found that matches ${matcher.description} in scrollable container")==true)
    }

    @Test fun issueFilterKeepsPagingAndDropsHiddenSelectionAndOldSession() {
        val bridge=runBlocking(Dispatchers.IO) {
            val rows=List(32) {index->when(index) {
                1->report("rolled_back",0)
                2->report("degraded")
                else->report("committed")
            }}
            val config = assignmentCard().put("approvalUntilMs", 3_601_000L)
            config.getJSONObject("reportTiming").put("validUntilMs", 3_601_000L)
            val assigned = AdminWire.document(config.toString().toByteArray(), AdminReadAction.CONFIGURATION, id(0))
            Inventory(decode(rows),decode(listOf(report("rolled_back",3,"historical")),32),assigned)
        }
        compose.setContent { MaterialTheme(colorScheme=darkColorScheme()) { AdminRoute(bridge) } }
        val toggle="admin-issues-only"
        reveal("admin-device-row-00").performClick()
        reveal("admin-edit-configuration").assertIsEnabled()
        reveal("admin-assignment-state").assertTextEquals("Назначена конфигурация версии 5.")
        reveal("admin-assignment-policy").assertTextEquals("Политика 4 выдана по этой версии.")
        reveal("admin-assignment-result").assertTextEquals("Устройство подтвердило применение этой версии.")
        reveal(toggle).assertIsOff().performClick()
        reveal(toggle).assertIsOn()
        absentFromList("admin-device-row-00")
        absentFromList("admin-edit-configuration", "admin-assignment-state", "admin-assignment-policy", "admin-assignment-result")
        reveal("admin-device-row-01").assert(hasText("Выполнен откат политики")).assert(hasText("По отчёту нет активной политики"))
        reveal("admin-device-row-02").assert(hasText("Политика применена с ограничениями")).assert(hasText("По отчёту активна политика 4"))
        reveal("admin-devices-next").performClick()
        reveal(toggle).assertIsOn()
        reveal("admin-no-issues").assertIsDisplayed()
        absentFromList("admin-device-row-32")
        reveal("admin-devices-first").performClick()
        reveal(toggle).assertIsOn()
        compose.runOnIdle {bridge.session++}
        reveal("admin-refresh").performClick()
        reveal(toggle).assertIsOff()
        reveal("admin-device-row-00").assertIsDisplayed()
        compose.runOnIdle {
            assertEquals(listOf("","row-31","",""),bridge.cursors)
            assertEquals(listOf(AdminReadAction.CONFIGURATION,AdminReadAction.RUNTIME),bridge.documents)
        }

        // A targeted read can return other prefix matches. It must not replace
        // this page, reset the cursor or carry expanded contents into a new read.
        reveal("admin-devices-next").performClick()
        reveal("admin-device-row-32").performClick()
        reveal("admin-config-toggle").performClick()
        reveal("admin-config-chunk-0").assertIsDisplayed()
        reveal("admin-runtime-toggle").performClick()
        reveal("admin-runtime-chunk-0").assertIsDisplayed()
        reveal("admin-card-refresh").assertTextEquals("Обновить карточку")
            .performSemanticsAction(SemanticsActions.OnClick) { click -> click(); click() }
        reveal("admin-selected").assertTextEquals("Устройство: row-32")
        reveal("admin-config-summary").assertTextEquals("CONFIGURATION-1")
        reveal("admin-runtime-summary").assertTextEquals("RUNTIME-1")
        absentFromList("admin-config-chunk-0")
        absentFromList("admin-runtime-chunk-0")
        absentFromList("admin-device-row-32-neighbour")
        reveal("admin-device-row-32").assert(hasText("Политика применена с ограничениями"))
        reveal(toggle).assertIsOff().performClick()
        reveal("admin-card-refresh").performClick()
        reveal("admin-selected").assertTextEquals("Устройство: row-32")
        reveal("admin-runtime-summary").assertTextEquals("RUNTIME-2")
        reveal(toggle).assertIsOn()
        reveal("admin-device-row-32").assert(hasText("Выполнен откат политики")).assert(hasText("По отчёту активна политика 2"))
        reveal("admin-devices-first").assertIsEnabled()
        compose.runOnIdle {
            assertEquals(listOf("", "row-31", "", "", "row-31"), bridge.cursors)
            assertEquals(listOf("row-32", "row-32"), bridge.refreshed)
            assertEquals(List(4) { listOf(AdminReadAction.CONFIGURATION, AdminReadAction.RUNTIME) }.flatten(), bridge.documents)
        }

        reveal("admin-card-refresh").performClick()
        reveal("admin-card-filtered").assertTextContains("Снимите фильтр", substring = true)
        reveal(toggle).assertIsOn()
        reveal("admin-no-issues").assertIsDisplayed()
        absentFromList("admin-selected", "admin-device-row-32", "admin-card-refresh", "admin-edit-configuration",
            "admin-config-summary", "admin-runtime-summary", "admin-config-toggle", "admin-runtime-toggle",
            "admin-publication-load", "admin-publication-facts")
        reveal("admin-devices-first").assertIsEnabled()
        reveal(toggle).performClick()
        reveal(toggle).assertIsOff()
        reveal("admin-device-row-32").assert(hasText("Политика применена")).assert(hasText("По отчёту активна политика 4"))
        absentFromList("admin-card-filtered", "admin-selected", "admin-card-refresh", "admin-device-row-32-neighbour")
        compose.runOnIdle {
            assertEquals(listOf("", "row-31", "", "", "row-31"), bridge.cursors)
            assertEquals(List(3) { "row-32" }, bridge.refreshed)
            assertEquals(List(4) { listOf(AdminReadAction.CONFIGURATION, AdminReadAction.RUNTIME) }.flatten(), bridge.documents)
        }
    }
}
