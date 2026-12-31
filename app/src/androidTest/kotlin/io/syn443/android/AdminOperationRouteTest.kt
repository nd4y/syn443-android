package io.syn443.android

import android.os.SystemClock
import android.view.View
import android.view.ViewGroup
import android.view.inspector.WindowInspector
import androidx.activity.ComponentActivity
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.*
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.window.DialogWindowProvider
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.Lifecycle
import io.syn443.android.admin.*
import io.syn443.android.vpn.AdminEditorCoordinator.Command
import io.syn443.android.vpn.AdminEditorCoordinator.Kind
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.withContext
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/** Real route/lifecycle with a value-only fake bridge; no Provider, persisted
 * operation, account, native SDK, browser, network, device or VPN mutation. */
class AdminOperationRouteTest {
    @get:Rule val compose=createAndroidComposeRule<ComponentActivity>()
    private class Bridge:AdminUiBridge {
        val device="synthetic-device"
        val operation=Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) {6})
        val text="{unfinished synthetic local text"
        val commands=CopyOnWriteArrayList<Command>();val reads=CopyOnWriteArrayList<String>()
        val logins=AtomicInteger();val logouts=AtomicInteger();val webCalls=AtomicInteger();val cancelled=AtomicInteger()
        @Volatile var status=AdminUiStatus(8,AdminUiPhase.AUTHENTICATED)
        @Volatile var intercept:(suspend (Command)->AdminEditorModel)?=null
        @Volatile private var saved=prepared()
        fun prepared(seal:Boolean=false,phase:AdminEditorPhase=AdminEditorPhase.UNCERTAIN,
            binding:String="document-9",revision:Long=9,body:String=text,outcome:String="UNKNOWN")=
            AdminEditorModel(device=device,privateDraftRevision=3,desiredHeadRevision=5,localRevision=revision,
                phase=phase,documentBinding=binding,pages=listOf(body),operationBinding=if(phase==AdminEditorPhase.UNCERTAIN)operation else "",
                operationOutcome=outcome,canSeal=seal,error=if(phase==AdminEditorPhase.UNCERTAIN)"OUTCOME_UNKNOWN" else "")
        @Volatile var readStatus: (() -> AdminUiStatus)? = null
        override suspend fun status():AdminUiStatus {reads+="status";return readStatus?.invoke() ?: status}
        val searches=CopyOnWriteArrayList<Pair<String,String>>()
        @Volatile var favoritePage: (suspend () -> AdminDevicesPage)? = null
        @Volatile var rootPage: AdminDevicesPage? = null
        @Volatile var cardDocument: AdminDocument? = null
        @Volatile var runtimeDocument: AdminDocument? = null
        @Volatile var beforeRuntime: (suspend () -> Unit)? = null
        @Volatile var deny: AdminReadAction? = null
        // Ordered synthetic base64url values. A full first page and one final ID
        // distinguish a cursor from a prefix and an exact owner from a folded query.
        val owners = (0..32).map { "Op_" + it.toString().padStart(2, '0') + "x".repeat(37) + "A" }
        val userSearches = CopyOnWriteArrayList<Pair<String, String>>()
        val scopedSearches = CopyOnWriteArrayList<Triple<String, String, String>>()
        @Volatile var scopedDevices = listOf(device)
        @Volatile var heldUsers: CompletableDeferred<AdminUsersPage>? = null
        @Volatile var signOutOnLogout = false

        override suspend fun users(generation: Long, after: String, prefix: String): AdminUsersPage {
            check(generation == status.generation)
            reads += "USERS"
            userSearches += after to prefix
            heldUsers?.let { gate ->
                try {
                    return gate.await()
                } catch (cancel: CancellationException) {
                    cancelled.incrementAndGet()
                    throw cancel
                }
            }
            if (deny == AdminReadAction.USERS) throw AdminUiFailure("ACCESS_DENIED")
            val matches = owners.filter { it > after && it.startsWith(prefix, ignoreCase = true) }
            return AdminUsersPage(matches.take(32), if (matches.size > 32) matches[31] else "", 1000)
        }

        override suspend fun devicesForOwner(generation: Long, owner: String, after: String, prefix: String): AdminDevicesPage {
            check(generation == status.generation)
            reads += "OWNER_DEVICES"
            scopedSearches += Triple(owner, after, prefix)
            if (deny == AdminReadAction.OWNER_DEVICES) throw AdminUiFailure("ACCESS_DENIED")
            check(owner == owners.last())
            val matches = scopedDevices.filter { it > after && it.startsWith(prefix, ignoreCase = true) }
            return AdminDevicesPage(matches.take(32).map { AdminDeviceRow(it, 4, 5, "Устройство пользователя") },
                if (matches.size > 32) matches[31] else "", 1000)
        }

        override suspend fun devices(generation:Long,after:String,prefix:String):AdminDevicesPage {
            check(generation==status.generation);reads+="devices";searches+=after to prefix
            if (deny == AdminReadAction.DEVICES) throw AdminUiFailure("ACCESS_DENIED")
            if (prefix == device) {
                check(after.isEmpty())
                return favoritePage?.invoke() ?: AdminDevicesPage(listOf(AdminDeviceRow(device, 4, 5, "")), "", 1000)
            }
            if(prefix=="Z_A") {
                val ids=if(after.isEmpty())(0..31).map {"z_a-"+it.toString().padStart(2,'0')} else listOf("z_a-32")
                return AdminDevicesPage(ids.map {AdminDeviceRow(it,4,5,"")},if(after.isEmpty())ids.last() else "",1000)
            }
            check(after.isEmpty() && prefix.isEmpty())
            rootPage?.let { return it }
            return AdminDevicesPage(listOf(AdminDeviceRow(device,4,5,"Последний отчёт; соединение неизвестно")),"",1000)
        }
        val diagnosticReads = CopyOnWriteArrayList<String>()
        @Volatile var readDiagnostic: (suspend (String) -> AdminDiagnosticView)? = null
        override suspend fun diagnostics(generation: Long, device: String, windowId: String): AdminDiagnosticView {
            check(generation == status.generation && device == this.device)
            diagnosticReads += windowId
            return checkNotNull(readDiagnostic).invoke(windowId)
        }
        val dispatched = CopyOnWriteArrayList<Triple<String, String, String>>()
        val forgotten = CopyOnWriteArrayList<Pair<Long, String>>()
        @Volatile var onBlock: (suspend () -> Long)? = null
        override suspend fun applyRevocation(
            generation: Long, device: String, reviewHandle: String, confirmDevice: String,
        ): Long {
            check(generation == status.generation && device == this.device && confirmDevice == device)
            dispatched += Triple(device, reviewHandle, confirmDevice)
            return checkNotNull(onBlock).invoke()
        }
        override suspend fun discardRevocation(generation: Long, reviewHandle: String) {
            forgotten += generation to reviewHandle
        }
        val accessReads = CopyOnWriteArrayList<String>()
        @Volatile var readAccess: (suspend (String) -> AdminAccessView)? = null
        override suspend fun revocationStatus(generation: Long, device: String): AdminAccessView {
            check(generation == status.generation)
            accessReads += device
            return checkNotNull(readAccess).invoke(device)
        }
        override suspend fun document(generation:Long,action:AdminReadAction,target:String):AdminDocument {
            check(generation==status.generation && target==device);reads+=action.name
            if (action == AdminReadAction.RUNTIME) beforeRuntime?.invoke()
            if (action == deny) throw AdminUiFailure("ACCESS_DENIED")
            if (action == AdminReadAction.CONFIGURATION) cardDocument?.let { return it }
            if (action == AdminReadAction.RUNTIME) runtimeDocument?.let { return it }
            return AdminDocument(listOf("synthetic ${action.name}"),"Последний отчёт; текущее соединение неизвестно")
        }
        override suspend fun editor(generation:Long,command:Command):AdminEditorModel=withContext(Dispatchers.Default) {
            check(generation==status.generation && command.device==device);commands+=command
            intercept?.invoke(command)?:normal(command)
        }
        fun normal(command:Command):AdminEditorModel {
            if(command.kind!=Kind.OPEN) {
                check(command.binding==saved.documentBinding && command.localRevision==saved.localRevision && command.operationBinding==operation)
                check(command.pages.isEmpty() && command.reviewBinding.isEmpty() && command.reviewDeadline==0L && command.comparisonBinding.isEmpty())
            }
            saved=when(command.kind) {
                Kind.OPEN->saved
                Kind.CHECK_OUTCOME->prepared(seal=true)
                Kind.SEAL_PENDING->{check(saved.canSeal);prepared(phase=AdminEditorPhase.LOCAL_DIRTY,binding="document-10",revision=10,outcome="NO_EFFECT")}
                else->error("unexpected_presentation_command")
            }
            return saved
        }
        override suspend fun login(generation:Long):Boolean {logins.incrementAndGet();return false}
        override suspend fun logout(generation:Long):Boolean {
            logouts.incrementAndGet()
            if (!signOutOnLogout) return false
            check(generation == status.generation)
            status = AdminUiStatus(generation + 1, AdminUiPhase.SIGNED_OUT)
            return true
        }
        override suspend fun browser(generation:Long):AdminBrowserLaunch=error("unexpected_browser")
        override suspend fun callback(raw:String) {error("unexpected_callback")}
        override suspend fun webPanel():String {webCalls.incrementAndGet();throw AdminUiFailure("UNAVAILABLE")}
    }
    private fun waitNode(tag:String) {
        compose.waitUntil(5000) {compose.onAllNodesWithTag(tag).fetchSemanticsNodes(atLeastOneRootRequired=false).isNotEmpty()}
    }
    private fun scroll(container:String,tag:String)=compose.onNodeWithTag(container).performScrollToNode(hasTestTag(tag))
    private fun editorScroll(tag:String)=scroll("editor-content",tag)
    private fun waitEnabled(container:String,tag:String) {
        compose.waitUntil(5000) {
            if(compose.onAllNodesWithTag(container).fetchSemanticsNodes(atLeastOneRootRequired=false).size!=1)false else try {
                scroll(container,tag)
                val node=compose.onAllNodesWithTag(tag).fetchSemanticsNodes(atLeastOneRootRequired=false).singleOrNull()
                node!=null && !node.config.contains(SemanticsProperties.Disabled)
            }catch(_:AssertionError) {false}
        }
    }
    private fun content(bridge:Bridge,mounted:State<Boolean>) {
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {if(mounted.value)AdminRoute(bridge)}}
    }
    private fun open(bridge:Bridge) {
        val row="admin-device-${bridge.device}"
        waitEnabled("admin-content",row);compose.onNodeWithTag(row).performClick()
        waitEnabled("admin-content","admin-edit-configuration");compose.onNodeWithTag("admin-edit-configuration").performClick()
        waitEnabled("editor-content","editor-check-outcome")
    }
    private fun input(value:String) {
        editorScroll("editor-page-input")
        compose.onNodeWithTag("editor-page-input").assert(SemanticsMatcher.expectValue(SemanticsProperties.EditableText,AnnotatedString(value)))
    }
    private fun phase(value:String) {
        editorScroll("editor-phase")
        compose.waitUntil(5000) {
            val node=compose.onAllNodesWithTag("editor-phase").fetchSemanticsNodes(atLeastOneRootRequired=false).singleOrNull()
            node!=null && node.config.contains(SemanticsProperties.Text) && node.config[SemanticsProperties.Text].map {it.text}==listOf(value)
        }
    }

    private fun clickInventory(tag: String) {
        waitEnabled("admin-content", tag)
        compose.onNodeWithTag(tag).performClick()
    }

    private fun selectExactOwner(bridge: Bridge, owner: String) {
        clickInventory("admin-user-picker")
        waitEnabled("admin-content", "admin-user-prefix")
        val field = compose.onNodeWithTag("admin-user-prefix")
        field.performClick().performTextReplacement(owner)
        // Submit the exact value through Search without tapping a button while the IME moves it.
        val entered = SemanticsMatcher.expectValue(SemanticsProperties.EditableText, AnnotatedString(owner))
        val focused = hasTestTag("admin-user-prefix") and entered and isFocused()
        compose.waitUntil(5_000L) {
            compose.onAllNodes(focused).fetchSemanticsNodes(atLeastOneRootRequired = false).size == 1
        }
        field.assert(entered).assertIsFocused().performImeAction()
        waitEnabled("admin-content", "admin-user-0")
        compose.runOnIdle { assertEquals(listOf("" to owner), bridge.userSearches.toList()) }
        compose.onNodeWithTag("admin-user-0").assertTextEquals(owner).performClick()
    }

    private fun clickShortcut() {
        clickInventory("admin-favorites")
        clickInventory("admin-favorite-open-0")
    }

    private fun assertCardDataRetired() {
        val privileged = hasTestTag("admin-edit-configuration") or hasTestTag("admin-restore-device") or
            hasTestTag("admin-config-summary") or
            hasTestTag("admin-runtime-summary") or hasTestTag("admin-config-toggle") or
            hasTestTag("admin-runtime-toggle") or hasTestTag("admin-publication-load") or hasTestTag("admin-publication-facts")
        assertNoInventoryNode(privileged)
    }

    private fun assertNoInventoryNode(matcher: SemanticsMatcher) {
        val failure = assertThrows(AssertionError::class.java) {
            compose.onNodeWithTag("admin-content").performScrollToNode(matcher)
        }
        assertTrue(failure.message?.contains("No node found that matches ${matcher.description} in scrollable container") == true)
    }

    private fun Bridge.agingPage() = AdminDevicesPage(listOf(
        AdminDeviceRow(device, 4L, 5L, AdminPolicyOutcome.ROLLED_BACK.label,
            AdminPolicyOutcome.ROLLED_BACK, 3L, 800L, validUntilElapsedMs = 3_000L),
        AdminDeviceRow("synthetic-second", 7L, 7L, AdminPolicyOutcome.DEGRADED.label,
            AdminPolicyOutcome.DEGRADED, 7L, 900L, validUntilElapsedMs = 5_000L),
    ), "", 1_000L)

    private fun Bridge.showAgingPage(clock: AtomicLong) {
        rootPage = agingPage()
        cardDocument = AdminDocument(listOf("verbatim"), "Отчёт по политике 4.",
            AdminPublicationRef(device, 5L, "a".repeat(64)), validUntilElapsedMs = 2_000L, owner = owners.first(),
            issuedRevision = 4L)
        runtimeDocument = AdminDocument(listOf("runtime"), "Данные о VPN.", validUntilElapsedMs = 2_500L,
            route = AdminRouteObservation(device, 4L, 1, 6, 95_000L, 1_800L))
        compose.setContent {
            MaterialTheme(colorScheme = darkColorScheme()) { AdminRoute(this@showAgingPage, elapsedMs = clock::get) }
        }
        clickInventory("admin-issues-only")
        compose.onNodeWithTag("admin-issues-only").assertIsOn()
        clickInventory("admin-device-" + device)
    }

    @Test fun onlyExplicitReadsCanShowTheSameDiagnosticWindowToTheSameCardAndSession() {
        val clock = AtomicLong(1000L)
        val bridge = Bridge()
        val key = bridge.operation
        val window = AdminDiagnosticView(bridge.device, key, "requested", 2000, 62000, 61000, "window",
            0, emptyList(), 2000L, null)
        val report = window.copy(outcome = "available", receivedAtMs = 3000,
            counters = listOf(1,2,3,4,5,6,7), resultDeadline = 3000L)
        bridge.readDiagnostic = { expected -> if (expected.isEmpty()) window else report }
        compose.setContent {
            MaterialTheme(colorScheme = darkColorScheme()) { AdminRoute(bridge, elapsedMs = clock::get) }
        }
        val panel = "admin-content"
        val load = "admin-diagnostics-window"
        val result = "admin-diagnostics-result"
        val counts = "admin-diagnostics-counters"
        val outcome = "admin-diagnostics-outcome"
        clickInventory("admin-device-" + bridge.device)
        waitEnabled(panel, load)
        assertTrue(bridge.diagnosticReads.isEmpty())
        compose.onNodeWithTag(result).assertDoesNotExist()
        clickInventory(load)
        waitEnabled(panel, result)
        assertEquals(listOf(""), bridge.diagnosticReads.toList())
        compose.onNodeWithTag(counts).assertDoesNotExist()
        clickInventory(result)
        waitEnabled(panel, counts)
        assertEquals(listOf("", key), bridge.diagnosticReads.toList())
        val before = bridge.reads.toList()
        compose.runOnIdle { clock.set(2000L) }
        compose.mainClock.advanceTimeBy(1100L)
        waitEnabled(panel, "admin-diagnostics-state")
        compose.onNodeWithTag("admin-diagnostics-state").assertTextContains("Срок запроса истёк", substring = true)
        waitEnabled(panel, counts)
        compose.activityRule.scenario.moveToState(Lifecycle.State.STARTED)
        clock.set(3000L)
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        waitEnabled(panel, outcome)
        compose.onNodeWithTag(outcome).assertTextContains("Счётчики скрыты", substring = true)
        compose.onNodeWithTag(counts).assertDoesNotExist()
        assertEquals(before, bridge.reads.toList())
        assertEquals(listOf("", key), bridge.diagnosticReads.toList())

        // An answer to the same tap must not adopt a newer request's counters.
        bridge.readDiagnostic = { report.copy(windowId = "A".repeat(43), resultDeadline = 5000L) }
        clickInventory(result)
        waitEnabled(panel, "admin-diagnostics-error")
        compose.onNodeWithTag("admin-diagnostics-error").assertTextContains("Проверьте его заново", substring = true)
        compose.onNodeWithTag(counts).assertDoesNotExist()
        compose.onNodeWithTag(result).assertDoesNotExist()
        bridge.readDiagnostic = { window.copy(state = "expired", windowDeadline = null) }
        clickInventory(load)
        waitEnabled(panel, result)
        clickInventory("admin-card-refresh")
        waitEnabled(panel, load)
        compose.onNodeWithTag(result).assertDoesNotExist()
        assertEquals(listOf("", key, key, ""), bridge.diagnosticReads.toList())

        clickInventory(load)
        waitEnabled(panel, result)
        val started = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        bridge.readDiagnostic = {
            started.complete(Unit)
            release.await()
            report.copy(resultDeadline = 6000L)
        }
        try {
            clickInventory(result)
            compose.waitUntil(5000L) { started.isCompleted }
            bridge.status = bridge.status.copy(generation = 9)
            release.complete(Unit)
            waitEnabled(panel, "admin-refresh")
            assertCardDataRetired()
            assertNoInventoryNode(hasTestTag(counts) or hasTestTag(result) or hasTestTag(load))
        } finally {
            release.complete(Unit)
        }
        assertEquals(listOf("", key, key, "", "", key), bridge.diagnosticReads.toList())
        assertTrue(bridge.commands.isEmpty())
        assertEquals(0, bridge.webCalls.get())
    }

    private fun closeAccessDialog() {
        val tag = "admin-access-clear"
        waitNode(tag)
        compose.onNodeWithTag(tag).performScrollTo().assertIsEnabled().performClick()
        compose.waitUntil(5000L) {
            compose.onAllNodesWithTag(tag).fetchSemanticsNodes(atLeastOneRootRequired = false).isEmpty()
        }
    }

    private fun acknowledge(tag: String) {
        waitNode(tag)
        compose.onNodeWithTag(tag).performScrollTo().assertIsEnabled().assertHasClickAction().performClick()
    }

    private fun review(bridge: Bridge, id: String, salt: Int = 0): AdminAccessView {
        check(id == bridge.device)
        val handle = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { (it + salt).toByte() })
        return AdminAccessView(id, "active", "managed", 9000L,
            android.os.SystemClock.elapsedRealtime() + 120_000L, handle)
    }

    private fun enterConfirmation(bridge: Bridge) {
        val activity = compose.activity
        fun readyDialog(view: View): Boolean =
            if (view is DialogWindowProvider) {
                view.isAttachedToWindow && view.isShown && view.hasWindowFocus() && !view.isLayoutRequested &&
                    ViewCompat.getRootWindowInsets(view)?.isVisible(WindowInsetsCompat.Type.ime()) == false
            } else view is ViewGroup && (0 until view.childCount).any { readyDialog(view.getChildAt(it)) }
        fun ready() = compose.runOnIdle {
            activity.lifecycle.currentState == Lifecycle.State.RESUMED &&
                WindowInspector.getGlobalWindowViews().count(::readyDialog) == 1
        }
        fun unique(matcher: SemanticsMatcher) =
            compose.onAllNodes(matcher).fetchSemanticsNodes(atLeastOneRootRequired = false).size == 1

        clickInventory("admin-card-access")
        // The secure dialog can publish semantics before Android transfers input to it.
        val start = hasTestTag("admin-block-start") and isEnabled() and hasClickAction()
        compose.waitUntil(5_000L) { unique(start) && ready() }
        compose.onNodeWithTag("admin-block-start").performScrollTo().assertIsDisplayed()
            .assertIsEnabled().assertHasClickAction().performClick()

        // Share the original field timeout between opening, input and IME dismissal.
        val until = SystemClock.elapsedRealtime() + 5_000L
        fun awaitField(condition: () -> Boolean) {
            val remaining = until - SystemClock.elapsedRealtime()
            assertTrue("Confirmation field deadline", remaining > 0L)
            compose.waitUntil(remaining) { condition() }
        }
        val editable = hasTestTag("admin-block-confirm") and isEnabled() and hasSetTextAction()
        val empty = SemanticsMatcher.expectValue(SemanticsProperties.EditableText, AnnotatedString(""))
        val entered = SemanticsMatcher.expectValue(SemanticsProperties.EditableText, AnnotatedString(bridge.device))
        awaitField { unique(editable and empty) && ready() }
        val field = compose.onNodeWithTag("admin-block-confirm").performScrollTo().assertIsDisplayed().assertIsEnabled()
        field.assert(empty)
        field.performTextInput(bridge.device)
        awaitField { unique(editable and entered and isFocused()) }
        field.assert(entered).assertIsFocused().performImeAction()

        // Done clears focus, but the window can still resize above the keyboard.
        val apply = hasTestTag("admin-block-apply") and isEnabled() and hasClickAction()
        awaitField { unique(editable and entered and isFocused().not()) && unique(apply) && ready() }
        field.assert(entered).assertIsNotFocused()
        compose.onNodeWithTag("admin-block-apply").assertIsEnabled()
        assertTrue(bridge.dispatched.isEmpty())
    }

    @Test fun revocationNeedsLiveCardAndFreshConfirmationThenRetiresOnlyThatRegistration() {
        val bridge = Bridge()
        val id = bridge.device
        val sequence = AtomicInteger()
        bridge.readAccess = { review(bridge, it, sequence.incrementAndGet()) }
        bridge.onBlock = { 12_345L }
        content(bridge, mutableStateOf(true))
        clickInventory("admin-favorite-mark-0")
        clickInventory("admin-device-$id")
        enterConfirmation(bridge)
        closeAccessDialog()
        compose.waitUntil(5000L) { bridge.forgotten.isNotEmpty() }
        assertEquals(8L to review(bridge, id, 1).reviewHandle, bridge.forgotten.single())
        assertTrue(bridge.dispatched.isEmpty())

        enterConfirmation(bridge)
        val apply = compose.onNodeWithTag("admin-block-apply").performScrollTo().assertIsEnabled()
        val action = checkNotNull(apply.fetchSemanticsNode().config[androidx.compose.ui.semantics.SemanticsActions.OnClick].action)
        compose.runOnIdle { action(); action() }
        waitNode("admin-block-notice")
        compose.onNodeWithTag("admin-block-notice").assertTextEquals("Регистрация отозвана")
        assertEquals(listOf(Triple(id, review(bridge, id, 2).reviewHandle, id)), bridge.dispatched.toList())
        assertEquals(listOf(id, id), bridge.accessReads.toList())
        compose.onNodeWithTag("admin-access-receipt").assertDoesNotExist()
        bridge.readAccess = { AdminAccessView(it, "revoked", "pending", 13_000L) }
        acknowledge("admin-block-verify")
        waitNode("admin-access-registration")
        compose.onNodeWithTag("admin-access-registration").assertTextContains("отозвана", substring = true)
        compose.onNodeWithTag("admin-access-peer").assertTextContains("ещё не подтверждена", substring = true)
        compose.onNodeWithTag("admin-block-start").assertDoesNotExist()
        closeAccessDialog()
        waitEnabled("admin-content", "admin-devices-empty")
        assertCardDataRetired()
        assertNoInventoryNode(hasTestTag("admin-device-$id") or hasTestTag("admin-favorites"))
        assertEquals(3, bridge.accessReads.size)
        assertEquals(1, bridge.dispatched.size)
        assertTrue(bridge.commands.isEmpty())
    }

    @Test fun revocationKeepsTheReceiptWhenTheIssueReportExpiresDuringTheWrite() {
        val bridge = Bridge()
        val id = bridge.device
        val owner = bridge.owners.last()
        val panel = "admin-content"
        val page = bridge.agingPage()
        // Keep the dialog's real elapsed clock and the route clock in the same window.
        // Advance only the report alarm while the server is holding the write receipt.
        val start = android.os.SystemClock.elapsedRealtime()
        val clock = AtomicLong(start)
        bridge.rootPage = page.copy(devices = page.devices.map { row ->
            row.copy(validUntilElapsedMs = start + checkNotNull(row.validUntilElapsedMs) - page.observedAtMs)
        })
        bridge.cardDocument = AdminDocument(listOf("synthetic configuration"), "Конфигурация устройства", owner = owner)
        val approval = review(bridge, id).copy(reviewUntilElapsedMs = start + 120_000L)
        bridge.readAccess = { check(it == id); approval }
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        bridge.onBlock = { entered.complete(Unit); release.await(); 12_345L }
        compose.setContent {
            MaterialTheme(colorScheme = darkColorScheme()) { AdminRoute(bridge, elapsedMs = clock::get) }
        }
        clickInventory("admin-issues-only")
        clickInventory("admin-favorite-mark-0")
        clickInventory("admin-favorite-mark-1")
        waitEnabled(panel, "admin-favorites")
        compose.onNodeWithTag("admin-favorites").assertTextEquals("Избранные устройства (2)")
        clickInventory("admin-device-$id")
        enterConfirmation(bridge)
        try {
            acknowledge("admin-block-apply")
            compose.waitUntil(5_000L) { entered.isCompleted }
            compose.runOnIdle { clock.set(start + 2_000L) }
            compose.mainClock.advanceTimeBy(2_100L)
            waitEnabled(panel, "admin-card-filtered")
            compose.onNodeWithTag("admin-block-notice").assertDoesNotExist()
            assertFalse(release.isCompleted)
            release.complete(Unit)
            waitNode("admin-block-notice")
            compose.onNodeWithTag("admin-block-notice").assertTextEquals("Регистрация отозвана")
            compose.onNodeWithTag("admin-block-device").assertTextEquals("ID устройства - $id")
            acknowledge("admin-block-clear")
            waitEnabled(panel, "admin-issues-only")
            compose.onNodeWithTag("admin-issues-only").assertIsOn()
            assertNoInventoryNode(hasTestTag("admin-card-filtered"))
            // Removing the filter distinguishes retirement from just hiding an expired report.
            clickInventory("admin-issues-only")
            compose.onNodeWithTag("admin-issues-only").assertIsOff()
            waitEnabled(panel, "admin-device-synthetic-second")
            compose.onNodeWithTag("admin-device-synthetic-second").assert(hasText(AdminPolicyOutcome.DEGRADED.label))
            waitEnabled(panel, "admin-favorite-mark-0")
            compose.onNodeWithTag("admin-favorite-mark-0").assertIsOn()
            waitEnabled(panel, "admin-favorites")
            compose.onNodeWithTag("admin-favorites").assertTextEquals("Избранные устройства (1)")
            assertNoInventoryNode(hasTestTag("admin-device-$id"))
            assertEquals(listOf(Triple(id, approval.reviewHandle, id)), bridge.dispatched.toList())
            assertEquals(listOf(Triple(owner, "", id)), bridge.scopedSearches.toList())
            assertEquals(listOf("" to ""), bridge.searches.toList())
            assertEquals(listOf(id), bridge.accessReads.toList())
        } finally {
            release.complete(Unit)
        }
    }

    @Test fun revocationWithoutReceiptRequiresExplicitReadAndNeverRepeatsTheWrite() {
        val bridge = Bridge()
        val id = bridge.device
        bridge.readAccess = { review(bridge, it) }
        bridge.onBlock = { throw AdminUiFailure("TRANSPORT") }
        content(bridge, mutableStateOf(true))
        clickInventory("admin-device-$id")
        enterConfirmation(bridge)
        acknowledge("admin-block-apply")
        waitNode("admin-block-notice")
        compose.onNodeWithTag("admin-block-notice").assertTextEquals("Отзыв регистрации не подтверждён")
        assertEquals(listOf(id), bridge.accessReads.toList())
        assertEquals(1, bridge.dispatched.size)
        compose.onNodeWithTag("admin-block-apply").assertDoesNotExist()
        // A second active reading without an open card is informational only.
        bridge.readAccess = { review(bridge, it, 1) }
        acknowledge("admin-block-verify")
        waitNode("admin-access-registration")
        compose.onNodeWithTag("admin-access-registration").assertTextContains("активна", substring = true)
        compose.onNodeWithTag("admin-block-start").assertDoesNotExist()
        closeAccessDialog()
        waitEnabled("admin-content", "admin-devices-unknown")
        assertCardDataRetired()
        waitEnabled("admin-content", "admin-prefix")
        compose.onNodeWithTag("admin-prefix").performTextReplacement(id)
        clickInventory("admin-access-exact")
        waitNode("admin-access-registration")
        compose.onNodeWithTag("admin-block-start").assertDoesNotExist()
        closeAccessDialog()
        assertEquals(3, bridge.accessReads.size)
        assertEquals(1, bridge.dispatched.size)
    }

    @Test fun revocationRechecksExactMembershipAndNeverFallsBackAfterScopeLoss() {
        val bridge = Bridge()
        val owner = bridge.owners.last()
        val id = bridge.device
        val panel = "admin-content"
        bridge.cardDocument = AdminDocument(listOf("synthetic configuration"), "Конфигурация пользователя", owner = owner)
        bridge.readAccess = { review(bridge, it) }
        content(bridge, mutableStateOf(true))
        selectExactOwner(bridge, owner)
        clickInventory("admin-device-$id")
        enterConfirmation(bridge)
        val beforeWrite = bridge.scopedSearches.size
        bridge.scopedDevices = listOf(id + "-other", id.uppercase())
        acknowledge("admin-block-apply")
        waitNode("admin-block-notice")
        compose.onNodeWithTag("admin-block-notice").assertTextEquals("Отзыв регистрации не подтверждён")
        assertEquals(beforeWrite + 1, bridge.scopedSearches.size)
        assertEquals(Triple(owner, "", id), bridge.scopedSearches.last())
        assertTrue(bridge.dispatched.isEmpty())
        acknowledge("admin-block-clear")
        waitEnabled(panel, "admin-devices-unknown")
        waitEnabled(panel, "admin-user-scope")
        compose.onNodeWithTag("admin-user-scope").assertTextEquals(owner)
        assertCardDataRetired()
        assertEquals(listOf("" to ""), bridge.searches.toList())
        assertEquals(listOf(id), bridge.accessReads.toList())
    }

    @Test fun revocationDropsLateReceiptsAndDoesNotReuseApprovalAfterSessionChange() {
        val bridge = Bridge()
        val release = CompletableDeferred<Unit>()
        val entered = AtomicBoolean()
        val id = bridge.device
        bridge.readAccess = { review(bridge, it) }
        bridge.onBlock = {
            entered.set(true)
            release.await()
            12_345L
        }
        content(bridge, mutableStateOf(true))
        clickInventory("admin-device-$id")
        enterConfirmation(bridge)
        val apply = compose.onNodeWithTag("admin-block-apply").performScrollTo()
            .assertIsDisplayed().assertIsEnabled().assertHasClickAction()
        try {
            // Exercise a single accessible activation while the dialog settles after IME dismissal.
            // The neighboring scope-loss, transport and receipt cases use coordinate taps.
            apply.performSemanticsAction(SemanticsActions.OnClick) { click -> assertTrue(click()) }
            compose.waitUntil(5000L) { entered.get() }
            bridge.status = AdminUiStatus(9, AdminUiPhase.AUTHENTICATED)
            release.complete(Unit)
            waitEnabled("admin-content", "admin-devices-unknown")
            compose.onNodeWithTag("admin-access-receipt").assertDoesNotExist()
            compose.onNodeWithTag("admin-block-notice").assertDoesNotExist()
            compose.onNodeWithTag("admin-block-apply").assertDoesNotExist()
            assertCardDataRetired()
            assertEquals(1, bridge.dispatched.size)
            assertEquals(listOf(id), bridge.accessReads.toList())
            assertEquals(listOf("" to "", "" to id), bridge.searches.toList())
            // The new session must open the device and explicitly check it again.
            bridge.readAccess = { review(bridge, it, 1) }
            clickInventory("admin-refresh")
            clickInventory("admin-device-$id")
            waitEnabled("admin-content", "admin-card-access")
            assertEquals(listOf(id), bridge.accessReads.toList())
            clickInventory("admin-card-access")
            waitNode("admin-block-start")
            compose.onNodeWithTag("admin-block-confirm").assertDoesNotExist()
            compose.onNodeWithTag("admin-block-apply").assertDoesNotExist()
            assertEquals(listOf(id, id), bridge.accessReads.toList())
            assertEquals(1, bridge.dispatched.size)
            closeAccessDialog()
        } finally {
            release.complete(Unit)
        }
    }

    @Test fun explicitRegistrationReceiptRetiresTheRevokedCardAndAllowsExactLookupAfterRemoval() {
        val bridge = Bridge()
        val device = bridge.device
        val row = "admin-device-$device"
        val panel = "admin-content"
        val card = "admin-card-access"
        val exact = "admin-access-exact"
        val input = compose.onNodeWithTag("admin-prefix")
        content(bridge, mutableStateOf(true))
        clickInventory("admin-favorite-mark-0")
        clickInventory(row)
        waitEnabled(panel, card)
        assertTrue(bridge.accessReads.isEmpty())
        bridge.readAccess = { AdminAccessView(it, "active", "confirmed", 2200L) }
        clickInventory(card)
        waitNode("admin-access-registration")
        compose.onNodeWithTag("admin-access-registration").assertTextContains("активна", substring = true)
        compose.onNodeWithTag("admin-access-peer").assertTextContains("Отзыв пира подтверждён", substring = true)
        closeAccessDialog()
        waitEnabled(panel, "admin-config-summary")
        bridge.readAccess = { AdminAccessView(it, "revoked", "pending", 2400L) }
        clickInventory(card)
        waitNode("admin-access-registration")
        compose.onNodeWithTag("admin-access-registration").assertTextContains("отозвана", substring = true)
        compose.onNodeWithTag("admin-access-peer").assertTextContains("ещё не подтверждена", substring = true)
        closeAccessDialog()
        waitEnabled(panel, "admin-devices-empty")
        assertCardDataRetired()
        assertNoInventoryNode(hasTestTag(card) or hasTestTag(row) or hasTestTag("admin-favorites"))

        // An overlong edit must not silently submit the previous valid identifier.
        waitEnabled(panel, "admin-prefix")
        input.performTextReplacement("x".repeat(64))
        input.performTextReplacement("x".repeat(65))
        scroll(panel, exact)
        compose.onNodeWithTag(exact).assertIsNotEnabled()
        assertEquals(listOf(device, device), bridge.accessReads.toList())
        waitEnabled(panel, "admin-prefix")
        input.performTextReplacement(device)
        clickInventory(exact)
        waitNode("admin-access-device")
        compose.onNodeWithTag("admin-access-device").assertTextContains(device, substring = true)
        closeAccessDialog()
        assertCardDataRetired()
        assertEquals(listOf(device, device, device), bridge.accessReads.toList())
        assertEquals(listOf("" to ""), bridge.searches.toList())
        assertTrue(bridge.commands.isEmpty())
        assertTrue(bridge.diagnosticReads.isEmpty())
    }

    @Test fun registrationLookupChecksUserMembershipAndDiscardsAnAnswerAfterAdminTurnover() {
        val bridge = Bridge()
        val panel = "admin-content"
        val owner = bridge.owners.last()
        val device = bridge.device
        val exact = "admin-access-exact"
        val input = compose.onNodeWithTag("admin-prefix")
        val ownerPage = Triple(owner, "", "")
        val ownerCheck = Triple(owner, "", device)
        val deniedSearches = listOf(ownerPage, ownerCheck, ownerCheck)
        val pendingSearches = deniedSearches + listOf(ownerPage, ownerCheck)
        fun lookupOnce() {
            waitEnabled(panel, "admin-prefix")
            input.performTextReplacement(device)
            input.assert(SemanticsMatcher.expectValue(SemanticsProperties.EditableText, AnnotatedString(device)))
            waitEnabled(panel, exact)
            // The IME can move the button during a tap. Activate it once, outside the readiness wait.
            compose.onNodeWithTag(exact).performScrollTo()
                .assertIsDisplayed().assertIsEnabled().assertHasClickAction()
                .performSemanticsAction(SemanticsActions.OnClick) { click -> assertTrue(click()) }
        }
        content(bridge, mutableStateOf(true))
        selectExactOwner(bridge, owner)
        waitEnabled(panel, "admin-device-$device")
        waitEnabled(panel, "admin-prefix")
        input.performTextReplacement("not-in-scope")
        scroll(panel, exact)
        compose.onNodeWithTag(exact).assertIsNotEnabled()
        assertTrue(bridge.accessReads.isEmpty())
        assertEquals(listOf(ownerPage), bridge.scopedSearches.toList())
        bridge.readAccess = {
            bridge.scopedDevices = emptyList()
            AdminAccessView(it, "active", "managed", 3000L)
        }
        lookupOnce()
        waitNode("admin-access-error")
        compose.onNodeWithTag("admin-access-error").assertTextEquals(adminErrorText("ACCESS_DENIED"))
        compose.onNodeWithTag("admin-access-receipt").assertDoesNotExist()
        assertEquals(listOf(device), bridge.accessReads.toList())
        closeAccessDialog()
        waitEnabled(panel, "admin-devices-unknown")
        waitEnabled(panel, "admin-user-scope")
        compose.onNodeWithTag("admin-user-scope").assertTextEquals(owner)
        assertEquals(deniedSearches, bridge.scopedSearches.toList())
        assertEquals(listOf("" to ""), bridge.searches.toList())

        bridge.scopedDevices = listOf(device)
        clickInventory("admin-refresh")
        waitEnabled(panel, "admin-device-$device")
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        bridge.readAccess = {
            entered.complete(Unit)
            release.await()
            AdminAccessView(it, "active", "confirmed", 3100L)
        }
        try {
            lookupOnce()
            compose.waitUntil(5000L) { entered.isCompleted }
            assertEquals(listOf(device, device), bridge.accessReads.toList())
            assertEquals(pendingSearches, bridge.scopedSearches.toList())
            bridge.status = bridge.status.copy(generation = 9)
            release.complete(Unit)
            waitEnabled(panel, "admin-devices-unknown")
            compose.onNodeWithTag("admin-access-receipt").assertDoesNotExist()
            compose.onNodeWithTag("admin-access-error").assertDoesNotExist()
            assertNoInventoryNode(hasTestTag("admin-user-scope") or hasTestTag("admin-user-clear") or
                hasTestTag("admin-device-$device"))
            assertEquals(listOf(device, device), bridge.accessReads.toList())
            assertEquals(pendingSearches, bridge.scopedSearches.toList())
            assertEquals(listOf("" to owner), bridge.userSearches.toList())
            assertEquals(listOf("" to ""), bridge.searches.toList())
            assertTrue(bridge.commands.isEmpty())
        } finally {
            release.complete(Unit)
        }
    }

    @Test fun failedCardReadsDropStaleOwnersAndClearDocumentsWhenLocalStatusIsUnavailable() {
        val bridge = Bridge()
        val panel = "admin-content"
        val row = "admin-device-" + bridge.device
        content(bridge, mutableStateOf(true))
        clickInventory(row)
        bridge.readAccess = {
            bridge.status = bridge.status.copy(generation = 9)
            throw AdminUiFailure("ACCESS_DENIED")
        }
        clickInventory("admin-card-access")
        waitEnabled(panel, "admin-devices-unknown")
        compose.onNodeWithTag("admin-access-error").assertDoesNotExist()
        assertCardDataRetired()
        clickInventory("admin-refresh")
        clickInventory(row)
        bridge.readDiagnostic = {
            bridge.status = bridge.status.copy(generation = 10)
            throw AdminUiFailure("TRANSPORT")
        }
        clickInventory("admin-diagnostics-window")
        waitEnabled(panel, "admin-devices-unknown")
        assertCardDataRetired()
        clickInventory("admin-refresh")
        clickInventory(row)
        bridge.readAccess = {
            bridge.readStatus = { throw AdminUiFailure("UNAVAILABLE") }
            throw AdminUiFailure("TRANSPORT")
        }
        clickInventory("admin-card-access")
        waitEnabled(panel, "admin-error")
        compose.onNodeWithTag("admin-access-error").assertDoesNotExist()
        compose.onNodeWithTag("admin-devices-title").assertDoesNotExist()
        assertCardDataRetired()
        assertEquals(listOf(bridge.device, bridge.device), bridge.accessReads.toList())
        assertEquals(listOf(""), bridge.diagnosticReads.toList())
        assertTrue(bridge.commands.isEmpty())
    }

    @Test fun resumeAndAlarmAgeTheCardAndEachFilteredRowWithoutNetworkReads() {
        val clock = AtomicLong(1_000L)
        val bridge = Bridge()
        bridge.showAgingPage(clock)
        val container = "admin-content"
        val summary = "admin-config-summary"
        waitEnabled(container, summary)
        compose.onNodeWithTag(summary).assertTextEquals("Отчёт по политике 4.")
        val before = bridge.reads.toList()
        assertEquals(1, before.count { it == "CONFIGURATION" })
        assertEquals(1, before.count { it == "RUNTIME" })
        waitEnabled(container, "admin-runtime-selection")
        compose.onNodeWithTag("admin-runtime-selection")
            .assertTextContains("группа №2 выбрала выход №7 по политике 4.", substring = true)
        // The device slept during a pause, without leaving the visible session.
        compose.activityRule.scenario.moveToState(Lifecycle.State.STARTED)
        clock.set(2_000L)
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        waitEnabled(container, summary)
        compose.onNodeWithTag(summary).assertTextContains("Архивный отчёт", substring = true)
        clickInventory("admin-config-toggle")
        waitEnabled(container, "admin-config-chunk-0")
        compose.onNodeWithTag("admin-config-chunk-0").assertTextEquals("verbatim")
        waitEnabled(container, "admin-runtime-summary")
        compose.onNodeWithTag("admin-runtime-summary").assertTextEquals("Данные о VPN.")
        compose.onNodeWithTag("admin-runtime-selection").assertDoesNotExist()
        // Each deadline triggers without tapping refresh or leaving the screen.
        compose.runOnIdle { clock.set(2_500L) }
        compose.mainClock.advanceTimeBy(600L)
        waitEnabled(container, "admin-runtime-summary")
        compose.onNodeWithTag("admin-runtime-summary").assertTextContains("Архивный отчёт", substring = true)
        // The published document still exists. Retiring its filtered row must
        // also dismiss the separate confirmation window before any scrolling.
        clickInventory("admin-restore-device")
        waitNode("admin-restore-confirm")
        compose.onNodeWithTag("admin-restore-confirm").assertIsEnabled()
        compose.runOnIdle { clock.set(3_000L) }
        compose.mainClock.advanceTimeBy(600L)
        compose.onNodeWithTag("admin-restore-confirm").assertDoesNotExist()
        compose.onNodeWithTag("admin-restore-cancel").assertDoesNotExist()
        waitEnabled(container, "admin-card-filtered")
        assertCardDataRetired()
        waitEnabled(container, "admin-device-synthetic-second")
        compose.onNodeWithTag("admin-device-synthetic-second").assert(hasText(AdminPolicyOutcome.DEGRADED.label))
        compose.runOnIdle { clock.set(5_000L) }
        compose.mainClock.advanceTimeBy(2_100L)
        waitEnabled(container, "admin-no-issues")
        clickInventory("admin-issues-only")
        waitEnabled(container, "admin-device-" + bridge.device)
        compose.onNodeWithTag("admin-device-" + bridge.device)
            .assert(hasText("Архивный отчёт", substring = true))
            .assert(hasText("На момент отчёта действовала политика 3", substring = true))
            .assert(!hasText("По отчёту активна политика 3"))
        compose.runOnIdle {
            assertEquals(before, bridge.reads.toList())
            assertTrue(bridge.commands.isEmpty())
        }
    }

    @Test fun delayedRuntimeCannotRestoreExpiredReportsOrDiscardAnIndependentEditor() {
        val bridge = Bridge()
        val snapshot = AdminUiModel(page = bridge.agingPage(), selected = bridge.device, issuesOnly = true,
            configuration = AdminDocument(listOf("verbatim"), "report", validUntilElapsedMs = 2_000L),
            runtime = AdminDocument(listOf("runtime"), "service", validUntilElapsedMs = 2_500L),
            editor = bridge.prepared(), favorites = listOf(bridge.device), after = "prior", activePrefix = "s")
        assertEquals(2_000L, snapshot.nextReportDeadline())
        assertSame(snapshot, snapshot.expireReports(1_999L))
        val aged = snapshot.expireReports(2_000L)
        assertSame(snapshot.page, aged.page)
        assertEquals(2_500L, aged.nextReportDeadline())
        assertSame(snapshot.runtime, aged.runtime)
        assertSame(aged, aged.expireReports(2_499L))
        val archived = aged.expireReports(2_500L)
        assertEquals(3_000L, archived.nextReportDeadline())
        assertSame(archived, archived.expireReports(2_999L))
        assertSame(snapshot.runtime?.chunks, archived.runtime?.chunks)
        val closed = archived.expireReports(3_000L)
        assertNull(closed.runtime)
        assertEquals("", closed.selected)
        assertTrue(closed.cardFilteredOut)
        assertSame(snapshot.editor, closed.editor)
        assertEquals(snapshot.favorites, closed.favorites)
        assertEquals("prior", closed.after)
        assertEquals("s", closed.activePrefix)
        assertEquals(5_000L, closed.nextReportDeadline())
        assertNull(closed.expireReports(5_000L).nextReportDeadline())

        val clock = AtomicLong(1_000L)
        val started = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        bridge.beforeRuntime = { started.complete(Unit); release.await() }
        try {
            bridge.showAgingPage(clock)
            compose.waitUntil(5_000) { started.isCompleted }
            clock.set(5_000L)
            compose.mainClock.advanceTimeBy(4_100L)
            release.complete(Unit)
            waitEnabled("admin-content", "admin-card-filtered")
            waitEnabled("admin-content", "admin-no-issues")
            assertCardDataRetired()
            clickInventory("admin-issues-only")
            for (id in listOf(bridge.device, "synthetic-second")) {
                waitEnabled("admin-content", "admin-device-" + id)
                compose.onNodeWithTag("admin-device-" + id).assert(hasText("Архивный отчёт", substring = true))
            }
            compose.runOnIdle {
                assertEquals(listOf("devices", "CONFIGURATION", "RUNTIME"), bridge.reads.filterNot { it == "status" })
                assertTrue(bridge.commands.isEmpty())
            }
        } finally {
            release.complete(Unit)
        }
    }

    @Test fun favoritesOpenExactDeviceAcrossPagesAndClearOnStop() {
        val bridge = Bridge()
        content(bridge, mutableStateOf(true))
        waitEnabled("admin-content", "admin-favorite-mark-0")
        val favorite = compose.onNodeWithTag("admin-favorite-mark-0")
        favorite.assertIsOff()
            .assertContentDescriptionEquals("Добавить устройство ${bridge.device} в избранное")
        assertFalse(favorite.fetchSemanticsNode().config.contains(SemanticsProperties.Text))
        favorite.performClick()
        waitEnabled("admin-content", "admin-favorite-mark-0")
        favorite.assertIsOn()
            .assertContentDescriptionEquals("Убрать устройство ${bridge.device} из избранного")
        assertFalse(favorite.fetchSemanticsNode().config.contains(SemanticsProperties.Text))
        waitEnabled("admin-content", "admin-prefix")
        compose.onNodeWithTag("admin-prefix").performTextInput("Z_A")
        compose.onNodeWithTag("admin-prefix").performImeAction()
        clickInventory("admin-devices-next")
        waitEnabled("admin-content", "admin-device-z_a-32")
        compose.runOnIdle {
            assertEquals("" to "Z_A", bridge.searches[1])
            assertEquals("z_a-31" to "Z_A", bridge.searches.last())
            assertFalse(bridge.reads.contains("CONFIGURATION"))
        }
        clickShortcut()
        waitEnabled("admin-content", "admin-selected")
        compose.onNodeWithTag("admin-selected").assertTextEquals("Устройство: " + bridge.device)
        waitEnabled("admin-content", "admin-runtime-summary")
        compose.runOnIdle {
            assertEquals("" to bridge.device, bridge.searches.last())
            assertEquals(listOf("CONFIGURATION", "RUNTIME"), bridge.reads.filter { it == "CONFIGURATION" || it == "RUNTIME" })
            assertTrue(bridge.commands.isEmpty())
        }
        compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        compose.waitUntil(5000) { bridge.searches.size == 5 }
        waitEnabled("admin-content", "admin-favorite-mark-0")
        compose.onNodeWithTag("admin-favorite-mark-0").assertIsOff()
        compose.runOnIdle { assertEquals("" to "", bridge.searches.last()) }
    }

    @Test fun favoritesRejectPrefixNeighboursAndRevokedAccess() {
        val bridge = Bridge()
        content(bridge, mutableStateOf(true))
        clickInventory("admin-favorite-mark-0")
        val neighbours = listOf(bridge.device.uppercase(), bridge.device + "-2").map { AdminDeviceRow(it, 2, 3, "") }
        // A non-empty cursor requires 32 sorted, case-insensitive matches, all
        // preceding the exact lowercase ID in the server's ordinal order.
        val truncated = List(32) { index ->
            AdminDeviceRow(bridge.device.uppercase() + "-" + index.toString().padStart(2, '0'), 2, 3, "")
        }
        bridge.favoritePage = { AdminDevicesPage(truncated, truncated.last().id, 1000) }
        clickShortcut()
        waitEnabled("admin-content", "admin-error")
        compose.onNodeWithTag("admin-error").assertTextContains("Точного совпадения", substring = true)
        compose.runOnIdle { assertFalse(bridge.reads.contains("CONFIGURATION")) }
        bridge.favoritePage = { AdminDevicesPage(neighbours, "", 1000) }
        clickShortcut()
        waitEnabled("admin-content", "admin-error")
        compose.onNodeWithTag("admin-error").assertTextContains("удалена из избранного", substring = true)
        compose.runOnIdle { assertFalse(bridge.reads.contains("CONFIGURATION")) }
        clickInventory("admin-refresh")
        waitEnabled("admin-content", "admin-favorite-mark-0")
        compose.onNodeWithTag("admin-favorite-mark-0").assertIsOff()
        clickInventory("admin-favorite-mark-0")
        bridge.favoritePage = null
        bridge.deny = AdminReadAction.RUNTIME
        clickShortcut()
        waitEnabled("admin-content", "admin-error")
        compose.onNodeWithTag("admin-error").assertTextEquals(adminErrorText("ACCESS_DENIED"))
        waitEnabled("admin-content", "admin-devices-unknown")
        compose.onNodeWithTag("admin-config-summary").assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(1, bridge.reads.count { it == "CONFIGURATION" })
            assertEquals(1, bridge.reads.count { it == "RUNTIME" })
            assertTrue(bridge.commands.isEmpty())
        }

        bridge.deny = null
        clickInventory("admin-refresh")
        clickInventory("admin-favorite-mark-0")
        clickShortcut()
        waitEnabled("admin-content", "admin-edit-configuration")
        bridge.favoritePage = { AdminDevicesPage(truncated, truncated.last().id, 1000) }
        clickInventory("admin-card-refresh")
        waitEnabled("admin-content", "admin-error")
        compose.onNodeWithTag("admin-error").assertTextEquals(adminErrorText("UNAVAILABLE"))
        waitEnabled("admin-content", "admin-selected")
        compose.onNodeWithTag("admin-selected").assertTextEquals("Устройство: " + bridge.device)
        assertCardDataRetired()
        waitEnabled("admin-content", "admin-favorites") // A truncated prefix is inconclusive.
        compose.runOnIdle {
            assertEquals(2, bridge.reads.count { it == "CONFIGURATION" })
            assertEquals(2, bridge.reads.count { it == "RUNTIME" })
        }
        bridge.favoritePage = null
        bridge.deny = AdminReadAction.RUNTIME
        clickInventory("admin-card-refresh")
        waitEnabled("admin-content", "admin-error")
        compose.onNodeWithTag("admin-error").assertTextEquals(adminErrorText("ACCESS_DENIED"))
        assertCardDataRetired()
        waitEnabled("admin-content", "admin-device-" + bridge.device)
        compose.onNodeWithTag("admin-device-" + bridge.device).assert(hasText("Статус неизвестен. Обновите карточку."))
        waitEnabled("admin-content", "admin-selected")
        compose.onNodeWithTag("admin-selected").assertTextEquals("Устройство: " + bridge.device)
        compose.runOnIdle {
            assertEquals(3, bridge.reads.count { it == "CONFIGURATION" })
            assertEquals(3, bridge.reads.count { it == "RUNTIME" })
            assertTrue(bridge.commands.isEmpty())
            assertEquals(0, bridge.webCalls.get())
        }
        bridge.deny = null
        val checks = AtomicInteger()
        val searches = bridge.searches.size
        bridge.beforeRuntime = {
            bridge.readStatus = { bridge.status.copy(busy = checks.incrementAndGet() == 1) }
        }
        clickInventory("admin-card-refresh")
        waitEnabled("admin-content", "admin-edit-configuration")
        compose.runOnIdle {
            assertEquals(2, checks.get())
            assertEquals(searches + 1, bridge.searches.size)
            assertEquals(4, bridge.reads.count { it == "CONFIGURATION" })
            assertEquals(4, bridge.reads.count { it == "RUNTIME" })
        }
        waitEnabled("admin-content", "admin-favorite-mark-0")
        compose.onNodeWithTag("admin-favorite-mark-0").assertIsOff()
        waitEnabled("admin-content", "admin-prefix")
        compose.onNodeWithTag("admin-prefix").assert(SemanticsMatcher.expectValue(
            SemanticsProperties.EditableText, AnnotatedString(bridge.device)))

        // A still-busy controller cannot authorize the next document read.
        val blockedChecks = AtomicInteger()
        bridge.readStatus = null
        bridge.favoritePage = {
            bridge.readStatus = {
                blockedChecks.incrementAndGet()
                bridge.status.copy(busy = true)
            }
            AdminDevicesPage(listOf(AdminDeviceRow(bridge.device, 4, 5, "")), "", 1000)
        }
        clickInventory("admin-card-refresh")
        waitEnabled("admin-content", "admin-error")
        compose.onNodeWithTag("admin-error").assertTextEquals(adminErrorText("BUSY"))
        assertCardDataRetired()
        compose.runOnIdle {
            assertEquals(4, blockedChecks.get())
            assertEquals(searches + 2, bridge.searches.size)
            assertEquals(4, bridge.reads.count { it == "CONFIGURATION" })
            assertEquals(4, bridge.reads.count { it == "RUNTIME" })
            assertTrue(bridge.commands.isEmpty())
        }
    }

    @Test fun favoritesRejectBusyForeignAndOverLimitChanges() {
        val ids = (0..MAX_ADMIN_FAVORITES).map { "synthetic-$it" }
        val rows = ids.map { AdminDeviceRow(it, 4, 5, "") }
        val empty = AdminUiModel(status = AdminUiStatus(8, AdminUiPhase.AUTHENTICATED),
            page = AdminDevicesPage(rows, "", 1000))
        val unavailable = listOf(empty.copy(working = true), empty.copy(status = empty.status.copy(busy = true)),
            empty.copy(issuesOnly = true), empty.copy(status = AdminUiStatus(9, AdminUiPhase.SIGNED_OUT)))
        unavailable.forEach { assertSame(it, it.markFavorite(ids.first(), true)) }
        assertSame(empty, empty.markFavorite("synthetic-foreign", true))
        val full = ids.fold(empty) { current, id -> current.markFavorite(id, true) }
        assertEquals(ids.dropLast(1), full.favorites)
        assertSame(full, full.markFavorite(ids.last(), true))
        assertSame(full, full.markFavorite(ids.first(), true))
        assertFalse(full.toString().contains(ids.first()))
        val otherPage = full.copy(page = null, favoritesOpen = true)
        val cleared = ids.fold(otherPage) { current, id -> current.markFavorite(id, false) }
        assertTrue(cleared.favorites.isEmpty())
        assertFalse(cleared.favoritesOpen)
    }

    @Test fun favoritesRejectLateAccountChange() {
        val bridge = Bridge()
        content(bridge, mutableStateOf(true))
        clickInventory("admin-favorite-mark-0")
        val pending = CompletableDeferred<AdminDevicesPage>()
        bridge.favoritePage = { pending.await() }
        clickShortcut()
        compose.waitUntil(5000) { bridge.searches.size == 2 }
        scroll("admin-content", "admin-favorites")
        compose.onNodeWithTag("admin-favorites").assertIsNotEnabled()
        bridge.status = bridge.status.copy(generation = 9)
        pending.complete(AdminDevicesPage(listOf(AdminDeviceRow(bridge.device, 3, 5, "")), "", 1000))
        compose.waitUntil(5000) { bridge.reads.count { it == "status" } == 2 }
        waitEnabled("admin-content", "admin-refresh")
        compose.onNodeWithTag("admin-favorites").assertDoesNotExist()
        clickInventory("admin-refresh")
        waitEnabled("admin-content", "admin-favorite-mark-0")
        compose.onNodeWithTag("admin-favorite-mark-0").assertIsOff()
        compose.runOnIdle {
            assertFalse(bridge.reads.contains("CONFIGURATION"))
            assertFalse(bridge.reads.contains("RUNTIME"))
            assertTrue(bridge.commands.isEmpty())
        }
        bridge.favoritePage = null
        bridge.cardDocument = AdminDocument(listOf("synthetic"), "Слой устройства",
            AdminPublicationRef(bridge.device, 5L, "b".repeat(64)), owner = bridge.owners.first())
        clickInventory("admin-favorite-mark-0")
        clickShortcut()
        waitEnabled("admin-content", "admin-runtime-summary")
        waitEnabled("admin-content", "admin-restore-device")
        val held = CompletableDeferred<Unit>()
        bridge.beforeRuntime = { held.await() }
        try {
            clickInventory("admin-card-refresh")
            compose.waitUntil(5000) { bridge.reads.count { it == "RUNTIME" } == 2 }
            scroll("admin-content", "admin-card-refresh")
            compose.onNodeWithTag("admin-card-refresh").assertIsNotEnabled()
            scroll("admin-content", "admin-refresh")
            compose.onNodeWithTag("admin-refresh").assertIsNotEnabled()
            assertCardDataRetired()
            scroll("admin-content", "admin-device-" + bridge.device)
            compose.onNodeWithTag("admin-device-" + bridge.device).assertIsNotEnabled()
                .assert(hasText("Статус неизвестен. Обновите карточку."))
            bridge.status = bridge.status.copy(generation = 10)
            held.complete(Unit)
            waitEnabled("admin-content", "admin-refresh")
            waitEnabled("admin-content", "admin-devices-unknown")
            assertCardDataRetired()
            compose.runOnIdle {
                assertEquals(2, bridge.reads.count { it == "CONFIGURATION" })
                assertEquals(2, bridge.reads.count { it == "RUNTIME" })
                assertEquals(5, bridge.searches.size)
                assertTrue(bridge.commands.isEmpty())
                assertEquals(0, bridge.logins.get())
                assertEquals(0, bridge.logouts.get())
            }
        } finally {
            held.complete(Unit)
        }

        // Even a brief wait for a just-finished read must recheck its owner.
        clickInventory("admin-refresh")
        waitEnabled("admin-content", "admin-device-" + bridge.device)
        val checks = AtomicInteger()
        bridge.beforeRuntime = {
            bridge.readStatus = {
                if (checks.incrementAndGet() == 1) bridge.status.copy(busy = true)
                else bridge.status.copy(generation = 11).also { bridge.status = it }
            }
        }
        clickInventory("admin-device-" + bridge.device)
        waitEnabled("admin-content", "admin-devices-unknown")
        assertCardDataRetired()
        compose.runOnIdle {
            assertEquals(2, checks.get())
            assertEquals(6, bridge.searches.size)
            assertEquals(3, bridge.reads.count { it == "CONFIGURATION" })
            assertEquals(3, bridge.reads.count { it == "RUNTIME" })
            assertTrue(bridge.commands.isEmpty())
        }
    }

    @Test fun explicitUserLookupKeepsOwnerAcrossPagesSearchAndRefreshUntilCleared() {
        val bridge = Bridge()
        val owner = bridge.owners.last()
        bridge.scopedDevices = listOf(bridge.device) + (0..31).map { "z_a-" + it.toString().padStart(2, '0') }
        bridge.cardDocument = AdminDocument(listOf("synthetic configuration"), "Конфигурация пользователя", owner = owner)
        val container = "admin-content"
        val row = "admin-device-" + bridge.device
        val input = compose.onNodeWithTag("admin-user-prefix")
        content(bridge, mutableStateOf(true))
        clickInventory("admin-favorite-mark-0")
        waitEnabled(container, "admin-favorites")
        waitEnabled(container, "admin-user-picker")
        compose.onNodeWithTag("admin-user-picker").assertTextEquals("Найти пользователя")
        input.assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(listOf("" to ""), bridge.searches.toList())
            assertTrue(bridge.userSearches.isEmpty())
        }
        clickInventory("admin-user-picker")
        waitEnabled(container, "admin-user-prefix")
        val tooLong = "x".repeat(44)
        input.performTextInput(tooLong)
        input.assert(SemanticsMatcher.expectValue(SemanticsProperties.EditableText, AnnotatedString(tooLong)))
        input.performImeAction()
        compose.onNodeWithTag("admin-user-prefix-error", useUnmergedTree = true)
            .assertTextContains("До 43 знаков", substring = true)
        scroll(container, "admin-user-search")
        compose.onNodeWithTag("admin-user-search").assertIsNotEnabled()
        waitEnabled(container, "admin-user-prefix")
        input.performTextReplacement("Op%")
        input.performImeAction()
        compose.onNodeWithTag("admin-user-prefix-error", useUnmergedTree = true)
            .assertTextContains("Латинские буквы", substring = true)
        compose.runOnIdle { assertTrue(bridge.userSearches.isEmpty()) }

        waitEnabled(container, "admin-user-prefix")
        input.performTextReplacement("missing")
        clickInventory("admin-user-search")
        waitEnabled(container, "admin-users-empty")
        waitEnabled(container, "admin-user-prefix")
        input.performClick().performTextReplacement("oP_")
        compose.runOnIdle { assertEquals(listOf("" to "missing"), bridge.userSearches.toList()) }
        input.performImeAction()
        waitEnabled(container, "admin-user-0")
        compose.onNodeWithTag("admin-user-0").assertTextEquals(bridge.owners.first())
        clickInventory("admin-user-next")
        waitEnabled(container, "admin-user-0")
        compose.onNodeWithTag("admin-user-0").assertTextEquals(owner)
        compose.runOnIdle {
            assertEquals(listOf("" to "missing", "" to "oP_", bridge.owners[31] to "oP_"), bridge.userSearches.toList())
            assertTrue(bridge.scopedSearches.isEmpty())
        }
        clickInventory("admin-user-0")
        waitEnabled(container, "admin-user-scope")
        compose.onNodeWithTag("admin-user-scope").assertTextEquals(owner)
        waitEnabled(container, "admin-user-picker")
        compose.onNodeWithTag("admin-user-picker").assertTextEquals("Найти пользователя")
        input.assertDoesNotExist()
        clickInventory("admin-devices-next")
        waitEnabled(container, "admin-device-z_a-31")
        waitEnabled(container, "admin-prefix")
        compose.onNodeWithTag("admin-prefix").performTextInput("SYN")
        compose.onNodeWithTag("admin-prefix").performImeAction()
        waitEnabled(container, row)
        compose.onNodeWithTag(row).assert(hasText("Устройство пользователя"))
        clickInventory("admin-refresh")
        waitEnabled(container, row)
        assertNoInventoryNode(hasTestTag("admin-favorites") or hasTestTag("admin-favorite-open-0"))
        clickInventory(row)
        waitEnabled(container, "admin-runtime-summary")
        clickInventory("admin-card-refresh")
        waitEnabled(container, "admin-runtime-summary")
        compose.runOnIdle {
            assertEquals(listOf("" to ""), bridge.searches.toList())
            assertEquals(listOf(
                Triple(owner, "", ""), Triple(owner, "z_a-30", ""),
                Triple(owner, "", "SYN"), Triple(owner, "", "SYN"),
                Triple(owner, "", bridge.device), Triple(owner, "", bridge.device),
            ), bridge.scopedSearches.toList())
            assertEquals(listOf("OWNER_DEVICES", "CONFIGURATION", "RUNTIME", "OWNER_DEVICES", "CONFIGURATION", "RUNTIME"),
                bridge.reads.filterNot { it == "status" }.takeLast(6))
        }
        clickInventory("admin-user-clear")
        waitEnabled(container, row)
        assertNoInventoryNode(hasTestTag("admin-user-scope") or hasTestTag("admin-user-clear") or hasTestTag("admin-selected"))
        assertCardDataRetired()
        compose.runOnIdle {
            assertEquals(listOf("" to "", "" to ""), bridge.searches.toList())
            assertEquals(3, bridge.userSearches.size)
            assertEquals(6, bridge.scopedSearches.size)
            assertTrue(bridge.commands.isEmpty())
        }

        // A refresh begun for one owner cannot become an unfiltered read when
        // status reports a different, already authenticated administrative session.
        bridge.scopedDevices = listOf(bridge.device)
        clickInventory("admin-user-picker")
        waitEnabled(container, "admin-user-prefix")
        input.performTextReplacement(owner)
        clickInventory("admin-user-search")
        clickInventory("admin-user-0")
        waitEnabled(container, "admin-user-scope")
        compose.onNodeWithTag("admin-user-scope").assertTextEquals(owner)
        waitEnabled(container, row)
        val readsBeforeRefresh = compose.runOnIdle {
            assertEquals("" to owner, bridge.userSearches.last())
            assertEquals(Triple(owner, "", ""), bridge.scopedSearches.last())
            assertEquals(7, bridge.scopedSearches.size)
            bridge.status = bridge.status.copy(generation = 9)
            bridge.reads.size
        }
        clickInventory("admin-refresh")
        waitEnabled(container, "admin-devices-unknown")
        assertNoInventoryNode(hasTestTag("admin-user-scope") or hasTestTag("admin-user-clear") or
            hasTestTag("admin-user-0") or hasTestTag("admin-favorites") or hasTestTag(row) or hasText(owner))
        compose.runOnIdle {
            val checks = bridge.reads.drop(readsBeforeRefresh)
            assertTrue(checks.isNotEmpty() && checks.all { it == "status" })
            assertEquals(listOf("" to "", "" to ""), bridge.searches.toList())
            assertEquals(4, bridge.userSearches.size)
            assertEquals(7, bridge.scopedSearches.size)
            assertTrue(bridge.commands.isEmpty())
        }
    }

    @Test fun userScopeRejectsChangedOwnersAndDenialsAndCancelsLookupAtLogout() {
        val bridge = Bridge()
        val owner = bridge.owners.last()
        val container = "admin-content"
        val row = "admin-device-" + bridge.device
        val input = compose.onNodeWithTag("admin-user-prefix")
        val exact = Triple(owner, "", bridge.device)
        bridge.cardDocument = AdminDocument(listOf("synthetic configuration"), "Конфигурация пользователя", owner = owner)
        content(bridge, mutableStateOf(true))
        clickInventory("admin-user-picker")
        waitEnabled(container, "admin-user-prefix")
        input.performTextReplacement(owner)
        clickInventory("admin-user-search")
        clickInventory("admin-user-0")
        clickInventory(row)
        waitEnabled(container, "admin-runtime-summary")
        bridge.cardDocument = AdminDocument(listOf("other synthetic copy"), "Другая конфигурация", owner = bridge.owners.first())
        clickInventory("admin-card-refresh")
        waitEnabled(container, "admin-error")
        compose.onNodeWithTag("admin-error").assertTextEquals(adminErrorText("INVALID_REPLY"))
        waitEnabled(container, "admin-devices-unknown")
        waitEnabled(container, "admin-user-scope")
        compose.onNodeWithTag("admin-user-scope").assertTextEquals(owner)
        assertCardDataRetired()
        assertNoInventoryNode(hasTestTag(row) or hasText("Другая конфигурация"))
        compose.runOnIdle {
            assertEquals(listOf("" to owner), bridge.userSearches.toList())
            assertEquals(listOf(Triple(owner, "", ""), exact, exact), bridge.scopedSearches.toList())
            assertEquals(listOf("OWNER_DEVICES", "CONFIGURATION", "RUNTIME", "OWNER_DEVICES", "CONFIGURATION"),
                bridge.reads.filterNot { it == "status" }.takeLast(5))
            assertEquals(listOf("" to ""), bridge.searches.toList())
        }

        // Even after the bad card the next explicit refresh must still carry the owner.
        bridge.deny = AdminReadAction.OWNER_DEVICES
        clickInventory("admin-refresh")
        waitEnabled(container, "admin-error")
        compose.onNodeWithTag("admin-error").assertTextEquals(adminErrorText("ACCESS_DENIED"))
        waitEnabled(container, "admin-devices-unknown")
        assertNoInventoryNode(hasTestTag("admin-user-scope") or hasTestTag("admin-user-clear") or
            hasTestTag("admin-user-0") or hasTestTag("admin-selected") or hasTestTag(row))
        compose.runOnIdle {
            assertEquals(Triple(owner, "", ""), bridge.scopedSearches.last())
            assertEquals(4, bridge.scopedSearches.size)
            assertEquals(listOf("" to ""), bridge.searches.toList())
            assertEquals(1, bridge.reads.count { it == "RUNTIME" })
        }

        bridge.deny = null
        bridge.signOutOnLogout = true
        clickInventory("admin-user-picker")
        waitEnabled(container, "admin-user-prefix")
        input.assert(SemanticsMatcher.expectValue(SemanticsProperties.EditableText, AnnotatedString("")))
        val held = CompletableDeferred<AdminUsersPage>()
        bridge.heldUsers = held
        try {
            clickInventory("admin-user-search")
            compose.waitUntil(5000) { bridge.userSearches.size == 2 }
            scroll(container, "admin-user-search")
            compose.onNodeWithTag("admin-user-search").assertIsNotEnabled()
            scroll(container, "admin-user-prefix")
            input.assertIsNotEnabled()
            clickInventory("admin-logout")
            waitEnabled(container, "admin-login")
            compose.waitUntil(5000) { bridge.cancelled.get() == 1 }
            held.complete(AdminUsersPage(listOf(owner), "", 1000))
            assertNoInventoryNode(hasTestTag("admin-user-picker") or hasTestTag("admin-user-0") or
                hasTestTag("admin-user-scope") or hasTestTag("admin-user-prefix") or hasText(owner))
            compose.runOnIdle {
                assertEquals(listOf("" to owner, "" to ""), bridge.userSearches.toList())
                assertEquals(listOf("" to ""), bridge.searches.toList())
                assertEquals(4, bridge.scopedSearches.size)
                assertEquals(1, bridge.logouts.get())
                assertEquals(0, bridge.logins.get())
                assertTrue(bridge.commands.isEmpty())
            }
        } finally {
            held.complete(AdminUsersPage(emptyList(), "", 1000))
        }
    }

    @Test fun explicitNativeSearchKeepsPrefixAcrossPagesAndForgetsItOnForegroundLoss() {
        val bridge=Bridge();content(bridge,mutableStateOf(true))
        val container="admin-content"
        waitEnabled(container,"admin-prefix")
        compose.onNodeWithTag("admin-prefix").performTextInput("Z_A")
        compose.runOnIdle {assertEquals(listOf("" to ""),bridge.searches.toList())}
        compose.onNodeWithTag("admin-prefix").performImeAction()
        scroll(container, "admin-prefix")
        compose.onNodeWithTag("admin-prefix").assertIsNotFocused()
        waitEnabled(container,"admin-devices-next")
        compose.onNodeWithTag("admin-devices-next").performClick()
        waitEnabled(container,"admin-device-z_a-32")
        compose.runOnIdle {assertEquals(listOf("" to "","" to "Z_A","z_a-31" to "Z_A"),bridge.searches.toList())}
        compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        // Distinguish a missing foreground read from a rendering/scroll failure.
        compose.waitUntil(5000) { bridge.searches.size >= 4 }
        compose.runOnIdle {
            assertEquals(listOf("" to "", "" to "Z_A", "z_a-31" to "Z_A", "" to ""), bridge.searches.toList())
        }
        compose.onNodeWithTag("admin-status").assertIsDisplayed()
        waitEnabled(container,"admin-device-"+bridge.device)
        compose.onNodeWithTag("admin-device-"+bridge.device).assertIsDisplayed()
        scroll(container,"admin-prefix")
        compose.onNodeWithTag("admin-prefix").assertIsNotFocused()
        compose.onNodeWithTag("admin-prefix").assert(SemanticsMatcher.expectValue(SemanticsProperties.EditableText,AnnotatedString("")))
        compose.runOnIdle {assertEquals("" to "",bridge.searches.last())}
    }
    @Test fun routeLookupThenConfirmedSealCarriesExactPendingDocumentAndCasWithoutPublication() {
        val bridge=Bridge();content(bridge,mutableStateOf(true));open(bridge)
        input(bridge.text)
        compose.runOnIdle {assertEquals(listOf(Kind.OPEN),bridge.commands.map {it.kind})}
        editorScroll("editor-check-outcome");compose.onNodeWithTag("editor-check-outcome").performClick()
        waitEnabled("editor-content","editor-seal-pending");input(bridge.text)
        editorScroll("editor-seal-pending");compose.onNodeWithTag("editor-seal-pending").performClick()
        compose.runOnIdle {assertEquals(listOf(Kind.OPEN,Kind.CHECK_OUTCOME),bridge.commands.map {it.kind})}
        compose.onNodeWithTag("editor-seal-cancel").performClick()
        editorScroll("editor-seal-pending");compose.onNodeWithTag("editor-seal-pending").performClick()
        compose.onNodeWithTag("editor-seal-confirm").performClick()
        phase("Локальные изменения ещё не опубликованы");input(bridge.text)
        compose.runOnIdle {
            assertEquals(listOf(Kind.OPEN,Kind.CHECK_OUTCOME,Kind.SEAL_PENDING),bridge.commands.map {it.kind})
            for(command in bridge.commands.drop(1)) {
                assertEquals("document-9",command.binding);assertEquals(9L,command.localRevision)
                assertEquals(bridge.operation,command.operationBinding);assertEquals(bridge.device,command.device)
                assertTrue(command.pages.isEmpty());assertTrue(command.reviewBinding.isEmpty());assertEquals(0L,command.reviewDeadline)
            }
            assertEquals(0,bridge.logins.get());assertEquals(0,bridge.logouts.get())
        }
        editorScroll("editor-back");compose.onNodeWithTag("editor-back").performClick();waitNode("admin-title")
        compose.runOnIdle {assertEquals(3,bridge.commands.size)}
        compose.onNodeWithTag("editor-seal-dialog").assertDoesNotExist()
    }

    @Test fun busyLookupStopAndRapidResumeDropLateSealPermissionWithoutAutomaticReplay() {
        val bridge=Bridge();val mounted=mutableStateOf(true);val held=CompletableDeferred<AdminEditorModel>()
        bridge.intercept={command->if(command.kind==Kind.CHECK_OUTCOME)try {held.await()}
            catch(error:CancellationException){bridge.cancelled.incrementAndGet();throw error}else bridge.normal(command)}
        content(bridge,mounted);open(bridge)
        editorScroll("editor-check-outcome");compose.onNodeWithTag("editor-check-outcome").performClick()
        compose.waitUntil(5000) {bridge.commands.count {it.kind==Kind.CHECK_OUTCOME}==1}
        editorScroll("editor-check-outcome");compose.onNodeWithTag("editor-check-outcome").assertIsNotEnabled()
        compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        compose.waitUntil(5000) {bridge.cancelled.get()==1}
        held.complete(bridge.prepared(seal=true,body="late private synthetic body"))
        val before=bridge.reads.count {it=="devices"}
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        waitEnabled("admin-content","admin-device-${bridge.device}")
        compose.waitUntil(5000) {bridge.reads.count {it=="devices"}>before}
        compose.onNodeWithTag("editor-title").assertDoesNotExist();compose.onNodeWithTag("editor-seal-dialog").assertDoesNotExist()
        compose.onNodeWithText("late private synthetic body").assertDoesNotExist()
        compose.runOnIdle {mounted.value=false};compose.waitForIdle()
        compose.runOnIdle {mounted.value=true}
        waitEnabled("admin-content","admin-device-${bridge.device}")
        compose.runOnIdle {assertEquals(listOf(Kind.OPEN,Kind.CHECK_OUTCOME),bridge.commands.map {it.kind})}
        open(bridge);input(bridge.text)
        compose.runOnIdle {assertEquals(listOf(Kind.OPEN,Kind.CHECK_OUTCOME,Kind.OPEN),bridge.commands.map {it.kind})}
    }

    @Test fun inventoryWithdrawalDiscardsDetailsAndShortcutsWithoutSigningOut() {
        val bridge = Bridge()
        val panel = "admin-content"
        val row = "admin-device-" + bridge.device
        compose.setContent { MaterialTheme { AdminRoute(bridge) } }
        for (denied in listOf(false, true)) {
            if (denied) {
                bridge.rootPage = null
                clickInventory("admin-refresh")
            }
            clickInventory("admin-favorite-mark-0")
            waitEnabled(panel, "admin-favorites")
            clickInventory(row)
            waitEnabled(panel, "admin-edit-configuration")
            val previous = bridge.reads.toList()
            if (denied) bridge.deny = AdminReadAction.DEVICES
            else bridge.rootPage = AdminDevicesPage(emptyList(), "", 1000)
            clickInventory("admin-refresh")
            val result = if (denied) "admin-devices-unknown" else "admin-devices-empty"
            waitEnabled(panel, result)
            if (denied) {
                waitEnabled(panel, "admin-error")
                compose.onNodeWithTag("admin-error").assertTextEquals(adminErrorText("ACCESS_DENIED"))
            }
            assertCardDataRetired()
            assertNoInventoryNode(hasTestTag(row) or hasTestTag("admin-selected") or
                hasTestTag("admin-favorites") or hasTestTag("admin-card-refresh"))
            waitEnabled(panel, "admin-refresh")
            waitEnabled(panel, "admin-logout")
            assertEquals(previous + listOf("status", "devices"), bridge.reads.toList())
            assertEquals(0, bridge.logins.get())
            assertEquals(0, bridge.logouts.get())
            assertTrue(bridge.commands.isEmpty())
        }
    }

    @Test fun retiredServiceRequiresAnExplicitReturnInsteadOfRetryingLogin() {
        val current = mutableStateOf(Bridge())
        compose.setContent {
            val bridge = current.value
            key(bridge) { MaterialTheme { AdminRoute(bridge) } }
        }
        // Lose the selection on refresh, before a protected read, or during
        // recovery after a failed read. None may fall back to another service.
        for (stage in listOf("refresh", "before", "after")) {
            val bridge = if (stage == "refresh") current.value else Bridge().also { next ->
                compose.runOnIdle { current.value = next }
                compose.waitForIdle()
            }
            clickInventory("admin-device-" + bridge.device)
            waitEnabled("admin-content", "admin-edit-configuration")
            val previous = bridge.reads.toList()
            val expected = previous + if (stage == "after") listOf("status", "status") else listOf("status")
            if (stage == "after") {
                bridge.readAccess = {
                    bridge.readStatus = { throw AdminUiFailure("SERVICE_CHANGED") }
                    throw AdminUiFailure("TRANSPORT")
                }
            } else {
                bridge.readStatus = { throw AdminUiFailure("SERVICE_CHANGED") }
            }
            clickInventory(if (stage == "refresh") "admin-refresh" else "admin-card-access")
            waitNode("admin-reason")
            val attempted = if (stage == "after") listOf(bridge.device) else emptyList()
            assertEquals(attempted, bridge.accessReads.toList())
            assertTrue(bridge.dispatched.isEmpty())
            compose.onNodeWithTag("admin-status").assertTextEquals("Выбор сервиса устарел")
            compose.onNodeWithTag("admin-reason").assertTextEquals(adminErrorText("SERVICE_CHANGED"))
            compose.onNodeWithTag("admin-back").assertIsEnabled()
            for (tag in listOf("admin-selected", "admin-card-refresh", "admin-refresh", "admin-login",
                "admin-logout", "admin-browser", "admin-full-web", "admin-invitations", "admin-edit-configuration"))
                compose.onNodeWithTag(tag).assertDoesNotExist()
            assertEquals(expected, bridge.reads.toList())
            assertEquals(0, bridge.logins.get())
            assertEquals(0, bridge.logouts.get())
            assertEquals(0, bridge.webCalls.get())
            assertTrue(bridge.commands.isEmpty())
        }
    }

    @Test fun browserResumeWithoutStopRefreshesOnlyPendingLogin() {
        val bridge = Bridge().apply { status = AdminUiStatus(8, AdminUiPhase.BROWSER) }
        val browserCalls = AtomicInteger()
        val guarded = object : AdminUiBridge by bridge {
            override suspend fun browser(generation: Long): AdminBrowserLaunch {
                browserCalls.incrementAndGet()
                error("unexpected_browser")
            }
        }
        compose.setContent { MaterialTheme { AdminRoute(guarded) } }
        val scenario = compose.activityRule.scenario
        val panel = "admin-content"
        val row = "admin-device-${bridge.device}"
        waitEnabled(panel, "admin-browser")
        assertEquals(listOf("status"), bridge.reads.toList())

        // An ordinary stop/start already performs a foreground read.
        scenario.moveToState(Lifecycle.State.CREATED)
        scenario.moveToState(Lifecycle.State.RESUMED)
        compose.waitUntil(5000) { bridge.reads.size >= 2 }
        waitEnabled(panel, "admin-browser")
        assertEquals(listOf("status", "status"), bridge.reads.toList())

        // The callback can have been accepted while the token exchange is still running.
        scenario.moveToState(Lifecycle.State.STARTED)
        val exchanging = AtomicBoolean(true)
        bridge.status = AdminUiStatus(8, AdminUiPhase.AUTHENTICATED)
        bridge.readStatus = {
            if (exchanging.getAndSet(false)) AdminUiStatus(8, AdminUiPhase.BROWSER, busy = true)
            else bridge.status
        }
        scenario.moveToState(Lifecycle.State.RESUMED)
        waitEnabled(panel, row)
        val complete = listOf("status", "status", "status", "status", "devices")
        assertEquals(complete, bridge.reads.toList())
        assertEquals(listOf("" to ""), bridge.searches.toList())

        // Pausing an already authenticated screen must not refresh or reset its inventory.
        scenario.moveToState(Lifecycle.State.STARTED)
        scenario.moveToState(Lifecycle.State.RESUMED)
        waitEnabled(panel, row)
        assertEquals(complete, bridge.reads.toList())

        // An unrelated successful login cannot inherit this login's automatic read.
        scenario.moveToState(Lifecycle.State.CREATED)
        bridge.status = AdminUiStatus(9, AdminUiPhase.BROWSER)
        scenario.moveToState(Lifecycle.State.RESUMED)
        waitEnabled(panel, "admin-browser")
        scenario.moveToState(Lifecycle.State.STARTED)
        bridge.status = AdminUiStatus(10, AdminUiPhase.AUTHENTICATED)
        scenario.moveToState(Lifecycle.State.RESUMED)
        waitEnabled(panel, "admin-devices-unknown")
        assertEquals(complete + listOf("status", "status"), bridge.reads.toList())
        assertEquals(0, browserCalls.get())
        assertEquals(0, bridge.logins.get())
        assertEquals(0, bridge.logouts.get())
        assertEquals(0, bridge.webCalls.get())
        assertTrue(bridge.commands.isEmpty())
    }

    @Test fun browserAndServicePanelDropLateRepliesAcrossPauseAndResume() {
        val inventory = Bridge().apply { status = AdminUiStatus(8, AdminUiPhase.BROWSER) }
        val panelReply = CompletableDeferred<Unit>()
        val browserReply = CompletableDeferred<Unit>()
        val panelReturned = AtomicBoolean()
        val browserReturned = AtomicBoolean()
        val firstBrowserJob = AtomicReference<Job?>(null)
        val panelDispatches = AtomicInteger()
        val browserCalls = AtomicInteger()
        // Intentionally invalid targets make reaching either real launcher observable
        // as BROWSER_UNAVAILABLE, without ever starting a browser.
        val bridge = object : AdminUiBridge by inventory {
            override val servicePortal: Boolean
                get() {
                    panelDispatches.incrementAndGet()
                    return true
                }

            override suspend fun webPanel(): String {
                inventory.webCalls.incrementAndGet()
                panelReply.await()
                panelReturned.set(true)
                return "invalid-origin"
            }

            override suspend fun browser(generation: Long): AdminBrowserLaunch {
                check(generation == inventory.status.generation)
                if (browserCalls.incrementAndGet() == 1) {
                    // AdminRoute calls browser directly in execute's launch. The
                    // bridge returns before that job clears working in finally.
                    firstBrowserJob.set(checkNotNull(currentCoroutineContext()[Job]))
                }
                browserReply.await()
                browserReturned.set(true)
                return AdminBrowserLaunch("invalid-login", Long.MAX_VALUE)
            }
        }
        compose.setContent { MaterialTheme { AdminRoute(bridge) } }
        val scenario = compose.activityRule.scenario
        val panel = "admin-content"
        clickInventory("admin-full-web")
        compose.waitUntil(5000) { inventory.webCalls.get() == 1 }
        scenario.moveToState(Lifecycle.State.STARTED)
        panelReply.complete(Unit)
        compose.waitUntil(5000) { panelReturned.get() }
        scenario.onActivity { assertEquals(Lifecycle.State.STARTED, it.lifecycle.currentState) }
        scenario.moveToState(Lifecycle.State.RESUMED)
        waitEnabled(panel, "admin-browser")
        assertEquals(0, panelDispatches.get())
        compose.onNodeWithTag("admin-error").assertDoesNotExist()

        val browser = compose.onNodeWithTag("admin-browser")
        browser.assertIsDisplayed().assertIsEnabled().performClick()
        compose.waitUntil(5000) { browserCalls.get() == 1 && firstBrowserJob.get() != null }
        val pending = checkNotNull(firstBrowserJob.get())
        browser.assertIsDisplayed().assertIsNotEnabled()
        assertTrue(pending.isActive)
        val reads = inventory.reads.toList()
        scenario.moveToState(Lifecycle.State.STARTED)
        scenario.onActivity { assertEquals(Lifecycle.State.STARTED, it.lifecycle.currentState) }
        scenario.moveToState(Lifecycle.State.RESUMED)
        scenario.onActivity {
            assertEquals(Lifecycle.State.RESUMED, it.lifecycle.currentState)
            assertTrue(browserReply.complete(Unit))
        }
        compose.waitUntil(5000) { pending.isCompleted }
        assertFalse(pending.isCancelled)
        assertTrue(browserReturned.get())
        compose.onNodeWithTag(panel).assertExists()
        browser.assertIsDisplayed().assertIsEnabled()
        assertEquals(reads, inventory.reads.toList())
        compose.onNodeWithTag("admin-error").assertDoesNotExist()
        assertEquals(1, inventory.webCalls.get())
        assertEquals(1, browserCalls.get())

        // Fresh explicit taps still reach both validators in this visit.
        browser.performClick()
        waitEnabled(panel, "admin-error")
        compose.onNodeWithTag("admin-error").assertTextEquals(adminErrorText("BROWSER_UNAVAILABLE"))
        assertEquals(2, browserCalls.get())
        assertEquals(reads + "status", inventory.reads.toList())
        clickInventory("admin-full-web")
        waitEnabled(panel, "admin-full-web")
        assertEquals(2, inventory.webCalls.get())
        assertEquals(1, panelDispatches.get())
        waitEnabled(panel, "admin-error")
        compose.onNodeWithTag("admin-error").assertTextEquals(adminErrorText("BROWSER_UNAVAILABLE"))
    }

    @Test fun failedLookupRetainsLocalTextAndWebFallbackWhileReauthenticationClearsOnlyUiRam() {
        val bridge=Bridge();val reauthenticate=AtomicBoolean(false)
        bridge.intercept={command->if(command.kind==Kind.CHECK_OUTCOME)
            throw AdminUiFailure(if(reauthenticate.get())"REAUTHENTICATE" else "TRANSPORT") else bridge.normal(command)}
        content(bridge,mutableStateOf(true));open(bridge)
        editorScroll("editor-check-outcome");compose.onNodeWithTag("editor-check-outcome").performClick()
        phase("Редактор временно недоступен");input(bridge.text)
        editorScroll("editor-error");compose.onNodeWithTag("editor-error").assertTextEquals(adminEditorErrorText("TRANSPORT"))
        editorScroll("editor-full-web");compose.onNodeWithTag("editor-full-web").assertIsEnabled().performClick()
        compose.waitUntil(5000) {bridge.webCalls.get()==1}
        phase("Редактор временно недоступен");input(bridge.text)
        waitEnabled("editor-content","editor-back");compose.onNodeWithTag("editor-back").performClick();waitNode("admin-title")
        compose.runOnIdle {reauthenticate.set(true)}
        open(bridge)
        editorScroll("editor-check-outcome");compose.onNodeWithTag("editor-check-outcome").performClick()
        waitNode("admin-title")
        compose.onNodeWithTag("admin-status").assertTextEquals("Административная сессия истекла. Войдите снова.")
        compose.onNodeWithTag("editor-title").assertDoesNotExist();compose.onNodeWithTag("editor-page-input").assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(listOf(Kind.OPEN,Kind.CHECK_OUTCOME,Kind.OPEN,Kind.CHECK_OUTCOME),bridge.commands.map {it.kind})
            assertEquals(1,bridge.webCalls.get());assertEquals(0,bridge.logins.get());assertEquals(0,bridge.logouts.get())
        }
    }
}
