package io.syn443.android

import android.view.View
import android.view.ViewGroup
import android.view.inspector.WindowInspector
import androidx.activity.ComponentActivity
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.geometry.Rect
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
import io.syn443.identity.Identity
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong

/** Exercise the real inventory and dialog across Activity stops with a local controller. */
class AdminInvitationReturnTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    private fun digest(n: Int) = Identity.encode(ByteArray(32) { (it + n).toByte() })
    private val owner = digest(1)
    private val fingerprint = digest(2)
    private val now = AtomicLong(100L)
    private val deadline = 120_100L
    private val generation = AtomicLong(9L)
    private val pages = CopyOnWriteArrayList<Long>()
    private val commands = CopyOnWriteArrayList<AdminInviteCommand>()
    private val visits = CopyOnWriteArrayList<Pair<Long, String>>()
    private val retired = CopyOnWriteArrayList<Pair<Long, String>>()

    private val device = digest(4)
    private var completed = false
    private val reads = CopyOnWriteArrayList<String>()
    private val row = AdminDeviceRow(device, 3, 7, "Получен отчёт")
    private val reference = AdminPublicationRef(device, 7, "a".repeat(64))
    private var accounts = AdminUsersPage(listOf(owner), "", 1_000)
    private var scoped = AdminDevicesPage(listOf(row), "", 1_000)
    private var documentOwner = owner
    private var onRead: suspend (String) -> Unit = {}
    private var busyOnce = false

    private suspend fun read(kind: String) {
        reads.add(kind)
        onRead(kind)
    }

    private val inventory = object : AdminUiBridge {
        override suspend fun status(): AdminUiStatus {
            val busy = busyOnce
            busyOnce = false
            return AdminUiStatus(generation.get(), AdminUiPhase.AUTHENTICATED, busy)
        }

        override suspend fun devices(generation: Long, after: String, prefix: String): AdminDevicesPage {
            check(after.isEmpty() && prefix.isEmpty())
            pages.add(generation)
            return AdminDevicesPage(emptyList(), "", 1_000)
        }

        override suspend fun invitation(generation: Long, screen: String, command: AdminInviteCommand): AdminInviteView {
            commands.add(command)
            visits.add(generation to screen)
            AdminInvitationIpc.request(command)
            val id = digest(generation.toInt())
            val expires = 1_800_000_000L
            val handle = generation.toString(16).padStart(32, '0')
            val result = when (command.action) {
                "resolve" -> {
                    check(command.owner == owner && command.grant.isEmpty() && command.minutes == 10)
                    AdminInviteView("review", owner, expires, deadline, handle, "fixture", 7, grantHash = digest(3))
                }
                "issue" -> {
                    check(command.handle == handle)
                    val link = "syn443://enroll/v1?service=fixture&origin=https%3A%2F%2Fservice.example.invalid" +
                        "&code=" + digest(20 + generation.toInt()) + "&bootstrap=a.b.c"
                    AdminInviteView("issued", owner, expires, deadline, id = id, version = 1, link = link)
                }
                "get" -> {
                    check(command.id == id)
                    if (completed) AdminInviteView("completed", owner, expires, 0,
                        id = id, version = 4, thumbprint = fingerprint, device = device)
                    else AdminInviteView("pending_approval", owner, expires, deadline, "2".repeat(32),
                        id = id, version = 2, thumbprint = fingerprint)
                }
                else -> error("unexpected_invitation_action")
            }
            AdminInvitationIpc.encode(result).fill(0)
            return result
        }

        override suspend fun discardInvitation(generation: Long, screen: String) {
            retired.add(generation to screen)
        }

        override suspend fun login(generation: Long): Boolean = error("unexpected_login")
        override suspend fun logout(generation: Long): Boolean = error("unexpected_logout")
        override suspend fun browser(generation: Long): AdminBrowserLaunch = error("unexpected_browser")
        override suspend fun callback(raw: String): Unit = error("unexpected_callback")
        override suspend fun users(generation: Long, after: String, prefix: String): AdminUsersPage {
            assertTrue(completed && generation == 9L && after.isEmpty() && prefix == owner)
            read("users")
            return accounts
        }

        override suspend fun devicesForOwner(generation: Long, owner: String, after: String, prefix: String): AdminDevicesPage {
            assertTrue(completed && generation == 9L && after.isEmpty() && prefix == device)
            assertEquals(this@AdminInvitationReturnTest.owner, owner)
            read("devices")
            return scoped
        }

        override suspend fun document(generation: Long, action: AdminReadAction, target: String): AdminDocument {
            assertTrue(completed && generation == 9L && target == device)
            read(action.name)
            return when (action) {
                AdminReadAction.CONFIGURATION -> AdminDocument(listOf("config"), "Проверенная конфигурация",
                    publicationRef = reference, owner = documentOwner, issuedRevision = 3)
                AdminReadAction.RUNTIME -> AdminDocument(listOf("report"), "Проверенный отчёт")
                else -> error("unexpected_document")
            }
        }

        override suspend fun publication(generation: Long, reference: AdminPublicationRef): AdminPublicationInfo {
            assertEquals(9L, generation)
            assertEquals(this@AdminInvitationReturnTest.reference, reference)
            read("publication")
            return AdminPublicationInfo(reference, digest(8), 1_700_000_000_000L)
        }

        override suspend fun webPanel(): String = error("unexpected_panel")
    }

    private fun node(tag: String) = compose.onNodeWithTag("admin-invite-$tag")
    private fun await(tag: String) = compose.waitUntil(10_000) {
        compose.onAllNodesWithTag("admin-invite-$tag").fetchSemanticsNodes(atLeastOneRootRequired = false).size == 1
    }
    private fun click(tag: String) = compose.clickInvitationButton(tag)
    private val taps = mutableMapOf<String, () -> Unit>()
    private fun handler(tag: String): () -> Unit {
        node(tag).performScrollTo().assertIsDisplayed().assertIsEnabled().assertHasClickAction()
        return compose.runOnIdle { taps.getValue("admin-invite-$tag") }
    }
    private fun assertActions(vararg expected: String) {
        compose.waitForIdle()
        assertEquals(expected.toList(), commands.map { it.action })
    }

    private fun enter() {
        enter(compose.activity)
        expectInvitationForm()
    }

    private fun enter(activity: ComponentActivity) {
        // The previous secure dialog may release the window after its IO cleanup has started.
        compose.waitUntil(10_000) { compose.runOnIdle { activity.hasWindowFocus() } }
        compose.onNodeWithTag("admin-content").performScrollToNode(hasTestTag("admin-invitations"))
        compose.onNodeWithTag("admin-invitations").assertIsDisplayed().assertIsEnabled().assertHasClickAction().performClick()
    }

    private fun expectInvitationForm() {
        compose.invitationField(compose.activity, "owner", "")
        for (tag in listOf("qr", "copy", "pair", "reference", "status", "issue", "approve"))
            node(tag).assertDoesNotExist()
    }

    // A dialog can already expose its tags while the owner edit, IME or review
    // is still changing the layout. Observe the actual page before one press.
    private fun await(tag: String, evidence: SemanticsMatcher) {
        val action = hasTestTag("admin-invite-$tag") and isEnabled() and hasClickAction()
        var previous: Rect? = null
        compose.waitUntil(10_000) {
            val button = compose.onAllNodes(action).fetchSemanticsNodes(atLeastOneRootRequired = false).singleOrNull()
            if (button == null || compose.onAllNodes(evidence).fetchSemanticsNodes(atLeastOneRootRequired = false).size != 1) {
                previous = null
                return@waitUntil false
            }
            val bounds = button.boundsInWindow
            if (bounds.isEmpty || bounds.height + 1f < button.size.height || bounds.width + 1f < button.size.width) {
                previous = null
                node(tag).performScrollTo()
                return@waitUntil false
            }
            val steady = bounds == previous
            previous = bounds
            steady
        }
    }

    // A stable boundsInWindow does not mean the IME has released the dialog.
    // Called on Main by clickInvitationButton within its existing touch budget.
    private fun editorClosed(): Boolean {
        fun ready(view: View): Boolean =
            if (view is DialogWindowProvider) {
                view.isAttachedToWindow && view.isShown && view.hasWindowFocus() && !view.isLayoutRequested &&
                    ViewCompat.getRootWindowInsets(view)?.isVisible(WindowInsetsCompat.Type.ime()) == false
            } else view is ViewGroup && (0 until view.childCount).any { ready(view.getChildAt(it)) }
        return WindowInspector.getGlobalWindowViews().count(::ready) == 1
    }

    private val enteredOwner = SemanticsMatcher.expectValue(SemanticsProperties.EditableText, AnnotatedString(owner))

    private fun ownerField(expected: Long, before: Int): SemanticsNodeInteraction {
        assertEquals(expected, pages.last())
        assertEquals(before, visits.size)
        node("recent").assertDoesNotExist()
        val field = compose.invitationField(compose.activity, "owner", "")
        node("resolve").assertIsNotEnabled()
        return field
    }

    private fun awaitOwner(field: SemanticsNodeInteraction) {
        await("resolve", hasTestTag("admin-invite-owner") and isEnabled() and hasSetTextAction() and enteredOwner)
        field.assert(enteredOwner)
    }

    private fun review(expected: Long, before: Int): Pair<Long, String> {
        await("issue", hasTestTag("admin-invite-recipient") and hasText("Получатель - $owner"))
        assertEquals(before + 1, commands.size)
        assertEquals(before + 1, visits.size)
        assertTrue(commands.last().action == "resolve" && commands.last().owner == owner)
        val reviewed = visits.last()
        assertEquals(expected, reviewed.first)
        assertEquals(generation.get(), reviewed.first)
        assertTrue(visits.dropLast(1).none { it.second == reviewed.second })
        assertTrue(retired.none { it.second == reviewed.second })
        return reviewed
    }

    private fun delivery(before: Int, reviewed: Pair<Long, String>) {
        await("qr")
        node("qr").performScrollTo().assertIsDisplayed()
        assertEquals(before + 2, commands.size)
        assertEquals(before + 2, visits.size)
        assertTrue(commands.last().action == "issue")
        assertTrue(visits.last().first == generation.get() && visits.last() == reviewed)
    }

    private fun issue(press: (String) -> Unit) {
        val expected = generation.get()
        val before = commands.size
        val field = ownerField(expected, before)
        field.performTextInput(owner)
        awaitOwner(field)
        field.performImeAction()
        field.assertIsNotFocused()
        field.assert(enteredOwner)
        assertEquals(before, commands.size)
        assertEquals(before, visits.size)
        press("resolve")
        val reviewed = review(expected, before)
        press("issue")
        delivery(before, reviewed)
    }

    private fun install() {
        compose.setContent {
            CompositionLocalProvider(LocalInvitationActions provides taps) {
                MaterialTheme { AdminRoute(inventory, elapsedMs = now::get) }
            }
        }
        compose.waitUntil(10_000) { pages.size == 1 }
    }

    private fun returnToForm(changeLogin: Boolean = false) {
        val pageCount = pages.size
        val retiredCount = retired.size
        compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        if (changeLogin) generation.incrementAndGet()
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        // Disposal may run on the first new frame. Never wait for Compose while stopped.
        compose.waitUntil(10_000) { pages.size == pageCount + 1 && retired.size > retiredCount }
        assertEquals(generation.get(), pages.last())
        node("title").assertDoesNotExist()
        node("qr").assertDoesNotExist()
        enter()
    }

    private fun completedStatus() {
        click("existing")
        compose.enterInvitationText(compose.activity, "id", digest(9))
        click("inspect")
        await("open-device")
        node("version").assertTextEquals("Версия 4")
        node("status").assertTextEquals("Привязка завершена")
    }

    private fun reveal(tag: String): SemanticsNodeInteraction {
        compose.onNodeWithTag("admin-content").performScrollToNode(hasTestTag(tag))
        return compose.onNodeWithTag(tag).assertIsDisplayed()
    }

    private fun noCard() {
        reveal("admin-invitations").assertIsEnabled()
        val privateContent = hasTestTag("admin-selected") or hasTestTag("admin-config-summary") or
            hasTestTag("admin-runtime-summary") or hasTestTag("admin-edit-configuration") or
            hasTestTag("admin-publication-load") or hasTestTag("admin-publication-facts")
        val missing = assertThrows(AssertionError::class.java) {
            compose.onNodeWithTag("admin-content").performScrollToNode(privateContent)
        }
        assertTrue(missing.message?.contains("No node found that matches " + privateContent.description +
            " in scrollable container") == true)
    }

    private val expectedReads = listOf("users", "devices", "CONFIGURATION", "RUNTIME", "devices")

    @Test fun completedInvitationOpensOnlyFreshOwnerScopedCard() {
        completed = true
        install()
        enter()
        completedStatus()
        val replaced = handler("open-device")
        // Navigate once on the live button after scrolling away from the captured action.
        node("other").performScrollTo().assertIsDisplayed().assertIsEnabled().assertHasClickAction()
            .performSemanticsAction(SemanticsActions.OnClick) { assertTrue(it()) }
        compose.invitationField(compose.activity, "id", "")
        node("open-device").assertDoesNotExist()
        compose.runOnIdle {
            assertFalse(taps.containsKey("admin-invite-open-device"))
            replaced()
        }
        assertActions("get")
        assertTrue(reads.isEmpty())
        click("new")
        compose.invitationField(compose.activity, "owner", "")
        completedStatus()
        val open = handler("open-device")
        compose.runOnIdle {
            assertTrue(reads.isEmpty())
            // The controller can still be releasing the preceding result.
            onRead = { busyOnce = true }
            open()
            open()
        }
        compose.waitUntil(10_000) {
            reads.size == expectedReads.size && retired.isNotEmpty() &&
                compose.onAllNodesWithTag("admin-selected").fetchSemanticsNodes(atLeastOneRootRequired = false).size == 1
        }
        compose.waitForIdle()
        reveal("admin-selected").assertTextContains(device, substring = true)
        reveal("admin-user-card-owner").assertTextEquals(owner)
        reveal("admin-config-summary").assertTextEquals("Проверенная конфигурация")
        reveal("admin-runtime-summary").assertTextEquals("Проверенный отчёт")
        reveal("admin-user-scope").assertTextEquals(owner)
        compose.runOnIdle {
            assertFalse(taps.containsKey("admin-invite-open-device"))
            open()
        }
        assertEquals(expectedReads, reads.toList())
        assertActions("get", "get")
        assertEquals(listOf(9L), pages.toList())

        // A later publication read must also lose the card if the device changes hands.
        compose.runOnIdle {
            onRead = { if (it == "publication") scoped = AdminDevicesPage(emptyList(), "", 2_000) }
        }
        reveal("admin-publication-load").assertIsEnabled().performClick()
        compose.waitForIdle()
        noCard()
        assertEquals(expectedReads + listOf("devices", "publication", "devices"), reads.toList())
        assertEquals(listOf(9L), pages.toList())
    }

    @Test fun completedInvitationRejectsNeighboursAndChangedMembership() {
        completed = true
        val validAccounts = accounts
        val validDevices = scoped
        fun rejected(reason: String, count: Int) {
            reads.clear()
            val failure = assertThrows(AdminUiFailure::class.java) {
                runBlocking {
                    inventory.readInvitedDevice(9, owner, device, verified = { true }) { _, _, _ ->
                        fail("unexpected_card")
                    }
                }
            }
            assertEquals(reason, failure.code)
            assertEquals(expectedReads.take(count), reads.toList())
        }
        accounts = AdminUsersPage(listOf(owner.replaceFirstChar { it.lowercaseChar() }), "", 1_000)
        rejected("ACCESS_DENIED", 1)
        accounts = validAccounts
        val neighbours = List(32) { index -> row.copy(id = device.uppercase() + "-" + index.toString().padStart(2, '0')) }
        scoped = AdminDevicesPage(neighbours, neighbours.last().id, 1_000)
        rejected("UNAVAILABLE", 2)
        scoped = AdminDevicesPage(listOf(row.copy(id = device + "-2")), "", 1_000)
        rejected("ACCESS_DENIED", 2)
        scoped = validDevices
        documentOwner = digest(12)
        rejected("INVALID_REPLY", 3)
        documentOwner = owner
        onRead = { if (it == "RUNTIME") scoped = AdminDevicesPage(emptyList(), "", 2_000) }
        rejected("ACCESS_DENIED", 5)
        scoped = validDevices
        onRead = { if (it == "RUNTIME") scoped = validDevices.copy(devices = listOf(row.copy(desiredRevision = 8))) }
        rejected("CONFLICT", 5)
        scoped = validDevices
        onRead = { if (it == "CONFIGURATION") throw AdminUiFailure("ACCESS_DENIED") }
        rejected("ACCESS_DENIED", 3)
        onRead = {}
        for (limit in 0..expectedReads.size) {
            reads.clear()
            runBlocking {
                inventory.readInvitedDevice(9, owner, device, verified = { reads.size < limit }) { _, _, _ ->
                    fail("unexpected_card")
                }
            }
            assertEquals(expectedReads.take(limit), reads.toList())
        }
        assertTrue(pages.isEmpty())
    }

    @Test fun completedInvitationDropsLateRepliesOnPauseAndLoginChange() {
        completed = true
        install()
        for (replaceLogin in listOf(false, true)) {
            val entered = CompletableDeferred<Unit>()
            val release = CompletableDeferred<Unit>()
            val returned = CompletableDeferred<Unit>()
            compose.runOnIdle {
                reads.clear()
                onRead = {
                    if (it == "RUNTIME") {
                        entered.complete(Unit)
                        release.await()
                        returned.complete(Unit)
                    }
                }
            }
            enter()
            completedStatus()
            val late = handler("open-device")
            try {
                click("open-device")
                compose.waitUntil(10_000) { entered.isCompleted }
                if (replaceLogin) generation.incrementAndGet()
                else {
                    compose.activityRule.scenario.moveToState(Lifecycle.State.STARTED)
                    compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
                }
                compose.runOnIdle { late() }
            } finally {
                release.complete(Unit)
            }
            compose.waitUntil(10_000) { returned.isCompleted }
            compose.waitForIdle()
            noCard()
            assertEquals(expectedReads.take(4), reads.toList())
            assertEquals(listOf(9L), pages.toList())
        }
        assertActions("get", "get")
    }

    @Test fun recentInvitationRequiresExplicitStatusReadAfterReturn() {
        // Keep each wait on a distinct test line for the sanitized CI report.
        install()
        enter(compose.activity)
        expectInvitationForm()
        val expected = generation.get()
        val field = ownerField(expected, 0)
        field.performTextInput(owner)
        field.assert(enteredOwner)
        field.performImeAction()
        field.assertIsNotFocused()
        assertActions()
        awaitOwner(field)

        // The in-memory status and invitation replies run on Main without
        // suspension. Distinguish a missed tap from a missing review or QR.
        compose.clickInvitationButton("resolve", ::editorClosed)
        assertActions("resolve")
        val reviewed = review(expected, 0)
        compose.clickInvitationButton("issue", ::editorClosed)
        assertActions("resolve", "issue")
        delivery(0, reviewed)
        assertActions("resolve", "issue")
        val previous = visits.last()
        val staleInspect = handler("inspect")
        returnToForm()
        assertTrue(previous in retired)
        val label = node("recent").assertIsEnabled().fetchSemanticsNode().config[SemanticsProperties.Text]
        val id = digest(9)
        assertTrue(label.isNotEmpty() && label.none { id in it.text })
        compose.runOnIdle {
            assertFalse(taps.containsKey("admin-invite-inspect"))
            staleInspect()
        }
        assertActions("resolve", "issue")

        click("recent")
        await("pair")
        node("status").assertTextEquals("Ожидает подтверждения привязки")
        node("version").assertTextEquals("Версия 2")
        assertTrue(node("fingerprint").fetchSemanticsNode().config[SemanticsProperties.Text].any { fingerprint in it.text })
        assertTrue(node("pair").fetchSemanticsNode().config[SemanticsProperties.EditableText].text.isEmpty())
        node("approve").assertIsNotEnabled()
        node("qr").assertDoesNotExist()
        node("copy").assertDoesNotExist()
        assertActions("resolve", "issue", "get")
        assertTrue(commands.last().id == id && commands.last().pairCode.isEmpty())
        assertTrue(visits.last().first == previous.first && visits.last().second != previous.second)
    }

    @Test fun recentInvitationCannotCrossGenerationOrExpiry() {
        // This case owns the login and deadline boundaries. Use a fresh,
        // visible, enabled action for both visits. The explicit-status test
        // above still enters the same form by touch.
        install()
        enter()
        issue { compose.activateInvitationButton(it, ::editorClosed) }
        assertActions("resolve", "issue")
        returnToForm()
        val oldLogin = handler("recent")
        returnToForm(changeLogin = true)
        node("recent").assertDoesNotExist()
        compose.runOnIdle {
            assertFalse(taps.containsKey("admin-invite-recent"))
            oldLogin()
        }
        assertActions("resolve", "issue")

        // Exercise only the new visit after rejecting the old callback.
        issue { compose.activateInvitationButton(it, ::editorClosed) }
        assertActions("resolve", "issue", "resolve", "issue")
        returnToForm()
        val atDeadline = handler("recent")
        // Fire the previous frame's action at the exclusive deadline, before any timer can redraw it.
        compose.runOnIdle {
            now.set(deadline)
            atDeadline()
        }
        assertActions("resolve", "issue", "resolve", "issue")
        returnToForm()
        node("recent").assertDoesNotExist()
        assertActions("resolve", "issue", "resolve", "issue")
    }
}
