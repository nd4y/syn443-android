package io.syn443.android

import android.view.View
import android.view.ViewGroup
import android.view.inspector.WindowInspector
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.imeAnimationTarget
import androidx.compose.foundation.layout.width
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.ComposeTestRule
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogWindowProvider
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.Lifecycle
import io.syn443.android.admin.*
import io.syn443.identity.Identity
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

// The form may already have semantics while Android is still transferring input
// to the secure dialog. The Activity window has focus only outside that dialog.
internal fun ComposeTestRule.invitationField(
    host: ComponentActivity, tag: String, expected: String? = null, settled: (() -> Boolean)? = null,
): SemanticsNodeInteraction {
    fun focusedDialog(view: View): Boolean =
        if (view is DialogWindowProvider) view.isAttachedToWindow && view.isShown && view.hasWindowFocus()
        else view is ViewGroup && (0 until view.childCount).any { focusedDialog(view.getChildAt(it)) }

    val name = "admin-invite-$tag"
    val editable = hasTestTag(name) and isEnabled() and hasSetTextAction()
    val ready = if (expected == null) editable else editable and
        SemanticsMatcher.expectValue(SemanticsProperties.EditableText, AnnotatedString(expected))
    fun windowReady() = host.lifecycle.currentState == Lifecycle.State.RESUMED &&
        WindowInspector.getGlobalWindowViews().count(::focusedDialog) == 1
    if (settled != null) {
        return settledInvitationControl(tag) { windowReady() && settled() }.assert(ready)
    }
    waitUntil(10_000) {
        onAllNodes(ready).fetchSemanticsNodes(atLeastOneRootRequired = false).size == 1 &&
            runOnIdle { windowReady() }
    }
    return onNodeWithTag(name).performScrollTo().assertIsDisplayed().assertIsEnabled()
        .assertHasClickAction().assert(ready)
}

internal fun ComposeTestRule.enterInvitationText(host: ComponentActivity, tag: String, value: String) {
    val field = invitationField(host, tag)
    field.performTextReplacement(value)
    // The pairing code has a password transformation. Its command is checked separately.
    if (tag != "pair") field.assert(SemanticsMatcher.expectValue(SemanticsProperties.EditableText, AnnotatedString(value)))
}

internal fun ComposeTestRule.activateInvitationButton(tag: String, ready: () -> Boolean) {
    settledInvitationControl(tag, ready)
        .performSemanticsAction(SemanticsActions.OnClick) { assertTrue(it()) }
}

internal fun ComposeTestRule.clickInvitationButton(tag: String, ready: (() -> Boolean)? = null) {
    settledInvitationControl(tag, ready).performClick()
}

private fun ComposeTestRule.settledInvitationControl(
    tag: String, ready: (() -> Boolean)?,
): SemanticsNodeInteraction {
    val control = onNodeWithTag("admin-invite-$tag").performScrollTo()
    // Both fields and buttons can move as a multiline identifier wraps
    // and Android changes the keyboard insets.
    var previous: Rect? = null
    waitUntil(10_000) {
        if (ready != null && !runOnIdle(ready)) {
            previous = null
            return@waitUntil false
        }
        val node = control.fetchSemanticsNode()
        val bounds = node.boundsInWindow
        // A clipped edge can appear steady while focus scrolls the field
        // back above the keyboard. Only repeat the scroll, never the action.
        if (bounds.isEmpty || bounds.height + 1f < node.size.height ||
            bounds.width + 1f < node.size.width) {
            previous = null
            control.performScrollTo()
            false
        } else {
            val steady = bounds == previous
            previous = bounds
            steady
        }
    }
    return control.assertIsDisplayed().assertIsEnabled().assertHasClickAction()
}

/** Real secure frame with an in-memory controller. No clipboard calls or external accounts. */
class AdminInvitationUiTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    private fun digest(n: Int) = Identity.encode(ByteArray(32) { (it + n).toByte() })
    private val owner = digest(1)
    private val grant = digest(2)
    private val id = digest(3)
    private val fingerprint = digest(4)
    private val device = digest(5)
    private val token = "1".repeat(32)
    private val expires = 1_800_000_000L
    private val deadline = 120_000L
    private val now = AtomicLong(100L)
    private val link = "syn443://enroll/v1?service=fixture&origin=https%3A%2F%2Fservice.example.invalid" +
        "&code=" + digest(6) + "&bootstrap=a.b.c"
    private val review = AdminInviteView("review", owner, expires, deadline, token, "fixture", 7)
    private val checked = AdminInviteView("review", owner, 1_767_225_630L, 30_100L,
        "6".repeat(32), "fixture", 8, grantHash = digest(11))
    private val issued = AdminInviteView("issued", owner, expires, deadline, id = id, version = 1, link = link)
    private val approval = AdminInviteView("pending_approval", owner, expires, deadline, "2".repeat(32),
        id = id, version = 2, thumbprint = fingerprint)
    private val bridge = Bridge()
    private val screenOwner = mutableStateOf(owner)
    private val opened = mutableStateOf(true)
    private val lost = AtomicInteger()
    private lateinit var finishInput: () -> Unit
    private lateinit var inputReady: () -> Boolean
    private lateinit var dialogReady: () -> Boolean

    private class Bridge : AdminUiBridge {
        val commands = CopyOnWriteArrayList<AdminInviteCommand>()
        val screens = CopyOnWriteArrayList<String>()
        val retired = CopyOnWriteArrayList<String>()
        val checks = AtomicInteger()
        var busyChecks: Set<Int> = emptySet()
        @Volatile var generation = 9L
        @Volatile var reply: suspend (AdminInviteCommand) -> AdminInviteView = { error("unexpected_command") }

        override suspend fun status(): AdminUiStatus {
            return AdminUiStatus(generation, AdminUiPhase.AUTHENTICATED, busy = checks.incrementAndGet() in busyChecks)
        }

        override suspend fun invitation(generation: Long, screen: String, command: AdminInviteCommand): AdminInviteView {
            assertEquals(9L, generation)
            assertTrue(screen.matches(Regex("[0-9a-f]{32}")))
            AdminInvitationIpc.request(command)
            commands.add(command)
            screens.add(screen)
            return reply(command).also { AdminInvitationIpc.encode(it).fill(0) }
        }

        override suspend fun discardInvitation(generation: Long, screen: String) {
            if (generation == 9L) retired.add(screen)
        }

        override suspend fun login(generation: Long): Boolean = error("unexpected_login")
        override suspend fun logout(generation: Long): Boolean = error("unexpected_logout")
        override suspend fun browser(generation: Long): AdminBrowserLaunch = error("unexpected_browser")
        override suspend fun callback(raw: String): Unit = error("unexpected_callback")
        override suspend fun devices(generation: Long, after: String, prefix: String): AdminDevicesPage = error("unexpected_devices")
        override suspend fun document(generation: Long, action: AdminReadAction, target: String): AdminDocument = error("unexpected_card")
        override suspend fun webPanel(): String = error("unexpected_panel")
    }

    @OptIn(ExperimentalLayoutApi::class)
    private fun open(narrow: Boolean = false, observeInput: Boolean = false,
                     openDevice: ((String, String) -> Unit)? = null) {
        compose.setContent {
            MaterialTheme {
                if (opened.value) {
                    val close = { opened.value = false }
                    val expire = { lost.incrementAndGet(); opened.value = false }
                    if (narrow || observeInput) {
                        // Same route and secure frame as AdminInvitationDialog. Observe the
                        // dialog's own focus and insets, including at the regular font size.
                        AdminInvitationRoute(9, screenOwner.value, bridge, close, expire, now::get,
                            openDevice = openDevice) { dismiss, content ->
                            AdminAccessFrame(true, dismiss) {
                                val density = LocalDensity.current
                                val focus = LocalFocusManager.current
                                val dialog = LocalView.current
                                val ime = WindowInsets.ime
                                val target = WindowInsets.imeAnimationTarget
                                SideEffect {
                                    finishInput = { focus.clearFocus(force = true) }
                                    inputReady = {
                                        dialog.isAttachedToWindow && dialog.isShown && dialog.hasWindowFocus() &&
                                            !dialog.isLayoutRequested && ime.getBottom(density) == target.getBottom(density)
                                    }
                                    dialogReady = { inputReady() && ime.getBottom(density) == 0 }
                                }
                                if (narrow) {
                                    CompositionLocalProvider(LocalDensity provides Density(density.density, 2f)) {
                                        Box(Modifier.width(280.dp)) { content() }
                                    }
                                } else content()
                            }
                        }
                    } else AdminInvitationDialog(9, screenOwner.value, bridge, close, expire, now::get,
                        openDevice = openDevice)
                }
            }
        }
        compose.invitationField(compose.activity, "owner", owner)
    }

    private fun node(tag: String) = compose.onNodeWithTag("admin-invite-$tag")
    private fun waitFor(tag: String) = compose.waitUntil(10_000) {
        compose.onAllNodesWithTag("admin-invite-$tag").fetchSemanticsNodes(atLeastOneRootRequired = false).size == 1
    }
    private fun waitForVersion(version: Long) = compose.waitUntil(10_000) {
        compose.onAllNodes(hasTestTag("admin-invite-version") and hasText("Версия $version"))
            .fetchSemanticsNodes(atLeastOneRootRequired = false).size == 1
    }
    private fun click(tag: String) = compose.clickInvitationButton(tag)
    private fun type(tag: String, value: String) = compose.enterInvitationText(compose.activity, tag, value)
    private fun text(tag: String, value: String) = node(tag).assertTextContains(value, substring = true)
    private fun input(tag: String, value: String) = node(tag).assert(SemanticsMatcher.expectValue(
        SemanticsProperties.EditableText, AnnotatedString(value)))
    private fun actions() = bridge.commands.map { it.action }

    private fun manual() {
        // Typing the owner may move the viewport. Keep a single real click
        // and check the new form is ready before changing the grant.
        click("manual")
        compose.invitationField(compose.activity, "grant", "")
    }

    private fun prepare(minutes: Int = 10, next: String = "issue") {
        val before = actions()
        input("owner", owner)
        input("grant", grant)
        input("minutes", minutes.toString())
        // A multiline grant can move the button as the keyboard closes.
        // Wait within the existing touch budget and never replay a command.
        compose.runOnIdle { finishInput() }
        node("grant").assertIsNotFocused()
        node("minutes").assertIsNotFocused()
        assertEquals(before, actions())
        compose.clickInvitationButton("prepare", dialogReady)
        waitFor(next)
        assertEquals(before + "prepare", actions())
        val sent = bridge.commands.last()
        assertTrue(sent.owner == owner && sent.grant == grant && sent.minutes == minutes)
    }

    private fun inspect() {
        click("existing")
        type("id", id)
        click("inspect")
        waitFor("status")
    }

    @Test fun inventoryOpensANewPrivateVisitAndRetiresItWhenTheLoginChanges() {
        val pages = AtomicInteger()
        val inventory = object : AdminUiBridge by bridge {
            override suspend fun devices(generation: Long, after: String, prefix: String): AdminDevicesPage {
                check(generation == 9L && after.isEmpty() && prefix.isEmpty())
                pages.incrementAndGet()
                return AdminDevicesPage(emptyList(), "", 1_000)
            }
        }
        compose.setContent { MaterialTheme { AdminRoute(inventory, elapsedMs = now::get) } }
        compose.waitUntil(10_000) { pages.get() == 1 }
        fun enter() {
            val activity = compose.activity
            compose.waitUntil(10_000) { compose.runOnIdle { activity.hasWindowFocus() } }
            compose.onNodeWithTag("admin-content").performScrollToNode(hasTestTag("admin-invitations"))
            compose.onNodeWithTag("admin-invitations").assertIsDisplayed().assertIsEnabled().assertHasClickAction().performClick()
            compose.invitationField(activity, "owner", "")
        }
        fun enterAndFinish(field: String, value: String) {
            val input = compose.invitationField(compose.activity, field, "")
            input.performTextInput(value)
            input.assert(SemanticsMatcher.expectValue(SemanticsProperties.EditableText, AnnotatedString(value)))
            input.performImeAction()
            input.assertIsNotFocused()
            assertTrue(bridge.commands.isEmpty())
        }
        fun ready(view: View): Boolean =
            if (view is DialogWindowProvider) {
                view.isAttachedToWindow && view.isShown && view.hasWindowFocus() && !view.isLayoutRequested &&
                    ViewCompat.getRootWindowInsets(view)?.isVisible(WindowInsetsCompat.Type.ime()) == false
            } else view is ViewGroup && (0 until view.childCount).any { ready(view.getChildAt(it)) }
        val editorClosed = { WindowInspector.getGlobalWindowViews().count(::ready) == 1 }
        enter()
        enterAndFinish("owner", owner)
        compose.clickInvitationButton("manual", editorClosed)
        enterAndFinish("grant", grant)
        input("owner", owner)
        input("grant", grant)
        compose.clickInvitationButton("close", editorClosed)
        compose.waitUntil(10_000) { bridge.retired.size == 1 }
        enter()
        node("grant").assertDoesNotExist()
        manual()
        input("grant", "")
        compose.runOnIdle { bridge.generation++ }
        compose.mainClock.advanceTimeBy(1_100)
        compose.waitUntil(10_000) { bridge.retired.size == 2 }
        node("owner").assertDoesNotExist()
        compose.onNodeWithTag("admin-content").performScrollToNode(hasTestTag("admin-login"))
        compose.onNodeWithTag("admin-login").assertIsEnabled()
        assertTrue(bridge.commands.isEmpty())
        assertEquals(2, bridge.retired.distinct().size)
        assertEquals(1, pages.get())
    }

    @Test fun firstIssueRequiresReviewAndManualRetryKeepsTheOriginalRequest() {
        val first = CompletableDeferred<AdminInviteView>()
        val errors = listOf("TRANSPORT", "INVALID_REPLY")
        // A ready reply can precede finishWorker. Only the local preflight may wait.
        bridge.busyChecks = setOf(2, 3)
        var issues = 0
        bridge.reply = { command ->
            when (command.action) {
                "prepare" -> review
                "issue" -> {
                    val error = errors.getOrNull(issues++)
                    if (error == "TRANSPORT") first.await()
                    else if (error != null) throw AdminUiFailure(error)
                    else issued
                }
                else -> error("unexpected_invitation_action")
            }
        }
        open(narrow = true)
        input("owner", owner)
        manual()
        type("grant", grant.dropLast(1) + "B")
        node("prepare").assertIsNotEnabled()
        type("grant", grant)
        // The wrapped grant can scroll back into view while the keyboard changes.
        // End the previous edit and settle the numeric field before its single replacement.
        fun duration(previous: String, value: String) {
            compose.runOnIdle { finishInput() }
            node("grant").assertIsNotFocused()
            node("minutes").assertIsNotFocused()
            compose.invitationField(compose.activity, "minutes", previous, dialogReady)
                .performTextReplacement(value)
            input("minutes", value)
            input("grant", grant)
            assertTrue(actions().isEmpty())
        }
        duration("10", "0")
        node("prepare").assertIsNotEnabled()
        duration("0", "11")
        node("prepare").assertIsNotEnabled()
        duration("11", "1")
        prepare(minutes = 1)
        val prepared = bridge.commands.single()
        assertTrue(prepared.action == "prepare" && prepared.owner == owner && prepared.grant == grant && prepared.minutes == 1)
        text("source", "вручную")
        text("hash", grant)
        text("recipient", owner)
        text("service", "fixture · версия 7")
        text("expiry", "UTC")
        node("copy").assertDoesNotExist()
        val press = checkNotNull(node("issue").performScrollTo().fetchSemanticsNode().config[SemanticsActions.OnClick].action)
        compose.runOnIdle { press(); press() }
        waitFor("busy")
        compose.waitUntil(5_000) { bridge.commands.size == 2 }
        node("issue").assertDoesNotExist()
        first.completeExceptionally(AdminUiFailure("TRANSPORT"))
        for (retry in 1..2) {
            waitFor("issue")
            assertEquals(1 + retry, bridge.commands.size)
            text("issue", "Повторить тот же запрос")
            text("hash", grant)
            node("grant").assertDoesNotExist()
            node("edit").assertDoesNotExist()
            if (retry == 1) {
                val retryAction = checkNotNull(node("issue").performScrollTo().fetchSemanticsNode()
                    .config[SemanticsActions.OnClick].action)
                // The second failure returns immediately, without suspending the fake bridge.
                compose.runOnIdle { retryAction() }
            } else {
                click("issue")
            }
        }
        waitFor("qr")
        node("copy").assertExists()
        text("reference", id)
        assertEquals(listOf("prepare", "issue", "issue", "issue"), actions())
        assertTrue(bridge.commands.drop(1).all { it.handle == token && it.grant.isEmpty() })
        assertEquals(1, bridge.screens.distinct().size)
        assertEquals(9, bridge.checks.get())
        compose.onAllNodes(hasText(link, substring = true) or hasContentDescription(link, substring = true),
            useUnmergedTree = true).assertCountEquals(0)
        click("conceal")
        input("id", id)
        node("copy").assertDoesNotExist()
        node("revoke").assertDoesNotExist()
        assertEquals(4, bridge.commands.size)
    }

    @Test fun checkedRecipientShowsTheActualDeadlineAndIssuesOnlyAfterReview() {
        val answer = CompletableDeferred<AdminInviteView>()
        bridge.reply = { command ->
            when (command.action) {
                "resolve" -> answer.await()
                "issue" -> AdminInviteView("issued", owner, checked.expires, checked.untilElapsedMs,
                    id = id, version = 1, link = link)
                else -> error("unexpected_invitation_action")
            }
        }
        open(narrow = true)
        input("owner", owner)
        node("grant").assertDoesNotExist()
        node("prepare").assertDoesNotExist()
        node("issue").assertDoesNotExist()
        text("resolve", "Проверить назначение")
        for (invalid in listOf("0", "11")) {
            type("minutes", invalid)
            node("resolve").assertIsNotEnabled()
        }
        type("minutes", "10")
        compose.runOnIdle { finishInput() }
        node("minutes").assertIsNotFocused()
        input("owner", owner)
        input("minutes", "10")
        assertTrue(actions().isEmpty())
        val button = compose.settledInvitationControl("resolve", dialogReady)
        val resolve = checkNotNull(button.fetchSemanticsNode().config[SemanticsActions.OnClick].action)
        assertTrue(actions().isEmpty())
        try {
            compose.runOnIdle { resolve(); resolve() }
            waitFor("busy")
            compose.waitUntil(5_000) { bridge.commands.isNotEmpty() }
            val sent = bridge.commands.single()
            assertTrue(sent.action == "resolve" && sent.owner == owner && sent.minutes == 10 && sent.grant.isEmpty())
            node("manual").assertDoesNotExist()
            node("issue").assertDoesNotExist()
        } finally {
            answer.complete(checked)
        }
        waitFor("issue")
        text("recipient", owner)
        text("source", "получено с сервера")
        text("hash", checked.grantHash)
        text("service", "fixture · версия 8")
        // Ten minutes were requested, but the service granted only the next thirty seconds.
        text("expiry", "01.01.2026 00:00:30 UTC")
        for (tag in listOf("recipient", "expiry", "hash", "service", "issue")) {
            node(tag).performScrollTo().assertIsDisplayed()
        }
        node("copy").assertDoesNotExist()
        assertEquals(listOf("resolve"), actions())
        click("issue")
        waitFor("qr")
        text("reference", id)
        text("expiry", "01.01.2026 00:00:30 UTC")
        assertEquals(listOf("resolve", "issue"), actions())
        assertTrue(bridge.commands.last().let { it.handle == checked.handle && it.owner.isEmpty() && it.grant.isEmpty() })
        assertEquals(1, bridge.screens.distinct().size)
    }

    @Test fun verifiedAndManualRecipientsNeverShareGrantOrHandle() {
        // Both replies are individually valid on IPC. Each is invalid for the other action.
        val replies = listOf(review, checked, review, checked)
        bridge.reply = { replies[bridge.commands.lastIndex] }
        open(observeInput = true)
        click("resolve")
        waitFor("notice")
        node("issue").assertDoesNotExist()
        node("grant").assertDoesNotExist()
        manual()
        type("grant", grant)
        prepare(next = "notice")
        node("issue").assertDoesNotExist()
        node("hash").assertDoesNotExist()
        input("grant", grant)
        prepare()
        text("hash", grant)
        text("source", "вручную")
        val issue = checkNotNull(node("issue").performScrollTo().fetchSemanticsNode().config[SemanticsActions.OnClick].action)
        val edit = checkNotNull(node("edit").performScrollTo().fetchSemanticsNode().config[SemanticsActions.OnClick].action)
        compose.runOnIdle { edit(); issue() }
        input("grant", grant)
        click("automatic")
        node("grant").assertDoesNotExist()
        click("resolve")
        waitFor("issue")
        text("hash", checked.grantHash)
        text("source", "получено с сервера")
        assertTrue(bridge.commands.last().grant.isEmpty())
        click("edit")
        node("hash").assertDoesNotExist()
        node("grant").assertDoesNotExist()
        manual()
        input("grant", "")
        node("prepare").assertIsNotEnabled()
        assertEquals(listOf("resolve", "prepare", "prepare", "resolve"), actions())
    }

    @Test fun staleOrReplacedRecipientReviewCannotIssueAnInvitation() {
        val answer = CompletableDeferred<AdminInviteView>()
        val returned = CompletableDeferred<Unit>()
        bridge.reply = {
            withContext(NonCancellable) {
                answer.await().also { returned.complete(Unit) }
            }
        }
        open(observeInput = true)
        click("resolve")
        val other = digest(12)
        try {
            compose.waitUntil(5_000) { bridge.screens.isNotEmpty() }
            compose.runOnIdle { screenOwner.value = other }
            compose.invitationField(compose.activity, "owner", other)
            compose.waitUntil(5_000) { bridge.retired.contains(bridge.screens.first()) }
        } finally {
            answer.complete(checked)
        }
        compose.waitUntil(5_000) { returned.isCompleted }
        node("issue").assertDoesNotExist()
        input("owner", other)
        bridge.reply = { checked }
        click("resolve")
        waitFor("notice")
        node("hash").assertDoesNotExist()
        node("issue").assertDoesNotExist()
        assertEquals(other, bridge.commands.last().owner)
        type("owner", owner.dropLast(1) + "B")
        node("resolve").assertIsNotEnabled()
        type("owner", owner)
        type("minutes", "1")
        click("resolve")
        waitFor("issue")
        val issue = checkNotNull(node("issue").performScrollTo().fetchSemanticsNode().config[SemanticsActions.OnClick].action)
        compose.runOnIdle { now.set(checked.untilElapsedMs); issue() }
        text("notice", "Срок проверки истёк")
        node("hash").assertDoesNotExist()
        node("issue").assertDoesNotExist()
        input("owner", "")
        input("minutes", "10")
        node("resolve").assertIsNotEnabled()
        assertEquals(List(3) { "resolve" }, actions())
        type("owner", owner)
        // The next result must come from the rebuilt form and a fourth request.
        // Leave the clock at the exclusive deadline during the entire action.
        compose.runOnIdle { finishInput() }
        node("owner").assertIsNotFocused()
        input("owner", owner)
        input("minutes", "10")
        node("notice").assertDoesNotExist()
        assertEquals(List(3) { "resolve" }, actions())
        compose.activateInvitationButton("resolve", dialogReady)
        waitFor("notice")
        assertEquals(checked.untilElapsedMs, now.get())
        assertEquals(10, bridge.commands.last().minutes)
        assertEquals(owner, bridge.commands.last().owner)
        text("notice", "Срок проверки истёк")
        node("recipient").assertDoesNotExist()
        node("issue").assertDoesNotExist()
        assertEquals(List(4) { "resolve" }, actions())
        assertEquals(2, bridge.screens.distinct().size)
    }

    @Test fun phoneApprovalAndWithdrawalRequireSeparateFreshLookups() {
        val processing = AdminInviteView("provisioning", owner, expires, deadline, "3".repeat(32),
            id = id, version = 3, thumbprint = fingerprint, problem = "authorization_changed")
        val revoked = AdminInviteView("revoked", owner, expires, 0, id = id, version = 4, thumbprint = fingerprint)
        var current = approval
        bridge.reply = { command ->
            when (command.action) {
                "get" -> current
                "approve" -> {
                    if (current.id == id) {
                        current = processing
                        throw AdminUiFailure("TRANSPORT")
                    }
                    AdminInviteView("provisioning", owner, expires, deadline, id = current.id,
                        version = 3, thumbprint = fingerprint).also { current = it }
                }
                "revoke" -> revoked.also { current = it }
                else -> error("unexpected_invitation_action")
            }
        }
        val targets = mutableListOf<Pair<String, String>>()
        open(narrow = true) { account, phone -> targets.add(account to phone) }
        inspect()
        node("open-device").assertDoesNotExist()
        text("fingerprint", fingerprint)
        node("pair").performScrollTo().assertIsDisplayed().performClick()
        type("pair", "00431")
        node("approve").assertIsNotEnabled()
        type("pair", "004319")
        node("pair").assertIsFocused()
        node("approve").assertIsEnabled()
        // Keep editing active. A stationary button can still be covered by an
        // animating keyboard, so check the dialog insets before the single tap.
        compose.clickInvitationButton("revoke", inputReady)
        // Withdrawal changes the local form synchronously, without a request.
        node("pair").assertDoesNotExist()
        node("approve").assertDoesNotExist()
        node("confirm-revoke").assertIsEnabled().assertHasClickAction()
        node("warning").performScrollTo().assertIsDisplayed()
        text("warning", "не удаляется")
        assertEquals(listOf("get"), actions())
        compose.clickInvitationButton("cancel-revoke", inputReady)
        node("approve").assertIsNotEnabled()
        type("pair", "004319")
        // The withdrawal above keeps the keyboard path. On return, let the
        // secure dialog finish editing and settle before the single approval tap.
        node("approve").assertIsEnabled()
        compose.runOnIdle { finishInput() }
        node("pair").assertIsNotFocused()
        assertEquals(listOf("get"), actions())
        compose.clickInvitationButton("approve", dialogReady)
        // This bridge records the command on Main before throwing TRANSPORT.
        compose.runOnIdle { assertEquals(listOf("get", "approve"), actions()) }
        waitFor("notice")
        text("notice", "не подтверждён")
        assertTrue(bridge.commands.last().let { it.handle == approval.handle && it.pairCode == "004319" })
        node("pair").assertDoesNotExist()
        node("approve").assertDoesNotExist()
        node("revoke").assertDoesNotExist()
        assertEquals(listOf("get", "approve"), actions())
        click("inspect")
        waitFor("revoke")
        text("status", "Проверьте права получателя")
        node("approve").assertDoesNotExist()
        click("revoke")
        assertEquals(listOf("get", "approve", "get"), actions())
        click("confirm-revoke")
        waitFor("notice")
        input("id", id)
        assertTrue(bridge.commands.last().handle == processing.handle)
        node("confirm-revoke").assertDoesNotExist()
        assertEquals(listOf("get", "approve", "get", "revoke"), actions())
        click("inspect")
        waitFor("status")
        text("status", "Приглашение отозвано")
        node("revoke").assertDoesNotExist()
        assertEquals(listOf("get", "approve", "get", "revoke", "get"), actions())
        assertTrue(bridge.commands.filter { it.action == "get" }.all { it.id == id })

        val nextId = digest(9)
        click("other")
        compose.runOnIdle {
            current = AdminInviteView("pending_approval", owner, expires, deadline, "5".repeat(32),
                id = nextId, version = 2, thumbprint = fingerprint)
        }
        type("id", nextId)
        click("inspect")
        waitFor("pair")
        type("pair", "000052")
        val preceding = actions()
        // The first approval above uses a touch. Also exercise the live
        // accessibility action with large text after entering another code.
        compose.runOnIdle { finishInput() }
        node("pair").assertIsNotFocused()
        assertEquals(preceding, actions())
        compose.activateInvitationButton("approve", dialogReady)
        waitFor("notice")
        assertEquals(preceding + "approve", actions())
        text("notice", "Код принят")
        input("id", nextId)
        node("revoke").assertDoesNotExist()
        node("approve").assertDoesNotExist()
        assertTrue(bridge.commands.last().let { it.handle == "5".repeat(32) && it.pairCode == "000052" })
        compose.runOnIdle {
            current = AdminInviteView("ready", owner, expires, deadline, "4".repeat(32),
                id = nextId, version = 5, thumbprint = fingerprint, device = device)
        }
        click("inspect")
        waitForVersion(5)
        text("device", device)
        text("status", "готова к получению")
        node("open-device").assertDoesNotExist()
        node("approve").assertDoesNotExist()
        node("revoke").assertIsEnabled()
        compose.runOnIdle {
            current = AdminInviteView("completed", owner, expires, 0,
                id = nextId, version = 6, thumbprint = fingerprint, device = device)
        }
        click("inspect")
        waitForVersion(6)
        waitFor("open-device")
        text("status", "Привязка завершена")
        node("revoke").assertDoesNotExist()
        node("approve").assertDoesNotExist()
        assertTrue(bridge.commands.takeLast(2).all { it.action == "get" && it.id == nextId })
        val before = actions()
        compose.runOnIdle { assertTrue(targets.isEmpty()) }
        click("open-device")
        compose.runOnIdle { assertEquals(listOf(owner to device), targets) }
        assertEquals(before, actions())
    }

    @Test fun completedInvitationCannotBypassSelectedRecipient() {
        var current = AdminInviteView("completed", digest(7), expires, 0,
            id = id, version = 5, thumbprint = fingerprint, device = device)
        bridge.reply = { current }
        open { _, _ -> fail("unexpected_device_open") }
        inspect()
        text("recipient", digest(7))
        text("device", device)
        node("open-device").assertDoesNotExist()
        // The server can return a device ID even after expiry or withdrawal.
        for ((index, state) in listOf("expired", "revoked").withIndex()) {
            val version = 6L + index
            compose.runOnIdle {
                current = AdminInviteView(state, owner, expires, 0, id = id, version = version,
                    thumbprint = fingerprint, device = device)
            }
            click("inspect")
            waitForVersion(version)
            node("version").assertTextEquals("Версия $version")
            text("recipient", owner)
            text("device", device)
            node("open-device").assertDoesNotExist()
        }
        assertEquals(listOf("get", "get", "get"), actions())
    }

    @Test fun expiredConfirmationAndChangedOwnerCannotReuseAReview() {
        bridge.reply = { if (it.action == "prepare") review else approval }
        open(observeInput = true)
        manual()
        type("grant", grant)
        prepare()
        click("edit")
        compose.invitationField(compose.activity, "grant", grant)
        node("issue").assertDoesNotExist()
        type("owner", digest(7))
        input("grant", "")
        node("prepare").assertIsNotEnabled()
        type("owner", owner)
        type("grant", grant)
        prepare()
        assertEquals(listOf("prepare", "prepare"), actions())
        text("recipient", owner)
        text("hash", grant)
        compose.runOnIdle { screenOwner.value = digest(8) }
        compose.invitationField(compose.activity, "owner", digest(8))
        node("grant").assertDoesNotExist()
        manual()
        input("grant", "")
        node("issue").assertDoesNotExist()
        compose.waitUntil(5_000) { bridge.retired.contains(bridge.screens.first()) }
        inspect()
        assertNotEquals(bridge.screens.first(), bridge.screens.last())
        click("revoke")
        val confirm = node("confirm-revoke").performScrollTo()
        val approve = checkNotNull(confirm.fetchSemanticsNode().config[SemanticsActions.OnClick].action)
        compose.runOnIdle {
            now.set(deadline)
            approve()
        }
        text("notice", "Срок проверки истёк")
        input("id", id)
        node("confirm-revoke").assertDoesNotExist()
        assertEquals(listOf("prepare", "prepare", "get"), actions())
    }

    @Test fun sessionChangeOrClosingDiscardsLateInvitationResults() {
        val entered = CompletableDeferred<Unit>()
        val delayed = CompletableDeferred<AdminInviteView>()
        val returned = CompletableDeferred<Unit>()
        bridge.reply = {
            entered.complete(Unit)
            withContext(NonCancellable) {
                delayed.await().also { returned.complete(Unit) }
            }
        }
        open()
        click("existing")
        type("id", id)
        click("inspect")
        try {
            compose.waitUntil(5_000) { entered.isCompleted }
            click("close")
            compose.waitUntil(5_000) { bridge.retired.contains(bridge.screens.first()) }
            node("title").assertDoesNotExist()
        } finally {
            delayed.complete(approval)
        }
        compose.waitUntil(5_000) { returned.isCompleted }
        node("pair").assertDoesNotExist()
        assertEquals(0, lost.get())
        bridge.reply = {
            bridge.generation = 10
            approval
        }
        compose.runOnIdle { opened.value = true }
        compose.invitationField(compose.activity, "owner", owner)
        click("existing")
        type("id", id)
        click("inspect")
        compose.waitUntil(5_000) { lost.get() == 1 && bridge.retired.size == 2 }
        node("title").assertDoesNotExist()
        node("pair").assertDoesNotExist()
        assertEquals(listOf("get", "get"), actions())
        assertEquals(2, bridge.screens.distinct().size)
        assertEquals(bridge.screens, bridge.retired)
        compose.runOnIdle { opened.value = true }
        compose.invitationField(compose.activity, "owner", owner)
        click("existing")
        type("id", id)
        click("inspect")
        compose.waitUntil(5_000) { lost.get() == 2 }
        assertEquals(listOf("get", "get"), actions())
        node("pair").assertDoesNotExist()
    }
}
