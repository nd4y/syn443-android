package io.syn443.android

import androidx.activity.ComponentActivity
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.lifecycle.Lifecycle
import io.syn443.android.admin.*
import io.syn443.identity.Identity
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

    private val inventory = object : AdminUiBridge {
        override suspend fun status() = AdminUiStatus(generation.get(), AdminUiPhase.AUTHENTICATED)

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
                    AdminInviteView("pending_approval", owner, expires, deadline, "2".repeat(32),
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
        override suspend fun document(generation: Long, action: AdminReadAction, target: String): AdminDocument =
            error("unexpected_card")
        override suspend fun webPanel(): String = error("unexpected_panel")
    }

    private fun node(tag: String) = compose.onNodeWithTag("admin-invite-$tag")
    private fun await(tag: String) = compose.waitUntil(10_000) {
        compose.onAllNodesWithTag("admin-invite-$tag").fetchSemanticsNodes(atLeastOneRootRequired = false).size == 1
    }
    private fun click(tag: String) = node(tag).performScrollTo().assertIsEnabled().performClick()
    private val taps = mutableMapOf<String, () -> Unit>()
    private fun handler(tag: String): () -> Unit {
        node(tag).performScrollTo().assertIsEnabled().assertHasClickAction()
        return compose.runOnIdle { taps.getValue("admin-invite-$tag") }
    }
    private fun assertActions(vararg expected: String) {
        compose.waitForIdle()
        assertEquals(expected.toList(), commands.map { it.action })
    }

    private fun enter() {
        // The previous secure dialog may release the window after its IO cleanup has started.
        val activity = compose.activity
        compose.waitUntil(10_000) { compose.runOnIdle { activity.hasWindowFocus() } }
        compose.onNodeWithTag("admin-content").performScrollToNode(hasTestTag("admin-invitations"))
        compose.onNodeWithTag("admin-invitations").assertIsEnabled().performClick()
        await("owner")
        assertTrue(node("owner").fetchSemanticsNode().config[SemanticsProperties.EditableText].text.isEmpty())
        for (tag in listOf("qr", "copy", "pair", "reference", "status", "issue", "approve"))
            node(tag).assertDoesNotExist()
    }

    private fun issue() {
        node("recent").assertDoesNotExist()
        node("owner").performScrollTo().performTextReplacement(owner)
        click("resolve")
        await("issue")
        click("issue")
        await("qr")
        node("qr").performScrollTo().assertIsDisplayed()
        assertTrue(visits.last().first == generation.get() && visits.last() == visits[visits.lastIndex - 1])
    }

    private fun start() {
        compose.setContent {
            CompositionLocalProvider(LocalInvitationActions provides taps) {
                MaterialTheme { AdminRoute(inventory, elapsedMs = now::get) }
            }
        }
        compose.waitUntil(10_000) { pages.size == 1 }
        enter()
        issue()
        assertActions("resolve", "issue")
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

    @Test fun recentInvitationRequiresExplicitStatusReadAfterReturn() {
        start()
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
        start()
        returnToForm()
        val oldLogin = handler("recent")
        returnToForm(changeLogin = true)
        node("recent").assertDoesNotExist()
        compose.runOnIdle {
            assertFalse(taps.containsKey("admin-invite-recent"))
            oldLogin()
        }
        assertActions("resolve", "issue")

        issue()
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
