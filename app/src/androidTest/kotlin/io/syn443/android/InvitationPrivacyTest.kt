package io.syn443.android

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.lifecycle.Lifecycle
import io.syn443.android.vpn.LoginControls
import io.syn443.identity.Identity
import kotlinx.coroutines.CompletableDeferred
import org.json.JSONObject
import org.junit.Rule
import org.junit.Test
import java.util.concurrent.atomic.AtomicReference

class InvitationPrivacyTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    private val firstKey = Identity.hash("first synthetic recipient".toByteArray())
    private val nextKey = Identity.hash("replacement synthetic recipient".toByteArray())
    private val deadline = 60_000L
    private var now = 0L
    private val reply = AtomicReference<String>()
    private class HeldRead {
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
    }
    private val hold = AtomicReference<HeldRead?>()

    // Busy prevents LoginControls from sending a real polling command.
    private fun pending(generation: Long = 1L, code: String = "001234", key: String = firstKey) =
        JSONObject().put("phase", "INVITING").put("inviteState", "pending_approval").put("busy", true)
            .put("generation", generation).put("pairCode", code).put("inviteThumbprint", key)
            .put("inviteUntilElapsedMs", deadline)

    private fun install(initial: JSONObject = pending()) {
        reply.set(initial.toString())
        compose.setContent {
            Syn443Theme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    LoginControls(vpnStopped = true, pairingClock = { now }) {
                        hold.get()?.let {
                            it.entered.complete(Unit)
                            it.release.await()
                        }
                        Bundle().apply { putString("json", reply.get()) }
                    }
                }
            }
        }
        awaitTag("auth-phase")
    }

    private fun awaitTag(tag: String) = compose.waitUntil(10_000) {
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes(atLeastOneRootRequired = false).size == 1
    }

    private fun hidden() {
        compose.onNodeWithTag("invite-pair-code").assertDoesNotExist()
        compose.onNodeWithTag("invite-key-fingerprint").assertDoesNotExist()
        for (detail in listOf("001234", "005678", firstKey, nextKey)) {
            compose.onAllNodes(hasText(detail, substring = true) or hasContentDescription(detail, substring = true),
                useUnmergedTree = true).assertCountEquals(0)
        }
    }

    private fun reveal(code: String = "001234", fingerprint: String = firstKey) {
        compose.onNodeWithTag("invite-show-pair").performScrollTo().assertIsEnabled().performClick()
        awaitTag("invite-pair-code")
        val dialog = hasAnyAncestor(isDialog())
        compose.onNode(hasTestTag("invite-pair-code") and dialog).assertTextContains(code, substring = true)
        compose.onNode(hasTestTag("invite-key-fingerprint") and dialog).assertTextEquals(fingerprint)
    }

    private fun capturedTap() = checkNotNull(compose.onNodeWithTag("invite-show-pair")
        .fetchSemanticsNode().config[SemanticsActions.OnClick].action)

    @Test fun pairingDetailsRequireAnExplicitTapOnEachForegroundVisit() {
        install()
        awaitTag("invite-show-pair")
        hidden()
        val used = capturedTap()
        reveal()
        compose.onNodeWithTag("invite-hide-pair").performClick()
        compose.runOnIdle { used() }
        hidden()
        val scenario = compose.activityRule.scenario
        for (state in listOf(Lifecycle.State.STARTED, Lifecycle.State.CREATED)) {
            val late = capturedTap()
            reveal()
            val held = HeldRead()
            hold.set(held)
            try {
                scenario.moveToState(state)
                scenario.moveToState(Lifecycle.State.RESUMED)
                compose.mainClock.advanceTimeBy(1_100)
                compose.waitUntil(10_000) { held.entered.isCompleted }
                compose.onNodeWithTag("invite-show-pair").assertDoesNotExist()
                hidden()
            } finally {
                hold.set(null)
                held.release.complete(Unit)
            }
            awaitTag("invite-show-pair")
            compose.runOnIdle { late() }
            hidden()
        }
        reveal()
    }

    @Test fun changedOrExpiredApprovalHidesBothDetailsAndRejectsLateTaps() {
        install(pending().apply { remove("inviteUntilElapsedMs") })
        compose.onNodeWithTag("invite-show-pair").assertDoesNotExist()
        hidden()
        reply.set(pending().toString())
        compose.mainClock.advanceTimeBy(1_100)
        awaitTag("invite-show-pair")
        val old = capturedTap()
        reply.set(pending().put("inviteState", "provisioning").toString())
        compose.mainClock.advanceTimeBy(1_100)
        compose.waitUntil(10_000) { compose.onAllNodesWithTag("invite-show-pair").fetchSemanticsNodes().isEmpty() }
        hidden()
        reply.set(pending().toString())
        compose.mainClock.advanceTimeBy(1_100)
        awaitTag("invite-show-pair")
        compose.runOnIdle { old() }
        hidden()
        reveal()
        // A new generation retires the disclosure even if the presented values coincide.
        reply.set(pending(generation = 2L).toString())
        compose.mainClock.advanceTimeBy(1_100)
        compose.waitUntil(10_000) { compose.onAllNodesWithTag("invite-pair-code").fetchSemanticsNodes().isEmpty() }
        hidden()
        reveal()
        reply.set(pending(2L, "005678", nextKey).toString())
        compose.mainClock.advanceTimeBy(1_100)
        compose.waitUntil(10_000) { compose.onAllNodesWithTag("invite-key-fingerprint").fetchSemanticsNodes().isEmpty() }
        hidden()
        reveal("005678", nextKey)
        val held = HeldRead()
        hold.set(held)
        try {
            compose.mainClock.advanceTimeBy(1_100)
            compose.waitUntil(10_000) { held.entered.isCompleted }
            compose.onNodeWithTag("invite-pair-code").assertExists()
            // No new account answer can close the dialog while this read is suspended.
            compose.runOnIdle { now = deadline }
            compose.mainClock.advanceTimeBy(deadline)
            compose.onNodeWithTag("invite-show-pair").assertDoesNotExist()
            hidden()
        } finally {
            hold.set(null)
            held.release.complete(Unit)
        }
    }
}
