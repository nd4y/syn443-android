package io.syn443.android

import android.os.SystemClock
import android.view.KeyEvent
import android.view.View
import android.view.ViewGroup
import android.view.inspector.WindowInspector
import androidx.activity.ComponentActivity
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.window.DialogWindowProvider
import androidx.lifecycle.Lifecycle
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.support.SupportReconnectDialog
import io.syn443.android.support.SupportReconnectDisposition
import io.syn443.android.support.SupportReconnectInteraction
import io.syn443.android.support.SupportReconnectResponse
import io.syn443.identity.Bootstrap
import io.syn443.identity.DeviceSession
import io.syn443.identity.Identity
import io.syn443.identity.SessionReply
import io.syn443.identity.TrustedTime
import io.syn443.policy.Canonical
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class SupportReconnectDialogTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    private class Fixture(ttl: Long = 60_000L) {
        val now = 1_800_000_000_000L
        val elapsed = AtomicLong(1000L)
        val boot = AtomicInteger(1)
        val owned = AtomicBoolean(true)
        val root = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val thumb = Identity.hash("synthetic-reconnect-key".toByteArray())
        val bootstrap = Bootstrap("synthetic", "https://issuer.example.invalid/realms/test", "android", "https://api.example.invalid",
            mapOf("test-root" to Base64.getEncoder().encodeToString(root.public.encoded)))
        val session = SessionReply(DeviceSession("synthetic-reconnect-device", "synthetic-access", "synthetic-refresh",
            now+590_000, now+3_600_000, 2, "synthetic-nonce"), TrustedTime(1, 1000L, now, now+1000),
            Identity.bootstrapAuthority(bootstrap), thumb)
        val current = AtomicReference<SessionReply?>(session)
        val command = buildJsonObject {
            put("schemaVersion", 1); put("action", "runtime.reconnect.suggest.v1")
            put("commandId", Identity.hash("synthetic-reconnect-command".toByteArray()))
            put("targetDevice", session.session.deviceId); put("keyThumbprint", thumb)
            put("authorizationBinding", Identity.hash("synthetic-reconnect-authority".toByteArray()))
            put("securityEpoch", 1); put("revocationFloor", 1)
            put("requestedAtMs", now-2000); put("expiresAtMs", now-2000+ttl)
        }
        val rawPermit: String
        init {
            val claims = buildJsonObject {
                for ((name, value) in command) if (name != "action" && name != "expiresAtMs") put(name, value)
                put("audience", "syn443-support-reconnect"); put("scope", "runtime.reconnect.suggest.v1")
                put("requestHash", Identity.hash(Canonical.encode(command).toByteArray()))
                put("issuedAtMs", now-1000); put("expiresAtMs", now-3000+ttl)
            }
            val header = buildJsonObject { put("alg", "ES256"); put("kid", "test-root"); put("typ", "syn443-support-reconnect+jws") }
            val input = Identity.encode(Canonical.encode(header).toByteArray())+"."+Identity.encode(Canonical.encode(claims).toByteArray())
            val signature = Signature.getInstance("SHA256withECDSA").run {
                initSign(root.private); update(input.toByteArray(Charsets.US_ASCII)); sign()
            }
            rawPermit = input+"."+Identity.encode(Identity.derToRaw(signature))
        }
        fun open(supplied: SessionReply = session, trust: Bootstrap = bootstrap) = SupportReconnectInteraction.verify(
            Canonical.encode(command), rawPermit, trust, supplied, boot::get, elapsed::get, current::get, owned::get)
    }

    @Test fun verifiedForegroundSuggestionAcknowledgesOnlyOnceWithClosedResponse() {
        val fixture = Fixture()
        val interaction = fixture.open()
        val responses = CopyOnWriteArrayList<SupportReconnectResponse>()
        compose.setContent { MaterialTheme { SupportReconnectDialog(interaction, compose.activity.lifecycle, { responses.add(it) }) } }
        compose.onNodeWithText("Предложение поддержки").assertIsDisplayed()
        compose.onNodeWithText("Используйте обычную кнопку VPN", substring = true).assertIsDisplayed()
        compose.runOnIdle { assertTrue(responses.isEmpty()) }
        compose.onNodeWithTag("support-reconnect-acknowledge").performClick()
        compose.onNodeWithTag("support-reconnect-dialog").assertDoesNotExist()
        assertEquals(1, responses.size)
        val response = responses.single()
        assertEquals(SupportReconnectDisposition.ACKNOWLEDGED, response.disposition)
        val value = JSONObject(response.body().toString(Charsets.UTF_8))
        assertEquals(setOf("schemaVersion", "action", "commandId", "requestHash", "permitHash", "disposition"), value.keys().asSequence().toSet())
        assertEquals(1, value.getInt("schemaVersion"))
        assertEquals("runtime.reconnect.suggest.v1", value.getString("action"))
        assertEquals("acknowledged", value.getString("disposition"))
        assertEquals(Identity.hash(Canonical.encode(fixture.command).toByteArray()), value.getString("requestHash"))
        assertEquals(Identity.hash(fixture.rawPermit.toByteArray()), value.getString("permitHash"))
        assertEquals("SupportReconnectResponse([redacted])", response.toString())
        val original = response.body()
        response.body().fill(0)
        assertArrayEquals(original, response.body())
        assertNull(interaction.choose(SupportReconnectDisposition.DISMISSED))
        assertEquals(0L, interaction.remainingMs())
    }

    @Test fun explicitDismissIsDistinctFromPassiveBackDismissal() {
        val first = Fixture().open()
        val second = Fixture().open()
        val shown = mutableStateOf(first)
        val responses = CopyOnWriteArrayList<SupportReconnectResponse>()
        compose.setContent { MaterialTheme { SupportReconnectDialog(shown.value, compose.activity.lifecycle, { responses.add(it) }) } }
        compose.onNodeWithTag("support-reconnect-dismiss").performClick()
        assertEquals(listOf(SupportReconnectDisposition.DISMISSED), responses.map { it.disposition })
        assertEquals("dismissed", JSONObject(responses.single().body().toString(Charsets.UTF_8)).getString("disposition"))

        // A visible Compose node can precede Android's transfer of input focus.
        // First let the original dialog release the window, then require the
        // replacement to own Back. All transitions share the original deadline.
        val deadline = SystemClock.uptimeMillis() + 5_000L
        val host = compose.activity
        fun remaining() = (deadline - SystemClock.uptimeMillis()).coerceAtLeast(0L)
        fun hostRestored() = compose.onAllNodesWithTag("support-reconnect-dialog").fetchSemanticsNodes().isEmpty() &&
            compose.runOnIdle { host.lifecycle.currentState == Lifecycle.State.RESUMED && host.hasWindowFocus() }
        fun focusedDialog(view: View): Boolean =
            if (view is DialogWindowProvider) view.isAttachedToWindow && view.isShown && view.hasWindowFocus()
            else view is ViewGroup && (0 until view.childCount).any { focusedDialog(view.getChildAt(it)) }

        compose.waitUntil(remaining()) { hostRestored() }
        compose.runOnIdle { shown.value = second }
        compose.waitUntil(remaining()) {
            compose.onAllNodesWithTag("support-reconnect-dialog").fetchSemanticsNodes().size == 1 &&
                compose.runOnIdle { WindowInspector.getGlobalWindowViews().count(::focusedDialog) == 1 }
        }
        compose.onNodeWithTag("support-reconnect-dialog").assertIsDisplayed()
        assertTrue(second.remainingMs() > 0L)
        assertTrue(remaining() > 0L)
        InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(KeyEvent.KEYCODE_BACK)
        compose.waitUntil(remaining()) { hostRestored() }
        compose.onNodeWithTag("support-reconnect-dialog").assertDoesNotExist()
        assertEquals(1, responses.size)
        assertNull(second.choose(SupportReconnectDisposition.ACKNOWLEDGED))
    }

    @Test fun pauseAndRemovalDiscardWithoutResponsesOrResurrection() {
        val shown = mutableStateOf<SupportReconnectInteraction?>(Fixture().open())
        val first = checkNotNull(shown.value)
        val responses = CopyOnWriteArrayList<SupportReconnectResponse>()
        compose.setContent { MaterialTheme { shown.value?.let { SupportReconnectDialog(it, compose.activity.lifecycle, { responses.add(it) }) } } }
        compose.onNodeWithTag("support-reconnect-dialog").assertIsDisplayed()
        compose.activityRule.scenario.moveToState(Lifecycle.State.STARTED)
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        compose.onNodeWithTag("support-reconnect-dialog").assertDoesNotExist()
        assertNull(first.choose(SupportReconnectDisposition.DISMISSED))
        val second = Fixture().open()
        compose.runOnIdle { shown.value = second }
        compose.onNodeWithTag("support-reconnect-dialog").assertIsDisplayed()
        compose.runOnIdle { shown.value = null }
        compose.runOnIdle { shown.value = second }
        compose.onNodeWithTag("support-reconnect-dialog").assertDoesNotExist()
        assertNull(second.choose(SupportReconnectDisposition.ACKNOWLEDGED))
        assertTrue(responses.isEmpty())
    }

    @Test fun expiryAndReplacedSessionBootOrOwnerCannotEmitLateDisposition() {
        for (invalidate in listOf<(Fixture) -> Unit>(
            { it.elapsed.set(60_000L) }, { it.boot.incrementAndGet() }, { it.owned.set(false) },
            { it.current.set(it.session.copy(session = it.session.session.copy(generation = 3))) },
        )) {
            val fixture = Fixture()
            val interaction = fixture.open()
            invalidate(fixture)
            assertNull(interaction.choose(SupportReconnectDisposition.ACKNOWLEDGED))
            assertEquals(0L, interaction.remainingMs())
        }
        val longLived = Fixture(300_000L)
        val interaction = longLived.open()
        longLived.elapsed.set(121_000L)
        assertNull(interaction.choose(SupportReconnectDisposition.DISMISSED))
        val fixture = Fixture()
        val visible = fixture.open()
        val responses = CopyOnWriteArrayList<SupportReconnectResponse>()
        compose.setContent { MaterialTheme { SupportReconnectDialog(visible, compose.activity.lifecycle, { responses.add(it) }) } }
        compose.onNodeWithTag("support-reconnect-dialog").assertIsDisplayed()
        compose.runOnIdle { fixture.elapsed.set(60_000L) }
        compose.waitUntil(5_000) { compose.onAllNodesWithTag("support-reconnect-dialog").fetchSemanticsNodes().isEmpty() }
        assertTrue(responses.isEmpty())
    }

    @Test fun offerDecoderRequiresBootstrapAuthorityCurrentSessionAndTrustedTimeWithoutVpnPolicy() {
        val fixture = Fixture()
        assertTrue(fixture.open().remainingMs() in 1L..120_000L)
        fun invalid(block: () -> Unit) = assertEquals("support_reconnect_offer_invalid",
            assertThrows(IllegalArgumentException::class.java) { block() }.message)
        invalid { fixture.open(trust = fixture.bootstrap.copy(clientId = "other-client")) }
        invalid { fixture.open(supplied = fixture.session.copy(authority = "foreign-authority")) }
        val other = fixture.session.copy(session = fixture.session.session.copy(deviceId = "another-synthetic-device"))
        fixture.current.set(other)
        invalid { fixture.open(supplied = other) }
        fixture.current.set(fixture.session)
        fixture.owned.set(false)
        invalid { fixture.open() }
        fixture.owned.set(true)
        fixture.elapsed.set(0)
        invalid { fixture.open() }
        fixture.elapsed.set(1000)
        val expired = fixture.session.copy(session = fixture.session.session.copy(accessUntilMs = fixture.now+1000))
        fixture.current.set(expired)
        invalid { fixture.open(supplied = expired) }
    }
}
