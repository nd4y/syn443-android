package io.syn443.android

import android.graphics.Color
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import com.google.zxing.DecodeHintType
import com.google.zxing.RGBLuminanceSource
import io.syn443.android.admin.AdminAccessFrame
import io.syn443.android.admin.AdminInvitationLink
import io.syn443.android.admin.adminInvitationClip
import io.syn443.android.admin.adminInvitationQr
import io.syn443.identity.Identity
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

/** Only synthetic pixels and in-memory ClipData. No screen captures or system clipboard access. */
class AdminInvitationLinkTest {
    @get:Rule val compose = createComposeRule()

    private val code = Identity.encode(ByteArray(32) { it.toByte() })
    private val link = "syn443://enroll/v1?service=fixture&origin=https%3A%2F%2Fservice.example.invalid" +
        "&code=$code&bootstrap=a.b.c"

    @Test fun qrRoundTripsWithQuietZoneAndMarksOnlyTheExplicitClipSensitive() {
        val bitmap = checkNotNull(adminInvitationQr(link))
        val side = bitmap.width
        assertEquals(side, bitmap.height)
        val pixels = IntArray(side * side)
        bitmap.getPixels(pixels, 0, side, 0, 0, side, side)
        for (i in pixels.indices) {
            val x = i % side
            val y = i / side
            assertTrue(pixels[i] == Color.WHITE || pixels[i] == Color.BLACK)
            if (x < 4 || x >= side - 4 || y < 4 || y >= side - 4) assertEquals(Color.WHITE, pixels[i])
        }
        assertEquals(Color.BLACK, pixels[4 * side + 4])
        val width = side * 6
        val frame = RGBLuminanceSource(width, width, IntArray(width * width) { i ->
            pixels[(i / width / 6) * side + i % width / 6]
        })
        val decoder = invitationQrDecoder().createDecoder(emptyMap<DecodeHintType, Any>())
        val result = decoder.decode(frame) ?: decoder.decode(frame)
        assertTrue(scannedInvitation(result?.text) == link)

        val clip = adminInvitationClip(link)
        assertTrue(clip.description.extras?.getBoolean("android.content.extra.IS_SENSITIVE") == true)
        assertFalse(clip.description.label.toString().contains(code))
        assertEquals(1, clip.itemCount)
        val item = clip.getItemAt(0)
        assertTrue(item.text == link)
        assertNull(item.intent)
        assertNull(item.uri)
        assertNull(item.htmlText)
    }

    private fun waitFor(tag: String) {
        compose.waitUntil(15_000) {
            compose.onAllNodesWithTag(tag).fetchSemanticsNodes(atLeastOneRootRequired = false).size == 1
        }
    }

    // The dialog can be laid out before Android transfers input focus to it.
    private fun awaitCopy() = compose.waitUntil(5_000) {
        compose.onAllNodes(hasTestTag("admin-invite-copy") and isEnabled()).fetchSemanticsNodes().size == 1
    }

    private fun assertPrivate() {
        compose.onAllNodes(hasText(code, substring = true) or hasContentDescription(code, substring = true),
            useUnmergedTree = true).assertCountEquals(0)
    }

    @Test fun narrowLinkRequiresAnExplicitTapAndRejectsLateOrRepeatedCopies() {
        var clock = 10L
        val enabled = mutableStateOf(false)
        val frame = mutableStateOf(true)
        val taps = mutableMapOf<String, () -> Unit>()
        val writes = mutableListOf<String>()
        var hidden = 0
        var mounted = 0
        var disposed = 0
        compose.setContent {
            Box {
                if (frame.value) {
                    val base = LocalDensity.current
                    CompositionLocalProvider(
                        LocalDensity provides Density(base.density, 2f),
                        LocalInvitationActions provides taps,
                    ) {
                        MaterialTheme {
                            DisposableEffect(LocalView.current) {
                                mounted++
                                onDispose { disposed++ }
                            }
                            Column(Modifier.width(280.dp).fillMaxHeight().verticalScroll(rememberScrollState())) {
                                AdminInvitationLink(link, 120_000L, enabled.value, { hidden++ }, { clock }) {
                                    writes.add(it)
                                }
                            }
                        }
                    }
                }
            }
        }
        waitFor("admin-invite-qr")
        compose.onNodeWithTag("admin-invite-qr").assertContentDescriptionEquals("QR-код для привязки нового устройства")
        assertPrivate()
        val copy = compose.onNodeWithTag("admin-invite-copy")
        copy.performScrollTo().assertIsNotEnabled()
        compose.runOnIdle {
            assertTrue(writes.isEmpty())
            assertFalse(taps.containsKey("admin-invite-copy"))
            enabled.value = true
        }
        awaitCopy()
        copy.assertIsEnabled().assertIsDisplayed()
        val press = checkNotNull(copy.fetchSemanticsNode().config[SemanticsActions.OnClick].action)
        val first = compose.runOnIdle {
            val action = taps.getValue("admin-invite-copy")
            press()
            press()
            action
        }
        compose.onNodeWithTag("admin-invite-copy-status").assertTextEquals("Ссылка скопирована.")
        assertPrivate()
        val late = checkNotNull(copy.fetchSemanticsNode().config[SemanticsActions.OnClick].action)
        val retired = compose.runOnIdle {
            assertTrue(writes.single() == link)
            assertEquals(0, hidden)
            val action = taps.getValue("admin-invite-copy")
            assertNotSame(first, action)
            clock = 120_000L
            late()
            action
        }
        // Expiry must retire the controls before the screen itself is removed.
        compose.onNodeWithTag("admin-invite-qr").assertDoesNotExist()
        copy.assertDoesNotExist()
        compose.onNodeWithTag("admin-invite-copy-status").assertDoesNotExist()
        compose.onNodeWithTag("admin-invite-conceal").assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(1, hidden)
            assertEquals(1, writes.size)
            assertTrue(taps.isEmpty())
            assertEquals(1, mounted)
            assertEquals(0, disposed)
            frame.value = false
        }
        compose.waitForIdle()
        compose.runOnIdle {
            assertEquals(1, mounted)
            assertEquals(1, disposed)
            // Only the application callback may be replayed after its view is gone.
            retired()
            assertTrue(taps.isEmpty())
            assertEquals(1, hidden)
            assertTrue(writes.single() == link)
        }
    }

    @Test fun qrWidthBoundarySurvivesRepeatedResizesAndRemovalWithoutCopying() {
        val threshold = checkNotNull(adminInvitationQr(link)).width
        val width = mutableStateOf(threshold - 1)
        val show = mutableStateOf(true)
        var hidden = 0
        var copies = 0
        compose.setContent {
            MaterialTheme {
                Box {
                    if (show.value) {
                        val size = with(LocalDensity.current) { width.value.toDp() }
                        Column(Modifier.width(size).verticalScroll(rememberScrollState())) {
                            AdminInvitationLink(link, 120_000L, true, { hidden++ }, { 10L }) {
                                copies++
                                true
                            }
                        }
                    }
                }
            }
        }
        // At one pixel short, even a one-pixel module is impossible.
        repeat(3) { iteration ->
            waitFor("admin-invite-qr-unavailable")
            compose.onNodeWithTag("admin-invite-qr").assertDoesNotExist()
            compose.onNodeWithTag("admin-invite-copy").assertHasClickAction()
            compose.runOnIdle { width.value = threshold }
            waitFor("admin-invite-qr")
            compose.onNodeWithTag("admin-invite-qr-unavailable").assertDoesNotExist()
            assertPrivate()
            compose.runOnIdle { show.value = false }
            compose.onNodeWithTag("admin-invite-qr").assertDoesNotExist()
            compose.onNodeWithTag("admin-invite-copy").assertDoesNotExist()
            compose.runOnIdle {
                assertEquals(0, copies)
                assertEquals(0, hidden)
                width.value = threshold - 1
                show.value = iteration < 2
            }
        }
    }

    @Test fun oversizedQrKeepsManualCopyAndConcealRetiresTheLink() {
        val longLink = link + "a".repeat(3_000)
        val current = mutableStateOf(longLink)
        val writes = mutableListOf<String>()
        var hidden = 0
        compose.setContent {
            MaterialTheme {
                AdminAccessFrame(true, { hidden++ }) {
                    AdminInvitationLink(current.value, 120_000L, true, { hidden++ }, { 10L }) {
                        writes.add(it)
                        false
                    }
                }
            }
        }
        waitFor("admin-invite-qr-unavailable")
        compose.onNodeWithTag("admin-invite-qr").assertDoesNotExist()
        assertPrivate()
        val copy = compose.onNodeWithTag("admin-invite-copy")
        awaitCopy()
        copy.performScrollTo().assertIsEnabled().performClick()
        compose.onNodeWithTag("admin-invite-copy-status").assertTextContains("Не удалось скопировать", substring = true)
        compose.runOnIdle {
            assertTrue(writes.single() == longLink)
            current.value = link
        }
        waitFor("admin-invite-qr")
        compose.onNodeWithTag("admin-invite-qr-unavailable").assertDoesNotExist()
        compose.onNodeWithTag("admin-invite-copy-status").assertDoesNotExist()
        assertPrivate()
        val close = compose.onNodeWithTag("admin-invite-conceal").performScrollTo()
        val dismiss = checkNotNull(close.fetchSemanticsNode().config[SemanticsActions.OnClick].action)
        val late = checkNotNull(copy.fetchSemanticsNode().config[SemanticsActions.OnClick].action)
        compose.runOnIdle { dismiss(); late() }
        compose.onNodeWithTag("admin-invite-qr").assertDoesNotExist()
        copy.assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(1, hidden)
            assertEquals(1, writes.size)
        }
    }

    @Test fun replacingLiveLinksInOneDialogRetiresCallbacksAndDisposesOnce() {
        val codes = List(5) { n -> Identity.encode(ByteArray(32) { (it + n).toByte() }) }
        val links = codes.mapIndexed { i, value ->
            link.replace(code, value) + if (i % 2 == 1) "a".repeat(2_400) else ""
        }
        // Both sizes are encodable. Keep the dialog one pixel short of the
        // larger matrix so a stale bitmap would give the wrong visible state.
        val widthPx = checkNotNull(adminInvitationQr(links[1])).width - 1
        assertTrue(checkNotNull(adminInvitationQr(links[0])).width <= widthPx)
        val exposed = codes.map { hasText(it, substring = true) or hasContentDescription(it, substring = true) }
            .reduce { a, b -> a or b }
        val frame = mutableStateOf(true)
        val current = mutableStateOf(links.first())
        val taps = mutableMapOf<String, () -> Unit>()
        val retired = mutableListOf<() -> Unit>()
        val writes = mutableListOf<String>()
        var hidden = 0
        var mounted = 0
        var disposed = 0
        var measured = 0
        val copy = "admin-invite-copy"
        val conceal = "admin-invite-conceal"
        val status = "admin-invite-copy-status"
        val qr = "admin-invite-qr"
        val unavailable = "admin-invite-qr-unavailable"
        compose.setContent {
            MaterialTheme {
                if (frame.value) AdminAccessFrame(true, { error("unexpected dialog dismissal") }) {
                    DisposableEffect(LocalView.current) {
                        mounted++
                        onDispose { disposed++ }
                    }
                    val width = with(LocalDensity.current) { widthPx.toDp() }
                    CompositionLocalProvider(LocalInvitationActions provides taps) {
                        Box(Modifier.width(width).onSizeChanged { measured = it.width }) {
                            AdminInvitationLink(current.value, 120_000L, true, { hidden++ }, { 10L }) {
                                writes.add(it)
                            }
                        }
                    }
                }
            }
        }

        for (i in links.indices) {
            if (i > 0) compose.runOnIdle { current.value = links[i] }
            val fits = i % 2 == 0
            waitFor(if (fits) qr else unavailable)
            awaitCopy()
            compose.runOnIdle {
                assertEquals(1, mounted)
                assertEquals(0, disposed)
                assertEquals(widthPx, measured)
                val transfer = taps.getValue(copy)
                val hide = taps.getValue(conceal)
                assertTrue(retired.none { it === transfer || it === hide })
                retired.forEach { it() }
                assertEquals(0, hidden)
                assertEquals(i, writes.size)
            }
            compose.onNodeWithTag(status).assertDoesNotExist()
            compose.onNodeWithTag(if (fits) unavailable else qr).assertDoesNotExist()
            if (fits) {
                compose.onNodeWithTag(qr).assertContentDescriptionEquals("QR-код для привязки нового устройства")
                    .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Image))
            } else {
                compose.onNodeWithTag(unavailable).assertTextContains("QR-код не помещается", substring = true)
                    .assert(SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite))
            }
            compose.onAllNodes(exposed, useUnmergedTree = true).assertCountEquals(0)
            compose.onNodeWithTag(conceal).assertIsEnabled().assertHasClickAction()
            compose.onNodeWithTag(copy).performScrollTo().assertIsDisplayed().assertIsEnabled().performClick()
            compose.onNodeWithTag(status).assertTextEquals("Ссылка скопирована.")
            compose.onAllNodes(exposed, useUnmergedTree = true).assertCountEquals(0)
            compose.runOnIdle {
                assertTrue(writes == links.take(i + 1))
                // Capture the newly armed copy action, not the one already consumed.
                retired.add(taps.getValue(copy))
                retired.add(taps.getValue(conceal))
            }
        }

        compose.onNodeWithTag(conceal).performScrollTo().assertIsDisplayed().performClick()
        compose.onNodeWithTag(qr).assertDoesNotExist()
        compose.onNodeWithTag(copy).assertDoesNotExist()
        compose.onNodeWithTag(status).assertDoesNotExist()
        compose.runOnIdle {
            assertTrue(taps.isEmpty())
            assertEquals(1, hidden)
            assertEquals(0, disposed)
            frame.value = false
        }
        compose.waitForIdle()
        compose.runOnIdle {
            assertEquals(1, mounted)
            assertEquals(1, disposed)
            retired.forEach { it() }
            assertTrue(taps.isEmpty())
            assertEquals(1, hidden)
            assertTrue(writes == links)
        }
    }
}
