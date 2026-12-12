package io.syn443.android

import android.content.res.Configuration
import android.os.Bundle
import android.view.ContextThemeWrapper
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.ViewCompositionStrategy
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.DpRect
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import io.syn443.android.admin.*
import io.syn443.android.chat.ChatComposer
import io.syn443.android.support.DiagnosticArchive
import io.syn443.android.support.DiagnosticBundleControls
import io.syn443.android.vpn.NetBirdControls
import io.syn443.android.vpn.NetBirdStart
import io.syn443.android.vpn.VpnPrimaryAction
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

/** Scoped UI-01/AC81 presentation contract, not full Activity/startup acceptance.
 * Synthetic snapshots and owned callbacks only: no account, network, provider,
 * global display settings, persisted data or actual publication/export/send.
 */
class LargeTextViewportTest {
    @get:Rule val compose = createComposeRule()
    private val scale = mutableStateOf(1f)

    // The packaged runner may print only these closed stages/codes for this
    // known test class. Never include raw semantics, labels or exception text.
    private enum class ProbeStage { VIEWPORT, BASELINE, LARGE, RESIZE, ACTION, DIALOG }
    private enum class ProbeCode {
        WIDTH, REVEAL, LAYOUT_ACTION, LAYOUT_NONE, LAYOUT_MULTIPLE, FONT_SCALE, OVERFLOW,
        OVERFLOW_WIDTH_BOUNDED, OVERFLOW_WIDTH_UNBOUNDED,
        OVERFLOW_HEIGHT_BOUNDED, OVERFLOW_HEIGHT_UNBOUNDED, OVERFLOW_MAX_LINES,
        ELLIPSIS, LINE_GEOMETRY, LINE_WIDTH, LINE_HEIGHT, TEXT_END,
        LINE_WIDTH_SUBPIXEL, LINE_WIDTH_AT_LEAST_PX,
        TEXT_CHANGED, HEIGHT, NODE, VISIBLE, ENABLED, CLICKABLE, BOUNDS,
        TARGET_WIDTH, TARGET_HEIGHT, HORIZONTAL, VERTICAL, LABEL, ROOT
    }

    private inline fun <T> checkpoint(stage: ProbeStage, code: ProbeCode, block: () -> T): T = try {
        block()
    } catch (_: AssertionError) {
        throw AssertionError("SYN443_LARGE_TEXT_V1 stage=${stage.name.lowercase()} code=${code.name.lowercase()}")
    }

    private fun content(scroll: Boolean = false, surface: @Composable () -> Unit) {
        compose.setContent {
            // Dialog creates its owner from LocalView.context. A Density-only
            // override does not configure that Android window. Give the real
            // attached ComposeView a local fontScale=2 Configuration. Keep that
            // same host and its remember-state while measuring baseline/local
            // Density 1 then 2. Dialogs are opened only after the switch to 2.
            // No device setting or Activity configuration behavior is exercised.
            AndroidView(modifier = Modifier.fillMaxSize(), factory = { activityContext ->
                val localConfiguration = Configuration(activityContext.resources.configuration).apply {
                    fontScale = 2f
                }
                val localContext = ContextThemeWrapper(activityContext, 0).apply {
                    applyOverrideConfiguration(localConfiguration)
                }
                ComposeView(localContext).apply {
                    setViewCompositionStrategy(ViewCompositionStrategy.DisposeOnDetachedFromWindowOrReleasedFromPool)
                    setContent {
                        val base = LocalDensity.current
                        CompositionLocalProvider(LocalDensity provides Density(base.density, scale.value)) {
                            Syn443Theme {
                                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.TopStart) {
                                    Surface(Modifier.width(320.dp).fillMaxHeight().testTag(VIEWPORT)) {
                                        if (scroll) Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
                                            surface()
                                        } else surface()
                                    }
                                }
                            }
                        }
                    }
                }
            }, onRelease = { it.disposeComposition() })
        }
        checkpoint(ProbeStage.VIEWPORT, ProbeCode.WIDTH) {
            compose.onAllNodesWithTag(VIEWPORT).assertCountEquals(1)
            compose.onNodeWithTag(VIEWPORT).assertWidthIsEqualTo(320.dp)
        }
    }

    private fun viewportBounds() = checkpoint(ProbeStage.VIEWPORT, ProbeCode.BOUNDS) {
        compose.onNodeWithTag(VIEWPORT).getUnclippedBoundsInRoot()
    }

    private fun textLayout(node: SemanticsNodeInteraction, expectedScale: Float, stage: ProbeStage, viewport: DpRect): TextLayoutResult {
        val layouts = mutableListOf<TextLayoutResult>()
        checkpoint(stage, ProbeCode.LAYOUT_ACTION) {
            node.performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(layouts) }
        }
        checkpoint(stage, ProbeCode.LAYOUT_NONE) { assertTrue(layouts.isNotEmpty()) }
        checkpoint(stage, ProbeCode.LAYOUT_MULTIPLE) { assertEquals(1, layouts.size) }
        return layouts.single().also {
            checkpoint(stage, ProbeCode.FONT_SCALE) { assertEquals(expectedScale, it.layoutInput.density.fontScale, .001f) }
            checkpoint(stage, ProbeCode.OVERFLOW_MAX_LINES) { assertFalse(it.multiParagraph.didExceedMaxLines) }
            checkpoint(stage, ProbeCode.OVERFLOW) { assertTrue(it.lineCount > 0) }
            val heightCode = if (it.layoutInput.constraints.hasBoundedHeight) ProbeCode.OVERFLOW_HEIGHT_BOUNDED
                else ProbeCode.OVERFLOW_HEIGHT_UNBOUNDED
            checkpoint(stage, heightCode) { assertFalse(it.didOverflowHeight) }

            // Compose 1.12.1 TextStringSimpleNode reconstructs semantics using
            // prevConstraints.maxWidth but retains the narrower rendered size.
            // Its aggregate paragraph width can therefore exceed that size.
            // Measure line content width, not reconstructed Center/RTL offsets:
            // actual Paragraph uses ceil(intrinsic width) when unconstrained by
            // its parent; when parent-constrained, paragraph widths already match.
            // No pixel tolerance: every complete line must fit the rendered size.
            for (line in 0 until it.lineCount) {
                checkpoint(stage, ProbeCode.ELLIPSIS) { assertFalse(it.isLineEllipsized(line)) }
                val left = it.getLineLeft(line); val right = it.getLineRight(line)
                val top = it.getLineTop(line); val bottom = it.getLineBottom(line)
                checkpoint(stage, ProbeCode.LINE_GEOMETRY) {
                    assertTrue(left.isFinite() && right.isFinite() && top.isFinite() && bottom.isFinite() && left <= right && top <= bottom)
                }
                val widthSpill = right - left - it.size.width.toFloat()
                val widthCode = when {
                    widthSpill >= 1f -> ProbeCode.LINE_WIDTH_AT_LEAST_PX
                    widthSpill > 0f -> ProbeCode.LINE_WIDTH_SUBPIXEL
                    else -> ProbeCode.LINE_WIDTH
                }
                checkpoint(stage, widthCode) { assertTrue(widthSpill <= 0f) }
                checkpoint(stage, ProbeCode.LINE_HEIGHT) { assertTrue(top >= 0f && bottom <= it.size.height.toFloat()) }
            }
            checkpoint(stage, ProbeCode.TEXT_END) {
                assertEquals(it.layoutInput.text.length, it.getLineEnd(it.lineCount - 1, visibleEnd = false))
            }
            // Keep real node placement independent of the semantics projection.
            checkpoint(stage, ProbeCode.VISIBLE) { node.assertIsDisplayed() }
            val visualBox = checkpoint(stage, ProbeCode.BOUNDS) { node.getUnclippedBoundsInRoot() }
            checkpoint(stage, ProbeCode.HORIZONTAL) { assertTrue(visualBox.left >= viewport.left && visualBox.right <= viewport.right) }
            checkpoint(stage, ProbeCode.VERTICAL) { assertTrue(visualBox.top >= viewport.top && visualBox.bottom <= viewport.bottom) }
        }
    }

    /** Re-resolves nodes after recomposition/scroll, measuring product Text, not a test probe. */
    private fun growsAtLargeText(node: () -> SemanticsNodeInteraction, reveal: () -> Unit = {}) {
        checkpoint(ProbeStage.BASELINE, ProbeCode.REVEAL) { reveal() }
        val ordinary = textLayout(node(), 1f, ProbeStage.BASELINE, viewportBounds())
        compose.runOnIdle { scale.value = 2f }
        checkpoint(ProbeStage.LARGE, ProbeCode.REVEAL) { reveal() }
        val large = textLayout(node(), 2f, ProbeStage.LARGE, viewportBounds())
        checkpoint(ProbeStage.RESIZE, ProbeCode.TEXT_CHANGED) { assertEquals(ordinary.layoutInput.text, large.layoutInput.text) }
        checkpoint(ProbeStage.RESIZE, ProbeCode.HEIGHT) { assertTrue(large.size.height > ordinary.size.height) }
        checkpoint(ProbeStage.LARGE, ProbeCode.WIDTH) {
            compose.onAllNodesWithTag(VIEWPORT).assertCountEquals(1)
            compose.onNodeWithTag(VIEWPORT).assertWidthIsEqualTo(320.dp)
        }
    }

    private fun lazyReveal(container: String, tag: String) {
        compose.onNodeWithTag(container).performScrollToNode(hasTestTag(tag))
    }

    private fun label(tag: String, value: String) = compose.onNode(
        hasText(value) and (hasTestTag(tag) or hasAnyAncestor(hasTestTag(tag))) and
            SemanticsMatcher.keyIsDefined(SemanticsActions.GetTextLayoutResult),
        useUnmergedTree = true,
    )

    /** Unclipped bounds catch horizontal overflow that a clipped visible box would hide. */
    private fun action(tag: String, value: String, inDialog: Boolean = false): SemanticsNodeInteraction {
        val node = compose.onNodeWithTag(tag)
        val semantics = checkpoint(ProbeStage.ACTION, ProbeCode.NODE) { node.fetchSemanticsNode() }
        checkpoint(ProbeStage.ACTION, ProbeCode.VISIBLE) { node.assertIsDisplayed() }
        checkpoint(ProbeStage.ACTION, ProbeCode.ENABLED) { node.assertIsEnabled() }
        checkpoint(ProbeStage.ACTION, ProbeCode.CLICKABLE) { node.assertHasClickAction() }
        val bounds = checkpoint(ProbeStage.ACTION, ProbeCode.BOUNDS) { node.getUnclippedBoundsInRoot() }
        // Same public API/density as Compose 1.12.1 BoundsAssertions' touch
        // assertions. This includes Android's actual expanded/clipped hit area;
        // the unclipped visual box below still must fit the viewport separately.
        val touchBounds = checkpoint(ProbeStage.ACTION, ProbeCode.BOUNDS) { semantics.touchBoundsInRoot }
        val minimumTouchPx = with(semantics.layoutInfo.density) { 48.dp.toPx() }
        checkpoint(ProbeStage.ACTION, ProbeCode.TARGET_WIDTH) { assertTrue(touchBounds.width >= minimumTouchPx) }
        checkpoint(ProbeStage.ACTION, ProbeCode.TARGET_HEIGHT) { assertTrue(touchBounds.height >= minimumTouchPx) }
        val viewport = if (inDialog) checkpoint(ProbeStage.DIALOG, ProbeCode.ROOT) {
            compose.onNode(isRoot() and hasAnyDescendant(hasTestTag(tag)), useUnmergedTree = true).getUnclippedBoundsInRoot()
        } else viewportBounds()
        checkpoint(ProbeStage.ACTION, ProbeCode.HORIZONTAL) { assertTrue(bounds.left >= viewport.left - 1.dp && bounds.right <= viewport.right + 1.dp) }
        checkpoint(ProbeStage.ACTION, ProbeCode.VERTICAL) { assertTrue(bounds.top >= viewport.top - 1.dp && bounds.bottom <= viewport.bottom + 1.dp) }
        val actualLabel = textLayout(label(tag, value), 2f, ProbeStage.ACTION, viewport).layoutInput.text.text
        checkpoint(ProbeStage.ACTION, ProbeCode.LABEL) { assertEquals(value, actualLabel) }
        return node
    }

    @Test fun vpnPrimaryActionAtLargeTextKeepsStopReachable() {
        val desiredOn = mutableStateOf(false)
        val waiting = mutableStateOf(false)
        val calls = mutableListOf<String>()
        content(scroll = true) {
            VpnPrimaryAction(desiredOn.value, true,
                { calls += "connect"; desiredOn.value = true },
                { calls += "stop"; desiredOn.value = false; waiting.value = false },
                waitingForPolicy = waiting.value)
        }
        growsAtLargeText({ label("vpn-connect", "Подключиться") })
        compose.runOnIdle { assertTrue(calls.isEmpty()) }
        action("vpn-connect", "Подключиться").performClick()
        action("vpn-disconnect", "Отключить").performClick()
        compose.runOnIdle { waiting.value = true }
        action("vpn-disconnect", "Отменить подключение").performClick()
        compose.runOnIdle { assertEquals(listOf("connect", "stop", "stop"), calls) }
    }

    @Test fun adminInventoryAtLargeTextKeepsExplicitNavigationReachable() {
        val calls = mutableListOf<String>()
        val model = AdminUiModel(status = AdminUiStatus(8, AdminUiPhase.AUTHENTICATED),
            page = AdminDevicesPage(listOf(AdminDeviceRow(DEVICE, 4, 4, "Соединение неизвестно")), "", 1000))
        content {
            AdminScreen(model, AdminUiActions(select = { calls += it }, web = { calls += "web" }))
        }
        growsAtLargeText({ compose.onNodeWithTag("admin-title", useUnmergedTree = true) },
            { lazyReveal("admin-content", "admin-title") })
        compose.runOnIdle { assertTrue(calls.isEmpty()) }
        lazyReveal("admin-content", "admin-full-web")
        action("admin-full-web", "Полная веб-панель").performClick()
        lazyReveal("admin-content", "admin-device-$DEVICE")
        action("admin-device-$DEVICE", DEVICE).performClick()
        compose.runOnIdle { assertEquals(listOf("web", DEVICE), calls) }
    }

    @Test fun adminEditorAtLargeTextKeepsReviewedConfirmationReachable() {
        val calls = mutableListOf<Pair<String, Long>>()
        val model = AdminEditorModel(device = DEVICE, privateDraftRevision = 1, desiredHeadRevision = 4,
            localRevision = 1, phase = AdminEditorPhase.REVIEW, documentBinding = "synthetic-document",
            pages = listOf("{\"synthetic\":1}"), reviewBinding = "synthetic-review", reviewDeadlineElapsed = 90_000,
            recipients = listOf(DEVICE), diffSummaries = listOf("device: /synthetic (set)"))
        content { AdminEditorScreen(model, AdminEditorActions(publish = { binding, deadline -> calls += binding to deadline }), elapsed = { 1000 }) }
        growsAtLargeText({ compose.onNodeWithTag("editor-title", useUnmergedTree = true) },
            { lazyReveal("editor-content", "editor-title") })
        compose.runOnIdle { assertTrue(calls.isEmpty()) }
        lazyReveal("editor-content", "editor-publish")
        action("editor-publish", "Опубликовать после подтверждения").performClick()
        compose.onNodeWithTag("editor-confirm-dialog").assertIsDisplayed()
        compose.runOnIdle { assertTrue(calls.isEmpty()) }
        action("editor-confirm-publish", "Опубликовать желаемую конфигурацию", inDialog = true).performClick()
        compose.runOnIdle { assertEquals(listOf("synthetic-review" to 90_000L), calls) }
    }

    @Test fun adminComparisonAtLargeTextKeepsLocalConfirmationReachable() {
        val binding = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32).apply { this[31] = 1 })
        val calls = mutableListOf<Pair<String, Long>>()
        val model = AdminComparisonModel(device = DEVICE, binding = binding, localRevision = 3,
            ready = true, baseRevision = 2, currentRevision = 4)
        content { AdminComparisonScreen(model, AdminComparisonActions(apply = { id, revision -> calls += id to revision })) }
        growsAtLargeText({ compose.onNodeWithTag("comparison-title", useUnmergedTree = true) },
            { lazyReveal("comparison-content", "comparison-title") })
        compose.runOnIdle { assertTrue(calls.isEmpty()) }
        lazyReveal("comparison-content", "comparison-apply")
        action("comparison-apply", "Применить к локальной копии").performClick()
        compose.onNodeWithTag("comparison-confirm-dialog").assertIsDisplayed()
        compose.runOnIdle { assertTrue(calls.isEmpty()) }
        action("comparison-confirm-apply", "Применить локально", inDialog = true).performClick()
        compose.runOnIdle { assertEquals(listOf(binding to 3L), calls) }
    }

    @Test fun diagnosticBundleAtLargeTextKeepsExplicitExportReachable() {
        val archive = DiagnosticArchive.create(emptyList())
        val value = JSONObject().put("state", "ready").put("id", "b".repeat(32)).put("bytes", archive.bytes.size)
            .put("sha256", "c".repeat(64)).put("manifest", archive.manifest)
        val calls = mutableListOf<String>()
        content(scroll = true) {
            DiagnosticBundleControls(value, false, "", { calls += "collect" }, { calls += "refresh" },
                { calls += "cancel" }, { calls += "export" })
        }
        growsAtLargeText({ compose.onNodeWithTag("bundle-title", useUnmergedTree = true) },
            { compose.onNodeWithTag("bundle-title").performScrollTo() })
        compose.runOnIdle { assertTrue(calls.isEmpty()) }
        compose.onNodeWithTag("bundle-export").performScrollTo()
        action("bundle-export", "Экспортировать ZIP").performClick()
        compose.onNodeWithTag("bundle-not-sent").performScrollTo().assertTextEquals("В SYN443 не отправлен")
        compose.runOnIdle { assertEquals(listOf("export"), calls) }
    }

    @Test fun netbirdAtLargeTextKeepsDiagnosticsAndPagingReachable() {
        val calls = CopyOnWriteArrayList<Pair<String, String?>>()
        val overlay = NetBirdReportFixture.overlay(total = 17, retained = 17)
        val status = JSONObject().put("netbird", overlay).put("generation", 4).put("networkEpoch", 6)
            .put("desiredOn", true).put("engineActive", true).put("engineStateKnown", true)
        content(scroll = true) {
            val scope = rememberCoroutineScope()
            val gate = remember(scope) {
                NetBirdStart(scope, clock = { 0L }) { name, payload ->
                    calls.add(name to payload)
                    Bundle().apply { putBoolean("ok", true); putString("json", """{"pending":true}""") }
                }
            }
            NetBirdControls(overlay, start = gate.action(status)) { name, payload -> calls.add(name to payload) }
        }
        growsAtLargeText({ compose.onNodeWithTag("netbird-status", useUnmergedTree = true) },
            { compose.onNodeWithTag("netbird-status").performScrollTo() })
        compose.runOnIdle { assertTrue(calls.isEmpty()) }
        compose.onNodeWithTag("netbird-peers-next").performScrollTo()
        action("netbird-peers-next", "Далее").performClick()
        compose.onNodeWithTag("netbird-diagnose").performScrollTo()
        action("netbird-diagnose", "Проверить пиры NetBird").performClick()
        compose.waitUntil(timeoutMillis = 5_000) { calls.size >= 2 }
        compose.runOnIdle {
            assertEquals(listOf("netbird-view", "netbird-diagnose"), calls.map { it.first })
            val request = JSONObject(requireNotNull(calls[0].second))
            assertEquals("peers", request.getString("section"))
            assertEquals(1, request.getInt("page"))
            assertTrue(request.getString("request").isNotEmpty())
            assertEquals("4:6", calls[1].second)
        }
    }

    @Test fun chatComposerAtLargeTextKeepsExplicitSendReachable() {
        val calls = mutableListOf<String>()
        content(scroll = true) {
            ChatComposer(TextFieldValue("Синтетическое сообщение"), { calls += "change" }, false, 0,
                { calls += "media" }, { calls += "document" }, { calls += it })
        }
        // EditableText exposes its own layout action on the field node; the
        // floating label's descendant topology can differ between Compose versions.
        growsAtLargeText({ label("chat-text", "Синтетическое сообщение") })
        compose.runOnIdle { assertTrue(calls.isEmpty()) }
        compose.onNodeWithTag("chat-send").performScrollTo()
        action("chat-send", "Отправить").performClick()
        compose.runOnIdle { assertEquals(listOf("Синтетическое сообщение"), calls) }
    }

    private companion object {
        const val VIEWPORT = "large-text-viewport"
        const val DEVICE = "synthetic-device"
    }
}
