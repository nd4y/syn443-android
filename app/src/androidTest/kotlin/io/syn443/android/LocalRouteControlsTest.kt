package io.syn443.android

import android.content.Intent
import android.net.Uri
import android.os.CancellationSignal
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.LocalMeshPreview
import io.syn443.android.vpn.LocalRecipientDocument
import io.syn443.android.vpn.LocalRouteGroups
import io.syn443.android.vpn.LocalActivityButton
import io.syn443.android.vpn.LocalActivityPeriod
import io.syn443.android.vpn.LocalRouteControls
import io.syn443.android.vpn.LocalRouteImportDialog
import io.syn443.android.vpn.LocalRoutePicker
import io.syn443.android.vpn.LocalRouteTransfer
import io.syn443.android.vpn.LocalWifiAccess
import io.syn443.android.vpn.LocalWifiAccessPrompt
import io.syn443.android.vpn.WifiAccessAction
import io.syn443.android.vpn.closedTransferMessage
import io.syn443.android.vpn.localRouteError
import io.syn443.android.vpn.readLocalRouteFile
import io.syn443.android.vpn.readLocalRouteInput
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.Base64
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

class LocalRouteControlsTest {
    @get:Rule val ui = createComposeRule()

    @Test fun pickerBoundsAndSafeErrors() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val request = LocalRoutePicker.createIntent(context, arrayOf("*/*"))
        assertEquals(Intent.ACTION_OPEN_DOCUMENT, request.action)
        assertTrue(request.getBooleanExtra(Intent.EXTRA_LOCAL_ONLY, false))
        assertTrue(request.hasCategory(Intent.CATEGORY_OPENABLE))
        val largest = ByteArray(262_564) { it.toByte() }
        assertTrue(readLocalRouteFile(ByteArrayInputStream(largest)).contentEquals(largest))
        for (size in listOf(0, largest.size + 1)) assertThrows(IllegalArgumentException::class.java) {
            readLocalRouteFile(ByteArrayInputStream(ByteArray(size)))
        }
        val codes = listOf("invalid_document", "package_mismatch", "operation_failed", "managed", "busy", "stale",
            "unavailable", "selection_failed", "selection_unavailable", "untrusted private detail")
        val messages = codes.map(::localRouteError)
        assertEquals(codes.size, messages.distinct().size)
        assertFalse(messages.last().contains("private"))
    }

    @Test fun bindsPreviewAndErasesEachCopy() {
        val fixture = """{"routes":[]}""".toByteArray()
        val digest = MessageDigest.getInstance("SHA-256").digest(fixture)
            .joinToString("") { "%02x".format(Locale.ROOT, it) }
        val reply = JSONObject().put("ok", true).put("digest", digest)
        val raw = fixture.clone()
        val calls = mutableListOf<String>()
        lateinit var transmitted: ByteArray
        LocalRouteTransfer().use { transfer ->
            transfer.review(raw) { method, extras ->
                calls.add(method)
                transmitted = checkNotNull(extras.getByteArray("data"))
                assertTrue(transmitted.contentEquals(fixture))
                assertNotSame(raw, transmitted)
                assertFalse(extras.containsKey("digest"))
                reply
            }
            assertEquals(listOf("preview"), calls)
            assertTrue(transmitted.all { it.toInt() == 0 })
            assertTrue(raw.contentEquals(fixture))
            transfer.install(digest) { method, extras ->
                calls.add(method)
                assertEquals(digest, extras.getString("digest"))
                assertTrue(checkNotNull(extras.getByteArray("data")).contentEquals(fixture))
                reply
            }
            assertTrue(raw.all { it.toInt() == 0 })
            assertThrows(IllegalStateException::class.java) {
                transfer.install(digest) { _, _ -> fail("replayed install"); reply }
            }
        }
        assertEquals(listOf("preview", "install"), calls)
        for (case in listOf("cancel", "wrong-preview", "wrong-confirmation", "unavailable", "exception")) {
            val data = fixture.clone()
            LocalRouteTransfer().use { transfer ->
                when (case) {
                    "wrong-preview" -> assertThrows(IllegalArgumentException::class.java) {
                        transfer.review(data) { _, _ -> JSONObject().put("ok", true).put("digest", "a".repeat(64)) }
                    }
                    "unavailable" -> transfer.review(data) { _, _ -> JSONObject().put("ok", false) }
                    else -> {
                        transfer.review(data) { _, _ -> reply }
                        if (case == "wrong-confirmation") assertThrows(IllegalArgumentException::class.java) {
                            transfer.install("b".repeat(64)) { _, _ -> fail("mismatched digest"); reply }
                        }
                        if (case == "exception") assertThrows(IllegalStateException::class.java) {
                            transfer.install(digest) { _, _ -> error("fixture") }
                        }
                    }
                }
                if (case != "cancel") assertTrue(data.all { it.toInt() == 0 })
            }
            assertTrue(data.all { it.toInt() == 0 })
        }
    }

    private class ReviewDocument {
        private val expected = """{"routes":[]}""".toByteArray()
        private val digest = MessageDigest.getInstance("SHA-256").digest(expected)
            .joinToString("") { "%02x".format(Locale.ROOT, it) }
        private val raw = expected.clone()
        private lateinit var sent: ByteArray

        fun review(transfer: LocalRouteTransfer, beforeReply: () -> Unit = {}) {
            val reply = transfer.review(raw) { method, extras ->
                assertEquals("preview", method)
                sent = checkNotNull(extras.getByteArray("data"))
                assertNotSame(raw, sent)
                assertArrayEquals(expected, sent)
                beforeReply()
                JSONObject().put("ok", true).put("digest", digest)
            }
            assertTrue(reply.getBoolean("ok"))
            assertArrayEquals(expected, raw)
            assertTrue(sent.all { it.toInt() == 0 })
        }

        fun install(transfer: LocalRouteTransfer) {
            var calls = 0
            transfer.install(digest) { method, extras ->
                calls++
                assertEquals("install", method)
                assertArrayEquals(expected, extras.getByteArray("data"))
                JSONObject().put("ok", true)
            }
            assertEquals(1, calls)
        }

        fun rejected(transfer: LocalRouteTransfer) {
            assertThrows(IllegalStateException::class.java) {
                transfer.install(digest) { _, _ -> throw AssertionError("unapproved install") }
            }
        }

        fun assertErased() {
            // Check before close() or a second install could mask a stale retained buffer.
            assertTrue(raw.all { it.toInt() == 0 })
            assertTrue(sent.all { it.toInt() == 0 })
        }
    }

    @Test fun reviewedRouteInstallsOnlyBeforeTransferDeadline() {
        val start = 47_000L
        for (age in listOf(599_999L, 600_000L, 600_001L)) {
            var now = start
            LocalRouteTransfer { now }.use { transfer ->
                val file = ReviewDocument()
                now += 90_000L // A successful preview must not reset the transfer deadline.
                file.review(transfer)
                now = start + age
                if (age < 600_000L) file.install(transfer) else file.rejected(transfer)
                file.assertErased()
                file.rejected(transfer)
            }
        }
        // The last millisecond may pass between taking the pending buffer and sending it.
        var now = start
        LocalRouteTransfer { now.also { if (now > start) now++ } }.use { transfer ->
            val file = ReviewDocument()
            file.review(transfer)
            now = start + 599_999L
            file.rejected(transfer)
            file.assertErased()
        }
    }

    @Test fun expiredPreviewReplyCannotBecomeInstallable() {
        val start = 21_000L
        for (age in listOf(600_000L, 600_001L)) {
            var now = start
            LocalRouteTransfer { now }.use { transfer ->
                val file = ReviewDocument()
                now += 599_999L
                assertThrows(IllegalStateException::class.java) {
                    file.review(transfer) { now = start + age }
                }
                file.assertErased()
                file.rejected(transfer)
            }
        }
        // A cancelled review can finish after a new session previews the very same digest.
        LocalRouteTransfer { start }.use { old ->
            LocalRouteTransfer { start }.use { current ->
                val stale = ReviewDocument()
                val fresh = ReviewDocument()
                assertThrows(IllegalStateException::class.java) {
                    stale.review(old) { old.close(); fresh.review(current) }
                }
                stale.assertErased()
                stale.rejected(old)
                fresh.install(current)
                fresh.assertErased()
            }
        }
    }

    @Test fun backwardClockPermanentlyRetiresRouteTransfer() {
        val start = 61_000L
        for (backward in listOf(start - 1L, start + 99L)) {
            var now = start
            LocalRouteTransfer { now }.use { transfer ->
                val file = ReviewDocument()
                now = start + 100L
                file.review(transfer)
                now = backward
                file.rejected(transfer)
                file.assertErased()
                now = start + 101L
                assertEquals(0L, transfer.remainingMs())
                file.rejected(transfer)
                val retry = byteArrayOf(1, 2, 3)
                assertThrows(IllegalStateException::class.java) {
                    transfer.review(retry) { _, _ -> throw AssertionError("retired preview") }
                }
                assertArrayEquals(ByteArray(retry.size), retry)
            }
        }
    }

    @Test fun cancelledPickerOpenCannotFeedTheNextTransfer() = runBlocking {
        val opening = CompletableDeferred<CancellationSignal>()
        val release = CountDownLatch(1)
        val closed = CompletableDeferred<Unit>()
        val lateCalls = AtomicInteger()
        val previous = launch(Dispatchers.IO) {
            readLocalRouteInput({ signal ->
                opening.complete(signal)
                // This provider ignores cancellation and eventually returns a valid stream.
                check(release.await(15, TimeUnit.SECONDS))
                object : ByteArrayInputStream(byteArrayOf(1)) {
                    override fun close() {
                        super.close()
                        closed.complete(Unit)
                    }
                }
            }) { lateCalls.incrementAndGet() }
        }
        try {
            val signal = withTimeout(5_000) { opening.await() }
            previous.cancel()
            withTimeout(5_000) { while (!signal.isCanceled) delay(5) }
            lateinit var copy: ByteArray
            val next = withTimeout(5_000) {
                readLocalRouteInput({ fresh ->
                    assertNotSame(signal, fresh)
                    assertFalse(fresh.isCanceled)
                    ByteArrayInputStream(byteArrayOf(2, 3))
                }) { bytes ->
                    copy = bytes
                    assertArrayEquals(byteArrayOf(2, 3), bytes)
                    bytes.size
                }
            }
            assertEquals(2, next)
            assertArrayEquals(ByteArray(2), copy)
            release.countDown()
            withTimeout(5_000) { previous.join(); closed.await() }
            assertTrue(previous.isCancelled)
            assertEquals(0, lateCalls.get())
        } finally {
            previous.cancel()
            release.countDown()
        }
    }

    @Test fun cancelledPickerReadClosesTheBlockedStream() = runBlocking {
        val reading = CompletableDeferred<Unit>()
        val closed = CountDownLatch(1)
        val consumed = AtomicInteger()
        val blocked = object : ByteArrayInputStream(byteArrayOf(1, 2)) {
            override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
                reading.complete(Unit)
                check(closed.await(15, TimeUnit.SECONDS))
                // Return real bytes after close so an accidental consume would be observable.
                return super.read(buffer, offset, length)
            }
            override fun close() {
                closed.countDown()
                super.close()
            }
        }
        val pending = launch(Dispatchers.IO) {
            readLocalRouteInput({ blocked }) { consumed.incrementAndGet() }
        }
        try {
            withTimeout(5_000) { reading.await() }
            pending.cancel()
            withTimeout(5_000) { pending.join() }
            assertTrue(pending.isCancelled)
            assertEquals(0L, closed.count)
            assertEquals(0, consumed.get())
        } finally {
            pending.cancel()
            closed.countDown()
        }
    }

    @Test fun publicRecipientExportIsLocalAndExpiresWithTransfer() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val target = Uri.parse("content://documents.example.invalid/item")
        var elapsed = 19L
        LocalRouteTransfer { elapsed }.use { transfer ->
            val key = transfer.createRecipient()
            val hash = MessageDigest.getInstance("SHA-256").digest(Base64.getUrlDecoder().decode(key))
                .joinToString("") { "%02x".format(Locale.ROOT, it) }
            val request = LocalRecipientDocument.createIntent(context, hash)
            assertEquals(Intent.ACTION_CREATE_DOCUMENT, request.action)
            assertEquals("text/plain", request.type)
            assertTrue(request.hasCategory(Intent.CATEGORY_OPENABLE))
            assertTrue(request.getBooleanExtra(Intent.EXTRA_LOCAL_ONLY, false))
            assertEquals("syn443-recipient-${hash.take(12)}.txt", request.getStringExtra(Intent.EXTRA_TITLE))
            assertNull(request.clipData)
            assertNull(request.data)
            assertThrows(IllegalArgumentException::class.java) { LocalRecipientDocument.createIntent(context, key) }
            assertThrows(IllegalArgumentException::class.java) {
                transfer.writePublicKey(Uri.parse("file:///example.txt")) { error("opened a file path") }
            }
            val output = ByteArrayOutputStream()
            transfer.writePublicKey(target) { assertEquals(target, it); output }
            assertArrayEquals(key.toByteArray(Charsets.US_ASCII), output.toByteArray())
            output.reset()
            elapsed += 599_999L
            assertEquals(1L, transfer.remainingMs())
            assertThrows(IllegalStateException::class.java) {
                transfer.writePublicKey(target) { elapsed++; output }
            }
            assertEquals(0, output.size())
            assertEquals(0L, transfer.remainingMs())
            assertThrows(IllegalStateException::class.java) {
                transfer.writePublicKey(target) { throw AssertionError("opened an expired destination") }
            }
        }
    }

    @Test fun busyImportCanBeCancelledAndReopenedWithANewRecipient() {
        fun recipient(seed: Int) = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(ByteArray(422) { (it + seed).toByte() })
        val first = recipient(1)
        val second = recipient(2)
        val current = mutableStateOf<String?>(first)
        val reading = mutableStateOf(false)
        val choices = mutableListOf<String>()
        val cancelled = mutableListOf<String>()
        ui.setContent {
            Syn443Theme {
                current.value?.let { key ->
                    LocalRouteImportDialog(key, null, installed = true, enabled = !reading.value, busy = reading.value,
                        cancel = { cancelled.add(key); current.value = null },
                        choose = { choices.add(key); reading.value = true },
                        confirm = { fail("unexpected confirmation") })
                }
            }
        }
        ui.onNodeWithContentDescription(first).assertIsDisplayed()
        ui.onNodeWithTag("local-routes-pick").assertIsEnabled().performClick()
        ui.onNodeWithTag("local-routes-pick").assertIsNotEnabled()
        ui.onNodeWithTag("local-routes-cancel").assertIsEnabled().performClick()
        ui.onNodeWithTag("local-routes-pick").assertDoesNotExist()
        ui.runOnIdle {
            assertEquals(listOf(first), cancelled)
            reading.value = false
            current.value = second
        }
        ui.onNodeWithContentDescription(first).assertDoesNotExist()
        ui.onNodeWithContentDescription(second).assertIsDisplayed()
        ui.onNodeWithTag("local-routes-install").assertDoesNotExist()
        ui.onNodeWithTag("local-routes-pick").assertIsEnabled().performClick()
        ui.onNodeWithTag("local-routes-cancel").assertIsEnabled().performClick()
        ui.runOnIdle {
            assertEquals(listOf(first, second), choices)
            assertEquals(listOf(first, second), cancelled)
        }
    }

    @Test fun peerServicePreviewRequiresAnExplicitBooleanAndNeverShowsItsEndpoint() {
        fun preview() = JSONObject().put("digest", "a".repeat(64))
        val review = mutableStateOf(preview())
        ui.setContent {
            Syn443Theme {
                LocalRouteImportDialog("", review.value, installed = false, enabled = true, busy = false,
                    cancel = {}, choose = { fail("unexpected file selection") },
                    confirm = { fail("unexpected install") })
            }
        }
        val notice = ui.onNodeWithTag("local-peer-service-preview")
        notice.assertDoesNotExist()
        for (invalid in listOf(false, "true", 1, JSONObject.NULL, "example.invalid:8443")) {
            ui.runOnIdle { review.value = preview().put("peerService", invalid) }
            notice.assertDoesNotExist()
        }
        ui.runOnIdle { review.value = preview().put("peerService", true).put("endpoint", "example.invalid:8443") }
        notice.performScrollTo().assertIsDisplayed()
            .assertTextContains("При ручной проверке пиров NetBird", substring = true)
            .assertTextContains("одну попытку TCP-подключения", substring = true)
        ui.onNodeWithText("example.invalid", substring = true).assertDoesNotExist()
        ui.onNodeWithText("8443", substring = true).assertDoesNotExist()
        ui.onNodeWithTag("local-routes-install").assertIsNotEnabled()
        ui.runOnIdle { review.value = preview() }
        notice.assertDoesNotExist()
    }

    private fun meshFields(cellular: String = "vless", registration: String = "required") =
        JSONObject().put("wifi", "direct").put("cellular", cellular).put("registration", registration)

    private fun importPreview(mesh: Any? = null) = JSONObject().put("ok", true).put("digest", "a".repeat(64)).apply {
        if (mesh != null) put("meshPreview", mesh)
    }

    private fun assertMeshPreview(cellular: String, registration: String): SemanticsNodeInteraction {
        val path = if (cellular == "vless") "Мобильная сеть - через VLESS."
            else "Мобильная сеть - автоматический выбор в группе."
        val peer = if (registration == "required") "Потребуется регистрация нового пира."
            else "Будет использована сохранённая регистрация пира."
        ui.onNodeWithTag("local-mesh-preview-error").assertDoesNotExist()
        return ui.onNodeWithTag("local-mesh-preview").performScrollTo().assertIsDisplayed()
            .assertTextContains("NetBird по Wi-Fi - напрямую.", substring = true)
            .assertTextContains(path, substring = true)
            .assertTextContains(peer, substring = true)
    }

    @Test fun engineReplacementRequiresFreshExplicitReview() {
        fun replacement(token: String) = importPreview().put("installed", false)
            .put("replacesEngineConfig", true).put("replacementReview", token)
        val first = java.util.UUID.randomUUID().toString()
        val next = java.util.UUID.randomUUID().toString()
        val review = mutableStateOf(importPreview().put("installed", false))
        val confirmed = mutableListOf<String>()
        val actions = mutableMapOf<String, () -> Unit>()
        ui.setContent {
            CompositionLocalProvider(LocalRouteActions provides actions) {
                Syn443Theme {
                    LocalRouteImportDialog("", review.value, installed = review.value.opt("installed") == true,
                        enabled = true, busy = false, cancel = {}, choose = {}, confirm = { confirmed.add(it) })
                }
            }
        }
        val checked = ui.onNodeWithTag("local-routes-reviewed")
        val install = ui.onNodeWithTag("local-routes-install")
        val warning = ui.onNodeWithTag("local-routes-replace-engine")
        warning.assertDoesNotExist()
        checked.performScrollTo().assertIsOff().performClick()
        install.assertIsEnabled()
        ui.runOnIdle { review.value = replacement(first) }
        warning.performScrollTo().assertIsDisplayed()
            .assertTextContains("заменит сохранённую конфигурацию движка SYN443", substring = true)
            .assertTextContains("станет недоступен", substring = true)
        install.assertIsNotEnabled()
        checked.performScrollTo().assertIsOff().performClick()
        install.assertIsEnabled().assertHasClickAction()
        val old = ui.runOnIdle { actions.getValue("local-routes-install") }
        ui.runOnIdle { review.value = replacement(next) }
        install.assertIsNotEnabled()
        ui.runOnIdle {
            assertFalse(actions.containsKey("local-routes-install"))
            old()
            assertTrue(confirmed.isEmpty())
        }
        for (invalid in listOf(
            replacement(next).put("installed", true), replacement(next).put("replacesEngineConfig", false),
            replacement(next).put("replacesEngineConfig", "true"), replacement(next).put("replacementReview", "untrusted"),
            replacement(next).apply { remove("replacementReview") }, replacement(next).apply { remove("replacesEngineConfig") },
        )) {
            ui.runOnIdle { review.value = invalid }
            ui.onNodeWithTag("local-routes-replacement-error").performScrollTo().assertIsDisplayed()
            ui.onNodeWithText("untrusted", substring = true, useUnmergedTree = true).assertDoesNotExist()
            checked.assertIsNotEnabled()
            install.assertIsNotEnabled()
        }
        ui.runOnIdle { review.value = replacement(next) }
        ui.onNodeWithText(next, substring = true, useUnmergedTree = true).assertDoesNotExist()
        warning.performScrollTo().assertIsDisplayed()
        checked.performScrollTo().assertIsOff().performClick()
        install.assertIsEnabled().performClick()
        ui.runOnIdle { assertEquals(listOf("a".repeat(64)), confirmed) }
    }

    @Test fun closedTransferExplainsHowToRestartWithoutReusingTheFile() {
        for (code in listOf("stale", "busy", "unavailable", "operation_failed", "untrusted")) {
            val raw = """{"routes":[]}""".toByteArray()
            val digest = MessageDigest.getInstance("SHA-256").digest(raw).joinToString("") { "%02x".format(Locale.ROOT, it) }
            val token = java.util.UUID.randomUUID().toString()
            LocalRouteTransfer().use { transfer ->
                val reply = transfer.review(raw) { _, _ ->
                    JSONObject().put("ok", true).put("digest", digest).put("installed", false)
                        .put("replacesEngineConfig", true).put("replacementReview", token)
                }
                // A mutated response object cannot substitute the confirmed owner.
                reply.put("replacementReview", java.util.UUID.randomUUID().toString())
                val failure = transfer.install(digest) { _, extras ->
                    assertEquals(setOf("data", "digest", "replacesEngineConfig", "replacementReview"), extras.keySet())
                    assertTrue(extras.getBoolean("replacesEngineConfig"))
                    assertTrue(extras.getString("replacementReview") == token)
                    JSONObject().put("ok", false).put("error", code)
                }
                assertTrue(raw.all { it.toInt() == 0 })
                assertThrows(IllegalStateException::class.java) {
                    transfer.install(digest) { _, _ -> throw AssertionError("consumed transfer") }
                }
                val notice = closedTransferMessage(failure.getString("error"))
                assertTrue("новый ключ" in notice && "зашифруйте файл заново" in notice)
                assertFalse("повторите действие" in notice || "untrusted" in notice || token in notice)
            }
        }
        assertTrue("Обновить статус" in localRouteError("stale"))
        assertFalse("новый ключ" in localRouteError("stale"))
    }

    @Test fun meshPreviewShowsTransportAndRegistrationBeforeExplicitInstall() {
        val recipient = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(422) { it.toByte() })
        val review = mutableStateOf<JSONObject?>(null)
        val confirmed = mutableListOf<String>()
        ui.setContent {
            Syn443Theme {
                LocalRouteImportDialog(recipient, review.value, installed = false, enabled = true, busy = false,
                    cancel = {}, choose = { review.value = importPreview() }, confirm = { confirmed.add(it) })
            }
        }
        ui.onNodeWithTag("local-routes-pick").assertIsEnabled().performClick()
        ui.onNodeWithTag("local-mesh-preview").assertDoesNotExist()
        ui.onNodeWithTag("local-mesh-preview-error").assertDoesNotExist()
        val checked = ui.onNodeWithTag("local-routes-reviewed")
        val install = ui.onNodeWithTag("local-routes-install")
        checked.performScrollTo().assertIsOff().assertIsEnabled().performClick()
        install.assertIsEnabled()
        // The same file can have different peer registration status by the next review.
        for ((cellular, registration) in listOf("vless" to "required", "vless" to "existing",
            "urltest" to "existing", "urltest" to "required")) {
            ui.runOnIdle { review.value = importPreview(meshFields(cellular, registration)) }
            ui.onNodeWithTag("local-routes-file-digest").assertTextEquals("a".repeat(64))
            assertMeshPreview(cellular, registration)
            install.assertIsNotEnabled()
            checked.performScrollTo().assertIsOff().assertIsEnabled().performClick()
            checked.assertIsOn()
            install.assertIsEnabled()
        }
        ui.runOnIdle { assertTrue(confirmed.isEmpty()) }
        install.performClick()
        ui.runOnIdle { assertEquals(listOf("a".repeat(64)), confirmed) }
    }

    @Test fun recoveringLocalPeerRequiresItsOwnReviewEvenForIdenticalBytes() {
        val token = java.util.UUID.randomUUID().toString()
        val second = java.util.UUID.randomUUID().toString()
        fun candidate(owner: String) = importPreview(meshFields("urltest", "recovery")).put("recoveryReview", owner)
        val current = mutableStateOf(candidate(token))
        val accepted = mutableListOf<String>()
        ui.setContent {
            Syn443Theme {
                LocalRouteImportDialog("", current.value, installed = true, enabled = true, busy = false,
                    cancel = {}, choose = {}, confirm = { accepted.add(it) })
            }
        }
        val checked = ui.onNodeWithTag("local-routes-reviewed")
        val install = ui.onNodeWithTag("local-routes-install")
        for (owner in listOf(token, second)) {
            if (owner == second) ui.runOnIdle { current.value = candidate(owner) }
            ui.onNodeWithTag("local-mesh-preview").performScrollTo().assertIsDisplayed()
                .assertTextContains("SYN443 попробует восстановить прежнего пира", substring = true)
                .assertTextContains("Ключ из файла не будет использован.", substring = true)
            ui.onNodeWithText(owner, substring = true, useUnmergedTree = true).assertDoesNotExist()
            ui.onNodeWithContentDescription(owner, substring = true, useUnmergedTree = true).assertDoesNotExist()
            install.assertIsNotEnabled()
            checked.performScrollTo().assertIsOff().performClick()
            install.assertIsEnabled()
        }
        for (bad in listOf(importPreview(meshFields(registration = "recovery")),
            candidate("invalid"), importPreview(meshFields()).put("recoveryReview", token),
            importPreview().put("recoveryReview", token))) {
            ui.runOnIdle { current.value = bad }
            ui.onNodeWithTag("local-mesh-preview-error").performScrollTo().assertIsDisplayed()
            checked.performScrollTo().assertIsOff().assertIsNotEnabled()
            install.assertIsNotEnabled()
        }
        ui.runOnIdle {
            assertTrue(accepted.isEmpty())
            current.value = candidate(second)
        }
        checked.performScrollTo().assertIsOff().assertIsEnabled().performClick()
        install.assertIsEnabled().performClick()
        ui.runOnIdle { assertEquals(listOf("a".repeat(64)), accepted) }
    }

    @Test fun recoveryTransferBindsReviewToOneInstallationAndClearsBytes() {
        val owner = java.util.UUID.randomUUID().toString()
        val replacement = java.util.UUID.randomUUID().toString()
        val raw = """{"routes":[]}""".toByteArray()
        val digest = MessageDigest.getInstance("SHA-256").digest(raw).joinToString("") { "%02x".format(Locale.ROOT, it) }
        fun candidate() = importPreview(meshFields("vless", "recovery"))
            .put("digest", digest).put("installed", false)
        for (bad in listOf(candidate(), candidate().put("recoveryReview", true),
            candidate().put("recoveryReview", "not-a-review"), candidate().put("recoveryReview", owner)
                .put("meshPreview", meshFields(registration = "existing")))) {
            val copy = raw.copyOf()
            LocalRouteTransfer().use { transfer ->
                assertThrows(IllegalArgumentException::class.java) { transfer.review(copy) { _, _ -> bad } }
                assertTrue(copy.all { it.toInt() == 0 })
                assertThrows(IllegalStateException::class.java) {
                    transfer.install(digest) { _, _ -> throw AssertionError("unreviewed install") }
                }
            }
        }
        LocalRouteTransfer().use { transfer ->
            val reviewed = transfer.review(raw) { _, _ ->
                candidate().put("recoveryReview", owner).put("replacesEngineConfig", true).put("replacementReview", replacement)
            }
            reviewed.put("recoveryReview", java.util.UUID.randomUUID().toString())
            transfer.install(digest) { action, extras ->
                assertEquals("install", action)
                assertEquals(setOf("data", "digest", "recoveryReview", "replacementReview", "replacesEngineConfig"), extras.keySet())
                assertEquals(owner, extras.getString("recoveryReview"))
                assertEquals(replacement, extras.getString("replacementReview"))
                JSONObject().put("ok", true)
            }
            assertTrue(raw.all { it.toInt() == 0 })
            assertThrows(IllegalStateException::class.java) {
                transfer.install(digest) { _, _ -> throw AssertionError("repeated install") }
            }
        }
    }

    @Test fun meshPreviewFitsNarrowViewportAtDoubleFontScale() {
        val review = mutableStateOf(importPreview(meshFields("urltest", "existing")))
        ui.setContent {
            CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, fontScale = 2f)) {
                Syn443Theme {
                    Column(Modifier.width(280.dp).testTag("mesh-preview-column").verticalScroll(rememberScrollState())) {
                        LocalMeshPreview(review.value)
                    }
                }
            }
        }
        ui.onNodeWithTag("mesh-preview-column").assertWidthIsEqualTo(280.dp)
        for ((cellular, registration) in listOf("urltest" to "existing", "vless" to "required")) {
            ui.runOnIdle { review.value = importPreview(meshFields(cellular, registration)) }
            val node = assertMeshPreview(cellular, registration)
            val layouts = mutableListOf<TextLayoutResult>()
            node.performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(layouts) }
            val layout = layouts.single()
            assertEquals(2f, layout.layoutInput.density.fontScale, .001f)
            assertTrue(layout.lineCount > 1)
            assertFalse(layout.didOverflowHeight || layout.multiParagraph.didExceedMaxLines)
            assertEquals(layout.layoutInput.text.length, layout.getLineEnd(layout.lineCount - 1))
            for (line in 0 until layout.lineCount) {
                assertFalse(layout.isLineEllipsized(line))
                val width = layout.getLineRight(line) - layout.getLineLeft(line)
                assertTrue(width in 0f..layout.size.width.toFloat())
                val top = layout.getLineTop(line)
                val bottom = layout.getLineBottom(line)
                assertTrue(top >= 0f && top <= bottom && bottom <= layout.size.height.toFloat())
            }
        }
        ui.runOnIdle { review.value = importPreview() }
        ui.onNodeWithTag("local-mesh-preview").assertDoesNotExist()
        ui.onNodeWithTag("local-mesh-preview-error").assertDoesNotExist()
    }

    @Test fun invalidMeshPreviewBlocksInstallAndNeverEchoesInput() {
        val review = mutableStateOf(importPreview(meshFields()))
        val marker = "synthetic-untrusted"
        var cancelled = 0
        ui.setContent {
            Syn443Theme {
                LocalRouteImportDialog("", review.value, installed = true, enabled = true, busy = false,
                    cancel = { cancelled++ }, choose = { fail("unexpected file selection") },
                    confirm = { fail("invalid preview reached install") })
            }
        }
        val checked = ui.onNodeWithTag("local-routes-reviewed")
        val install = ui.onNodeWithTag("local-routes-install")
        checked.performScrollTo().assertIsEnabled().performClick()
        install.assertIsEnabled()
        for (invalid in listOf(JSONObject.NULL, marker, JSONArray().put(marker),
            meshFields().apply { remove("wifi") }, meshFields().apply { remove("cellular") },
            meshFields().apply { remove("registration") }, meshFields().put("extra", marker),
            meshFields().put("wifi", marker), meshFields(cellular = marker), meshFields(registration = marker),
            meshFields().put("cellular", true), meshFields().put("registration", JSONObject.NULL))) {
            ui.runOnIdle { review.value = importPreview(invalid) }
            ui.onNodeWithTag("local-mesh-preview").assertDoesNotExist()
            ui.onNodeWithTag("local-mesh-preview-error").performScrollTo().assertIsDisplayed()
                .assertTextContains("Не удалось проверить параметры NetBird", substring = true)
            ui.onNodeWithText(marker, substring = true, useUnmergedTree = true).assertDoesNotExist()
            ui.onNodeWithContentDescription(marker, substring = true, useUnmergedTree = true).assertDoesNotExist()
            checked.performScrollTo().assertIsOff().assertIsNotEnabled()
            install.assertIsNotEnabled().performTouchInput { click() }
        }
        ui.runOnIdle { review.value = importPreview(meshFields()) }
        assertMeshPreview("vless", "required")
        checked.performScrollTo().assertIsOff().assertIsEnabled()
        install.assertIsNotEnabled()
        ui.onNodeWithTag("local-routes-cancel").assertIsEnabled().performClick()
        ui.runOnIdle { assertEquals(1, cancelled) }
    }

    @Test fun showsPublicRecipientAndRequiresReviewedDigest() {
        val key = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(422) { it.toByte() })
        val review = mutableStateOf<JSONObject?>(null)
        val confirmed = mutableListOf<String>()
        val exports = mutableListOf<String>()
        val saving = mutableStateOf(false)
        var choices = 0
        ui.setContent {
            Syn443Theme {
                LocalRouteImportDialog(key, review.value, installed = true, enabled = true, busy = saving.value,
                    cancel = {}, choose = { choices++ }, confirm = { confirmed.add(it) },
                    savingRecipient = saving.value, saveRecipient = { exports.add(it); saving.value = true })
            }
        }
        ui.onNodeWithContentDescription(key).assertIsDisplayed()
        ui.runOnIdle { assertTrue(exports.isEmpty()) }
        ui.onNodeWithTag("local-routes-save-key").performScrollTo().assertIsEnabled().performClick()
        ui.onNodeWithTag("local-routes-save-key").assertIsNotEnabled()
        ui.onNodeWithTag("local-routes-pick").assertIsNotEnabled()
        val hash = MessageDigest.getInstance("SHA-256").digest(Base64.getUrlDecoder().decode(key))
            .joinToString("") { "%02x".format(Locale.ROOT, it) }
        ui.runOnIdle {
            assertEquals(listOf(hash), exports)
            assertEquals(0, choices)
            saving.value = false
        }
        ui.onNodeWithTag("local-routes-pick").assertIsEnabled().performClick()
        ui.runOnIdle {
            assertEquals(1, choices)
            review.value = JSONObject().put("digest", "a".repeat(64)).put("routes", 3)
        }
        ui.onNodeWithTag("local-routes-public-key").assertDoesNotExist()
        ui.onNodeWithTag("local-routes-save-key").assertDoesNotExist()
        for (tag in listOf("a", "b")) {
            if (tag == "b") ui.runOnIdle { review.value = JSONObject().put("digest", tag.repeat(64)) }
            ui.onNodeWithTag("local-routes-file-digest").assertTextEquals(tag.repeat(64))
            ui.onNodeWithTag("local-routes-install").assertIsNotEnabled()
            ui.onNodeWithTag("local-routes-reviewed").performScrollTo().assertIsOff().performClick()
            ui.onNodeWithTag("local-routes-reviewed").assertIsOn()
            ui.onNodeWithTag("local-routes-install").assertIsEnabled()
        }
        ui.runOnIdle { assertTrue(confirmed.isEmpty()) }
        ui.onNodeWithTag("local-routes-install").performClick()
        ui.runOnIdle { assertEquals(listOf("b".repeat(64)), confirmed) }
    }

    @Test fun previewStartsAtTopAndStatusRetryRequiresFreshConfirmation() {
        val key = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(422) { it.toByte() })
        val fixture = """{"routes":[]}""".toByteArray()
        val digest = MessageDigest.getInstance("SHA-256").digest(fixture)
            .joinToString("") { "%02x".format(Locale.ROOT, it) }
        val review = mutableStateOf<JSONObject?>(null)
        val writable = mutableStateOf(true)
        val failed = mutableStateOf(false)
        val calls = mutableListOf<String>()
        LocalRouteTransfer().use { transfer ->
            ui.setContent {
                CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, fontScale = 2f)) {
                    Syn443Theme {
                        LocalRouteImportDialog(key, review.value, installed = true, enabled = writable.value,
                            busy = false, cancel = { fail("unexpected cancellation") },
                            exportMessage = "Открытый ключ сохранён.\n".repeat(18),
                            choose = {
                                review.value = transfer.review(fixture.clone()) { method, _ ->
                                    calls.add(method)
                                    JSONObject().put("ok", true).put("digest", digest)
                                        .put("subscriptions", JSONArray().put(JSONObject()))
                                }
                            },
                            retryState = if (failed.value) {
                                { calls.add("state"); failed.value = false }
                            } else null,
                            confirm = { reviewed ->
                                transfer.install(reviewed) { method, extras ->
                                    calls.add(method)
                                    assertArrayEquals(fixture, extras.getByteArray("data"))
                                    JSONObject().put("ok", true)
                                }
                            })
                    }
                }
            }
            fun scrollOffset() = ui.onNode(SemanticsMatcher.keyIsDefined(SemanticsProperties.VerticalScrollAxisRange))
                .fetchSemanticsNode().config[SemanticsProperties.VerticalScrollAxisRange].value()
            ui.onNodeWithText("Ключ действует", substring = true).performScrollTo()
            assertTrue(scrollOffset() > 0f)
            ui.onNodeWithTag("local-routes-pick").performClick()
            assertEquals(0f, scrollOffset(), 0f)
            ui.onNodeWithText("Сверьте SHA-256", substring = true).assertIsDisplayed()
            val checked = ui.onNodeWithTag("local-routes-reviewed")
            val install = ui.onNodeWithTag("local-routes-install")
            checked.performScrollTo().assertIsOff().performClick()
            install.assertIsEnabled()
            ui.runOnIdle { writable.value = false; failed.value = true }
            checked.assertIsNotEnabled().assertIsOff()
            install.assertDoesNotExist()
            ui.onNodeWithTag("local-routes-retry-state").assertIsEnabled().performClick()
            ui.onNodeWithTag("local-routes-retry-state").assertDoesNotExist()
            install.assertIsNotEnabled()
            ui.runOnIdle {
                assertEquals(listOf("preview", "state"), calls)
                writable.value = true
            }
            ui.onNodeWithTag("local-routes-file-digest").assertTextEquals(digest)
            install.assertIsNotEnabled()
            checked.performScrollTo().assertIsOff().performClick()
            install.assertIsEnabled().performClick()
            ui.runOnIdle { assertEquals(listOf("preview", "state", "install"), calls) }
        }
    }

    @Test fun limitsWifiAccessToExplicitSteps() {
        val access = mutableStateOf(LocalWifiAccess(false, false, false))
        val writable = mutableStateOf(false)
        val actions = mutableListOf<WifiAccessAction>()
        ui.setContent {
            Syn443Theme {
                Column(Modifier.width(280.dp).verticalScroll(rememberScrollState())) {
                    LocalWifiAccessPrompt(access.value, selected = false, writable = writable.value) { actions.add(it) }
                }
            }
        }
        val expected = listOf(WifiAccessAction.PRECISE, WifiAccessAction.BACKGROUND, WifiAccessAction.LOCATION,
            WifiAccessAction.ENABLE)
        for ((index, action) in expected.withIndex()) {
            ui.runOnIdle {
                assertEquals(expected.take(index), actions)
                access.value = LocalWifiAccess(index > 0, index > 1, index > 2)
            }
            val button = ui.onNodeWithTag("local-routes-wifi-${action.name}").performScrollTo()
            if (action == WifiAccessAction.ENABLE) {
                button.assertIsNotEnabled()
                ui.runOnIdle { writable.value = true }
            }
            button.assertIsEnabled().performClick()
        }
        ui.runOnIdle { assertEquals(expected, actions) }
    }

    private class ActivityState(var window: String?) {
        val current = mutableStateOf(true)
        val visit = mutableStateOf(Any())
        val digest = "d".repeat(64)
        var tcp = 7
        var udp = 3
        var otherTcp = 2
        var includeTail = false
        var beforeReply: suspend () -> Unit = {}

        // Each read returns independent JSON, just like a new controller reply.
        fun reply() = JSONObject().put("ok", true).put("available", true).put("installed", true)
            .put("writable", false).put("active", true).put("digest", digest)
            .put("activity", JSONArray()
                .put(JSONObject().put("rule", 2).put("match", "app").put("kind", "direct")
                    .put("outbound", 0).put("tcp", tcp).put("udp", udp))
                .put(JSONObject().put("rule", 5).put("match", "ip").put("kind", "vless")
                    .put("outbound", 1).put("tcp", otherTcp).put("udp", 1)))
            .apply {
                window?.let { put("activityWindow", it) }
                if (includeTail) for (rule in 6..25) {
                    getJSONArray("activity").put(JSONObject().put("rule", rule).put("match", "app")
                        .put("kind", "direct").put("outbound", 0).put("tcp", 1).put("udp", 0))
                }
            }
    }

    private fun activityPanel(window: String? = "0123456789abcdef".repeat(2)): ActivityState {
        val state = ActivityState(window)
        ui.setContent {
            Syn443Theme {
                Column(Modifier.width(280.dp).verticalScroll(rememberScrollState())) {
                    val visit = state.visit.value
                    LocalRouteControls(Uri.EMPTY, current = state.current.value, generation = 7L, desiredOn = true,
                        revision = state.digest, networkEpoch = 4L, engineActive = true,
                        inView = remember(visit) { { state.visit.value === visit } },
                        subscriptionCall = { action, extras ->
                            assertEquals("state", action)
                            assertNull(extras)
                            state.beforeReply()
                            state.reply()
                        }, legacyImport = { fail("unexpected import") })
                }
            }
        }
        activityNode("open").performScrollTo().assertIsEnabled().performClick()
        activityNode("totals").assertTextEquals("Записей - 2 · TCP 9 · UDP 4")
        assertActivityIdsHidden(state)
        return state
    }

    private fun activityNode(suffix: String) = ui.onNodeWithTag("local-activity-$suffix")

    private fun activityItem(suffix: String): SemanticsNodeInteraction {
        activityNode("list").performScrollToNode(hasTestTag("local-activity-$suffix"))
        return activityNode(suffix).assertIsDisplayed()
    }

    private fun scrollToLastActivityRule() {
        activityNode("list").performScrollToKey(25)
        activityNode("row-25").assertIsDisplayed()
        assertFalse(activityNode("delta-totals").isDisplayed())
    }

    private fun assertActivityIdsHidden(state: ActivityState, previousWindow: String? = null) {
        for (value in listOfNotNull(state.digest, state.window, previousWindow)) {
            ui.onNodeWithText(value, substring = true, useUnmergedTree = true).assertDoesNotExist()
            ui.onNodeWithContentDescription(value, substring = true, useUnmergedTree = true).assertDoesNotExist()
        }
    }

    @Test fun localActivityWithoutWindowKeepsOnlyCumulativeCounts() {
        val state = activityPanel(window = null)
        activityNode("list").performScrollToIndex(0)
        activityNode("mark").assertDoesNotExist()
        activityNode("clear").assertDoesNotExist()
        ui.runOnIdle { state.tcp = 12 }
        activityNode("refresh").performClick()
        activityNode("totals").assertTextEquals("Записей - 2 · TCP 14 · UDP 4")
        activityNode("mark").assertDoesNotExist()
        activityNode("mark-reset").assertDoesNotExist()
        activityNode("delta-totals").assertDoesNotExist()
        activityItem("row-2")
        activityNode("delta-2").assertDoesNotExist()
        assertActivityIdsHidden(state)
    }

    @Test fun localActivityMarkReadsFreshCountsAndClearsWithoutChangingTotals() {
        val state = activityPanel()
        // Advance the controller at the click, without giving a poll a chance to update the visible counts.
        activityItem("mark").assertTextContains("Поставить отметку").assertIsEnabled()
            .performSemanticsAction(SemanticsActions.OnClick) { click ->
                state.tcp = 15
                state.udp = 7
                assertTrue(click())
            }
        activityItem("clear").assertIsEnabled()
        activityNode("totals").assertTextEquals("Записей - 2 · TCP 17 · UDP 8")
        activityItem("delta-totals").assertTextContains("TCP +0 · UDP +0", substring = true)
        activityNode("refresh").performSemanticsAction(SemanticsActions.OnClick) { click ->
            state.tcp = 20
            state.udp = 13
            state.otherTcp = 4
            assertTrue(click())
        }
        activityNode("totals").assertTextEquals("Записей - 2 · TCP 24 · UDP 14")
        activityItem("delta-totals").assertTextContains("TCP +7 · UDP +6", substring = true)
        assertActivityIdsHidden(state)
        activityItem("delta-2").assertTextEquals("С отметки · TCP +5 · UDP +6")
        activityItem("delta-5").assertTextEquals("С отметки · TCP +2 · UDP +0")
        assertActivityIdsHidden(state)
        activityItem("clear").performClick()
        activityItem("mark").assertIsEnabled()
        activityNode("totals").assertTextEquals("Записей - 2 · TCP 24 · UDP 14")
        activityNode("clear").assertDoesNotExist()
        activityNode("mark-reset").assertDoesNotExist()
        activityNode("delta-totals").assertDoesNotExist()
        activityItem("row-2")
        activityNode("delta-2").assertDoesNotExist()
    }

    @Test fun localActivityMarkRejectsLateBaselineAcrossForegroundVisits() {
        val state = activityPanel()
        // Keep current true and all route identifiers unchanged across STOP/START.
        // Exercise both the reply beating the next frame and cancellation beating the reply.
        for (replyFirst in listOf(true, false)) {
            val pending = CompletableDeferred<Unit>()
            val release = CompletableDeferred<Unit>()
            val reading = CompletableDeferred<Unit>()
            val resume = CompletableDeferred<Unit>()
            val nextRead: suspend () -> Unit = { reading.complete(Unit); resume.await() }
            val freshTcp = if (replyFirst) 11 else 15
            try {
                activityItem("mark").performSemanticsAction(SemanticsActions.OnClick) { click ->
                    state.beforeReply = {
                        pending.complete(Unit)
                        release.await()
                        // The old reply is returned in this same turn, before recomposition.
                        state.beforeReply = nextRead
                        state.visit.value = Any()
                    }
                    assertTrue(click())
                }
                ui.waitUntil(5_000L) { pending.isCompleted }
                activityItem("mark-pending")
                if (replyFirst) release.complete(Unit) else ui.runOnIdle {
                    state.beforeReply = nextRead
                    state.visit.value = Any()
                }
                ui.waitUntil(5_000L) { reading.isCompleted }
                activityNode("open").assertDoesNotExist()
                activityNode("list").assertDoesNotExist()
                ui.runOnIdle {
                    state.tcp = freshTcp
                    state.beforeReply = {}
                }
            } finally {
                release.complete(Unit)
                resume.complete(Unit)
            }
            ui.waitUntil(5_000L) { ui.onAllNodesWithTag("local-activity-open").fetchSemanticsNodes().isNotEmpty() }
            activityNode("open").performScrollTo().performClick()
            activityNode("totals").assertTextEquals("Записей - 2 · TCP ${freshTcp + 2} · UDP 4")
            activityNode("mark-reset").assertIsDisplayed()
            activityNode("delta-totals").assertDoesNotExist()
            activityNode("clear").assertDoesNotExist()
            activityItem("mark").assertIsEnabled()
        }
    }

    @Test fun localActivityMarkResumesFromFreshStateAndResetsOnNewWindow() {
        val state = activityPanel()
        activityItem("mark").performClick()
        activityItem("delta-totals").assertTextContains("TCP +0 · UDP +0", substring = true)
        ui.runOnIdle { state.current.value = false }
        activityNode("list").assertDoesNotExist()
        activityNode("open").assertDoesNotExist()

        val reading = CompletableDeferred<Unit>()
        val resume = CompletableDeferred<Unit>()
        try {
            ui.runOnIdle {
                state.beforeReply = { reading.complete(Unit); resume.await() }
                state.visit.value = Any()
                state.current.value = true
            }
            ui.waitUntil(5_000L) { reading.isCompleted }
            activityNode("open").assertDoesNotExist()
            activityNode("totals").assertDoesNotExist()
            ui.runOnIdle { state.tcp = 10; state.udp = 8 }
        } finally { resume.complete(Unit) }

        ui.waitUntil(5_000L) { ui.onAllNodesWithTag("local-activity-open").fetchSemanticsNodes().isNotEmpty() }
        activityNode("open").performScrollTo().assertIsEnabled().performClick()
        activityNode("totals").assertTextEquals("Записей - 2 · TCP 12 · UDP 9")
        activityItem("delta-totals").assertTextContains("TCP +3 · UDP +5", substring = true)
        activityItem("delta-2").assertTextEquals("С отметки · TCP +3 · UDP +5")
        assertActivityIdsHidden(state)
        ui.runOnIdle { state.includeTail = true }
        activityNode("refresh").performClick()
        activityNode("totals").assertTextEquals("Записей - 22 · TCP 32 · UDP 9")
        scrollToLastActivityRule()
        // A fresh read in the same window must not move the reader back to the mark.
        ui.runOnIdle { state.tcp++ }
        activityNode("refresh").performClick()
        activityNode("totals").assertTextEquals("Записей - 22 · TCP 33 · UDP 9")
        activityNode("row-25").assertIsDisplayed()
        // The generation, interface and digest match and both counters grew, but the engine window changed.
        val previousWindow = state.window
        activityNode("refresh").performSemanticsAction(SemanticsActions.OnClick) { click ->
            state.window = "fedcba9876543210".repeat(2)
            state.tcp = 18
            state.udp = 11
            assertTrue(click())
        }
        activityNode("totals").assertTextEquals("Записей - 22 · TCP 40 · UDP 12")
        activityNode("mark-reset").assertIsDisplayed()
            .assertTextEquals("Счётчики изменились. Поставьте новую отметку.")
        assertActivityIdsHidden(state, previousWindow)
        activityItem("mark").assertIsEnabled()
        activityNode("clear").assertDoesNotExist()
        activityNode("delta-totals").assertDoesNotExist()
        activityItem("row-2")
        activityNode("delta-2").assertDoesNotExist()
        assertActivityIdsHidden(state, previousWindow)
    }

    @Test fun localActivityExpiredMarkReturnsToExplanationFromLastRule() {
        val snapshot = ActivityState("a".repeat(32)).apply { includeTail = true }.reply()
        val period = LocalActivityPeriod()
        val owner = Any()
        period.start(owner, snapshot, 0L)
        period.accept(period.ticket, owner, snapshot, 0L)
        ui.setContent {
            Syn443Theme {
                LocalActivityButton(snapshot.getJSONArray("activity"), period = period) { fail("unexpected refresh") }
            }
        }
        activityNode("open").performClick()
        activityNode("delta-totals").assertIsDisplayed()
        scrollToLastActivityRule()
        ui.runOnIdle { period.expire(LocalActivityPeriod.LIFETIME - 1L) }
        activityNode("row-25").assertIsDisplayed()
        ui.runOnIdle { period.expire(LocalActivityPeriod.LIFETIME) }
        activityNode("mark-expired").assertIsDisplayed()
            .assertTextEquals("Срок отметки истёк. Поставьте новую отметку.")
        activityNode("delta-totals").assertDoesNotExist()
        activityNode("clear").assertDoesNotExist()
        activityItem("mark").assertIsEnabled()
    }

    @Test fun localActivityIsRefreshableAndSeparatesSelectionFromDelivery() {
        val snapshot = mutableStateOf<JSONArray?>(JSONArray())
        var requests = 0
        ui.setContent { Syn443Theme { snapshot.value?.let { LocalActivityButton(it) { requests++ } } } }
        ui.onNodeWithTag("local-activity-open").performClick()
        ui.onNodeWithTag("local-activity-list").performScrollToNode(hasTestTag("local-activity-empty"))
        ui.onNodeWithTag("local-activity-empty").assertExists()
        ui.onNodeWithText("Записей - 0 · TCP 0 · UDP 0").assertExists()
        ui.onNodeWithTag("local-activity-refresh").performClick()
        ui.runOnIdle {
            assertEquals(1, requests)
            snapshot.value = JSONArray().apply {
                for (i in -1..31) put(JSONObject().put("rule", i).put("outbound", if (i < 0) 5 else 4)
                    .put("kind", if (i < 0) "urltest" else "direct")
                    .put("match", if (i < 0) "default" else "app")
                    .put("tcp", 100 + i).put("udp", i + 1))
            }
        }
        ui.onNodeWithTag("local-activity-empty").assertDoesNotExist()
        ui.onNodeWithText("Записей - 33 · TCP 3795 · UDP 528").assertExists()
        val list = ui.onNodeWithTag("local-activity-list")
        list.performScrollToIndex(0)
        ui.onNodeWithText("не подтверждают доставку", substring = true).assertExists()
        list.performScrollToNode(hasTestTag("local-activity-row--1"))
        ui.onNodeWithText("По умолчанию").assertExists()
        ui.onNodeWithText("Группа №6 · автовыбор").assertExists()
        list.performScrollToNode(hasTestTag("local-activity-row-31"))
        ui.onNodeWithText("Правило №32 · приложение").assertExists()
        ui.onNode(hasText("Выход №5 · напрямую") and hasAnyAncestor(hasTestTag("local-activity-row-31"))).assertExists()
        ui.onNodeWithText("TCP 131 · UDP 32").assertExists()
        ui.runOnIdle {
            snapshot.value = JSONArray().apply {
                for (i in 0..1) put(JSONObject().put("rule", i).put("outbound", 5)
                    .put("kind", "direct").put("match", "ip")
                    .put("tcp", Int.MAX_VALUE).put("udp", i))
            }
        }
        ui.onNodeWithText("Записей - 2 · TCP 4294967294 · UDP 1").assertExists()
        ui.onNodeWithTag("local-activity-close").performClick()
        ui.onNodeWithTag("local-activity-list").assertDoesNotExist()
        ui.onNodeWithTag("local-activity-open").performClick()
        ui.runOnIdle { snapshot.value = null }
        ui.onNodeWithTag("local-activity-list").assertDoesNotExist()
        ui.onNodeWithTag("local-activity-open").assertDoesNotExist()
    }

    @Test fun localActivityReplyPathsFollowLatestSnapshotAndClearOnRefresh() {
        fun row(tcp: JSONArray? = null, udp: JSONArray? = null) = JSONArray().put(
            JSONObject().put("rule", 2).put("match", "app").put("kind", "urltest")
                .put("outbound", 5).put("tcp", 7).put("udp", 4).apply {
                    if (tcp != null) put("tcpReply", tcp)
                    if (udp != null) put("udpReply", udp)
                })
        fun answered(tcp: Int?, decisions: Int = 7) = row(JSONArray().put(0).put(62), JSONArray().put(3)).apply {
            getJSONObject(0).apply {
                put("tcp", decisions)
                if (tcp != null) put("tcpAnswered", tcp)
                put("udpAnswered", 4)
            }
        }
        val snapshots = listOf(
            JSONArray(),
            row(JSONArray().put(0).put(2).put(8).put(17).put(62), JSONArray().put(3)),
            row(udp = JSONArray().put(7).put(12)),
            row(),
            answered(1),
            answered(2),
            answered(null),
            answered(536_870_911, Int.MAX_VALUE),
            row(),
        )
        val step = mutableStateOf(0)
        val names = JSONObject().put("0", "Вход").put("3", "Прямой").put("7", "Другой").put("62", "Выход")
        ui.setContent { Syn443Theme { LocalActivityButton(snapshots[step.value], names) { step.value++ } } }
        ui.onNodeWithTag("local-activity-open").performClick()
        val list = ui.onNodeWithTag("local-activity-list")
        val refresh = ui.onNodeWithTag("local-activity-refresh")
        val note = "local-activity-reply-note"
        val tcp = "local-activity-reply-tcp-2"
        val udp = "local-activity-reply-udp-2"
        val tcpAnswered = "local-activity-answered-tcp-2"
        val udpAnswered = "local-activity-answered-udp-2"
        fun show(tag: String): SemanticsNodeInteraction {
            list.performScrollToNode(hasTestTag(tag))
            return ui.onNodeWithTag(tag)
        }
        show("local-activity-empty").assertExists()
        ui.onNodeWithTag(note).assertDoesNotExist()
        refresh.performClick()
        show(note).assertTextContains("первому непустому ответу сеанса", substring = true)
            .assertTextContains("Путь мог измениться", substring = true)
            .assertTextContains("внешний IP", substring = true)
            .assertTextContains("HTTPS", substring = true)
        show(tcp).assertTextEquals("Путь TCP · №1 → №3 → №9 → №18 → №63")
            .assertContentDescriptionEquals("Последний путь TCP по ответу, узел 1, затем узел 3, затем узел 9, затем узел 18, затем узел 63")
        show(udp).assertTextEquals("Путь UDP · №4")
        ui.onNodeWithTag(tcpAnswered).assertDoesNotExist()
        ui.onNodeWithTag(udpAnswered).assertDoesNotExist()
        ui.onNodeWithText("Группа №6 · автовыбор").assertExists()
        ui.onNodeWithText("Выход №6 · автовыбор").assertDoesNotExist()
        ui.onNodeWithText("TCP 7 · UDP 4").assertExists()
        val toggle = "local-activity-labels"
        ui.onNodeWithText("№1 · Вход").assertDoesNotExist()
        show(toggle).performClick()
        show(tcp)
        ui.onNodeWithText("№1 · Вход").assertExists()
        ui.onNodeWithText("№63 · Выход").assertExists()
        ui.onNodeWithText("№4 · Прямой").assertExists()
        ui.onNodeWithText("№8 · Другой").assertDoesNotExist()
        ui.onNodeWithTag("local-activity-close").performClick()
        ui.onNodeWithTag("local-activity-open").performClick()
        show(tcp)
        ui.onNodeWithText("№1 · Вход").assertDoesNotExist()
        show(toggle).performClick()
        // Same rule, choice and decision counts. Only the reply evidence changed.
        refresh.performClick()
        show(udp).assertTextEquals("Путь UDP · №8 → №13")
        ui.onNodeWithText("№8 · Другой").assertExists()
        ui.onNodeWithText("№1 · Вход").assertDoesNotExist()
        show(toggle).performClick()
        show(udp)
        ui.onNodeWithText("№8 · Другой").assertDoesNotExist()
        ui.onNodeWithTag(tcp).assertDoesNotExist()
        refresh.performClick()
        show("local-activity-row-2").assertExists()
        ui.onNodeWithText("TCP 7 · UDP 4").assertExists()
        ui.onNodeWithTag(tcp).assertDoesNotExist()
        ui.onNodeWithTag(udp).assertDoesNotExist()
        list.performScrollToIndex(0)
        ui.onNodeWithTag(note).assertDoesNotExist()
        ui.onNodeWithText("Записей - 1 · TCP 7 · UDP 4").assertExists()

        // A second session can answer through the very same chain while the
        // number of decisions and the independent UDP evidence stay unchanged.
        for (n in 1..2) {
            refresh.performClick()
            show(note).assertTextContains("по всем однозначно установленным путям правила", substring = true)
            show(tcp).assertTextEquals("Путь TCP · №1 → №63")
                .assertContentDescriptionEquals("Последний путь TCP по ответу, узел 1, затем узел 63")
            show(tcpAnswered).assertTextEquals("Сеансы TCP с ответом · $n")
                .assertContentDescriptionEquals("Сеансы TCP с подтверждённым путём ответа по этому правилу, $n")
            show(udpAnswered).assertTextEquals("Сеансы UDP с ответом · 4")
            ui.onNodeWithText("TCP 7 · UDP 4").assertExists()
            ui.onNodeWithText("№1 · Вход").assertDoesNotExist()
        }
        refresh.performClick()
        show(tcp).assertTextEquals("Путь TCP · №1 → №63")
        ui.onNodeWithTag(tcpAnswered).assertDoesNotExist()
        show(udpAnswered).assertTextEquals("Сеансы UDP с ответом · 4")
        refresh.performClick()
        show(tcpAnswered).assertTextEquals("Сеансы TCP с ответом · 536870911+")
            .assertContentDescriptionEquals("Сеансы TCP с подтверждённым путём ответа по этому правилу, не менее 536870911")
        refresh.performClick()
        show("local-activity-row-2").assertExists()
        ui.onNodeWithTag(tcpAnswered).assertDoesNotExist()
        ui.onNodeWithTag(udpAnswered).assertDoesNotExist()
        ui.onNodeWithTag(tcp).assertDoesNotExist()
        ui.onNodeWithTag(udp).assertDoesNotExist()
    }

    @Test fun ssidDnsConflictExplainsWhyTlsIsUnavailableUntilRefresh() {
        val blockedDigest = "d".repeat(64)
        val safeDigest = "e".repeat(64)
        val requests = mutableListOf<String>()
        var conflict = true
        var mode = "ssid"
        ui.setContent {
            Syn443Theme {
                Column(Modifier.width(280.dp).verticalScroll(rememberScrollState())) {
                    LocalRouteControls(Uri.EMPTY, current = true, generation = 7L,
                        desiredOn = false, revision = blockedDigest,
                        subscriptionCall = { action, extras ->
                            requests.add(action)
                            if (action == "state") {
                                assertNull(extras)
                            } else {
                                assertEquals("home", action)
                                assertFalse(conflict)
                                assertEquals("ssid", mode)
                                val args = checkNotNull(extras)
                                assertEquals(setOf("digest", "mode"), args.keySet())
                                assertEquals(safeDigest, args.getString("digest"))
                                assertEquals("tls", args.getString("mode"))
                                mode = "tls"
                            }
                            JSONObject().put("ok", true).put("available", true).put("installed", true)
                                .put("writable", true).put("active", false)
                                .put("digest", if (conflict) blockedDigest else safeDigest)
                                .put("hasHome", true).put("homeMode", mode)
                                .put("tlsAvailable", !conflict).put("tlsDnsConflict", conflict)
                        }, legacyImport = { fail("unexpected import") })
                }
            }
        }
        val warning = ui.onNodeWithTag("local-routes-tls-dns-conflict")
        val tls = ui.onNodeWithTag("local-routes-tls")
        ui.onNodeWithText("Определение по имени Wi-Fi").assertExists()
        tls.assertDoesNotExist()
        warning.performScrollTo().assertIsDisplayed().assertHasNoClickAction()
            .assertTextContains("правило DNS для имён NetBird без условия по Wi-Fi", substring = true)
            .performTouchInput { click() }
        ui.runOnIdle {
            assertEquals(listOf("state"), requests)
            conflict = false
        }
        ui.onNodeWithTag("local-routes-refresh").performScrollTo().performClick()
        tls.performScrollTo().assertIsDisplayed().assertIsEnabled().assertHasClickAction()
        warning.assertDoesNotExist()
        ui.onNodeWithText("Определение по имени Wi-Fi").assertExists()
        ui.runOnIdle { assertEquals(listOf("state", "state"), requests) }
        tls.performClick()
        ui.onNodeWithText("Способ определения домашней сети сохранён.").assertExists()
        ui.onNodeWithText("Проверка домашнего сервера по TLS").assertExists()
        tls.assertDoesNotExist()
        warning.assertDoesNotExist()
        ui.runOnIdle { assertEquals(1, requests.count { it == "home" }) }
    }

    @Test fun manualGroupSelectionRejectsOldVisitsAndLateOwnerReplies() {
        val visit = mutableStateOf(Any())
        val generation = mutableStateOf(7L)
        val connected = mutableStateOf(true)
        val digest = "d".repeat(64)
        val writes = mutableListOf<Long>()
        val pending = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        var saved = 0
        fun reply(active: Boolean, member: Int) = JSONObject()
            .put("ok", true).put("available", true).put("installed", true)
            .put("writable", !active).put("active", active).put("digest", digest)
            .put("groups", JSONArray().put(JSONObject().put("index", 3).put("name", "Выход")
                .put("manual", true).put("selected", member).put("udp", if (active) member else -1)
                .put("members", JSONArray().put("Первый").put("Второй"))))
        val actions = mutableMapOf<String, () -> Unit>()
        ui.setContent {
            CompositionLocalProvider(LocalRouteActions provides actions) {
                Syn443Theme {
                    Column(Modifier.width(280.dp).verticalScroll(rememberScrollState())) {
                        val screen = visit.value
                        val active = connected.value
                        LocalRouteControls(Uri.EMPTY, current = true, generation = generation.value,
                            desiredOn = active, revision = digest, networkEpoch = 4L, engineActive = active,
                            inView = remember(screen) { { visit.value === screen } },
                            subscriptionCall = { action, extras ->
                                if (action == "state") {
                                    assertNull(extras)
                                    reply(active, saved)
                                } else {
                                    assertEquals("select", action)
                                    val args = checkNotNull(extras)
                                    assertEquals(setOf("digest", "index", "member", "generation"), args.keySet())
                                    assertEquals(digest, args.getString("digest"))
                                    assertEquals(3, args.getInt("index"))
                                    assertEquals(1, args.getInt("member"))
                                    writes.add(args.getLong("generation", -1L))
                                    if (active) {
                                        pending.complete(Unit)
                                        release.await()
                                    } else saved = 1
                                    reply(active, 1)
                                }
                            }, legacyImport = { fail("unexpected import") })
                    }
                }
            }
        }
        fun open() = ui.onNodeWithTag("local-routes-groups").performScrollTo().performClick()
        val member = "local-routes-member-3-1"
        fun capture(): () -> Unit {
            open()
            ui.onNodeWithText("Выбран маршрут · Первый").assertExists()
            ui.onNodeWithTag("local-routes-group-3").performScrollTo().performClick()
            ui.onNodeWithTag(member).performScrollTo().assertIsEnabled().assertHasClickAction()
            return ui.runOnIdle { actions.getValue(member) }
        }
        try {
            // STOP/START before the next Compose frame, then handover without leaving the screen.
            val hidden = capture()
            ui.runOnIdle { visit.value = Any(); hidden() }
            val retired = capture()
            ui.runOnIdle { generation.value = 8L }
            ui.runOnIdle {
                assertFalse(actions.containsKey(member))
                retired()
                assertTrue(writes.isEmpty())
            }
            capture()
            ui.onNodeWithTag(member).performClick()
            ui.waitUntil(5_000) { pending.isCompleted }
            ui.runOnIdle {
                assertEquals(listOf(8L), writes)
                connected.value = false
                generation.value = 9L
            }
            ui.waitForIdle()
        } finally {
            release.complete(Unit)
        }
        ui.onNodeWithText("Настройки сохранены").assertExists()
        ui.onNodeWithText("Выбор маршрута сохранён.").assertDoesNotExist()
        capture()
        ui.onNodeWithTag(member).performClick()
        ui.onNodeWithText("Выбор маршрута сохранён.").assertExists()
        ui.runOnIdle { assertEquals(listOf(8L, 9L), writes) }
        open()
        ui.onNodeWithText("Выбран маршрут · Второй").assertExists()
    }

    @Test fun distinguishesManualGroupsAndAutomaticSelections() {
        fun group(index: Int, manual: Boolean) = JSONObject().put("index", index).put("manual", manual)
            .put("name", "Проверка $index").put("selected", if (manual) 0 else -1).put("udp", if (manual) 0 else 1)
            .put("members", if (manual) JSONArray().put("Второй").put("Первый 🌐") else JSONArray().put("Первый 🌐").put("Второй"))
        val groups = JSONArray().put(group(3, false)).put(group(7, true))
        // Two groups at nonconsecutive document positions share the same UDP exit.
        val flows = JSONArray().apply {
            for (i in 0..1) {
                val g = groups.getJSONObject(i)
                put(JSONObject().put("rule", i).put("match", "app").put("outbound", g.getInt("index"))
                    .put("kind", if (g.getBoolean("manual")) "selector" else "urltest")
                    .put("tcp", 0).put("udp", 1).put("udpReply", JSONArray().put(1)))
            }
        }
        val enabled = mutableStateOf(false)
        val selections = mutableListOf<Pair<Int, Int>>()
        ui.setContent {
            Syn443Theme {
                Column {
                    LocalRouteGroups(groups, enabled.value) { index, member -> selections.add(index to member) }
                    LocalActivityButton(flows) {}
                }
            }
        }
        ui.onNodeWithTag("local-activity-open").performClick()
        for ((i, title) in listOf("Группа №4 · автовыбор", "Группа №8 · ручной выбор").withIndex()) {
            val row = hasTestTag("local-activity-row-$i")
            ui.onNodeWithTag("local-activity-list").performScrollToNode(row)
            ui.onNode(hasText(title) and hasAnyAncestor(row)).assertExists()
            ui.onNodeWithTag("local-activity-reply-udp-$i").assertTextEquals("Путь UDP · №2")
        }
        ui.onNodeWithTag("local-activity-close").performClick()
        ui.onNodeWithTag("local-routes-groups").performClick()
        for (index in listOf(3, 7)) {
            ui.onNodeWithText("Группа №${index + 1}").performScrollTo().assertIsDisplayed()
            ui.onNodeWithText("Проверка $index").assertExists()
        }
        ui.onNodeWithText("Выбран маршрут · Второй").assertExists()
        ui.onNodeWithText("TCP · не определён", substring = true).assertExists()
        ui.onNodeWithText("UDP · Второй", substring = true).assertExists()
        ui.onNodeWithTag("local-routes-group-3").performScrollTo().performClick()
        ui.onNodeWithTag("local-routes-member-3-1").assertDoesNotExist()
        ui.onNodeWithTag("local-routes-group-7").performScrollTo().performClick()
        ui.onNodeWithTag("local-routes-member-7-1").assertDoesNotExist()
        ui.runOnIdle { enabled.value = true }
        ui.onNodeWithTag("local-routes-member-7-0").performScrollTo().assertIsSelected().performClick()
        ui.runOnIdle { assertTrue(selections.isEmpty()) }
        ui.onNodeWithTag("local-routes-member-7-1").performScrollTo().assertIsNotSelected().performClick()
        ui.runOnIdle { assertEquals(listOf(7 to 1), selections) }
    }
}
