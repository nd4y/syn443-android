package io.syn443.android

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.LocalRecipientDocument
import io.syn443.android.vpn.LocalRouteGroups
import io.syn443.android.vpn.LocalActivityButton
import io.syn443.android.vpn.LocalRouteImportDialog
import io.syn443.android.vpn.LocalRoutePicker
import io.syn443.android.vpn.LocalRouteTransfer
import io.syn443.android.vpn.LocalWifiAccess
import io.syn443.android.vpn.LocalWifiAccessPrompt
import io.syn443.android.vpn.WifiAccessAction
import io.syn443.android.vpn.localRouteError
import io.syn443.android.vpn.readLocalRouteFile
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.Base64
import java.util.Locale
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
                for (i in -1..31) put(JSONObject().put("rule", i).put("outbound", 5)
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
        ui.onNodeWithText("Выход №6 · автовыбор").assertExists()
        list.performScrollToNode(hasTestTag("local-activity-row-31"))
        ui.onNodeWithText("Правило №32 · приложение").assertExists()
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

    @Test fun distinguishesManualGroupsAndAutomaticSelections() {
        fun group(index: Int, manual: Boolean) = JSONObject().put("index", index).put("manual", manual)
            .put("name", "Проверка $index").put("selected", if (manual) 0 else -1).put("udp", 1)
            .put("members", JSONArray().put("Первый 🌐").put("Второй"))
        val groups = JSONArray().put(group(3, false)).put(group(7, true))
        val enabled = mutableStateOf(false)
        val selections = mutableListOf<Pair<Int, Int>>()
        ui.setContent {
            Syn443Theme { LocalRouteGroups(groups, enabled.value) { index, member -> selections.add(index to member) } }
        }
        ui.onNodeWithTag("local-routes-groups").performClick()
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
