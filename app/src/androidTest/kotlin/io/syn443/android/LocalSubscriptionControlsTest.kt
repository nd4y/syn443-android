package io.syn443.android

import android.net.Uri
import android.os.Bundle
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.unit.dp
import io.syn443.android.vpn.LocalRouteControls
import io.syn443.android.vpn.LocalRouteImportDialog
import io.syn443.android.vpn.LocalSubscriptionControls
import io.syn443.android.vpn.localRouteError
import io.syn443.android.vpn.localSubscriptionRefreshPending
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

class LocalSubscriptionControlsTest {
    @get:Rule val ui = createComposeRule()
    private val digest = "d".repeat(64)
    private val sources = mutableStateOf(JSONArray())
    private val writable = mutableStateOf(true)
    private val running = mutableStateOf(false)
    private val changes = mutableListOf<Bundle>()

    private fun source(index: Int, mode: String = "panel", result: String = "waiting", at: Long = 0L) =
        JSONObject().put("index", index).put("mode", mode).put("minutes", 60).put("size", 3)
            .put("updatedAt", at).put("result", result).put("name", "private-source")
            .put("url", "https://private.example.invalid/")

    private fun render(rows: JSONArray) {
        sources.value = rows
        ui.setContent {
            Syn443Theme {
                Column(Modifier.width(280.dp).verticalScroll(rememberScrollState())) {
                    LocalSubscriptionControls(sources.value, digest, writable.value, running.value) { changes.add(it) }
                }
            }
        }
    }

    @Test fun previewsPanelRefreshBeforeInstallation() {
        val preview = mutableStateOf(JSONObject().put("digest", digest))
        ui.setContent {
            Syn443Theme {
                LocalRouteImportDialog("", preview.value, installed = false, enabled = true, busy = false,
                    cancel = {}, choose = {}, confirm = { fail("unexpected install") })
            }
        }
        ui.onNodeWithTag("local-subscriptions-preview").assertDoesNotExist()
        ui.runOnIdle {
            preview.value = JSONObject().put("digest", digest).put("subscriptions", JSONArray().put(source(0)).put(source(1)))
        }
        ui.onNodeWithTag("local-subscriptions-preview").performScrollTo()
            .assertTextContains("Источников подписок - 2", substring = true)
            .assertTextContains("обратится к панели", substring = true)
            .assertTextContains("после импорта", substring = true)
        ui.onNodeWithTag("local-subscription-0-direct").assertDoesNotExist()
        ui.onNodeWithTag("local-routes-install").assertIsNotEnabled()
        ui.onAllNodesWithText("private", substring = true, useUnmergedTree = true).assertCountEquals(0)
    }

    @Test fun distinguishesSourcesAndOnlySavesModeChanges() {
        render(JSONArray().put(source(1, "direct")).put(source(0).apply { remove("mode") }))
        ui.onNodeWithText("Источник №2").assertExists()
        ui.onNodeWithText("Источник №1").assertExists()
        ui.onNodeWithTag("local-subscriptions-schedule")
            .assertTextContains("Фоновая загрузка выбранным способом продолжается, даже когда VPN SYN443 отключён", substring = true)
        ui.onNodeWithTag("local-subscription-1-return").performScrollTo()
            .assertTextContains("выберите «Через панель»", substring = true)
        ui.onNodeWithTag("local-subscription-0-return").assertDoesNotExist()
        ui.onNodeWithTag("local-subscription-1-direct").performScrollTo().assertIsSelected()
            .assertTextContains("запрос провайдеру подписки напрямую", substring = true).performClick()
        ui.onNodeWithTag("local-subscription-0-panel").performScrollTo().assertIsSelected().performClick()
        ui.runOnIdle { assertTrue(changes.isEmpty()) }
        ui.onNodeWithTag("local-subscription-1-panel").performScrollTo().assertIsNotSelected().performClick()
        // The controller's next snapshot confirms the change. Row order is independent of source index.
        ui.onNodeWithTag("local-subscription-1-direct").assertIsSelected()
        ui.runOnIdle {
            assertEquals(1, changes.size)
            sources.value = JSONArray().put(source(0)).put(source(1))
        }
        for (index in 0..1) {
            ui.onNodeWithTag("local-subscription-$index-panel").assertIsSelected()
            ui.onNodeWithTag("local-subscription-$index-return").assertDoesNotExist()
        }
        ui.onNodeWithTag("local-subscription-0-direct").performScrollTo().assertIsNotSelected().performClick()
        ui.runOnIdle {
            assertEquals(2, changes.size)
            for (change in changes) {
                assertEquals(setOf("digest", "index", "mode"), change.keySet())
                assertEquals(digest, change.getString("digest"))
            }
            assertEquals(1, changes[0].getInt("index"))
            assertEquals("panel", changes[0].getString("mode"))
            assertEquals(0, changes[1].getInt("index"))
            assertEquals("direct", changes[1].getString("mode"))
            sources.value = JSONArray().put(source(1)).put(source(0, "direct"))
        }
        ui.onNodeWithTag("local-subscription-0-direct").assertIsSelected()
        ui.onNodeWithTag("local-subscription-0-return").assertExists()
        ui.onNodeWithTag("local-subscription-1-panel").assertIsSelected()
        ui.onNodeWithTag("local-subscription-1-return").assertDoesNotExist()
        ui.runOnIdle { assertEquals(2, changes.size) }
        // The first source was revoked while direct was selected. A temporary
        // failure on the second one must not disable its own mode change.
        ui.runOnIdle {
            sources.value = JSONArray().put(source(0, "direct", "denied")).put(source(1, "panel", "failed"))
        }
        ui.onNodeWithTag("local-subscription-0-direct").assertIsSelected().assertIsNotEnabled()
        ui.onNodeWithTag("local-subscription-0-panel").performScrollTo().assertIsNotEnabled().performClick()
        ui.onNodeWithTag("local-subscription-0-return").assertDoesNotExist()
        ui.onNodeWithTag("local-subscription-0-summary").assertTextEquals("Выходов - 3")
        ui.onNodeWithTag("local-subscription-0-revoked").assertTextContains("с новым источником", substring = true)
        ui.onNodeWithTag("local-subscription-1-revoked").assertDoesNotExist()
        ui.onNodeWithTag("local-subscription-1-direct").performScrollTo().assertIsEnabled().performClick()
        ui.runOnIdle {
            assertEquals(3, changes.size)
            assertEquals(1, changes.last().getInt("index"))
            assertEquals("direct", changes.last().getString("mode"))
        }
        ui.onAllNodesWithText("private", substring = true, useUnmergedTree = true).assertCountEquals(0)
        ui.onAllNodesWithText(digest, substring = true, useUnmergedTree = true).assertCountEquals(0)
    }

    @Test fun disablesModeChangesWhileVpnIsActive() {
        running.value = true
        writable.value = false
        render(JSONArray().put(source(0, "direct")))
        ui.onNodeWithTag("local-subscriptions-locked").assertTextContains("VPN выключен", substring = true)
        ui.onNodeWithText("при следующем подключении VPN", substring = true).assertExists()
        ui.onNodeWithTag("local-subscription-0-direct").performScrollTo().assertIsSelected().assertIsNotEnabled()
        ui.onNodeWithText("запрос провайдеру", substring = true, useUnmergedTree = true).assertExists()
        ui.onNodeWithTag("local-subscription-0-panel").performScrollTo().assertIsNotEnabled()
        val first = ui.onNodeWithTag("local-subscription-0-vpn")
        val second = ui.onNodeWithTag("local-subscription-1-vpn")
        first.assertDoesNotExist()
        val current = "Адреса совпадают с настройками работающего VPN."
        val pending = "Сейчас в VPN настроены другие адреса. Изменения вступят в силу при переподключении."
        val unknown = "Не удалось сверить адреса с работающим VPN."
        ui.runOnIdle {
            sources.value = JSONArray().put(source(1, result = "failed").put("vpnAddresses", "current"))
                .put(source(0, "direct", result = "ok").put("vpnAddresses", "pending"))
        }
        first.performScrollTo().assertTextEquals(pending)
        second.performScrollTo().assertTextEquals(current)
        ui.onNodeWithTag("local-subscription-0-result").assertTextEquals("Подписка обновлена")
        ui.onNodeWithTag("local-subscription-1-result").assertTextEquals("Не удалось обновить подписку")
        ui.onNodeWithTag("local-subscription-0-direct").assertIsSelected().assertIsNotEnabled()
        ui.onNodeWithTag("local-subscription-1-panel").assertIsSelected().assertIsNotEnabled()
        ui.runOnIdle {
            sources.value = JSONArray().put(source(0, "direct").put("vpnAddresses", "current"))
                .put(source(1).put("vpnAddresses", "unknown"))
        }
        first.assertTextEquals(current)
        second.assertTextEquals(unknown)
        ui.runOnIdle {
            sources.value = JSONArray().put(source(0, "direct").put("vpnAddresses", "private-unknown"))
                .put(source(1))
        }
        first.assertTextEquals(unknown)
        second.assertDoesNotExist()
        ui.onAllNodesWithText("private", substring = true, useUnmergedTree = true).assertCountEquals(0)
        ui.runOnIdle {
            sources.value = JSONArray().put(source(0, "direct").put("vpnAddresses", "current"))
                .put(source(1).put("vpnAddresses", JSONObject.NULL))
        }
        first.assertTextEquals(current)
        second.assertTextEquals(unknown)
        // The user stopped the VPN. A retiring process can keep edits locked.
        // Do not attribute its last addresses to a currently running VPN.
        ui.runOnIdle { running.value = false }
        first.assertDoesNotExist()
        second.assertDoesNotExist()
        ui.onNodeWithTag("local-subscription-0-direct").assertIsNotEnabled()
        ui.onNodeWithTag("local-subscription-1-panel").assertIsNotEnabled()
        ui.runOnIdle { running.value = true; writable.value = true }
        first.assertDoesNotExist()
        second.assertDoesNotExist()
        ui.onNodeWithTag("local-subscriptions-locked").assertDoesNotExist()
        ui.onNodeWithTag("local-subscription-0-panel").assertIsEnabled()
        ui.runOnIdle { assertTrue(changes.isEmpty()) }
    }

    @Test fun panelFreshnessMessagesDistinguishOlderAndUnverifiedCopies() {
        val at = 1_800_000_000_000L
        val time = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm", Locale.ROOT)
            .withZone(ZoneId.systemDefault()).format(Instant.ofEpochMilli(at))
        render(JSONArray().put(source(0, result = "panel_stale", at = at).put("hasConfirmedCopy", true))
            .put(source(1, result = "panel_unverified", at = at).put("hasConfirmedCopy", true)))
        val retained = " Сохранена последняя подтверждённая копия. Следующая проверка по расписанию."
        ui.onNodeWithTag("local-subscription-0-result").performScrollTo()
            .assertTextEquals("На панели пока нет более свежих данных." + retained)
        ui.onNodeWithTag("local-subscription-1-result").performScrollTo()
            .assertTextEquals("Не удалось проверить актуальность ответа панели." + retained)
        for (index in 0..1) {
            ui.onNodeWithTag("local-subscription-$index-time").assertTextEquals("Последнее обновление $time")
            ui.onNodeWithTag("local-subscription-$index-panel").assertIsSelected()
        }
        ui.onNodeWithText("Не удалось обновить подписку").assertDoesNotExist()
        ui.onAllNodesWithText("private", substring = true, useUnmergedTree = true).assertCountEquals(0)
        ui.runOnIdle {
            sources.value = JSONArray().put(source(0, result = "panel_stale", at = at)
                .put("hasConfirmedCopy", false)).put(JSONObject())
        }
        ui.onNodeWithTag("local-subscription-0-result")
            .assertTextEquals("На панели пока нет более свежих данных. Следующая проверка по расписанию.")
        ui.onNodeWithText("Настройки источника недоступны. Нажмите «Обновить статус».").assertExists()
        ui.runOnIdle { assertTrue(changes.isEmpty()) }
    }

    @Test fun separatesLastAttemptFromSuccessAndShowsEffectiveLimits() {
        val success = 1_800_000_000_000L
        val attempt = success + 180_000L
        val expiry = 1_800_000_120
        val formatter = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm", Locale.ROOT).withZone(ZoneId.systemDefault())
        fun date(ms: Long) = formatter.format(Instant.ofEpochMilli(ms))
        fun limit(seconds: Long) = "Дата окончания - " + formatter.format(Instant.ofEpochSecond(seconds))
        fun node(index: Int, field: String) = ui.onNodeWithTag("local-subscription-$index-$field")
        fun noDetails(index: Int) {
            for (field in listOf("attempt", "expiry", "quota")) node(index, field).assertDoesNotExist()
        }
        fun restricted(index: Int, result: String) = source(index, result = result, at = success)
            .put("attemptedAtMs", attempt).put("effectiveUntilSeconds", expiry).put("quotaBlocked", true)
        val current = source(1, result = "ok", at = success).put("attemptedAtMs", success)
        render(JSONArray().put(source(0, "direct", "failed", success).put("attemptedAtMs", attempt))
            .put(current))
        node(0, "result").assertTextEquals("Не удалось обновить подписку")
        node(0, "time").assertTextEquals("Последнее обновление " + date(success))
        node(0, "attempt").performScrollTo().assertIsDisplayed().assertTextEquals("Последняя попытка " + date(attempt))
        node(0, "expiry").assertDoesNotExist()
        node(0, "quota").assertDoesNotExist()
        noDetails(1)

        // A new snapshot reverses row order and moves all optional fields to the other source.
        ui.runOnIdle {
            sources.value = JSONArray().put(restricted(1, "expired")).put(source(0, "direct", "ok", attempt))
        }
        noDetails(0)
        node(0, "time").assertTextEquals("Последнее обновление " + date(attempt))
        node(1, "result").assertTextEquals("Срок подписки истёк")
        node(1, "attempt").assertTextEquals("Последняя попытка " + date(attempt))
        node(1, "expiry").performScrollTo().assertIsDisplayed().assertTextEquals(limit(expiry.toLong()))
        node(1, "quota").performScrollTo().assertIsDisplayed().assertTextEquals("Лимит трафика исчерпан")
        ui.runOnIdle {
            sources.value = JSONArray().put(restricted(0, "exhausted")).put(restricted(1, "denied"))
        }
        node(1, "result").assertTextEquals("Доступ к подписке запрещён")
        node(1, "expiry").assertDoesNotExist()
        node(1, "quota").assertDoesNotExist()
        node(0, "expiry").assertTextEquals(limit(expiry.toLong()))
        node(0, "result").assertTextEquals("Лимит трафика исчерпан")
        node(0, "quota").assertDoesNotExist()
        ui.onAllNodesWithText("Лимит трафика исчерпан").assertCountEquals(1)

        // Leave a margin from New Year so the boundary is independent of the emulator's zone.
        val lastYear = 253_402_041_600L
        val beyond = 253_402_473_600L
        ui.runOnIdle {
            sources.value = JSONArray().put(source(0, result = "failed")
                .put("attemptedAtMs", lastYear * 1000L).put("effectiveUntilSeconds", lastYear))
                .put(source(1, result = "failed").put("attemptedAtMs", beyond * 1000L)
                    .put("effectiveUntilSeconds", beyond).put("quotaBlocked", false))
        }
        node(0, "time").assertTextEquals("Обновлений ещё не было")
        node(0, "attempt").assertTextEquals("Последняя попытка " + date(lastYear * 1000L))
        node(0, "expiry").assertTextEquals(limit(lastYear))
        node(0, "quota").assertDoesNotExist()
        noDetails(1)
        for ((badAttempt, badExpiry, badQuota) in listOf(
            Triple(attempt.toString(), expiry.toString(), "true"),
            Triple(attempt.toDouble(), expiry.toDouble(), 1),
            Triple(0, -1L, false),
            Triple(-1L, 0, JSONObject.NULL),
            Triple(Long.MAX_VALUE, Long.MAX_VALUE, "private-error"),
        )) {
            ui.runOnIdle {
                sources.value = JSONArray().put(source(0, result = "failed", at = success)
                    .put("attemptedAtMs", badAttempt).put("effectiveUntilSeconds", badExpiry)
                    .put("quotaBlocked", badQuota)).put(current)
            }
            noDetails(0)
            noDetails(1)
            node(0, "time").assertTextEquals("Последнее обновление " + date(success))
            node(0, "result").assertTextEquals("Не удалось обновить подписку")
        }
        ui.onAllNodesWithText("private", substring = true, useUnmergedTree = true).assertCountEquals(0)
        ui.runOnIdle { assertTrue(changes.isEmpty()) }
    }

    @Test fun manualRefreshTargetsOneEligibleSourceWithoutEditingThePlan() {
        val requests = mutableListOf<Bundle>()
        val request: (Bundle) -> Unit = { requests.add(it) }
        val available = mutableStateOf(false)
        val at = 1_800_000_000_000L
        val time = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm", Locale.ROOT)
            .withZone(ZoneId.systemDefault()).format(Instant.ofEpochMilli(at))
        fun node(index: Int, field: String) = ui.onNodeWithTag("local-subscription-$index-$field")
        fun direct() = source(1, "direct", "ok", at).put("vpnAddresses", "current")
        fun panel() = source(0, "panel", "failed", at)
        fun assertRequest(position: Int, index: Int, mode: String) = ui.runOnIdle {
            assertEquals(position + 1, requests.size)
            val sent = requests[position]
            assertEquals(setOf("digest", "index", "mode"), sent.keySet())
            assertEquals(digest, sent.getString("digest"))
            assertEquals(index, sent.getInt("index", -1))
            assertEquals(mode, sent.getString("mode"))
            assertTrue(changes.isEmpty())
        }
        // The direct source appears first, but the controller expects its original slot.
        sources.value = JSONArray().put(direct()).put(panel())
        writable.value = false
        running.value = true
        ui.setContent {
            Syn443Theme {
                Column(Modifier.width(280.dp).verticalScroll(rememberScrollState())) {
                    LocalSubscriptionControls(sources.value, digest, writable.value, running.value,
                        request = if (available.value) request else null) { changes.add(it) }
                }
            }
        }
        for (index in 0..1) node(index, "refresh").assertDoesNotExist()
        ui.runOnIdle { available.value = true }
        node(1, "direct").assertIsSelected().assertIsNotEnabled()
        node(0, "panel").assertIsSelected().assertIsNotEnabled()
        node(1, "panel").assertIsNotEnabled()
        node(0, "direct").assertIsNotEnabled()
        node(1, "refresh").performScrollTo().assertIsDisplayed().assertTextEquals("Обновить адреса")
            .assertIsEnabled().performClick()
        assertRequest(0, 1, "direct")
        assertFalse(localSubscriptionRefreshPending(sources.value))
        ui.runOnIdle { sources.value = JSONArray().put(panel()).put(direct().put("manualRefresh", "running")) }
        assertTrue(localSubscriptionRefreshPending(sources.value))
        node(1, "refresh").performScrollTo().assertIsNotEnabled().performClick()
        node(1, "direct").assertIsSelected().assertIsNotEnabled()
        node(0, "result").assertTextEquals("Не удалось обновить подписку")
        node(0, "refresh").performScrollTo().assertIsEnabled().performClick()
        assertRequest(1, 0, "panel")

        for ((state, hint) in listOf("deferred" to "позже", "early" to "интервал")) {
            ui.runOnIdle {
                sources.value = JSONArray().put(direct().put("manualRefresh", state))
                    .put(source(0, "panel", "denied", at))
            }
            node(1, "refresh-status").performScrollTo().assertIsDisplayed()
                .assertTextContains(hint, substring = true, ignoreCase = true)
            node(1, "result").assertTextEquals("Подписка обновлена")
            node(1, "time").assertTextEquals("Последнее обновление $time")
            node(1, "vpn").assertTextEquals("Адреса совпадают с настройками работающего VPN.")
            node(0, "refresh").assertDoesNotExist()
            node(0, "refresh-status").assertDoesNotExist()
        }
        ui.runOnIdle {
            sources.value = JSONArray().put(direct().put("directAllowedAtMs", at)
                .put("unconfirmedAtMs", at - 3_600_000L))
        }
        node(1, "direct-after").performScrollTo().assertTextContains(time, substring = true)
        node(1, "unconfirmed").performScrollTo().assertTextContains("нет подтверждённого результата", substring = true)
        ui.runOnIdle {
            writable.value = true
            running.value = false
            sources.value = JSONArray().put(source(1, "direct", "denied")).put(source(0, "invalid", "ok"))
        }
        node(1, "unconfirmed").assertDoesNotExist()
        node(1, "direct-after").assertDoesNotExist()
        for (index in 0..1) {
            node(index, "refresh").assertDoesNotExist()
            node(index, "refresh-status").assertDoesNotExist()
        }
        node(1, "panel").assertIsNotEnabled()
        ui.runOnIdle { sources.value = JSONArray().put(panel()) }
        node(0, "refresh").performScrollTo().assertIsEnabled().performClick()
        node(0, "panel").assertIsSelected().assertIsEnabled()
        assertRequest(2, 0, "panel")
        ui.runOnIdle { available.value = false }
        node(0, "refresh").assertDoesNotExist()
        ui.onAllNodesWithText("private", substring = true, useUnmergedTree = true).assertCountEquals(0)
    }

    @Test fun localRefreshButtonNamesTheStatusOnly() {
        ui.setContent {
            Syn443Theme {
                LocalRouteControls(Uri.EMPTY, current = false, generation = null, desiredOn = false,
                    revision = "", legacyImport = { fail("unexpected import") })
            }
        }
        ui.onNodeWithTag("local-routes-refresh").assertTextEquals("Обновить статус").assertIsNotEnabled()
        for (code in listOf("stale", "unavailable", "operation_failed")) {
            assertTrue(localRouteError(code).contains("«Обновить статус»"))
        }
    }

    @Test fun rendersSafeResultsAndRefreshesFromState() {
        render(JSONArray().put(source(0)))
        assertTrue(localSubscriptionRefreshPending(sources.value))
        ui.onNodeWithTag("local-subscription-0-summary").assertTextEquals("Выходов - 3 · Период - 60 мин")
        ui.onNodeWithTag("local-subscription-0-time").assertTextEquals("Обновлений ещё не было")
        ui.onNodeWithTag("local-subscription-0-result").assertTextEquals("Ожидает обновления")
        val at = 1_800_000_000_000L
        val time = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm", Locale.ROOT)
            .withZone(ZoneId.systemDefault()).format(Instant.ofEpochMilli(at))
        for ((result, label) in listOf(
            "ok" to "Подписка обновлена",
            "failed" to "Не удалось обновить подписку",
            "changed" to "Параметры выходов изменились. Сохранены прежние адреса.",
            "denied" to "Доступ к подписке запрещён",
            "expired" to "Срок подписки истёк",
            "exhausted" to "Лимит трафика исчерпан",
            "private-error" to "Статус подписки неизвестен",
        )) {
            ui.runOnIdle { sources.value = JSONArray().put(source(0, "direct", result, at)) }
            ui.onNodeWithTag("local-subscription-0-result").assertTextEquals(label)
            ui.onNodeWithTag("local-subscription-0-time").assertTextEquals("Последнее обновление $time")
            ui.onNodeWithTag("local-subscription-0-direct").assertIsSelected()
            assertFalse(localSubscriptionRefreshPending(sources.value))
            if (result == "denied") {
                ui.onNodeWithTag("local-subscription-0-revoked").assertTextContains("Обновления остановлены", substring = true)
                ui.onNodeWithTag("local-subscriptions-schedule").assertDoesNotExist()
                ui.onNodeWithText("запрос провайдеру", substring = true, useUnmergedTree = true).assertDoesNotExist()
                assertTrue(localRouteError("subscription_revoked").contains("Способ обновления не изменён"))
            } else {
                ui.onNodeWithTag("local-subscription-0-revoked").assertDoesNotExist()
            }
            val flagged = source(0, "panel", result, at).put("pendingRefresh", true)
            if (result != "expired" && result != "exhausted") {
                assertFalse(localSubscriptionRefreshPending(JSONArray().put(flagged)))
                continue
            }
            for (bad in listOf(false, "true", 1, JSONObject.NULL)) {
                val malformed = source(0, "panel", result, at).put("pendingRefresh", bad)
                assertFalse(localSubscriptionRefreshPending(JSONArray().put(malformed)))
            }
            // Switching back to panel cannot clear a restriction before the next reply.
            val revoked = source(1, result = "denied").put("pendingRefresh", true)
            ui.runOnIdle { sources.value = JSONArray().put(revoked).put(flagged) }
            assertTrue(localSubscriptionRefreshPending(sources.value))
            ui.onNodeWithTag("local-subscription-0-panel").assertIsSelected()
            ui.onNodeWithTag("local-subscription-0-result").assertTextEquals(label)
            ui.onNodeWithTag("local-subscription-1-result").assertTextEquals("Доступ к подписке запрещён")
            ui.onNodeWithTag("local-subscription-1-panel").assertIsSelected().assertIsNotEnabled()
            ui.onNodeWithTag("local-subscription-1-direct").assertIsNotEnabled()
            ui.onNodeWithTag("local-subscription-0-direct").assertIsEnabled()
            ui.runOnIdle { sources.value = JSONArray().put(revoked).put(source(0, "panel", "ok", at + 60_000L)) }
            assertFalse(localSubscriptionRefreshPending(sources.value))
            ui.onNodeWithTag("local-subscription-0-result").assertTextEquals("Подписка обновлена")
        }
        assertFalse(localSubscriptionRefreshPending(JSONArray()))
        ui.onAllNodesWithText("private", substring = true, useUnmergedTree = true).assertCountEquals(0)
        ui.runOnIdle { sources.value = JSONArray() }
        ui.onNodeWithText("Подписки").assertDoesNotExist()
        ui.runOnIdle { assertTrue(changes.isEmpty()) }
    }
}
