package io.syn443.android

import android.database.ContentObserver
import android.net.Uri
import android.os.Bundle
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.LOCAL_SUBSCRIPTION_CHANGES
import io.syn443.android.vpn.LocalRouteControls
import io.syn443.android.vpn.LocalRouteImportDialog
import io.syn443.android.vpn.LocalSubscriptionControls
import io.syn443.android.vpn.localRouteError
import io.syn443.android.vpn.localSubscriptionRefreshPending
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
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

    @Test fun providerUsageShowsOnlyFreshConsistentSubscriptionAmounts() {
        val base = 1_800_000_000_000L
        var now = base
        val started = 5_000_000L
        var tick = started
        val observed = base - 180_000L
        val date = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm", Locale.ROOT)
            .withZone(ZoneId.systemDefault()).format(Instant.ofEpochMilli(observed))
        fun row(index: Int, result: String = "ok", used: String = "1250000000", total: String = "2000000000",
                until: Long = base + 600_000L) = source(index, if (index == 1) "direct" else "panel", result, base)
            .put("usage", JSONObject().put("used", used).put("total", total).put("observedAtMs", observed)
                .put("receivedAtMs", base - 1_000L).put("validUntilMs", until)
                .put("validUntilElapsedMs", started + (until - base)))
        fun node(index: Int, field: String) = ui.onNodeWithTag("local-subscription-$index-$field")
        fun hidden(index: Int) {
            for (field in listOf("usage", "remaining", "usage-time")) node(index, field).assertDoesNotExist()
        }
        val panel = row(0, until = base + 4_000L).put("effectiveUntilSeconds", base / 1000 + 4)
        val spent = row(1, "exhausted", "13", "10").put("quotaBlocked", true)
        sources.value = JSONArray().put(panel).put(spent)
        ui.setContent {
            Syn443Theme {
                CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, fontScale = 2f)) {
                    Column(Modifier.width(280.dp).verticalScroll(rememberScrollState())) {
                        LocalSubscriptionControls(sources.value, digest, writable = true, showVpnAddresses = false,
                            usageClock = { now }, usageElapsed = { tick }) { changes.add(it) }
                    }
                }
            }
        }
        ui.onAllNodesWithText("Данные провайдера по всей подписке").assertCountEquals(2)
        node(0, "usage").performScrollTo().assertIsDisplayed().assertTextEquals("Использовано 1,25 ГБ из 2 ГБ")
            .assertContentDescriptionEquals("Использовано 1250000000 байт из 2000000000 байт")
        node(0, "remaining").assertTextEquals("Осталось 750 МБ")
        node(0, "usage-time").assertTextEquals("Показание от $date")
        node(1, "usage").assertTextEquals("Использовано 13 Б из 10 Б")
        node(1, "remaining").assertTextEquals("Осталось 0 Б")
        node(1, "result").assertTextEquals("Лимит трафика исчерпан")
        node(1, "quota").assertDoesNotExist()

        // No snapshot change or VPN polling. Only the first item expires.
        ui.runOnIdle { now = base + 4_000L }
        ui.mainClock.advanceTimeBy(4_100L)
        hidden(0)
        node(1, "remaining").assertTextEquals("Осталось 0 Б")
        val unlimited = row(1, "waiting", "0", "0")
        val large = row(0, "panel_stale", "18446744073709551614", "18446744073709551615")
            .put("effectiveUntilSeconds", 9_007_199_254_740_991L)
        ui.runOnIdle { sources.value = JSONArray().put(unlimited).put(large) }
        node(1, "usage").assertTextEquals("Использовано 0 Б")
        node(1, "remaining").assertTextEquals("Лимит не указан")
        node(0, "usage").assertContentDescriptionEquals(
            "Использовано 18446744073709551614 байт из 18446744073709551615 байт")
        node(0, "remaining").assertTextEquals("Осталось 1 Б")
        val switching = row(0).apply { remove("result") }
        ui.runOnIdle {
            now = base + 2_000L // Still after receipt, but earlier than the previous display.
            sources.value = JSONArray().put(switching)
        }
        hidden(0)
        ui.runOnIdle {
            now = base + 5_000L
            // Binder delivers parsed JSON, not the same JSONObject instance.
            // Reusing the instance here would not update the Compose state.
            val same = JSONArray().put(switching)
            assertEquals(sources.value, same)
            val fresh = JSONArray(same.toString())
            assertNotEquals(sources.value, fresh)
            sources.value = fresh
        }
        node(0, "remaining").assertTextEquals("Осталось 750 МБ")

        // No new sample at all. Stay hidden during rollback and restore
        // locally when both clocks permit this exact reading again.
        ui.runOnIdle {
            now = base + 2_000L
            tick = started + 9_000L
            sources.value = JSONArray(sources.value.toString())
        }
        hidden(0)
        ui.runOnIdle { now = base + 4_000L; tick += 2_000L }
        ui.mainClock.advanceTimeBy(2_000L)
        hidden(0)
        ui.runOnIdle { now = base + 5_000L; tick += 1_000L }
        ui.mainClock.advanceTimeBy(1_100L)
        node(0, "remaining").assertTextEquals("Осталось 750 МБ")

        fun malformed(field: String, value: Any) = row(0).apply { getJSONObject("usage").put(field, value) }
        val invalid = listOf(
            row(0, "denied"), row(0, "expired"), row(0, "failed"), row(0, "panel_unverified"),
            row(0, "exhausted").put("quotaBlocked", true), row(0, "ok", "10", "10"),
            row(0, "exhausted", "10", "10"), row(0).put("quotaBlocked", "false"),
            row(0).put("effectiveUntilSeconds", base / 1000 + 6), row(0).put("effectiveUntilSeconds", Long.MAX_VALUE),
            row(0).put("minutes", "60"), row(0, until = now),
            malformed("used", 1), malformed("used", "01"), malformed("total", "+9"),
            malformed("total", "18446744073709551616"), malformed("observedAtMs", base),
            malformed("observedAtMs", 0), malformed("receivedAtMs", now + 1), malformed("receivedAtMs", "1"),
            malformed("validUntilMs", observed + 3_600_001L), malformed("validUntilMs", now.toDouble()),
            malformed("validUntilElapsedMs", 0), malformed("validUntilElapsedMs", "1"),
            malformed("validUntilElapsedMs", started + 700_000L),
            malformed("url", "private-source"),
        )
        for (batch in invalid.chunked(4)) {
            ui.runOnIdle {
                sources.value = JSONArray().apply {
                    batch.forEachIndexed { index, item -> put(item.put("index", index)) }
                }
            }
            node(0, "summary").assertExists()
            ui.onAllNodesWithText("Данные провайдера по всей подписке").assertCountEquals(0)
            ui.onAllNodesWithText("Использовано ", substring = true, useUnmergedTree = true).assertCountEquals(0)
        }
        // The wall clock moved back during sleep, but still looks newer
        // than the last visible timestamp. Elapsed time ends this receipt.
        ui.runOnIdle {
            now = base + 9_000L
            tick = started + 595_000L
            sources.value = JSONArray().put(row(0))
        }
        node(0, "remaining").assertTextEquals("Осталось 750 МБ")
        ui.runOnIdle { tick = started + 600_000L }
        ui.mainClock.advanceTimeBy(5_100L)
        hidden(0)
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
        // A wall-clock correction must not resurrect the stale request date.
        ui.runOnIdle {
            sources.value = JSONArray().put(direct().put("manualRefresh", "early")
                .put("attemptedAtMs", at + 86_400_000L).put("unconfirmedAtMs", at + 99_000L)
                .put("nextAttemptAtMs", at))
        }
        node(1, "refresh-status").performScrollTo().assertTextContains(time, substring = true)
        ui.runOnIdle {
            sources.value = JSONArray().put(direct().put("manualRefresh", "early")
                .put("attemptedAtMs", at + 86_400_000L).put("nextAttemptAtMs", 0L))
        }
        node(1, "refresh-status").performScrollTo().assertTextEquals("Интервал обновления прошёл. Можно повторить запрос.")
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

    private fun installed(rows: JSONArray) = JSONObject().put("ok", true).put("available", true)
        .put("writable", true).put("installed", true).put("digest", digest).put("subscriptions", rows)

    private var clockEvent: (() -> Unit)? = null

    private fun routes(
        wallMs: () -> Long,
        visible: () -> Boolean = { true },
        generation: () -> Long = { 7L },
        call: suspend (String, Bundle?) -> JSONObject,
    ) {
        ui.setContent {
            Syn443Theme {
                Column(Modifier.width(280.dp).verticalScroll(rememberScrollState())) {
                    LocalRouteControls(Uri.parse("content://io.syn443.control"), current = visible(),
                        generation = generation(), desiredOn = false, inView = visible,
                        revision = digest, wallMs = wallMs, subscriptionCall = call,
                        observeClock = { notifyClock ->
                            DisposableEffect(notifyClock) {
                                clockEvent = notifyClock
                                onDispose { clockEvent = null }
                            }
                        },
                        legacyImport = { fail("unexpected import") })
                }
            }
        }
    }

    private fun signalCommit() {
        InstrumentationRegistry.getInstrumentation().targetContext.contentResolver
            .notifyChange(LOCAL_SUBSCRIPTION_CHANGES, null, 0)
    }

    @Test fun backgroundRevocationWakesIdleSubscriptionsOnlyWhileVisible() {
        val at = 1_800_000_000_000L
        val visible = mutableStateOf(true)
        var panel = "ok"
        var direct = "ok"
        val expected = listOf(
            Triple(true, "ok", "ok"),
            Triple(true, "denied", "ok"),
            Triple(true, "denied", "exhausted"),
        )
        val reads = mutableListOf<Triple<Boolean, String, String>>()
        val arrivals = List(expected.size) { CompletableDeferred<Unit>() }

        fun awaitRead(count: Int) {
            ui.waitUntil(5_000L) { arrivals[count - 1].isCompleted }
            ui.waitForIdle()
        }

        fun assertReads(count: Int) = ui.runOnIdle {
            assertEquals(count, reads.size)
            assertEquals(expected.take(count), reads)
            assertNull(clockEvent)
        }

        fun notifyAndAwaitDelivery() {
            // Use a fresh observer per signal, including while the screen is hidden.
            // Advancing Compose time cannot confirm delivery by Android.
            val resolver = InstrumentationRegistry.getInstrumentation().targetContext.contentResolver
            val received = AtomicReference<Uri?>()
            val observer = object : ContentObserver(null) {
                override fun onChange(selfChange: Boolean, uri: Uri?) {
                    received.compareAndSet(null, uri ?: Uri.EMPTY)
                }
            }
            resolver.registerContentObserver(LOCAL_SUBSCRIPTION_CHANGES, false, observer)
            try {
                signalCommit()
                ui.waitUntil(15_000L) { received.get() != null }
                assertEquals(LOCAL_SUBSCRIPTION_CHANGES, received.get())
            } finally {
                resolver.unregisterContentObserver(observer)
            }
        }

        fun advanceIdleMinute() {
            val previous = ui.mainClock.autoAdvance
            try {
                ui.mainClock.autoAdvance = false
                ui.mainClock.advanceTimeBy(60_000L)
            } finally {
                ui.mainClock.autoAdvance = previous
            }
            ui.waitForIdle()
        }

        var stage = "INITIAL_READ"
        try {
            routes({ at }, visible = { visible.value }) { action, extras ->
                assertEquals("state", action)
                assertNull(extras)
                reads.add(Triple(visible.value, panel, direct))
                arrivals.getOrNull(reads.lastIndex)?.complete(Unit)
                installed(JSONArray().put(source(0, "panel", panel, at))
                    .put(source(1, "direct", direct, at).put("quotaBlocked", direct == "exhausted")))
            }
            val panelResult = ui.onNodeWithTag("local-subscription-0-result")
            val directResult = ui.onNodeWithTag("local-subscription-1-result")
            awaitRead(1)
            panelResult.assertTextEquals("Подписка обновлена")
            assertReads(1)

            stage = "VISIBLE_SIGNAL"
            ui.runOnIdle { panel = "denied" }
            notifyAndAwaitDelivery()
            stage = "VISIBLE_RESULT"
            awaitRead(2)
            panelResult.assertTextEquals("Доступ к подписке запрещён")
            ui.onNodeWithTag("local-subscription-0-refresh").assertDoesNotExist()
            directResult.assertTextEquals("Подписка обновлена")
            assertReads(2)

            stage = "HIDDEN_SIGNAL"
            ui.runOnIdle { visible.value = false }
            panelResult.assertDoesNotExist()
            directResult.assertDoesNotExist()
            ui.runOnIdle { direct = "exhausted" }
            notifyAndAwaitDelivery()
            stage = "HIDDEN_IDLE"
            advanceIdleMinute()
            assertReads(2)

            stage = "RESUME_READ"
            ui.runOnIdle { visible.value = true }
            awaitRead(3)
            panelResult.assertTextEquals("Доступ к подписке запрещён")
            directResult.assertTextEquals("Лимит трафика исчерпан")
            assertReads(3)
            stage = "RESUME_IDLE"
            advanceIdleMinute()
            assertReads(3)
        } catch (cause: Throwable) {
            throw AssertionError("SYN443_SUBSCRIPTION_STAGE " + stage, cause)
        }
    }

    @Test fun subscriptionCommitDuringFirstReadCannotLeaveAStaleStatus() {
        val at = 1_800_000_000_000L
        val generation = mutableStateOf(7L)
        val opening = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val previous = CompletableDeferred<Unit>()
        val finish = CompletableDeferred<Unit>()
        var reads = 0
        routes({ at }, generation = { generation.value }) { action, extras ->
            assertEquals("state", action)
            assertNull(extras)
            val result = when (++reads) {
                1 -> { opening.complete(Unit); release.await(); "ok" }
                2 -> "exhausted"
                3 -> withContext(NonCancellable) {
                    // A blocking read from the previous generation can finish after cancellation.
                    previous.complete(Unit)
                    finish.await()
                    "failed"
                }
                4 -> "denied"
                else -> error("unexpected local read")
            }
            installed(JSONArray().put(source(0, "direct", result, at)
                .put("quotaBlocked", result == "exhausted").put("effectiveUntilSeconds", at / 1000 + 3600)))
        }
        val status = ui.onNodeWithTag("local-subscription-0-result")
        try {
            ui.waitUntil(5_000L) { opening.isCompleted }
            signalCommit()
            release.complete(Unit)
            ui.waitUntil(5_000L) { ui.onAllNodesWithText("Лимит трафика исчерпан").fetchSemanticsNodes().isNotEmpty() }
            status.assertTextEquals("Лимит трафика исчерпан")
            ui.runOnIdle { assertEquals(2, reads) }
            // A new commit must wake the page before its hour-long deadline.
            signalCommit()
            ui.waitUntil(5_000L) { previous.isCompleted }
            ui.runOnIdle { generation.value++ }
            status.assertTextEquals("Доступ к подписке запрещён")
        } finally {
            release.complete(Unit)
            finish.complete(Unit)
        }
        ui.waitForIdle()
        status.assertTextEquals("Доступ к подписке запрещён")
        ui.runOnIdle { assertEquals(4, reads) }
    }

    @Test fun shortManualReplyRestartsStatusReadsForTheRequestedSlot() {
        val at = 1_800_000_000_000L
        var reads = 0
        var requests = 0
        var finished = false
        routes({ at }) { action, extras ->
            // No suspension between click and reply. Compose can miss both
            // transitions of busy, so the reply itself must re-arm status.
            when (action) {
                "state" -> {
                    assertNull(extras)
                    reads++
                    if (requests > 0 && !finished) signalCommit()
                }
                "refresh-subscription" -> {
                    requests++
                    signalCommit()
                    val input = checkNotNull(extras)
                    assertEquals(7L, input.getLong("generation"))
                    assertEquals(1, input.getInt("index"))
                    assertEquals("direct", input.getString("mode"))
                    assertEquals(digest, input.getString("digest"))
                }
                else -> error("unexpected command")
            }
            val direct = source(1, "direct", if (finished) "failed" else "ok", at)
            if (requests > 0) direct.put("manualRefresh", if (finished) "recorded" else "running")
            installed(JSONArray().put(direct).put(source(0, "panel", "ok", at)))
        }
        val refresh = ui.onNodeWithTag("local-subscription-1-refresh").performScrollTo().assertIsEnabled()
        val feedback = ui.onNodeWithTag("local-subscription-1-refresh-status")
        ui.runOnIdle { assertEquals(1, reads) }
        try {
            ui.mainClock.autoAdvance = false
            refresh.performSemanticsAction(SemanticsActions.OnClick) { click -> click(); click() }
            ui.mainClock.advanceTimeBy(160L)
            feedback.assertTextEquals("Проверяем адреса…")
            refresh.assertIsNotEnabled()
            ui.onNodeWithTag("local-subscription-0-refresh").assertIsEnabled()
            ui.runOnIdle {
                assertEquals(1, requests)
                assertEquals(2, reads)
                finished = true
            }
            ui.mainClock.advanceTimeBy(1_600L)
            feedback.assertTextEquals("Ручная проверка завершена.")
            refresh.assertIsEnabled()
            ui.onNodeWithTag("local-subscription-1-result").assertTextEquals("Не удалось обновить подписку")
            ui.onNodeWithTag("local-subscription-0-result").assertTextEquals("Подписка обновлена")
            ui.onNodeWithTag("local-subscription-0-refresh-status").assertDoesNotExist()
            ui.mainClock.advanceTimeBy(40_000L)
            ui.runOnIdle {
                assertEquals(1, requests)
                assertEquals(3, reads)
            }
        } finally { ui.mainClock.autoAdvance = true }
    }

    @Test fun idleSubscriptionExpiryReadsOnlyTheNearestDeadlineAndSurvivesClockChanges() {
        val base = 1_800_000_000_000L
        val first = base + 4_000L
        val second = base + 12_000L
        // The wall clock moves backwards during the very first read,
        // before there is a displayed source or clock-event subscription.
        var now = second + 1
        val reads = mutableListOf<Long>()
        routes({ now }) { action, extras ->
            assertEquals("state", action)
            assertNull(extras)
            if (reads.isEmpty()) now = base
            reads.add(now)
            val a = source(0, "panel", if (now >= first) "expired" else "ok", base)
                .put("effectiveUntilSeconds", first / 1000)
            val b = source(1, "direct", if (now >= second) "expired" else "ok", base)
                .put("effectiveUntilSeconds", second / 1000)
            // A simultaneous expiry must share the same local read. A denial
            // and an unrepresentable bound must never schedule work.
            val spent = source(2, result = if (now >= first) "expired" else "exhausted", at = base)
                .put("effectiveUntilSeconds", first / 1000).put("quotaBlocked", true)
            val revoked = source(3, result = "denied").put("effectiveUntilSeconds", base / 1000 + 1)
            val failed = source(4, result = "failed").put("effectiveUntilSeconds", Long.MAX_VALUE)
            installed(JSONArray().put(b).put(a).put(spent).put(revoked).put(failed))
        }
        fun node(slot: Int, field: String = "result") = ui.onNodeWithTag("local-subscription-$slot-$field")
        node(0).assertTextEquals("Подписка обновлена")
        node(2).assertTextEquals("Лимит трафика исчерпан")
        // A denied slot has an earlier timestamp. It must not wake the reader.
        ui.runOnIdle { now = base + 1_000L }
        ui.mainClock.advanceTimeBy(1_100L)
        ui.runOnIdle {
            assertEquals(listOf(base), reads)
            now = base - 2_000L
        }
        ui.mainClock.advanceTimeBy(3_100L)
        // The original alarm fired early after rollback. Wait for the
        // remaining six seconds without reading or fabricating expiry.
        ui.runOnIdle { assertEquals(listOf(base), reads); now = first }
        node(0).assertTextEquals("Подписка обновлена")
        ui.mainClock.advanceTimeBy(6_100L)
        ui.runOnIdle { assertEquals(listOf(base, first), reads) }
        node(0).assertTextEquals("Срок подписки истёк")
        node(1).assertTextEquals("Подписка обновлена")
        node(2).assertTextEquals("Срок подписки истёк")
        node(2, "quota").assertTextEquals("Лимит трафика исчерпан")
        node(3).assertTextEquals("Доступ к подписке запрещён")
        node(3, "refresh").assertDoesNotExist()
        node(4).assertTextEquals("Не удалось обновить подписку")
        // A wall-clock jump must not wait for the remaining eight seconds.
        ui.runOnIdle {
            now = second
            checkNotNull(clockEvent).invoke()
        }
        ui.mainClock.advanceTimeBy(160L)
        node(1).assertTextEquals("Срок подписки истёк")
        ui.mainClock.advanceTimeBy(60_000L)
        ui.runOnIdle {
            assertEquals(listOf(base, first, second), reads)
            assertNull(clockEvent)
        }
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
