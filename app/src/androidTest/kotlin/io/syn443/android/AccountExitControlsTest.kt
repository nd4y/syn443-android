package io.syn443.android

import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import io.syn443.android.vpn.AccountExitControls
import io.syn443.android.vpn.AccountUnlinkStatus
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class AccountExitControlsTest {
    @get:Rule val ui=createComposeRule()

    @Test fun registeredExitCanBeDismissedAndStaleConfirmationDisappears() {
        val revision=mutableStateOf(8L)
        val visit=mutableStateOf(0L)
        val visible=mutableStateOf(true)
        val submitted=mutableListOf<Long>()
        ui.setContent {
            val displayed=revision.value
            MaterialTheme {
                AccountExitControls(visible.value,"BROWSER",3L,displayed,true,visit.value) { submitted.add(displayed) }
            }
        }
        ui.onNodeWithText("Выйти и отвязать устройство").performClick()
        ui.onNodeWithText("не гарантирует отключения профилей прокси или узла NetBird",substring=true).assertIsDisplayed()
        ui.onNodeWithTag("auth-keep-binding").performClick()
        ui.onNodeWithTag("auth-confirm-unlink").assertDoesNotExist()
        ui.onNodeWithTag("auth-cancel").performClick()
        ui.runOnIdle {visit.value++}
        ui.onNodeWithTag("auth-confirm-unlink").assertDoesNotExist()
        ui.onNodeWithTag("auth-cancel").performClick()
        ui.runOnIdle {revision.value=9L}
        ui.onNodeWithTag("auth-confirm-unlink").assertDoesNotExist()
        ui.onNodeWithTag("auth-cancel").performClick()
        ui.runOnIdle {visible.value=false}
        ui.onNodeWithTag("auth-confirm-unlink").assertDoesNotExist()
        ui.runOnIdle {visible.value=true;assertEquals(emptyList<Long>(),submitted)}
        ui.onNodeWithTag("auth-cancel").performClick()
        ui.onNodeWithTag("auth-confirm-unlink").assertIsDisplayed().performClick()
        ui.runOnIdle {assertEquals(listOf(9L),submitted)}
    }

    @Test fun unlinkSeparatesLocalRemovalRegistrationAndExternalAccess() {
        val phase=mutableStateOf("RETIRING")
        val result=mutableStateOf("REVOKED")
        val pending=mutableStateOf(false)
        ui.setContent {MaterialTheme {
            Column { AccountUnlinkStatus(phase.value,result.value,pending.value) }
        }}
        val local="Сессия и ключи этой привязки удалены с телефона."
        val revoked="Сервер SYN443 подтвердил отзыв регистрации устройства."
        val external="Отзыв профилей прокси у провайдера не подтверждён.\nУдаление узла NetBird не подтверждено."
        ui.onNodeWithText(local,substring=true).assertDoesNotExist()
        ui.onNodeWithText(revoked).assertDoesNotExist()
        ui.runOnIdle {phase.value="SIGNED_OUT"}
        ui.onNodeWithText(local,substring=true).assertIsDisplayed()
        ui.onNodeWithText(revoked).assertIsDisplayed()
        ui.onNodeWithText(external).assertIsDisplayed()
        ui.runOnIdle {result.value="LOCAL_ONLY";pending.value=true}
        ui.onNodeWithText(revoked).assertDoesNotExist()
        ui.onNodeWithText("Подтверждение отзыва регистрации",substring=true).assertIsDisplayed()
        ui.onNodeWithText("При следующем входе через Keycloak в тот же аккаунт",substring=true).assertIsDisplayed()
        ui.onNodeWithText(external).assertIsDisplayed()
        ui.runOnIdle {result.value="UNKNOWN";pending.value=false}
        ui.onNodeWithText("статус отзыва регистрации на сервере неизвестен",substring=true).assertIsDisplayed()
        ui.onNodeWithText(local,substring=true).assertDoesNotExist()
        ui.onNodeWithText(revoked).assertDoesNotExist()
        ui.runOnIdle {phase.value="PROVISIONING";result.value="CLEANUP_ACKNOWLEDGED"}
        ui.onNodeWithText("удаление прежней регистрации",substring=true).assertIsDisplayed()
        ui.onNodeWithText(local,substring=true).assertDoesNotExist()
        ui.onNodeWithText(revoked).assertDoesNotExist()
        ui.onNodeWithText(external).assertIsDisplayed()
        ui.runOnIdle {phase.value="BROWSER"}
        ui.onNodeWithText(external).assertDoesNotExist()
    }

    @Test fun pendingLoginCanBeCancelledAndUnreadableAccountHasNoUnlinkAction() {
        val phase=mutableStateOf("BROWSER")
        var calls=0
        ui.setContent {MaterialTheme {
            AccountExitControls(true,phase.value,1L,2L,false) {calls++}
        }}
        ui.onNodeWithText("Отменить вход").performClick()
        ui.onNodeWithTag("auth-confirm-unlink").assertDoesNotExist()
        for (hidden in listOf("RETIRING","SIGNED_OUT","BLOCKED")) {
            ui.runOnIdle {phase.value=hidden}
            ui.onNodeWithTag("auth-cancel").assertDoesNotExist()
        }
        ui.runOnIdle {assertEquals(1,calls)}
    }
}
