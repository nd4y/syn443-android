package io.syn443.android.vpn

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

/** The ordinary web grant controls its home shortcut. Explicit separate-account
 * authentication remains available in collapsed account settings and grants no role. */
@Composable internal fun AdminEntryControls(provisioned:Boolean,mainAccess:Boolean,busy:Boolean,
    onOpenPanel:()->Unit,separateLogin:AdminPanelShortcut) {
    if(mainAccess)TextButton(shapes = ButtonDefaults.shapes(), enabled=!busy,onClick=onOpenPanel,modifier=Modifier.testTag("auth-admin-panel")) {
        Text("Администрирование")
    }
    if(provisioned) {
        var expanded by remember { mutableStateOf(false) }
        TextButton(shapes = ButtonDefaults.shapes(), onClick={expanded=!expanded},modifier=Modifier.testTag("auth-additional-options")) {
            Text("Дополнительные настройки аккаунта")
        }
        if(expanded)TextButton(shapes = ButtonDefaults.shapes(), enabled = separateLogin.enabled,
            onClick = separateLogin.open, modifier = Modifier.testTag("auth-separate-admin-login")) {
            Text("Войти как администратор")
        }
    }
}

@Composable
internal fun AdminPanelChoiceDialog(choice: AdminPanelChoice) {
    Dialog(onDismissRequest = choice.cancel, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Box(Modifier.safeDrawingPadding().padding(16.dp).widthIn(max = 480.dp)) {
            AdminPanelChoiceContent(choice)
        }
    }
}

@Composable
internal fun AdminPanelChoiceContent(choice: AdminPanelChoice) {
    Surface(shape = MaterialTheme.shapes.extraLarge, color = MaterialTheme.colorScheme.surfaceContainerHigh) {
        Column(
            Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Как открыть управление?", Modifier.semantics { heading() },
                style = MaterialTheme.typography.titleLargeEmphasized)
            Text("В приложении нужен отдельный вход администратора.")
            val action = Modifier.fillMaxWidth().heightIn(min = 48.dp)
            Button(shapes = ButtonDefaults.shapes(), onClick = choice.native, modifier = action.testTag("auth-admin-native")) {
                Text("Управление в приложении")
            }
            FilledTonalButton(shapes = ButtonDefaults.shapes(), onClick = choice.web, modifier = action.testTag("auth-admin-web")) {
                Text("Полная веб-панель")
            }
            TextButton(shapes = ButtonDefaults.shapes(), onClick = choice.cancel, modifier = action.testTag("auth-admin-cancel")) {
                Text("Отмена")
            }
        }
    }
}
