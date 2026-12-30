package io.syn443.android.admin

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp

internal data class AdminUserFilter(
    val expanded: Boolean = false,
    val input: String = "",
    val page: AdminUsersPage? = null,
    val owner: String = "",
    val after: String = "",
) {
    override fun toString() = "AdminUserFilter([redacted])"
}

internal data class AdminUserActions(
    val expand: (Boolean) -> Unit = {},
    val input: (String) -> Unit = {},
    val lookup: (String) -> Unit = {},
    val select: (String) -> Unit = {},
) {
    override fun toString() = "AdminUserActions([redacted])"
}

private val userPrefix = Regex("[A-Za-z0-9_-]{0,43}")

internal fun LazyListScope.adminUserPicker(filter: AdminUserFilter, actions: AdminUserActions, busy: Boolean) {
    if (filter.owner.isNotEmpty()) item(key = "user-scope") {
        Surface(shape = MaterialTheme.shapes.large, color = MaterialTheme.colorScheme.surfaceContainer) {
            Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Устройства пользователя", Modifier.semantics { heading() },
                    style = MaterialTheme.typography.titleMediumEmphasized)
                Text(filter.owner, Modifier.fillMaxWidth().testTag("admin-user-scope")
                    .semantics { liveRegion = LiveRegionMode.Polite }, fontFamily = FontFamily.Monospace)
                TextButton(
                    shapes = ButtonDefaults.shapes(), enabled = !busy,
                    onClick = { if (!busy) actions.select("") },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("admin-user-clear"),
                ) { Text("Сбросить выбор пользователя") }
            }
        }
    }
    item(key = "user-picker") {
        val focus = LocalFocusManager.current
        FilledTonalButton(
            shapes = ButtonDefaults.shapes(), enabled = !busy,
            onClick = {
                if (!busy) {
                    focus.clearFocus()
                    actions.expand(!filter.expanded)
                }
            },
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("admin-user-picker")
                .semantics { stateDescription = if (filter.expanded) "Развёрнуто" else "Свёрнуто" },
        ) { Text(if (filter.expanded) "Скрыть поиск пользователей" else "Найти пользователя") }
    }
    if (!filter.expanded) return

    val valid = userPrefix.matches(filter.input)
    item(key = "user-query") {
        val focus = LocalFocusManager.current
        val search: () -> Unit = {
            if (!busy && valid) {
                focus.clearFocus()
                actions.lookup("")
            }
        }
        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = filter.input, onValueChange = { if (!busy) actions.input(it) },
                enabled = !busy, singleLine = true, isError = !valid,
                label = { Text("Начало ID") },
                supportingText = {
                    if (valid) Text("Оставьте поле пустым для списка доступных пользователей.")
                    else Text("До 43 знаков. Латинские буквы, цифры, дефис и подчёркивание.",
                        Modifier.testTag("admin-user-prefix-error").semantics { liveRegion = LiveRegionMode.Polite })
                },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii, imeAction = ImeAction.Search),
                keyboardActions = KeyboardActions(onSearch = { search() }),
                modifier = Modifier.fillMaxWidth().testTag("admin-user-prefix"),
            )
            Button(
                shapes = ButtonDefaults.shapes(), enabled = !busy && valid, onClick = search,
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("admin-user-search"),
            ) { Text(if (filter.after.isEmpty()) "Найти пользователей" else "С начала списка") }
        }
    }
    val page = filter.page ?: return
    if (!valid) return
    if (page.owners.isEmpty()) {
        item(key = "users-empty") {
            Text("Доступных пользователей не найдено.", Modifier.testTag("admin-users-empty")
                .semantics { liveRegion = LiveRegionMode.Polite })
        }
        return
    }
    item(key = "users-heading") {
        Text("Выберите пользователя для просмотра устройств", Modifier.semantics { heading() },
            style = MaterialTheme.typography.titleMediumEmphasized)
    }
    // Only the position is used as a lazy-list key or test tag. The action binds the exact returned ID.
    itemsIndexed(page.owners, key = { index, _ -> "user-result-$index" }) { index, owner ->
        OutlinedButton(
            shapes = ButtonDefaults.shapes(), enabled = !busy,
            onClick = { if (!busy) actions.select(owner) },
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("admin-user-$index")
                .semantics {
                    onClick(label = "Показать устройства пользователя", action = null)
                    if (filter.owner == owner) stateDescription = "Выбран"
                },
        ) { Text(owner, Modifier.fillMaxWidth(), fontFamily = FontFamily.Monospace) }
    }
    if (page.next.isNotEmpty()) item(key = "users-next") {
        Button(
            shapes = ButtonDefaults.shapes(), enabled = !busy,
            onClick = { if (!busy) actions.lookup(page.next) },
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("admin-user-next"),
        ) { Text("Следующие пользователи") }
    }
}
