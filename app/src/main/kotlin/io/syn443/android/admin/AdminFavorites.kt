package io.syn443.android.admin

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import io.syn443.android.R

// Deliberately scoped to the foreground visit. IDs never enter saved state,
// preferences or links. A shortcut is neither a cached device nor authority.
internal const val MAX_ADMIN_FAVORITES = 8

internal fun AdminUiModel.markFavorite(device: String, checked: Boolean): AdminUiModel {
    if (status.phase != AdminUiPhase.AUTHENTICATED || working || status.busy ||
        !AdminWire.id.matches(device) || checked == (device in favorites)) return this
    if (!checked) return withoutFavorite(device)
    if (favorites.size >= MAX_ADMIN_FAVORITES ||
        page?.devices?.any { it.id == device && (!issuesOnly || it.hasPolicyIssue) } != true) return this
    return copy(favorites = favorites + device)
}

internal fun AdminUiModel.withoutFavorite(device: String): AdminUiModel {
    val remaining = favorites - device
    return copy(favorites = remaining, favoritesOpen = favoritesOpen && remaining.isNotEmpty())
}

@Composable
internal fun AdminFavoriteToggle(
    device: String, model: AdminUiModel, actions: AdminUiActions, tag: String,
) {
    val checked = device in model.favorites
    val available = checked || model.favorites.size < MAX_ADMIN_FAVORITES
    val description = if (checked) "Убрать устройство $device из избранного" else "Добавить устройство $device в избранное"
    IconToggleButton(
        checked = checked,
        onCheckedChange = { actions.markFavorite(device, it) },
        shapes = IconButtonDefaults.toggleableShapes(),
        enabled = available && !model.working && !model.status.busy,
        modifier = Modifier.size(48.dp).testTag(tag).semantics { contentDescription = description },
    ) {
        Icon(
            painterResource(if (checked) R.drawable.ic_favorite_filled else R.drawable.ic_favorite_outline),
            contentDescription = null,
        )
    }
}

internal fun LazyListScope.adminFavoriteShortcuts(model: AdminUiModel, actions: AdminUiActions) {
    if (model.favorites.isEmpty()) return
    val enabled = !model.working && !model.status.busy
    item(key = "favorites-heading") {
        Column {
            TextButton(
                shapes = ButtonDefaults.shapes(),
                onClick = actions.expandFavorites,
                enabled = enabled,
                modifier = Modifier.testTag("admin-favorites"),
            ) {
                Text(if (model.favoritesOpen) "Скрыть избранное" else "Избранные устройства (${model.favorites.size})")
            }
            if (model.favoritesOpen || model.favorites.size == MAX_ADMIN_FAVORITES) {
                Text("До $MAX_ADMIN_FAVORITES устройств. Список очищается при выходе из панели или сворачивании приложения.",
                    style = MaterialTheme.typography.bodySmall)
            }
        }
    }
    if (!model.favoritesOpen) return
    itemsIndexed(model.favorites, key = { _, id -> "favorite-$id" }) { index, id ->
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            OutlinedButton(
                shapes = ButtonDefaults.shapes(),
                onClick = { actions.openFavorite(id) },
                enabled = enabled,
                modifier = Modifier.weight(1f).testTag("admin-favorite-open-$index"),
            ) {
                Text(id, fontFamily = FontFamily.Monospace)
            }
            AdminFavoriteToggle(id, model, actions, "admin-favorite-remove-$index")
        }
    }
}
