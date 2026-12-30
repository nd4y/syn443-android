package io.syn443.android.vpn

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import org.json.JSONObject

/** Only the reviewed address bindings contribute to the coverage counts. */
@Composable
internal fun LocalSubscriptionPreview(preview: JSONObject?) {
    if (preview == null) return
    val total = preview.opt("vlessTotal") as? Int ?: return
    val covered = preview.opt("vlessCovered") as? Int ?: return
    val sources = preview.optJSONArray("subscriptions") ?: return
    if (total !in 1..64 || covered !in 1..total || sources.length() !in 1..LocalSubscription.MAX_SOURCES) return
    val sizes = ArrayList<Int>(sources.length())
    for (index in 0 until sources.length()) {
        val row = sources.optJSONObject(index) ?: return
        val size = row.opt("size") as? Int ?: return
        if (row.opt("index") != index || size !in 1..covered) return
        sizes.add(size)
    }
    if (sizes.sum() != covered) return

    val colors = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = colors.secondaryContainer,
        contentColor = colors.onSecondaryContainer,
    ) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Выходы VLESS с обновлением адреса - $covered из $total",
                Modifier.testTag("local-vless-coverage"), style = MaterialTheme.typography.titleSmall)
            if (covered < total) {
                Text("Для остальных выходов VLESS сохранятся адреса из файла без обновлений.",
                    Modifier.testTag("local-vless-partial"), style = MaterialTheme.typography.bodyMedium)
            }
            sizes.forEachIndexed { index, count ->
                Text("Источник №${index + 1} · Выходов - $count",
                    Modifier.testTag("local-vless-source-$index"), style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}
