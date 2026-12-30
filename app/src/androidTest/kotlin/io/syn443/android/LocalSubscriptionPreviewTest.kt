package io.syn443.android

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import io.syn443.android.vpn.LocalRoutePlan
import io.syn443.android.vpn.LocalSubscriptionPreview
import java.util.Base64
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

class LocalSubscriptionPreviewTest {
    @get:Rule val ui = createComposeRule()

    private fun document(partial: Boolean = false): JSONObject {
        val document = LocalRoutePlanTest().document()
        val outputs = document.getJSONArray("outbounds")
        val pool = outputs.getJSONObject(1).getJSONArray("outbounds")
        for (i in 4..7) {
            outputs.put(JSONObject(outputs.getJSONObject(2).toString()).put("tag", "hop$i")
                .put("server", "192.0.2.$i").put("uuid", UUID(2, i.toLong()).toString()))
            pool.put("hop$i")
        }
        fun source(number: Int, indices: List<Int>): JSONObject {
            val token = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { number.toByte() })
            return JSONObject().put("minutes", 60)
                .put("panel", JSONObject().put("url", "https://panel.example/v1/local/addresses").put("token", token))
                .put("direct", JSONObject().put("url", "https://source$number.example/feed"))
                .put("slots", JSONArray().apply {
                    for (index in indices) put(JSONObject().put("index", index).put("key", index.toString(16).repeat(64)))
                })
        }
        // Keep indices interleaved with groups and other transports, as in the actual document.
        val second = listOf(2, 3, 8, 9, 10)
        document.getJSONObject("local_routes").put("subscriptions", JSONArray()
            .put(source(1, listOf(7, 0))).put(source(2, if (partial) second.dropLast(1) else second)))
        return document
    }

    private fun review(partial: Boolean = false) = LocalRoutePlan.parse(document(partial).toString()).describe()

    @Test fun twoSourcesCoverOnlyDistinctVlessExits() {
        for (partial in listOf(false, true)) {
            val summary = review(partial)
            assertEquals(7, summary.opt("vlessTotal"))
            assertEquals(if (partial) 6 else 7, summary.opt("vlessCovered"))
            val rows = summary.getJSONArray("subscriptions")
            assertEquals(2, rows.length())
            assertEquals(2, rows.getJSONObject(0).opt("size"))
            assertEquals(if (partial) 4 else 5, rows.getJSONObject(1).opt("size"))
        }
        for ((key, value) in listOf("index" to 7, "index" to 1, "key" to "0".repeat(64))) {
            val invalid = document()
            invalid.getJSONObject("local_routes").getJSONArray("subscriptions").getJSONObject(1)
                .getJSONArray("slots").getJSONObject(0).put(key, value)
            assertThrows(IllegalArgumentException::class.java) { LocalRoutePlan.parse(invalid.toString()) }
        }
        val legacy = LocalRoutePlan.parse(LocalRoutePlanTest().document().toString()).describe()
        assertFalse(legacy.has("vlessTotal") || legacy.has("vlessCovered"))
    }

    @Test fun partialCoverageAndSourceCountsFitANarrowPreview() {
        val partial = review(true)
        val complete = review()
        val shown = mutableStateOf(partial)
        ui.setContent {
            CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, fontScale = 2f)) {
                Syn443Theme {
                    Column(Modifier.width(280.dp).testTag("preview-column").verticalScroll(rememberScrollState())) {
                        LocalSubscriptionPreview(shown.value)
                    }
                }
            }
        }
        ui.onNodeWithTag("preview-column").assertWidthIsEqualTo(280.dp)
        fun checkLine(tag: String, text: String) {
            val node = ui.onNodeWithTag(tag).performScrollTo().assertIsDisplayed().assertTextEquals(text)
            val layouts = mutableListOf<TextLayoutResult>()
            node.performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(layouts) }
            val layout = layouts.single()
            assertEquals(2f, layout.layoutInput.density.fontScale, .001f)
            assertFalse(layout.didOverflowHeight || layout.didOverflowWidth || layout.multiParagraph.didExceedMaxLines)
            assertEquals(text.length, layout.getLineEnd(layout.lineCount - 1))
        }
        checkLine("local-vless-coverage", "Выходы VLESS с обновлением адреса - 6 из 7")
        checkLine("local-vless-partial", "Для остальных выходов VLESS сохранятся адреса из файла без обновлений.")
        checkLine("local-vless-source-0", "Источник №1 · Выходов - 2")
        checkLine("local-vless-source-1", "Источник №2 · Выходов - 4")
        ui.onAllNodes(hasText("hop", substring = true) or hasText("example", substring = true)).assertCountEquals(0)
        ui.runOnIdle { shown.value = complete }
        checkLine("local-vless-coverage", "Выходы VLESS с обновлением адреса - 7 из 7")
        checkLine("local-vless-source-1", "Источник №2 · Выходов - 5")
        ui.onNodeWithTag("local-vless-partial").assertDoesNotExist()
    }

    @Test fun missingOrInconsistentMetadataNeverClaimsCoverage() {
        val valid = review(true)
        val shown = mutableStateOf<JSONObject?>(valid)
        ui.setContent { Syn443Theme { LocalSubscriptionPreview(shown.value) } }
        ui.onNodeWithTag("local-vless-coverage").assertExists()
        fun absent(value: JSONObject?) {
            ui.runOnIdle { shown.value = value }
            for (tag in listOf("coverage", "partial", "source-0", "source-1")) {
                ui.onNodeWithTag("local-vless-$tag").assertDoesNotExist()
            }
        }
        fun changed(edit: JSONObject.() -> Unit) = JSONObject(valid.toString()).apply(edit)
        absent(null)
        absent(changed {
            remove("vlessTotal")
            remove("vlessCovered")
        })
        absent(changed { remove("vlessCovered") })
        absent(changed { put("vlessTotal", "7") })
        absent(changed { put("vlessTotal", 65) })
        absent(changed { put("vlessCovered", 6.5) })
        absent(changed { put("vlessCovered", 0) })
        absent(changed { put("vlessCovered", 8) })
        absent(changed { put("vlessCovered", 7) })
        absent(changed { put("subscriptions", JSONArray()) })
        absent(changed { getJSONArray("subscriptions").getJSONObject(1).put("index", 0) })
        absent(changed { getJSONArray("subscriptions").getJSONObject(1).put("size", "4") })
        absent(changed { getJSONArray("subscriptions").getJSONObject(1).put("size", -1) })
        absent(changed { getJSONArray("subscriptions").getJSONObject(1).remove("size") })
    }
}
