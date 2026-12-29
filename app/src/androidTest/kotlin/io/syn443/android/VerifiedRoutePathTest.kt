package io.syn443.android

import android.os.SystemClock
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import io.syn443.android.vpn.AdaptiveSearchState
import io.syn443.android.vpn.ManualRouteAnswer
import io.syn443.android.vpn.RouteControls
import io.syn443.android.vpn.RouteSnapshot
import io.syn443.policy.Policy
import io.syn443.recovery.RouteScope
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class VerifiedRoutePathTest {
    @get:Rule val compose = createComposeRule()
    @After fun clearSnapshot() { RouteSnapshot.owner(null) }

    private val unconfirmed = "Путь и узел выхода не подтверждены"
    private val path get() = compose.onNodeWithTag("route-1-path")

    private fun show(first: JSONObject): (JSONObject) -> Unit {
        val screen = mutableStateOf(first)
        compose.setContent {
            MaterialTheme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    RouteControls(screen.value) { _, _ -> error("passive view") }
                }
            }
        }
        return { next -> compose.runOnIdle { screen.value = next } }
    }

    private fun configure(raw: String): RouteScope {
        val scope = RouteScope(12, 7, 2, "fixture", Policy.hash(raw))
        RouteSnapshot.owner(null)
        RouteSnapshot.configure(raw, scope.config)
        RouteSnapshot.owner(scope)
        return scope
    }

    private fun status(scope: RouteScope): JSONObject {
        val current = JSONObject().put("desiredOn", true).put("engineActive", true)
            .put("generation", scope.intent).put("networkEpoch", scope.network).put("configRevision", scope.config)
        return current.put("routeHealth", RouteSnapshot.view(current))
    }

    @Test fun selectedGroupsShowOnlyEntryToExitAndLoseProofAfterOwnerChange() {
        val scope = configure("""{
            "outbounds":[{"tag":"outer","type":"selector","outbounds":["pool"]},
                {"tag":"pool","type":"urltest","outbounds":["exit"]},
                {"tag":"exit","type":"vless","detour":"entry"},
                {"tag":"entry","type":"http","server":"hidden.example.invalid"}],
            "route":{"final":"outer"},
            "route_checks":[{"outbound":"outer","checks":[{"method":"tcp","target":"192.0.2.1:443"}]}]
        }""")
        val request = JSONObject(checkNotNull(RouteSnapshot.request(scope, force = true)))
        val row = JSONObject().put("id", "route-1").put("complete", true).put("ok", true).put("code", "ok")
            .put("elapsedMs", 1).put("sampledElapsedMs", SystemClock.elapsedRealtime())
            .put("path", JSONArray(listOf("route-1", "route-2", "route-3", "route-4")))
        val report = JSONObject().put("request", request.getString("request")).put("running", false)
            .put("results", JSONArray().put(row))
        assertTrue(RouteSnapshot.update(scope, report.toString()))
        // Capture fresh views together. Compose's test clock does not advance the boot clock.
        val original = status(scope)
        val expected = "Последняя успешная проверка · entry → exit · узел выхода exit"
        val answer = ManualRouteAnswer("Настройка", "outer", scope.config)
        assertEquals(expected, answer.measurement(original.getJSONObject("routeHealth")))
        val truncated = status(scope)
        truncated.getJSONObject("routeHealth").getJSONArray("routes").getJSONObject(0)
            .getJSONArray("measuredPath").remove(3)
        assertNull(answer.measurement(truncated.getJSONObject("routeHealth")))
        assertEquals(expected, answer.measurement(original.getJSONObject("routeHealth")))
        val renamed = status(scope)
        renamed.getJSONObject("routeHealth").getJSONArray("routes").getJSONObject(3)
            .put("label", "https://hidden.example.invalid/private")
        val masked = "Последняя успешная проверка · route-4 → exit · узел выхода exit"
        assertEquals(masked, answer.measurement(renamed.getJSONObject("routeHealth")))
        val replaced = status(scope).put("configRevision", "replaced")
        val restored = status(scope)

        val update = show(original)
        path.assertTextEquals(expected)
        compose.onNodeWithTag("route-1-title").assertTextEquals("Конфигурация · route-1 · outer (selector)")
        compose.onNodeWithText("hidden.example.invalid", substring = true).assertDoesNotExist()
        update(truncated)
        path.assertTextEquals(unconfirmed)
        update(renamed)
        path.assertTextEquals(masked)
        compose.onNodeWithText("private", substring = true).assertDoesNotExist()
        update(replaced)
        path.assertTextEquals(unconfirmed)
        update(restored)
        path.assertTextEquals(expected)
        RouteSnapshot.owner(scope.copy(engine = "new-engine"))
        update(status(scope))
        path.assertDoesNotExist()
    }

    @Test fun adaptivePathRequiresVerifiedCurrentMeasurementAndHidesUnsafeValues() {
        val scope = configure("""{"outbounds":[{"tag":"managed","type":"syn443-adaptive"}],"route":{"final":"managed"}}""")
        RouteSnapshot.adaptive(scope, "managed", true, "ok", 8, listOf("graph-in", "graph-out"))
        val update = show(status(scope))
        path.assertTextEquals(unconfirmed)
        RouteSnapshot.adaptiveSearch(scope, mapOf("managed" to AdaptiveSearchState.VERIFIED))
        update(status(scope))
        path.assertTextEquals("Последняя успешная проверка · graph-in → graph-out · узел выхода graph-out")
        compose.onNodeWithTag("route-1-search").assertTextEquals("Выбранный маршрут подтверждён свежей проверкой")
        val tcp = compose.onNodeWithTag("route-1-tcp-answered")
        tcp.assertDoesNotExist()
        fun withReply(count: Any) = status(scope).also {
            it.getJSONObject("routeHealth").getJSONArray("routes").getJSONObject(0).put("tcpAnswered", count)
        }
        update(withReply(3))
        tcp.assertTextEquals("Сеансы TCP с ответом по выбранному пути · 3")
        update(withReply(Int.MAX_VALUE.toLong()))
        tcp.assertTextEquals("Сеансы TCP с ответом по выбранному пути · не менее 2147483647")
        for (invalid in listOf(0, -1, "1", false, 1.5, 2_147_483_648L)) {
            update(withReply(invalid))
            tcp.assertDoesNotExist()
        }
        RouteSnapshot.adaptiveSearch(scope, mapOf("managed" to AdaptiveSearchState.SEARCHING))
        update(withReply(1))
        tcp.assertDoesNotExist()
        path.assertTextEquals(unconfirmed)
        compose.onNodeWithText("graph-out", substring = true).assertDoesNotExist()
        RouteSnapshot.adaptiveSearch(scope, mapOf("managed" to AdaptiveSearchState.VERIFIED))
        for (bad in listOf(JSONArray().put("https://private.example.invalid/"), JSONArray().put(42),
            JSONArray(listOf("reused", "reused")), JSONArray(listOf("a", "b", "c", "d", "e")))) {
            val unsafe = withReply(1)
            unsafe.getJSONObject("routeHealth").getJSONArray("routes").getJSONObject(0).put("measuredPath", bad)
            update(unsafe)
            tcp.assertDoesNotExist()
            path.assertTextEquals(unconfirmed)
            compose.onNodeWithText("private.example.invalid", substring = true).assertDoesNotExist()
        }
        val pending = withReply(1)
        pending.getJSONObject("routeHealth").getJSONArray("routes").getJSONObject(0).put("checkPending", true)
        update(pending)
        tcp.assertDoesNotExist()
        path.assertTextEquals(unconfirmed)
    }

    private fun mixed(): JSONObject {
        fun row(number: Int, type: String, tag: String, path: List<String>) = JSONObject()
            .put("id", "route-$number").put("label", tag).put("type", type)
            .put("configured", true).put("required", false).put("state", "working")
            .put("checkPending", false).put("reason", "ok").put("measuredPath", JSONArray(path))
        val rows = JSONArray()
            .put(row(1, "selector", "outer", listOf("route-1", "route-2", "route-3"))
                .put("verifiedExit", JSONObject().put("class", "RU").put("source", "https_exit_country").put("validForMs", 12000)))
            .put(row(2, "selector", "inner", listOf("route-2", "route-3")))
            .put(row(3, "syn443-adaptive", "managed", listOf("other-in", "other-out"))
                .put("search", JSONObject().put("state", "VERIFIED")))
        return JSONObject().put("desiredOn", true).put("engineActive", true).put("configRevision", "revision")
            .put("routeHealth", JSONObject().put("measurementRevision", "revision").put("routes", rows))
    }

    @Test fun mixedRouteNeverBorrowsAnIndependentAdaptiveCommit() {
        val screen = mixed()
        val answer = ManualRouteAnswer("Настройка", "outer", "revision")
        assertNull(answer.measurement(screen.getJSONObject("routeHealth")))
        show(screen)
        path.assertTextEquals(unconfirmed)
        compose.onNodeWithTag("route-1-verified-exit").assertDoesNotExist()
        compose.onNodeWithTag("route-3-path")
            .assertTextEquals("Последняя успешная проверка · other-in → other-out · узел выхода other-out")
    }

    @Test fun sameDialAdaptiveGroupRequiresOnlySelectorsAndOneTerminalAdaptiveNode() {
        val witnessed = JSONArray(listOf("entry", "hop", "middle", "exit"))
        fun sample(evidence: Any, staticProxy: Boolean = false): JSONObject {
            val screen = mixed()
            val rows = screen.getJSONObject("routeHealth").getJSONArray("routes")
            rows.getJSONObject(0).put("measuredAdaptiveHops", evidence)
            rows.getJSONObject(2).put("measuredPath", JSONArray(witnessed.toString()))
            if (staticProxy) rows.getJSONObject(1).put("type", "http").put("chain", JSONArray(listOf("route-2", "route-3")))
            return screen
        }
        val screen = sample(witnessed)
        val answer = ManualRouteAnswer("Настройка", "outer", "revision")
        val expected = "Последняя успешная проверка · entry → hop → middle → exit · узел выхода exit"
        assertEquals(expected, answer.measurement(screen.getJSONObject("routeHealth")))
        val update = show(screen)
        path.assertTextEquals(expected)
        val nonterminal = sample(witnessed)
        nonterminal.getJSONObject("routeHealth").getJSONArray("routes").getJSONObject(0)
            .put("measuredPath", JSONArray(listOf("route-1", "route-3", "route-2")))
        val retired = sample(witnessed)
        retired.getJSONObject("routeHealth").getJSONArray("routes").getJSONObject(2).put("state", "stale")
        val unpinned = sample(witnessed)
        unpinned.getJSONObject("routeHealth").getJSONArray("routes").getJSONObject(1).put("type", "urltest")
        for (invalid in listOf(sample(witnessed, staticProxy = true), nonterminal, retired, unpinned,
            sample(JSONArray().put("another-choice")), sample("entry"),
            sample(JSONArray()), sample(JSONArray().put(42)), sample(JSONArray().put("private://token")),
            sample(JSONArray(listOf("entry", "entry"))), sample(JSONArray(listOf("a", "b", "c", "d", "e"))))) {
            assertNull(answer.measurement(invalid.getJSONObject("routeHealth")))
            update(invalid)
            path.assertTextEquals(unconfirmed)
            compose.onNodeWithTag("route-1-verified-exit").assertDoesNotExist()
        }
    }
}
