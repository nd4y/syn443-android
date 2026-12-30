package io.syn443.android

import io.syn443.android.vpn.LocalRouteActivity
import io.syn443.android.vpn.LocalRoutePlan
import java.io.File
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalRouteActivityTest {
    private fun node(type: String, via: String? = null) = JSONObject().put("type", type).apply {
        if (via != null) put("detour", via)
    }

    private fun group(type: String, vararg members: String) =
        node(type).put("outbounds", JSONArray(members.toList()))

    // Preserve malformed numeric tokens and duplicate JSON keys all the way to the strict reader.
    private fun snapshot(
        exits: Map<String, JSONObject>, top: String, fields: String, tcp: Int = 1, udp: Int = 1,
    ): JSONArray? {
        val out = exits.keys.indexOf(top)
        val wire = """{"rules":1,"flows":[{"rule":-1,"outbound":$out,"tcp":$tcp,"udp":$udp,$fields}]}"""
        val rules = JSONArray().put(JSONObject().put("outbound", top))
        return LocalRouteActivity.decode(wire, intArrayOf(0), rules, exits, top)
    }

    @Test fun replyPathsFollowNestedGroupsAndOriginalRulePositions() {
        val plan = LocalRoutePlan.parse(LocalRoutePlanTest().document().toString()).home("tls")
        var origins = intArrayOf()
        plan.render(File("/test-app/private"), false, false, plan.resolve({ null })) { origins = it }
        assertEquals(listOf(0, 1, 2, 3, 5, 7), origins.toList())
        val wire = """{"rules":6,"flows":[
            {"rule":-1,"outbound":0,"tcp":3,"udp":4,"tcpReply":[2,0],"udpReply":[3,0]},
            {"rule":4,"outbound":7,"tcp":1,"udp":0},
            {"rule":5,"outbound":6,"tcp":1,"udp":2,"tcpReply":[3],"udpReply":[5]}
        ]}"""
        val rows = requireNotNull(plan.activity(origins, wire))
        assertEquals(3, rows.length())
        val base = setOf("rule", "match", "outbound", "kind", "tcp", "udp")
        val expected = base + setOf("tcpReply", "udpReply")
        val fallback = rows.getJSONObject(0)
        assertEquals(expected, fallback.keys().asSequence().toSet())
        assertEquals("default", fallback.getString("match"))
        assertEquals("[2,0]", fallback.getJSONArray("tcpReply").toString())
        assertEquals("[3,0]", fallback.getJSONArray("udpReply").toString())
        val legacy = rows.getJSONObject(1)
        assertEquals(base, legacy.keys().asSequence().toSet())
        assertEquals(5, legacy.getInt("rule"))
        assertEquals("wireguard", legacy.getString("kind"))
        val selected = rows.getJSONObject(2)
        assertEquals(expected, selected.keys().asSequence().toSet())
        assertEquals(7, selected.getInt("rule"))
        assertEquals(6, selected.getInt("outbound"))
        assertEquals("selector", selected.getString("kind"))
        assertEquals("[3]", selected.getJSONArray("tcpReply").toString())
        assertEquals("[5]", selected.getJSONArray("udpReply").toString())
        for (tag in listOf("pick", "pool", "hop1", "hop2", "hop3", "lan", "home")) {
            assertFalse(rows.toString().contains(tag))
        }
        val counted = wire.replace("[3,0]", """[3,0],"tcpAnswered":2,"udpAnswered":4""")
            .replace("[5]", """[5],"tcpAnswered":1""")
        val latest = requireNotNull(plan.activity(origins, counted))
        val both = latest.getJSONObject(0)
        assertEquals(expected + setOf("tcpAnswered", "udpAnswered"), both.keys().asSequence().toSet())
        assertEquals(2, both.getInt("tcpAnswered"))
        assertEquals(4, both.getInt("udpAnswered"))
        assertEquals("[2,0]", both.getJSONArray("tcpReply").toString())
        assertEquals("[3,0]", both.getJSONArray("udpReply").toString())
        val mixed = latest.getJSONObject(2)
        assertEquals(expected + "tcpAnswered", mixed.keys().asSequence().toSet())
        assertEquals(1, mixed.getInt("tcpAnswered"))
        assertEquals("[5]", mixed.getJSONArray("udpReply").toString())
        // A bad last row invalidates even the earlier valid rows.
        assertNull(plan.activity(origins, wire.replace("[5]", "[7]")))
        assertNull(plan.activity(origins, counted.replace("[3]", "[7]")))
        assertNull(plan.activity(origins, counted.replace("\"tcpAnswered\":1", "\"tcpAnswered\":2")))
    }

    @Test fun replyPathsRejectMalformedOrUncountedMetadata() {
        val exits = mapOf("only" to node("direct"))
        val malformed = listOf(
            "null", "true", "0", "\"[0]\"", "{}", "[]", "[null]", "[false]", "[{}]", "[[0]]",
            "[\"0\"]", "[0.0]", "[0e0]", "[-1]", "[1]", "[64]", "[2147483648]", "[0,0]",
            "[0,1,2,3,4,5]",
        )
        for (name in listOf("tcpReply", "udpReply")) {
            val field = "\"$name\":[0]"
            val tcp = if (name == "tcpReply") 1 else 0
            val row = requireNotNull(snapshot(exits, "only", field, tcp, 1 - tcp)).getJSONObject(0)
            assertEquals("[0]", row.getJSONArray(name).toString())
            assertFalse(row.has(if (tcp == 1) "udpReply" else "tcpReply"))
            assertNull(snapshot(exits, "only", field, 1 - tcp, tcp))
            for (bad in malformed) assertNull(snapshot(exits, "only", "\"$name\":$bad"))
            assertNull(snapshot(exits, "only", "$field,$field"))
            assertNull(snapshot(exits, "only", "$field,\"label\":\"extra\""))
            val answered = name.removeSuffix("Reply") + "Answered"
            val other = if (tcp == 1) "udpAnswered" else "tcpAnswered"
            val first = "\"$answered\":1"
            val confirmed = requireNotNull(snapshot(exits, "only", "$field,$first", tcp, 1 - tcp))
            assertEquals(1, confirmed.getJSONObject(0).getInt(answered))
            assertNull(snapshot(exits, "only", first))
            assertNull(snapshot(exits, "only", "$field,\"$other\":1"))
            assertNull(snapshot(exits, "only", "$field,$first,$first"))
            assertNull(snapshot(exits, "only", "$field,$first", 1 - tcp, tcp))
            assertNull(snapshot(exits, "only", "$field,\"$answered\":2", 2 - tcp, 1 + tcp))
            for (bad in listOf("null", "true", "[]", "{}", "\"1\"", "1.0", "1e0", "-1", "0", "536870912", "2147483648")) {
                assertNull(snapshot(exits, "only", "$field,\"$answered\":$bad", Int.MAX_VALUE, Int.MAX_VALUE))
            }
        }
        assertNull(snapshot(exits, "only", "\"tcpreply\":[0]"))
        assertNull(snapshot(exits, "only", "\"tcpReply\":[0],\"udpReply\":[1]"))
    }

    @Test fun replyPathsRequireEveryDeclaredHopInOrder() {
        val exits = linkedMapOf(
            "direct" to node("direct"), "first" to node("vless", "direct"), "second" to node("vless"),
            "pool" to group("urltest", "first", "second"), "pick" to group("selector", "pool"),
            "exit" to node("vless", "pick"), "top" to group("selector", "exit"),
            "unrelated" to node("vless"), "mesh" to node("netbird"), "tunnel" to node("wireguard"),
            "mixed" to group("selector", "mesh", "tunnel", "direct"), "viaMesh" to node("vless", "mesh"),
        )
        fun read(path: String, top: String = "top") = snapshot(exits, top, "\"tcpReply\":$path")
        assertEquals(1, read("[0,1,5]")?.length())
        assertEquals(1, read("[2,5]")?.length())
        assertEquals(1, read("[0]", "mixed")?.length())
        for (bad in listOf(
            "[5]", "[1,5]", "[0,5]", "[0,1]", "[2]", "[5,1,0]", "[1,0,5]", "[2,2,5]",
            "[3,5]", "[4,5]", "[0,1,5,6]", "[7,5]", "[0,2,5]", "[7,0,1,5]", "[0,1,2,5]",
        )) assertNull(read(bad))
        assertNull(read("[8]", "mesh"))
        assertNull(read("[9]", "tunnel"))
        assertNull(read("[8]", "mixed"))
        assertNull(read("[9]", "mixed"))
        assertNull(read("[8,11]", "viaMesh"))
        assertNull(read("[11]", "viaMesh"))
    }

    @Test fun replyPathsBoundDepthAndSharedGroupMembership() {
        // Four groups at each level share all four groups below. A full traversal would expand 4^15 paths.
        val exits = linkedMapOf("leaf" to node("vless"))
        var members = listOf("leaf")
        repeat(15) { level ->
            val previous = members.toTypedArray()
            members = List(4) { slot ->
                val tag = "g$level-$slot"
                exits[tag] = group(if (level % 2 == 0) "selector" else "urltest", *previous)
                tag
            }
        }
        exits["top"] = group("selector", *members.toTypedArray())
        val field = "\"udpReply\":[0]"
        assertEquals(1, snapshot(exits, "top", field)?.length())
        // One short branch is cached before it is reached again through the deeper branch.
        exits["deeper"] = group("selector", members.first(), "top")
        assertNull(snapshot(exits, "deeper", field))
        exits["viaTop"] = node("vless", "top")
        assertEquals(64, exits.size)
        assertNull(snapshot(exits, "viaTop", "\"udpReply\":[0,63]"))
        exits["top"] = group("selector", "top")
        assertNull(snapshot(exits, "top", field))
    }

    @Test fun replyPathsFitAllRulesAndDefaultAtMaximumCounts() {
        val exits = linkedMapOf<String, JSONObject>()
        for (i in 0..59) exits["n$i"] = node("direct")
        for (i in 60..63) exits["n$i"] = node("vless", "n${i - 1}")
        val rules = JSONArray().apply { repeat(512) { put(JSONObject().put("outbound", "n63")) } }
        val origins = IntArray(512) { it }
        val path = "[59,60,61,62,63]"
        val counts = "\"tcp\":2147483647,\"udp\":2147483647"
        val rows = (-1..511).joinToString(",") {
            """{"rule":$it,"outbound":63,$counts,"tcpReply":$path,"udpReply":$path}"""
        }
        val wire = """{"rules":512,"flows":[$rows]}"""
        assertTrue(wire.length <= 65_536)
        val view = requireNotNull(LocalRouteActivity.decode(wire, origins, rules, exits, "n63"))
        assertEquals(513, view.length())
        for (i in 0 until view.length()) {
            val row = view.getJSONObject(i)
            assertEquals(i - 1, row.getInt("rule"))
            assertEquals(63, row.getInt("outbound"))
            for (name in listOf("tcp", "udp")) {
                assertEquals(Int.MAX_VALUE, row.getInt(name))
                assertEquals(path, row.getJSONArray(name + "Reply").toString())
            }
        }
        val counted = wire.replace(counts, """$counts,"tcpAnswered":536870911,"udpAnswered":536870911""")
        assertTrue(counted.length in 65_537..98_304)
        val largest = requireNotNull(LocalRouteActivity.decode(counted.padEnd(98_304), origins, rules, exits, "n63"))
        assertEquals(513, largest.length())
        for (i in 0 until largest.length()) {
            val row = largest.getJSONObject(i)
            for (name in listOf("tcp", "udp")) {
                assertEquals(536_870_911, row.getInt(name + "Answered"))
                assertEquals(path, row.getJSONArray(name + "Reply").toString())
            }
        }
        assertNull(LocalRouteActivity.decode(counted.padEnd(98_305), origins, rules, exits, "n63"))
        // Five actual proxies are invalid even though a five-index path fits on the wire.
        exits["n59"] = node("vless")
        assertNull(snapshot(exits, "n63", "\"tcpReply\":$path"))
        exits["n59"] = node("direct")
        exits["extra"] = node("direct")
        assertNull(snapshot(exits, "n63", "\"tcpReply\":$path"))
    }
}
