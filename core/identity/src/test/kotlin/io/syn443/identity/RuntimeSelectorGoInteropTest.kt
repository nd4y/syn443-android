package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Test
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.util.HexFormat

class RuntimeSelectorGoInteropTest {
    @Test fun projectsGoIssuedSelectorAndEmitsTheActualKotlinRuntimeBody() {
        try {
            check(System.getenv("GITHUB_ACTIONS") == "true")
            val runner = Path.of(checkNotNull(System.getenv("RUNNER_TEMP"))).toRealPath()
            val owner = Path.of(checkNotNull(System.getenv("SYN443_OPERATION_OWNED")))
            val input = Path.of(checkNotNull(System.getenv("SYN443_RUNTIME_SELECTOR_INTEROP_OUTPUT")))
            val output = Path.of(checkNotNull(System.getenv("SYN443_RUNTIME_SELECTOR_INTEROP_VALIDATE")))
            check(owner.isAbsolute && owner.fileName.toString().startsWith("syn443-operation-wire.") &&
                !Files.isSymbolicLink(owner) && owner.toRealPath().parent == runner)
            check(input.parent == owner && output.parent == owner && output != input)
            check(!Files.isSymbolicLink(input) && Files.isRegularFile(input, LinkOption.NOFOLLOW_LINKS) &&
                Files.size(input) in 1L..65_536L)
            check(!Files.exists(output, LinkOption.NOFOLLOW_LINKS))
            val fixture = Canonical.parse(Files.readString(input)).jsonObject
            check(fixture.keys == setOf("schemaVersion", "engineHex", "selectorTag", "memberTag", "report"))
            check(fixture.getValue("schemaVersion").jsonPrimitive.let { !it.isString && it.content == "1" })
            fun string(name: String) = fixture.getValue(name).jsonPrimitive.let { check(it.isString); it.content }
            val encoded = string("engineHex")
            check(encoded.isNotEmpty() && encoded.length % 2 == 0 && encoded.all { it in '0'..'9' || it in 'a'..'f' })
            val engine = Policy.utf8(HexFormat.of().parseHex(encoded))
            check(string("selectorTag") == "fixture_selector" && string("memberTag") == "fixture_member")
            val go = fixture.getValue("report").jsonObject
            val template = Canonical.json.decodeFromJsonElement(RuntimeObservation.Report.serializer(), go)
            check(template.version == 2)
            val observedAt = checkNotNull(template.selectedRoute).observedAtMs
            val selected = checkNotNull(RuntimeSelectorProjection.project(engine, string("selectorTag"), string("memberTag"), observedAt))
            check(selected == template.selectedRoute)
            val raw = Canonical.parse(engine).jsonObject.getValue("outbounds").jsonArray
            val rawSelector = raw.indexOfFirst { it.jsonObject["tag"]?.jsonPrimitive?.content == "fixture_selector" }
            check(rawSelector > selected.selectorIndex)
            val tag = Regex("\"tag\"\\s*:\\s*\"fixture_selector\"").findAll(engine).single()
            for (replacement in listOf(
                tag.value + ",\"tag\":\"fixture_selector\"",
                tag.value + ",\"Tag\":\"fixture_alias\"",
                "\"Tag\":\"fixture_selector\"",
            )) {
                val ambiguous = engine.replaceRange(tag.range, replacement)
                check(RuntimeSelectorProjection.project(ambiguous, string("selectorTag"), string("memberTag"), observedAt) == null)
            }
            val actual = template.copy(selectedRoute = selected).body()
            check(Canonical.parse(Policy.utf8(actual)) == go)
            val old = Canonical.parse(Policy.utf8(template.copy(version = 1, selectedRoute = null).body())).jsonObject
            check(old.keys == go.keys - "selectedRoute" && old.getValue("version").jsonPrimitive.content == "1")
            Files.write(output, actual, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
        } catch (_: Exception) {
            throw AssertionError("Go-issued runtime selector failed Kotlin projection or body verification")
        }
    }
}
