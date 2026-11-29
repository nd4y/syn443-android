package io.syn443.policy

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Test
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.Base64
import java.util.HexFormat

class MeasurementScopeGoInteropTest {
    @Test fun acceptsExactGoPublishedMeasurementScope() {
        try {
            check(System.getenv("GITHUB_ACTIONS") == "true")
            val runner = Path.of(checkNotNull(System.getenv("RUNNER_TEMP"))).toRealPath()
            val path = Path.of(checkNotNull(System.getenv("SYN443_MEASUREMENT_INTEROP_OUTPUT")))
            val owner = Path.of(checkNotNull(System.getenv("SYN443_OPERATION_OWNED")))
            check(!Files.isSymbolicLink(owner) && owner.toRealPath().parent == runner)
            check(path.isAbsolute && path.parent == owner && !Files.isSymbolicLink(path) &&
                Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) && Files.size(path) in 1L..65_536L)
            val wire = Canonical.parse(Files.readString(path)).jsonObject
            check(wire.keys == setOf("schemaVersion", "keyId", "spkiHex", "nowMs", "device", "keyThumbprint", "scope", "policy", "witness"))
            check(wire.getValue("schemaVersion").jsonPrimitive.let { !it.isString && it.content == "1" })
            fun text(key: String) = wire.getValue(key).jsonPrimitive.let { check(it.isString); it.content }
            fun bytes(hex: String): ByteArray {
                check(hex.isNotEmpty() && hex.length % 2 == 0 && hex.all { it in '0'..'9' || it in 'a'..'f' })
                return HexFormat.of().parseHex(hex)
            }
            fun compact(value: JsonElement): String {
                val parts = value.jsonObject
                val names = listOf("headerHex", "payloadHex", "signatureHex")
                check(parts.keys == names.toSet())
                return names.joinToString(".") { name ->
                    val raw = parts.getValue(name).jsonPrimitive
                    check(raw.isString)
                    Base64.getUrlEncoder().withoutPadding().encodeToString(bytes(raw.content))
                }
            }
            val keyId = text("keyId")
            val roots = mapOf(keyId to Base64.getEncoder().encodeToString(bytes(text("spkiHex"))))
            val now = wire.getValue("nowMs").jsonPrimitive.let { check(!it.isString); it.content.toLong() }
            val envelope = compact(wire.getValue("policy"))
            val policy = Policy.verifyBound(envelope, roots, text("device"), text("keyThumbprint"), now)
            val scope = VerifiedMeasurementScope.verify(compact(wire.getValue("witness")), policy, roots)
            check(scope.envelope == envelope && scope.scope == text("scope"))
        } catch (_: Exception) {
            // The synthetic discriminator and signed bytes never enter XML or logs.
            throw AssertionError("Go-published measurement scope failed Kotlin verification")
        }
    }
}
