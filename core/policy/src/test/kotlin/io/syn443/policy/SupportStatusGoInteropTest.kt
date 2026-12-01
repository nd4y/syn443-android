package io.syn443.policy

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertThrows
import org.junit.Test
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

class SupportStatusGoInteropTest {
    @Test fun verifiesExactGoIssuedPermitAndRejectsOtherDomainAndExpiredWindow() {
        try {
            check(System.getenv("GITHUB_ACTIONS") == "true")
            val runner = Path.of(checkNotNull(System.getenv("RUNNER_TEMP"))).toRealPath()
            val owner = Path.of(checkNotNull(System.getenv("SYN443_OPERATION_OWNED")))
            val path = Path.of(checkNotNull(System.getenv("SYN443_SUPPORT_STATUS_INTEROP_OUTPUT")))
            check(!Files.isSymbolicLink(owner) && owner.toRealPath().parent == runner)
            check(path.isAbsolute && path.parent == owner && path.fileName.toString() == "support-status.json" &&
                Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) && Files.size(path) in 1L..8_192L)
            val wire = Canonical.parse(Files.readString(path)).jsonObject
            check(wire.keys == setOf("schemaVersion", "command", "approval", "permit", "requestHash", "permitHash",
                "configPublic", "policyPublic", "nowMs", "expiresAtMs"))
            check(wire.getValue("schemaVersion") == JsonPrimitive(1))
            fun text(key: String) = wire.getValue(key).jsonPrimitive.let {
                check(it.isString)
                it.content
            }
            fun time(key: String) = wire.getValue(key).jsonPrimitive.let {
                check(!it.isString)
                it.content.toLong()
            }
            val command = wire.getValue("command").jsonObject
            val device = command.getValue("targetDevice").jsonPrimitive.content
            val thumbprint = command.getValue("keyThumbprint").jsonPrimitive.content
            val policy = text("policyPublic")
            val config = text("configPublic")
            check(policy != config)
            val roots = mapOf("fixture-policy" to policy, "fixture-config" to config)
            val now = time("nowMs")
            val expires = time("expiresAtMs")
            val compact = text("permit")
            fun verify(signed: String = compact, value: JsonObject = command, trust: Map<String, String> = roots,
                       lower: Long = now, upper: Long = now + 2_500L): VerifiedSupportStatusPermit =
                VerifiedSupportStatusPermit.verify(signed, Canonical.encode(value), trust, device, thumbprint, lower, upper)
            val verified = verify()
            check(verified.matchesSession(device, thumbprint) && verified.expiresAtMs == expires &&
                verified.requestHash == text("requestHash") && verified.permitHash == text("permitHash"))
            assertThrows(IllegalArgumentException::class.java) { verify(signed = text("approval")) }
            assertThrows(IllegalArgumentException::class.java) { verify(trust = mapOf("fixture-policy" to config)) }
            check(verify(lower = expires - 1_000, upper = expires - 1).expiresAtMs == expires)
            assertThrows(IllegalArgumentException::class.java) { verify(lower = expires - 1_000, upper = expires) }
            assertThrows(IllegalArgumentException::class.java) {
                val changed = JsonObject(command + ("revocationFloor" to JsonPrimitive(78)))
                verify(value = changed)
            }
        } catch (_: Exception) {
            throw AssertionError("Go-issued support status specimen failed Kotlin verification")
        }
    }
}
