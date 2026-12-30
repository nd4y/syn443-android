package io.syn443.policy

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Test
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.Base64

class SubscriptionExpiryGoInteropTest {
    private fun specimen(): JsonObject {
        check(System.getenv("GITHUB_ACTIONS") == "true")
        val runner = Path.of(checkNotNull(System.getenv("RUNNER_TEMP")))
        val owner = Path.of(checkNotNull(System.getenv("SYN443_OPERATION_OWNED")))
        val path = Path.of(checkNotNull(System.getenv("SYN443_SUBSCRIPTION_EXPIRY_INTEROP_OUTPUT")))
        check(runner.isAbsolute && runner.parent != null && runner == runner.toRealPath())
        check(owner.parent == runner && owner.fileName.toString().matches(Regex("syn443-operation-wire[.][A-Za-z0-9]{8}")))
        check(Files.isDirectory(owner, LinkOption.NOFOLLOW_LINKS) && owner == owner.toRealPath())
        check(Files.getPosixFilePermissions(owner, LinkOption.NOFOLLOW_LINKS) == PosixFilePermissions.fromString("rwx------"))
        check(path == owner.resolve("subscription-expiry.json") && Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
        check(Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS) == PosixFilePermissions.fromString("rw-------"))
        check((Files.getAttribute(path, "unix:nlink", LinkOption.NOFOLLOW_LINKS) as Number).toLong() == 1L)
        val bytes = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes(8193) }
        check(bytes.size in 1..8192)
        return Canonical.parse(Policy.utf8(bytes)).jsonObject.also {
            check(it.keys == setOf("schemaVersion", "bundle", "subscriptionExpiry", "policyPublic", "kid",
                "targetDevice", "keyThumbprint", "nowMs", "expiresAtMs"))
            check(it.getValue("schemaVersion") == JsonPrimitive(1))
        }
    }

    @Test fun acceptsExactGoSubscriptionExpiryOnlyInsidePolicyWindow() {
        try {
            val wire = specimen()
            fun text(name: String) = wire.getValue(name).jsonPrimitive.let { check(it.isString); it.content }
            fun number(name: String) = wire.getValue(name).jsonPrimitive.let { check(!it.isString); it.long }
            val thumbprint = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { 7 })
            check(text("kid") == "fixture-policy" && text("targetDevice") == "device-example" &&
                text("keyThumbprint") == thumbprint)
            val roots = mapOf("fixture-policy" to text("policyPublic"))
            val now = number("nowMs")
            val expires = number("expiresAtMs")
            val policy = Policy.verifyBound(text("bundle"), roots, "device-example", thumbprint, now)
            val receipt = text("subscriptionExpiry")
            val start = policy.payload.notBeforeMs
            check(expires == policy.payload.offlineUntilMs && expires % 1000L == 0L)
            check(SubscriptionExpiry.verify(receipt, policy, roots, now, now) == expires)
            check(SubscriptionExpiry.verify(receipt, policy, roots, start, expires - 1) == expires)
            fun rejected(lower: Long, upper: Long) = runCatching {
                SubscriptionExpiry.verify(receipt, policy, roots, lower, upper)
            }.exceptionOrNull() is IllegalArgumentException
            check(rejected(start - 1, now) && rejected(now, expires))
        } catch (_: Exception) {
            // Keep the synthetic documents, key and paths out of CI output and XML.
            throw AssertionError("Go-issued subscription expiry failed Kotlin verification")
        }
    }
}
