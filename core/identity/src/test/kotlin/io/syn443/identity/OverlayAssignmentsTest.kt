package io.syn443.identity

import io.syn443.policy.*
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class OverlayAssignmentsTest {
    private val key=Identity.hash("key".toByteArray());private val owner=Identity.hash("owner".toByteArray());private val reference=Identity.hash("reference".toByteArray())
    private val metadata=buildJsonObject {put("overlayId","home");put("resourceId","resource");put("networkId","tenant");put("identityEpoch",1);put("setupReference",reference);put("setupVersion",1)}
    private fun outbound()=buildJsonObject {put("type","netbird");put("tag","home");put("management_url","https://overlay.example.invalid");put("managed",metadata)}
    private fun policy(outbounds:List<JsonObject> = listOf(outbound()), duplicateField: Boolean = false):Verified {
        val engine=Canonical.encode(buildJsonObject {
            put("outbounds",JsonArray(outbounds))
            if (duplicateField) put("Outbounds", JsonArray(outbounds))
        })
        val p=Payload(2,1,0,0,"device-12345","syn443-device",1_800_000_000_000L,1_800_000_000_000L,1_800_000_030_000L,1_800_000_060_000L,listOf("engine-config.v1","tun.lease.v1","policy.keybound.v2","overlay.credentials.v1"),"m1-local-v1",Identity.encode(engine.toByteArray()),Policy.hash(engine),Gate(30,false,listOf(Check("internet","https_204","https://health.example.org/generate_204"))),keyThumbprint=key)
        return Verified("already-authorized-fixture",p,engine)
    }
    private fun resolve(v:Verified=policy())=OverlayAssignments.resolve(v,"fixture",owner,"device-12345",key)
    @Test fun assignedIdentityDerivesOnlyFromLocalScopeAndSignedMetadata() {
        val b=checkNotNull(resolve());assertEquals(reference,b.reference);assertEquals(1L,b.version);assertEquals(owner,b.address.ownerTag);assertEquals("device-12345",b.address.deviceId);assertEquals("fixture",b.address.serviceId)
        assertEquals(1_800_000_060_000L,b.offlineUntilMs)
        assertNull(resolve(policy(listOf(buildJsonObject {put("type","direct");put("tag","direct")}))))
        val alias=JsonObject(outbound()+("management_url" to JsonPrimitive("https://OVERLAY.EXAMPLE.INVALID:443/")))
        assertEquals(ManagedOverlay.namespace(b.address),ManagedOverlay.namespace(checkNotNull(resolve(policy(listOf(alias)))).address))
        val transport=JsonObject(outbound()+("connection_mode" to JsonPrimitive("vless"))+("detour" to JsonPrimitive("emergency")))
        assertEquals(b,resolve(policy(listOf(transport))))
    }
    @Test fun managedIdentitySurvivesOnlyTheExactTerminalDropBeyondPortableRules() {
        val base = policy()
        val binding = requireNotNull(resolve(base))
        val guard = """{"network":["udp"],"action":"reject","method":"drop"}"""
        fun rule(index: Int) = """{"port":[${4000 + index}],"action":"route","outbound":"home"}"""
        fun assigned(count: Int, last: String, path: String = "route"): Verified {
            val rows = List(count, ::rule).joinToString(",")
            val engine = base.engineConfig.dropLast(1) +
                ""","$path":{"rules":[$rows,$last],"final":"home"}}"""
            return base.copy(engineConfig = engine, payload = base.payload.copy(
                engineConfigB64 = Identity.encode(engine.toByteArray()), contentHash = Policy.hash(engine)))
        }
        for (count in listOf(127, 128)) assertEquals(binding, resolve(assigned(count, guard)))
        for (bad in listOf(
            assigned(128, rule(128)), assigned(128, guard, "dns"),
            assigned(128, guard.replace("drop", "default")), assigned(129, guard),
            assigned(128, guard).copy(payload = base.payload),
        )) {
            val error = assertThrows(IllegalArgumentException::class.java) { resolve(bad) }
            assertEquals("overlay_assignment_invalid", error.message)
        }
    }
    @Test fun oneAssignedNetworkOnlyEvenWhenTheSecondHasAnotherProviderOrNetwork() {
        val original = checkNotNull(resolve())
        val other = JsonObject(outbound() + ("tag" to JsonPrimitive("second")))
        val otherNetwork = JsonObject(other + ("managed" to JsonObject(metadata + ("networkId" to JsonPrimitive("other")))))
        val otherOverlay = JsonObject(other + ("managed" to JsonObject(metadata + ("overlayId" to JsonPrimitive("another")))))
        val alternate = checkNotNull(resolve(policy(listOf(otherNetwork))))
        assertNotEquals(ManagedOverlay.namespace(original.address), ManagedOverlay.namespace(alternate.address))
        for (second in listOf(outbound(), other, otherNetwork, otherOverlay)) {
            assertThrows(IllegalArgumentException::class.java) { resolve(policy(listOf(outbound(), second))) }
            assertThrows(IllegalArgumentException::class.java) { resolve(policy(listOf(second, outbound()))) }
        }
        val ordinary = List(63) { i -> buildJsonObject { put("type", "direct"); put("tag", "route-$i") } }
        assertEquals(original, resolve(policy(ordinary + outbound())))
        assertThrows(IllegalArgumentException::class.java) { resolve(policy(ordinary + outbound() + otherNetwork)) }
    }

    @Test fun reservedProviderNamesAndAliasedLocalFieldsCannotBypassAssignmentChecks() {
        for (alias in listOf("", " ", "NETBIRD", "netbird ", "overlay.netbird", "tailscale", "zerotier", "tail\u017Fcale", " OVERLAY.NetBird ",
            "overlay.tailscale", "overlay.zerotier", "overlay.unknown")) {
            val proposed = JsonObject(outbound() + ("type" to JsonPrimitive(alias)))
            for (other in listOf(proposed, JsonObject(proposed - "managed"))) {
                assertThrows(IllegalArgumentException::class.java) { resolve(policy(listOf(other))) }
                assertThrows(IllegalArgumentException::class.java) { resolve(policy(listOf(outbound(), other))) }
            }
        }
        assertThrows(IllegalArgumentException::class.java) { resolve(policy(duplicateField = true)) }
        for (name in listOf("Type", "MANAGED", "Management_URL", "\u017Fetup_key", "\u017Ftate_directory", "Setup_Key", "State_Directory", "MANAGED_NAMESPACE",
            "Credential_Pending", "RECOVER_EXISTING", "providerType", "identityRef", "engineRef", "providerConfig")) {
            val substituted = JsonObject(outbound() + (name to JsonPrimitive("unknown")))
            val failure = assertThrows(IllegalArgumentException::class.java) { resolve(policy(listOf(substituted))) }
            assertEquals("overlay_assignment_invalid", failure.message)
        }
        assertThrows(IllegalArgumentException::class.java) { OverlayAssignments.isManagedNetBird("netbird", emptySet()) }
        val operator = setOf("type", "management_url", "setup_key")
        OverlayAssignments.validateFieldNames(operator)
        for (field in listOf("local_namespace", "local_identity_evidence", "local_recovery_evidence", "local_peer_service",
            "peer_service", "local_registration")) {
            for (name in setOf(field, field.uppercase())) {
                assertThrows(IllegalArgumentException::class.java) {
                    OverlayAssignments.validateFieldNames(operator + name)
                }
                val item = JsonObject(outbound() + (name to JsonPrimitive("not-from-a-device")))
                assertThrows(IllegalArgumentException::class.java) { resolve(policy(listOf(item))) }
            }
        }
        assertThrows(IllegalArgumentException::class.java) { OverlayAssignments.isManagedNetBird("netbird", operator) }
    }

    @Test fun unmanagedInlineSecretPathUnknownFieldsAndDuplicateIdentityAreRejected() {
        val bad=listOf(
            JsonObject(outbound()-"managed"),
            JsonObject(outbound()+("managed" to JsonNull)),
            JsonObject(outbound()+("managed" to JsonObject(metadata+("unknown" to JsonPrimitive(true))))),
            JsonObject(outbound()+("setup_key" to JsonPrimitive("forbidden"))),
            JsonObject(outbound()+("state_directory" to JsonPrimitive("/forbidden"))),
            JsonObject(outbound()+("credential_pending" to JsonPrimitive(true))),
            JsonObject(outbound()+("recover_existing" to JsonPrimitive(true))),
            JsonObject(outbound()+("managed_namespace" to JsonPrimitive("forbidden"))),
            JsonObject(outbound()+("managed" to JsonObject(metadata+("setupReference" to JsonPrimitive("bad"))))),
            JsonObject(outbound()+("managed" to JsonObject(metadata+("setupVersion" to JsonPrimitive(0))))),
            JsonObject(outbound()+("managed" to JsonObject(metadata+("identityEpoch" to JsonPrimitive("1"))))),
            JsonObject(outbound()+("management_url" to JsonPrimitive(1))),
            JsonObject(outbound()+("type" to JsonPrimitive("direct")))
        )
        for(out in bad)assertThrows(IllegalArgumentException::class.java){resolve(policy(listOf(out)))}
        assertThrows(IllegalArgumentException::class.java){resolve(policy(listOf(outbound(),outbound())))}
        assertThrows(IllegalArgumentException::class.java){resolve(policy(emptyList()))}
        assertThrows(IllegalArgumentException::class.java){resolve(policy(List(65){outbound()}))}
        val v=policy()
        for(p in listOf(v.payload.copy(operation="release"),v.payload.copy(schemaVersion=1),v.payload.copy(targetDevice="other-device"),v.payload.copy(keyThumbprint=Identity.random()),v.payload.copy(requiredCapabilities=IdentityOperation.requiredCapabilities))) {
            assertThrows(IllegalArgumentException::class.java){resolve(v.copy(payload=p))}
        }
    }
}
