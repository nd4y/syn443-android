package io.syn443.identity

import io.syn443.policy.Canonical
import kotlinx.serialization.json.*
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import org.junit.Assert.*
import org.junit.Test

class CapabilityNegotiationTest {
    private val base=IdentityOperation.requiredCapabilities
    private val extra=base+"overlay.credentials.v1"
    private fun fail(block:()->Unit){try{block();throw AssertionError("untrusted capability data accepted")}catch(_:IllegalArgumentException){}catch(_:IllegalStateException){}}
    private fun raw(caps:List<String> =base,version:Long=0,hash:String=CapabilityNegotiation.hash(caps))=Canonical.encode(buildJsonObject {put("version",version);put("hash",hash);put("capabilities",JsonArray(caps.map(::JsonPrimitive)));put("authorityHash",Identity.hash("current-scope".toByteArray()))})
    @Test fun canonicalAvailabilityAndOperationAreStableWithoutMutatingAnOldRequest() {
        val before=CapabilityNegotiation.snapshot(raw(base.reversed()))
        assertEquals(base.sorted(),before.capabilities)
        val operation=checkNotNull(CapabilityNegotiation.operation("device/scope/device-a/0",before,extra))
        assertEquals(operation,CapabilityNegotiation.operation("device/scope/device-a/0",before,extra.reversed()))
        assertNotEquals(operation.requestId,CapabilityNegotiation.operation("device/scope/device-a/1",before,extra)!!.requestId)
        assertEquals(before.hash,Identity.objectJSON(operation.body).getValue("previousHash").jsonPrimitive.content)
        assertEquals(extra.sorted(),Identity.objectJSON(operation.body).getValue("capabilities").jsonArray.map {it.jsonPrimitive.content})
        assertNull(CapabilityNegotiation.operation("device/scope/device-a/0",CapabilityNegotiation.snapshot(raw(extra,1)),extra))
        assertEquals(base,IdentityOperation.requiredCapabilities)
        assertFalse(operation.toString().contains(operation.body));assertFalse(before.toString().contains(before.authorityHash))
    }
    @Test fun malformedUnknownAndInconsistentHistoryCannotBecomeAvailability() {
        for(text in listOf("{}",raw(hash=Identity.hash("wrong".toByteArray())),raw(version=14),raw(version=1),raw().dropLast(1)+",\"approved\":true}",raw().replace("\"version\":0","\"version\":\"0\""),raw().dropLast(1)+",\"version\":0}"))fail {CapabilityNegotiation.snapshot(text)}
        val oversized = base + List(17) { "feature$it" }
        for(caps in listOf(emptyList(),base.dropLast(1),base+base[0],base+"bad feature",base+"x".repeat(65),oversized))fail {CapabilityNegotiation.canonical(caps)}
        fail {CapabilityNegotiation.operation("device/scope",CapabilityNegotiation.snapshot(raw(extra,1)),base)}
        fail {CapabilityNegotiation.operation("invalid scope",CapabilityNegotiation.snapshot(raw()),extra)}
    }
    @Test fun pendingAndApprovedRepliesAreBoundToExactOperationAndExpectedHead() {
        val op=checkNotNull(CapabilityNegotiation.operation("device/scope",CapabilityNegotiation.snapshot(raw()),extra))
        fun reply(state:String,version:Long=0,hash:String="",id:String=op.requestId,error:String?=null)=Canonical.encode(buildJsonObject {put("requestId",id);put("state",state);put("version",version);put("hash",hash);if(error!=null)put("error",error)})
        assertEquals(CapabilityRequestState.QUEUED,CapabilityNegotiation.response(reply("queued"),op))
        assertEquals(CapabilityRequestState.APPROVED,CapabilityNegotiation.response(reply("approved",1,op.proposedHash),op))
        assertEquals(CapabilityRequestState.REJECTED,CapabilityNegotiation.response(reply("rejected",error="capability_conflict"),op))
        for(text in listOf(reply("applied"),reply("queued",hash=op.proposedHash),reply("approved",2,op.proposedHash),reply("approved",1,Identity.hash("different".toByteArray())),reply("approved",1,op.proposedHash,id=Identity.random()),reply("rejected",error="arbitrary-detail")))fail {CapabilityNegotiation.response(text,op)}
    }

    @Test fun installedClientAddsNamedRouteChecksToTheSameApprovedCapabilityHead() {
        val all = IdentityOperation.supportedCapabilities
        val capability = io.syn443.policy.Policy.ROUTE_CHECK_PLAN
        val before = CapabilityNegotiation.snapshot(raw(all - capability, version = 1))
        val operation = requireNotNull(CapabilityNegotiation.operation("device/scope", before, all))
        val body = Identity.objectJSON(operation.body)
        assertEquals(before.hash, body.getValue("previousHash").jsonPrimitive.content)
        assertEquals(all.sorted(), body.getValue("capabilities").jsonArray.map { it.jsonPrimitive.content })
        assertTrue(capability in all)
        assertEquals(operation, CapabilityNegotiation.operation("device/scope", before, all))
        val after = CapabilityNegotiation.snapshot(raw(all, version = operation.expectedVersion))
        assertNull(CapabilityNegotiation.operation("device/scope", after, all))
    }

    @Test fun xmuxExtendsSixteenCapabilitiesToVersionFourteenWithoutDowngrade() {
        val marker = io.syn443.policy.Policy.ROUTE_XHTTP_XMUX
        val current = IdentityOperation.xmuxCapabilities
        val legacy = current - marker
        assertEquals(17, current.size)
        assertEquals(16, legacy.size)
        val old = CapabilityNegotiation.snapshot(raw(legacy, version = 13))
        val operation = requireNotNull(CapabilityNegotiation.operation("device/scope", old, current))
        assertEquals(14L, operation.expectedVersion)
        assertEquals(operation, CapabilityNegotiation.operation("device/scope", old, current.reversed()))
        val approved = CapabilityNegotiation.snapshot(raw(current, version = 14))
        assertEquals(approved.hash, operation.proposedHash)
        assertNull(CapabilityNegotiation.operation("device/scope", approved, current))
        fail { CapabilityNegotiation.operation("device/scope", approved, legacy) }
        fail { CapabilityNegotiation.snapshot(raw(legacy, version = 14)) }
        fail { CapabilityNegotiation.snapshot(raw(current, version = 15)) }
        fail { CapabilityNegotiation.operation("device/scope", old, current + "extra.fixture") }
    }

    @Test fun cellularAvailabilityReadsEighteenAtRevisionFifteenWithoutDeclaringIt() {
        val declared=IdentityOperation.xmuxCapabilities
        val approved=declared+CapabilityNegotiation.CELLULAR_DETECTION
        val head=CapabilityNegotiation.snapshot(raw(approved,15))
        assertEquals(approved.sorted(),head.capabilities)
        assertEquals(15L,head.version)
        val previous=CapabilityNegotiation.snapshot(raw(declared,14))
        fail { CapabilityNegotiation.snapshot(raw(approved,16)) }
        fail { CapabilityNegotiation.operation("device/scope",previous,approved) }
        fail { CapabilityNegotiation.operation("device/scope",previous,declared.dropLast(1)+CapabilityNegotiation.CELLULAR_DETECTION) }
    }

    @Test fun bodyProofExtendsApprovedInventoryWithoutGrantingDetection() {
        val declared = IdentityOperation.supportedCapabilities
        val xmux = IdentityOperation.xmuxCapabilities
        val detector = CapabilityNegotiation.CELLULAR_DETECTION
        assertEquals(xmux + "route.https-body.v1", declared)
        assertEquals(18, declared.size)
        for (approved in listOf(xmux, xmux + detector)) {
            val version = approved.size - base.size.toLong()
            val before = CapabilityNegotiation.snapshot(raw(approved, version))
            val operation = checkNotNull(CapabilityNegotiation.operation("device/scope", before, declared))
            val wanted = (approved + "route.https-body.v1").sorted()
            val body = Identity.objectJSON(operation.body)
            assertEquals(wanted, body.getValue("capabilities").jsonArray.map { it.jsonPrimitive.content })
            assertEquals(before.hash, body.getValue("previousHash").jsonPrimitive.content)
            assertEquals(version + 1, operation.expectedVersion)
            val after = CapabilityNegotiation.snapshot(raw(wanted, version + 1))
            assertEquals(after.hash, operation.proposedHash)
            assertTrue(CapabilityNegotiation.coversDeviceDeclaration(after.capabilities, declared))
            assertNull(CapabilityNegotiation.operation("device/scope", after, declared))
            fail { CapabilityNegotiation.operation("device/scope", before, declared + detector) }
            fail { CapabilityNegotiation.operation("device/scope", after, xmux) }
            fail { CapabilityNegotiation.snapshot(raw(wanted, version + 2)) }
        }
        val partial = CapabilityNegotiation.snapshot(raw(IdentityOperation.legacyEnrollmentCapabilities + detector))
        fail { CapabilityNegotiation.operation("device/scope", partial, declared) }
    }

    @Test fun newEnrollmentUsesLegacyWireAndKeepsPersistedXmuxBodiesExact() {
        val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair().public as ECPublicKey
        val operation = IdentityOperation.enroll(key)
        val parsed = Identity.objectJSON(operation.body)
        fun body(caps: List<String>): String =
            Canonical.encode(JsonObject(parsed + ("capabilities" to JsonArray(caps.map(::JsonPrimitive)))))
        val current = IdentityOperation.xmuxCapabilities
        val legacy = current - io.syn443.policy.Policy.ROUTE_XHTTP_XMUX
        val original = body(legacy)
        val retried = IdentityOperation(operation.path, original)
        assertEquals(original, retried.body)
        assertEquals(legacy, retried.enrollmentCapabilities())
        assertEquals(legacy, operation.enrollmentCapabilities())
        val registered=body(current)
        val resumed=IdentityOperation(operation.path,registered)
        assertEquals(registered,resumed.body)
        assertEquals(current,resumed.enrollmentCapabilities())
        fail { IdentityOperation(operation.path, body(current + "extra.fixture")) }
        fail { IdentityOperation(operation.path, body(legacy + CapabilityNegotiation.CELLULAR_DETECTION)) }
        val invite=InvitationOperation.claim(Identity.random(),key)
        assertEquals(legacy,Identity.objectJSON(invite.body).getValue("capabilities").jsonArray.map {it.jsonPrimitive.content})
    }
}
