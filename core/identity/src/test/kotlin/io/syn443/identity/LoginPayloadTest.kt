package io.syn443.identity

import io.syn443.policy.Canonical
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class LoginPayloadTest {
    @Test fun confirmedCapabilitiesAreProtectedCanonicalAndAbsentFromLegacyBytes() {
        val legacy=LoginPayload(bootstrap,session=session)
        assertFalse(Identity.objectJSON(legacy.encode()).containsKey("advertisedCapabilities"))
        assertNull(LoginPayload.decode(legacy.encode(),registered).advertisedCapabilities)
        val declared=CapabilityNegotiation.canonical(IdentityOperation.supportedCapabilities)
        val next=legacy.copy(advertisedCapabilities=declared)
        assertEquals(declared,LoginPayload.decode(next.encode(),registered).advertisedCapabilities)
        invalid {next.copy(advertisedCapabilities=declared.reversed()).encode()}
        invalid {next.copy(advertisedCapabilities=declared+"unknown.v1").encode()}
        invalid {LoginPayload(bootstrap,user=user,advertisedCapabilities=declared).encode()}
        invalid {LoginPayload.decode(Canonical.encode(JsonObject(Identity.objectJSON(legacy.encode())+("advertisedCapabilities" to JsonNull))),registered)}
    }

    @Test fun detectorAvailabilityBelongsOnlyToTheBoundInMemorySession() {
        val detector=CapabilityNegotiation.CELLULAR_DETECTION
        val base=CapabilityNegotiation.canonical(IdentityOperation.legacyEnrollmentCapabilities)
        val legacy=LoginPayload(bootstrap,session=session,advertisedCapabilities=base)
        val approved=CapabilityNegotiation.canonical(IdentityOperation.supportedCapabilities+detector)
        val inMemory=legacy.copy(advertisedCapabilities=approved)
        assertSame(inMemory,inMemory.requireBound(registered))
        invalid {inMemory.encode()}
        invalid {inMemory.copy(advertisedCapabilities=CapabilityNegotiation.canonical(
            IdentityOperation.requiredCapabilities+detector)).requireBound(registered)}
        val embedded=JsonObject(Identity.objectJSON(legacy.encode())+
            ("advertisedCapabilities" to JsonArray(approved.map(::JsonPrimitive))))
        invalid {LoginPayload.decode(Canonical.encode(embedded),registered)}
        assertEquals(16,LoginPayload.decode(legacy.encode(),registered).advertisedCapabilities?.size)
    }

    @Test fun restrictedInventoryIsBoundToALiveSessionAndNeverAcceptedOnDisk() {
        val names = CapabilityNegotiation.restrictedInventory
        val saved = LoginPayload(bootstrap, session = session, advertisedCapabilities = IdentityOperation.supportedCapabilities.sorted())
        val live = saved.copy(advertisedCapabilities = names)
        assertSame(live, live.requireBound(registered))
        invalid { live.requireBound(registered.copy(deviceId = Identity.random())) }
        invalid { live.requireBound(registered.copy(thumbprint = Identity.random())) }
        invalid { live.requireBound(registered.copy(sessionGeneration = 1)) }
        invalid { LoginPayload(bootstrap, user = user, advertisedCapabilities = names).requireBound(authenticated) }
        for (malformed in listOf(names.reversed(), names - "netbird.direct", names + "unknown.v1",
            names.dropLast(1) + names.first(), (IdentityOperation.requiredCapabilities + "netbird.direct").sorted())) {
            invalid { saved.copy(advertisedCapabilities = malformed).requireBound(registered) }
        }
        invalid { live.encode() }
        val forged = JsonObject(Identity.objectJSON(saved.encode()) +
            ("advertisedCapabilities" to JsonArray(names.map(::JsonPrimitive))))
        invalid { LoginPayload.decode(Canonical.encode(forged), registered) }
        assertEquals(saved.encode(), LoginPayload.decode(saved.encode(), registered).encode())
    }

    @Test fun detectorPolicyApprovalRequiresReaderSupportAndTheExactBoundInventory() {
        val marker=CapabilityNegotiation.CELLULAR_DETECTION
        val declared=CapabilityNegotiation.canonical(IdentityOperation.supportedCapabilities.filterNot {it==marker})
        val approved=CapabilityNegotiation.canonical(declared+marker)
        val compatible=LoginPayload(bootstrap,session=session,advertisedCapabilities=approved)
        val older=compatible.copy(advertisedCapabilities=declared)
        val ready=CellularPolicyReadApproval.forCurrentSession(registered,compatible) {true}
        assertEquals(marker in io.syn443.policy.Policy.capabilities,ready!=null)
        assertNull(CellularPolicyReadApproval.forCurrentSession(registered,older) {true})
        if(ready!=null)ready.check(session)
        val recovery = CellularPolicyReadRecovery.forCurrentSession(registered, older, { true }, { false }, { false })
        assertEquals(marker in io.syn443.policy.Policy.capabilities, recovery != null)
        assertNull(CellularPolicyReadRecovery.forCurrentSession(registered, compatible, { true }, { false }, { false }))
    }
    private val key=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
    private val bootstrap=Bootstrap("test","https://id.example.invalid/realms/test","test","https://api.example.invalid",
        mapOf("root" to Base64.getEncoder().encodeToString(key.public.encoded)))
    private val thumb=Identity.thumbprint(key.public as ECPublicKey)
    private val reserved=LoginRecovery.reserve(LoginIntent(),0,bootstrap,"syn443-dpop-"+Identity.random())
    private val pending=Identity.newPending(reserved.generation,thumb,1,100)
    private val browser=LoginRecovery.prepared(reserved,reserved.generation,thumb,Identity.random())
    private val exchanging=LoginRecovery.consumeCallback(browser,browser.generation)
    private val time=TrustedTime(1,100,1_800_000_000_000,1_800_000_001_000)
    private val user=UserCredential(Identity.random(),"synthetic-subject",thumb,time,reserved.authority)
    private val authenticated=LoginRecovery.authenticated(exchanging,exchanging.generation,bootstrap,user,Identity.random())
    private val enrolling=LoginRecovery.beginEnrollment(authenticated,authenticated.generation,key.public as ECPublicKey,1,100)
    private val session=SessionReply(DeviceSession(Identity.random(),Identity.random(),Identity.random(),time.lowerMs+590_000,
        time.lowerMs+86_000_000,0,Identity.random()),time,reserved.authority,thumb)
    private val registered=LoginRecovery.enrolled(enrolling,enrolling.generation,session,Identity.random())
    private fun invalid(block:()->Unit) {assertThrows(IllegalArgumentException::class.java,block)}
    @Test fun eachProtectedPhaseRoundTripsWithItsOwnRecoveryIntent() {
        for((payload,intent) in listOf(LoginPayload(bootstrap,pending=pending) to browser,
            LoginPayload(bootstrap,user=user) to authenticated,LoginPayload(bootstrap,session=session) to registered)) {
            val encoded=payload.encode();assertEquals(encoded,LoginPayload.decode(encoded,intent).encode())
            assertEquals("LoginPayload([redacted])",payload.toString())
            assertEquals(encoded,LoginPayload.decode(encoded,LoginRecovery.needsReauthentication(intent,intent.generation)).encode())
        }
    }
    @Test fun cacheCannotCrossGenerationKeyOwnerDeviceOrSessionRevision() {
        val p=LoginPayload(bootstrap,pending=pending)
        invalid {p.requireBound(browser.copy(generation=2))};invalid {p.requireBound(browser.copy(thumbprint=Identity.random()))}
        invalid {LoginPayload(bootstrap,user=user).requireBound(authenticated.copy(ownerTag=Identity.random()))}
        val s=LoginPayload(bootstrap,session=session)
        invalid {s.requireBound(registered.copy(deviceId=Identity.random()))}
        invalid {s.requireBound(registered.copy(sessionGeneration=1))}
        invalid {s.requireBound(registered.copy(thumbprint=Identity.random()))}
        invalid {s.requireBound(LoginIntent())}
    }
    @Test fun oldKindAndChangedTrustCannotBeMisreadAsNextPhase() {
        invalid {LoginPayload(bootstrap,pending=pending).requireBound(authenticated)}
        invalid {LoginPayload(bootstrap,user=user).requireBound(enrolling.copy(phase=LoginPhase.NEEDS_REAUTH,operation=null,operationBoot= -1,operationElapsedMs= -1,ownerTag=Identity.random()))}
        invalid {LoginPayload(bootstrap,session=session).requireBound(browser)}
        invalid {LoginPayload(bootstrap.copy(serviceId="different"),pending=pending).requireBound(browser)}
        invalid {LoginPayload(bootstrap.copy(clientId="different"),user=user).encode()}
        invalid {LoginPayload(bootstrap.copy(apiOrigin="https://other.example.invalid"),session=session).encode()}
    }
    @Test fun emptyMixedOversizedAndMalformedPayloadsAreRejected() {
        invalid {LoginPayload(bootstrap).encode()}
        invalid {LoginPayload(bootstrap,pending=pending,user=user).encode()}
        invalid {LoginPayload(bootstrap,pending=pending.copy(verifier="not-a-verifier")).encode()}
        invalid {LoginPayload(bootstrap,pending=pending.copy(bootCount= -1)).encode()}
        invalid {LoginPayload(bootstrap,user=UserCredential("x".repeat(16_385),"test",thumb,time,reserved.authority)).encode()}
        invalid {LoginPayload(bootstrap,user=UserCredential(Identity.random(),"",thumb,time,reserved.authority)).encode()}
        invalid {LoginPayload(bootstrap,session=session.copy(session=session.session.copy(refreshToken=session.session.accessToken))).encode()}
        invalid {LoginPayload(bootstrap,session=session.copy(session=session.session.copy(refreshUntilMs=1))).encode()}
        invalid {LoginPayload(bootstrap,session=session.copy(session=session.session.copy(generation= -1))).encode()}
        invalid {LoginPayload.decode("{\"extra\":1,\"extra\":2}",browser)}
        invalid {LoginPayload.decode("x".repeat(65_537),browser)}
        val raw=Canonical.json.encodeToString(LoginPayload(bootstrap,pending=pending))
        invalid {LoginPayload.decode(raw.replace("\"generation\":1","\"generation\":\"1\""),browser)}
        invalid {LoginPayload.decode(raw.dropLast(1)+",\"extra\":1}",browser)}
    }
    @Test fun previousProtectedOidcPayloadWithoutInvitationVariantKeepsItsBinding() {
        for((payload,intent) in listOf(LoginPayload(bootstrap,pending=pending) to browser,
            LoginPayload(bootstrap,user=user) to authenticated,LoginPayload(bootstrap,session=session) to registered)) {
            val before=JsonObject(Identity.objectJSON(payload.encode())-"invitation")
            val decoded=LoginPayload.decode(Canonical.encode(before),intent)
            assertEquals(payload.encode(),decoded.encode())
            invalid {LoginPayload.decode(Canonical.encode(before),intent.copy(authority=Identity.random()))}
        }
    }

}
