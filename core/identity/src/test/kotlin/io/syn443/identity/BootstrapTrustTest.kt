package io.syn443.identity

import io.syn443.policy.Canonical
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class BootstrapTrustTest {
    @Test fun oneSharedProfileHasNoClaimTokenOrUriOptions() {
        val link="syn443://service/v1#a.b.c"
        assertEquals("a.b.c",BootstrapTrust.serviceManifest(link))
        for(bad in listOf("a.b.c",link+"?code=bad",link+"#x",link+".z",link.replace("#","?"),
            link.replace("a.","."),link.replace("a.","%61."),link+" ".repeat(2),
            link+"a".repeat(BootstrapTrust.MAX_MANIFEST),link.replace("v1","v2"))) {
            assertTrue(runCatching {BootstrapTrust.serviceManifest(bad)}.isFailure)
        }
        assertTrue(runCatching {BootstrapTrust.parse(link)}.isFailure)
    }

    @Test fun signedAdminMetadataPreservesLegacyBytesAndDeviceBootstrapAuthority() {
        val legacy=descriptor()
        val bytes=Canonical.encode(Canonical.parse(Canonical.json.encodeToString(legacy)))
        assertFalse(Canonical.parse(bytes).jsonObject.containsKey("adminBootstrap"))
        assertEquals(bytes,Canonical.encode(Canonical.parse(Canonical.json.encodeToString(legacy.copy(adminBootstrap=null)))))
        val metadata=AdminBootstrap("https://admin-id.example.invalid/realms/control",AdminBootstrap.CLIENT_ID,
            AdminBootstrap.AUDIENCE,"https://admin-api.example.invalid",AdminBootstrap.ASSURANCE_ACR)
        val raw=manifest(legacy.copy(adminBootstrap=metadata))
        val (accepted,floor)=BootstrapTrust.descriptor(raw,anchor,ServiceFloor(),now)
        assertEquals(metadata,accepted.adminBootstrap)
        val device=AuthenticatedInvite(legacy,ServiceFloor(),"").bootstrap()
        val withAdmin=AuthenticatedInvite(accepted,floor,"").bootstrap()
        assertEquals(device,withAdmin)
        assertEquals(Identity.bootstrapAuthority(device),Identity.bootstrapAuthority(withAdmin))
        assertEquals(Canonical.json.encodeToString(device),Canonical.json.encodeToString(withAdmin))
        assertEquals("openid syn443.control",AdminBootstrap.SCOPE)
        assertEquals("syn443://admin/oauth/callback",AdminBootstrap.CALLBACK)
        assertEquals("AdminBootstrap([redacted])",metadata.toString())
        assertFalse(Canonical.parse(Canonical.json.encodeToString(withAdmin)).jsonObject.containsKey("adminBootstrap"))
    }
    @Test fun signedAdminMetadataIsBoundToSignatureRevisionAndDescriptorExpiry() {
        val metadata=AdminBootstrap("https://admin-id.example.invalid/realms/control",AdminBootstrap.CLIENT_ID,
            AdminBootstrap.AUDIENCE,"https://admin-api.example.invalid",AdminBootstrap.ASSURANCE_ACR)
        val value=descriptor().copy(adminBootstrap=metadata)
        val raw=manifest(value)
        val (_,floor)=BootstrapTrust.descriptor(raw,anchor,ServiceFloor(),now)
        val tampered=raw.split('.').toMutableList()
        val changed=Canonical.json.encodeToString(value.copy(adminBootstrap=metadata.copy(apiOrigin="https://other.example.invalid")))
        tampered[1]=Identity.encode(Canonical.encode(Canonical.parse(changed)).toByteArray())
        fail {BootstrapTrust.descriptor(tampered.joinToString("."),anchor,floor,now)}
        val removed=manifest(value.copy(revision=2,adminBootstrap=null))
        val (withoutAdmin,newFloor)=BootstrapTrust.descriptor(removed,anchor,floor,now)
        assertNull(withoutAdmin.adminBootstrap)
        fail {BootstrapTrust.descriptor(raw,anchor,newFloor,now)}
        fail {BootstrapTrust.descriptor(manifest(value.copy(expires=now+1)),anchor,ServiceFloor(),now+1)}
        fail {BootstrapTrust.descriptor(manifest(value.copy(notBefore=now+1)),anchor,ServiceFloor(),now)}
    }
    @Test fun sharedAdminBootstrapVectorsRequireClosedSignedMetadataAndExactLegacyBytes() {
        val raw=requireNotNull(javaClass.classLoader.getResourceAsStream("bootstrap-admin-vectors.json"))
            .use {it.readBytes().toString(Charsets.UTF_8)}
        val vectors=Canonical.parse(raw).jsonObject
        assertEquals(1,vectors.getValue("version").jsonPrimitive.int)
        assertEquals(4,vectors.getValue("valid").jsonArray.size)
        assertEquals(54,vectors.getValue("invalid").jsonArray.size)
        val at=vectors.getValue("now").jsonPrimitive.long
        val legacy=vectors.getValue("legacyDescriptorJson").jsonPrimitive.content
        val decoded=Canonical.json.decodeFromString<ServiceDescriptor>(legacy)
        assertEquals(legacy,Canonical.encode(Canonical.parse(Canonical.json.encodeToString(decoded))))
        assertNull(decoded.adminBootstrap)
        val header=Canonical.encode(buildJsonObject {put("alg","ES256");put("kid",anchor.id);put("typ","syn443-bootstrap+jws")})
        for(case in vectors.getValue("valid").jsonArray) {
            val body=case.jsonObject.getValue("descriptorJson").jsonPrimitive.content
            val (accepted,floor)=BootstrapTrust.descriptor(signRaw(header,body,old),anchor,ServiceFloor(),at)
            assertEquals(body,Canonical.encode(Canonical.parse(Canonical.json.encodeToString(accepted))))
            assertEquals(AuthenticatedInvite(decoded,ServiceFloor(),"").bootstrap(),AuthenticatedInvite(accepted,floor,"").bootstrap())
        }
        for(case in vectors.getValue("invalid").jsonArray) {
            val member=case.jsonObject.getValue("adminBootstrapJson").jsonPrimitive.content
            val canonical=runCatching {Canonical.encode(Canonical.parse(member))}.getOrDefault(member)
            val body="{\"adminBootstrap\":"+canonical+","+legacy.substring(1)
            fail {BootstrapTrust.descriptor(signRaw(header,body,old),anchor,ServiceFloor(),at)}
        }
    }
    @Test fun administrationOriginIsRootAuthenticatedAndAbsentInLegacyAuthorityBytes() {
        val old=descriptor()
        assertFalse(Canonical.parse(Canonical.json.encodeToString(old)).jsonObject.containsKey("controlPanelOrigin"))
        val configured=old.copy(controlPanelOrigin="https://control.example.invalid")
        val raw=manifest(configured)
        val decoded=BootstrapTrust.descriptor(raw,anchor,ServiceFloor(),now).first
        assertEquals(configured.controlPanelOrigin,decoded.controlPanelOrigin)
        val accepted=AuthenticatedInvite(decoded,ServiceFloor(),"synthetic").bootstrap()
        assertEquals(configured.controlPanelOrigin,accepted.controlPanelOrigin)
        val legacy=accepted.copy(controlPanelOrigin="")
        assertFalse(Canonical.parse(Canonical.json.encodeToString(legacy)).jsonObject.containsKey("controlPanelOrigin"))
        assertNotEquals(Identity.bootstrapAuthority(legacy),Identity.bootstrapAuthority(accepted))
        for(bad in listOf("http://control.example.invalid","https://control.example.invalid/","https://control.example.invalid/path","https://user@control.example.invalid","https://control.example.invalid?token=synthetic","https://control.example.invalid#fragment","https://CONTROL.example.invalid","https://control.example.invalid:443","https://control.example.invalid:0443","https://control.example.invalid.")) {
            fail {BootstrapTrust.descriptor(manifest(old.copy(controlPanelOrigin=bad)),anchor,ServiceFloor(),now)}
            fail {accepted.copy(controlPanelOrigin=bad).validate()}
        }
    }
    @Test fun registeredTransferPinsTheDeviceAndRequiresBothLoginAndNewSession() {
        val original = AuthenticatedInvite(descriptor(),ServiceFloor(),"").bootstrap()
        val login = LoginIntent(generation=4,revision=9,phase=LoginPhase.EXCHANGING,
            authority=Identity.bootstrapAuthority(original),serviceId=original.serviceId,
            keyAlias="syn443-dpop-"+Identity.random(),thumbprint=Identity.random(),
            ownerTag=LoginRecovery.ownerTag(original,"first"),protectedHash=Identity.random(),
            maybeRegistered=true,deviceId=Identity.random(),sessionGeneration=2,
            policyHash=Identity.random(),reauthRevision=8)
        val issuer = original.issuer.substringBeforeLast('/') + "/next"
        val target = original.copy(issuer=issuer)
        val owner = LoginRecovery.ownerTag(target,"second")
        fun permit(url:String=issuer,until:Long=now+600)=signed(buildJsonObject {
            put("sourceAuthority",login.authority);put("sourceOwner",login.ownerTag)
            put("deviceId",login.deviceId);put("thumbprint",login.thumbprint);put("generation",login.generation)
            put("targetIssuer",url);put("targetOwner",owner);put("issuedAt",now);put("expires",until)
        },"syn443-registered-realm+jws")
        val raw=permit()
        val cached=login.copy(phase=LoginPhase.POLICY_CACHED,reauthRevision=0)
        fail { RegisteredRealm.verify(raw,anchor,original,cached,now) }
        val pending=LoginRecovery.needsReauthentication(cached,cached.generation)
        assertEquals(target,RegisteredRealm.verify(raw,anchor,original,pending,now).target(original))
        fail { RegisteredRealm.verify(raw,anchor,original,pending.copy(deviceId=Identity.random()),now) }
        val request=RegisteredRealm.verify(raw,anchor,original,login,now)
        assertEquals(target,request.target(original))
        for(other in listOf(login.copy(deviceId=Identity.random()),login.copy(thumbprint=Identity.random()),
            login.copy(generation=5),login.copy(ownerTag=Identity.random()),
            login.copy(tombstones=listOf(RegistrationTombstone(owner,Identity.random()))))) {
            fail { RegisteredRealm.verify(raw,anchor,original,other,now) }
        }
        fail { RegisteredRealm.verify(raw,anchor,original,login,now+600) }
        fail { RegisteredRealm.verify(raw,anchor,original,login,now-1) }
        fail { RegisteredRealm.verify(permit(until=now+901),anchor,original,login,now) }
        fail { RegisteredRealm.verify(raw,nextAnchor,original,login,now) }
        fail { RegisteredRealm.verify(manifest(),anchor,original,login,now) }
        for(url in listOf(original.issuer,issuer+"/sub",issuer.substringBeforeLast('/')+"/..",
            "https://another.example.invalid/realms/next")) {
            fail { RegisteredRealm.verify(permit(url),anchor,original,login,now) }
        }
        val clock=TrustedTime(1,1000,now*1000,now*1000+100)
        val authority=Identity.bootstrapAuthority(target)
        fun loginAs(subject:String)=UserCredential(Identity.random(),subject,login.thumbprint,clock,authority)
        val user=loginAs("second")
        fail { request.checkUser(original,login,loginAs("first"),now) }
        fail { request.checkUser(original,login,user,now+600) }
        val session=DeviceSession(login.deviceId,Identity.random(),Identity.random(),
            (now+120)*1000,(now+300)*1000,0,Identity.random())
        val reply=SessionReply(session,clock,authority,login.thumbprint)
        fail { request.provision(original,login,user,reply.copy(session=session.copy(deviceId=Identity.random())),now) }
        fail { request.provision(original,login,user,reply.copy(keyThumbprint=Identity.random()),now) }
        val bound=request.provision(original,login,user,reply,now)
        assertEquals(login.copy(authority=authority,ownerTag=owner,phase=LoginPhase.PROVISIONING,sessionGeneration=0),bound)
        assertTrue(RegisteredRealm.alreadyCommitted(raw,anchor,bound,target))
        assertFalse(RegisteredRealm.alreadyCommitted(raw,anchor,login,original))
        assertFalse(RegisteredRealm.alreadyCommitted(raw,anchor,bound.copy(thumbprint=Identity.random()),target))
        assertFalse(request.toString().contains(owner))
    }
    companion object {
        private const val now=1_800_000_000L
        private fun key()=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
        private val old=key();private val next=key();private val publication=key()
        private fun spki(key:KeyPair)=Base64.getEncoder().encodeToString(key.public.encoded)
        private val anchor=TrustAnchor("offline-root-a",spki(old),1)
        private val nextAnchor=TrustAnchor("offline-root-b",spki(next),2)
        private fun descriptor()=ServiceDescriptor(1,"syn443-client-bootstrap",1,1,"service-a",
            "https://identity.example.invalid/realms/test","syn443-android","https://api.example.invalid",
            mapOf("publication-a" to spki(publication)),now,now,now+3600)
        private fun fail(block:()->Unit){try{block();throw AssertionError("untrusted bootstrap accepted")}catch(e:Exception){}}
        private fun signed(value:JsonElement,type:String,key:KeyPair=old,id:String=anchor.id):String {
            val header=buildJsonObject {put("alg","ES256");put("kid",id);put("typ",type)}
            return signRaw(Canonical.encode(header),Canonical.encode(value),key)
        }
        private fun signRaw(header:String,payload:String,key:KeyPair):String {
            val input=Identity.encode(header.toByteArray(Charsets.US_ASCII))+"."+Identity.encode(payload.toByteArray(Charsets.US_ASCII))
            val signature=Signature.getInstance("SHA256withECDSA").run {initSign(key.private);update(input.toByteArray(Charsets.US_ASCII));sign()}
            return input+"."+Identity.encode(Identity.derToRaw(signature))
        }
        private fun manifest(value:ServiceDescriptor=descriptor())=signed(Canonical.parse(Canonical.json.encodeToString(value)),"syn443-bootstrap+jws")
        private fun link(raw:String=manifest(),origin:String=descriptor().apiOrigin,code:String=Identity.hash("synthetic-invite".toByteArray()))=
            "syn443://enroll/v1?"+Identity.form(linkedMapOf("service" to "service-a","origin" to origin,"code" to code,"bootstrap" to raw))
    }
    @Test fun authenticatesServiceBeforeDiscoveryAndRetainsRevisionFloor() {
        val raw=manifest();val (value,floor)=BootstrapTrust.descriptor(raw,anchor,ServiceFloor(),now)
        assertEquals(descriptor(),value);assertEquals(1L,floor.revision)
        assertEquals(floor,BootstrapTrust.descriptor(raw,anchor,floor,now).second)
        val newer=manifest(value.copy(revision=2));val advanced=BootstrapTrust.descriptor(newer,anchor,floor,now).second
        fail {BootstrapTrust.descriptor(raw,anchor,advanced,now)}
        fail {BootstrapTrust.descriptor(manifest(value.copy(revision=2,issuer="https://other.example.invalid")),anchor,advanced,now)}
        val authenticated=BootstrapTrust.authenticate(link(),anchor,ServiceFloor(),now)
        assertEquals(value.serviceId,authenticated.bootstrap().serviceId)
        assertEquals(value.apiOrigin,authenticated.bootstrap().apiOrigin)
        assertFalse(authenticated.toString().contains(authenticated.code));assertFalse(value.toString().contains(value.issuer))
        assertFalse(anchor.toString().contains(anchor.spki));assertFalse(BootstrapTrust.parse(link()).toString().contains(authenticated.code))
        fail {BootstrapTrust.authenticate(link(origin="https://other.example.invalid"),anchor,ServiceFloor(),now)}
    }
    @Test fun rootTransitionRequiresBothKeysExactPayloadAndNextEpoch() {
        val transition=RootTransition(1,"syn443-root-transition",anchor.id,nextAnchor.id,nextAnchor.spki,2,now,now,now+3600)
        val body=Canonical.parse(Canonical.json.encodeToString(transition))
        val rotation=RootRotation(signed(body,"syn443-root-transition+jws"),signed(body,"syn443-root-transition+jws",next,nextAnchor.id))
        val active=BootstrapTrust.advance(rotation,anchor,now)
        assertEquals(nextAnchor.id,active.id);assertEquals(2L,active.epoch)
        assertEquals(active,BootstrapTrust.advance(rotation,active,now+7200))
        fail {BootstrapTrust.descriptor(manifest(),active,ServiceFloor(),now)}
        val newManifest=descriptor().copy(rootEpoch=2,revision=2)
        val encoded=signed(Canonical.parse(Canonical.json.encodeToString(newManifest)),"syn443-bootstrap+jws",next,active.id)
        assertEquals(newManifest,BootstrapTrust.descriptor(encoded,active,ServiceFloor(),now).first)
        fail {BootstrapTrust.advance(rotation.copy(next=rotation.previous),anchor,now)}
        fail {BootstrapTrust.advance(rotation.copy(previous=rotation.next),anchor,now)}
        fail {BootstrapTrust.advance(rotation,anchor,now+7200)}
        val other=Canonical.parse(Canonical.json.encodeToString(transition.copy(expires=now+3500)))
        fail {BootstrapTrust.advance(rotation.copy(next=signed(other,"syn443-root-transition+jws",next,nextAnchor.id)),anchor,now)}
        val skipped=Canonical.parse(Canonical.json.encodeToString(transition.copy(epoch=3)))
        fail {BootstrapTrust.advance(RootRotation(signed(skipped,"syn443-root-transition+jws"),signed(skipped,"syn443-root-transition+jws",next,nextAnchor.id)),anchor,now)}
    }
    @Test fun deniesMalformedExpiredSubstitutedAndNoncanonicalInputs() {
        val original=descriptor()
        for(value in listOf(original.copy(schemaVersion=2),original.copy(audience="other"),original.copy(rootEpoch=2),
            original.copy(revision=0),original.copy(serviceId="../bad"),original.copy(clientId=""),original.copy(expires=now),
            original.copy(expires=now+31*86400),original.copy(notBefore=now+1),original.copy(roots=emptyMap()),
            original.copy(roots=mapOf(anchor.id to anchor.spki)),original.copy(roots=mapOf("publication-a" to "invalid")),
            original.copy(apiOrigin="https://API.example.invalid"),original.copy(apiOrigin="https://api.example.invalid:443"),
            original.copy(apiOrigin="https://api.example.invalid/path"),original.copy(issuer=original.issuer+"/"))) {
            fail {BootstrapTrust.descriptor(manifest(value),anchor,ServiceFloor(),now)}
        }
        for(floor in listOf(ServiceFloor(revision=-1),ServiceFloor(hash="invalid"),ServiceFloor("other",1,Identity.random()),ServiceFloor("service-a",1,"invalid"))) {
            fail {BootstrapTrust.descriptor(manifest(),anchor,floor,now)}
        }
        val raw=manifest()
        for(bad in listOf("",raw+".",raw+"=","x".repeat(BootstrapTrust.MAX_MANIFEST+1),raw.substringBeforeLast('.')+".AA")) {
            fail {BootstrapTrust.descriptor(bad,anchor,ServiceFloor(),now)}
        }
        for(bad in listOf(anchor.copy(id="../bad"),anchor.copy(epoch=0),anchor.copy(spki="invalid"),anchor.copy(lastTransition="invalid"))) {
            fail {BootstrapTrust.validateAnchor(bad)}
        }
        fail {BootstrapTrust.publicKey(Base64.getEncoder().encodeToString(ByteArray(257)))}
        fail {BootstrapTrust.descriptor(signed(Canonical.parse(Canonical.json.encodeToString(original)),"syn443-policy+jws"),anchor,ServiceFloor(),now)}
        val payload=Canonical.encode(Canonical.parse(Canonical.json.encodeToString(original)))
        for(header in listOf("""{"alg":"ES256","kid":"offline-root-a","typ":"syn443-bootstrap+jws","jwk":{}}""",
            """{"alg":"ES256","alg":"ES256","kid":"offline-root-a","typ":"syn443-bootstrap+jws"}""")) {
            fail {BootstrapTrust.descriptor(signRaw(header,payload,old),anchor,ServiceFloor(),now)}
        }
    }
    @Test fun enrollmentCannotSupplyAnEngineLocationOrExecutableModule() {
        val original = link()
        val host = "links.example.invalid"
        val carrier = "https://$host" + BootstrapTrust.APP_LINK_PATH + "#"
        BootstrapTrust.authenticate(original, anchor, ServiceFloor(), now)
        for (extension in listOf(
            "&engineUrl=https%3A%2F%2Fengine.example.invalid%2Fmodule.aar",
            "&module=runtime.dex", "&%65ngineUrl=asset.apk", "&plugin=libengine.so"
        )) {
            val supplied = original + extension
            fail { BootstrapTrust.authenticate(supplied, anchor, ServiceFloor(), now) }
            fail {
                val embedded = BootstrapTrust.unwrapAppLink(carrier + supplied, host)
                BootstrapTrust.authenticate(embedded, anchor, ServiceFloor(), now)
            }
        }
    }

    @Test fun invitationParserRejectsSubstitutionDuplicatesAndInvalidUtf8() {
        val raw=link()
        assertEquals(descriptor(),BootstrapTrust.authenticate(raw,anchor,ServiceFloor(),now).descriptor)
        for(bad in listOf(raw+"&code=other",raw+"&%63ode=other",raw+"&extra=x",raw+"#fragment",raw.replace("/v1?","/v2?"),
            raw+"&role=admin",raw+"&%72ole=admin",raw.replaceFirst("syn443:","other:"),
            link(origin="https://foreign.example.invalid"),
            raw.replace("syn443://enroll","syn443://other"),raw.replace("syn443:","SYN443:"),raw.replace("service-a","service-b"),
            link(code="invalid"),"x".repeat(BootstrapTrust.MAX_LINK+1),raw.replace("service=service-a","service=%FF"),raw+"&unknown=%G0")) {
            fail {BootstrapTrust.authenticate(bad,anchor,ServiceFloor(),now)}
        }
    }
    @Test fun appLinkUnwrapsOnlyAnExactHttpsCarrierAndRetainsInstallationTrust() {
        val host="links.example.invalid"
        val base="https://$host"+BootstrapTrust.APP_LINK_PATH
        val direct=link()
        val carrier="$base#$direct"
        assertEquals(direct,BootstrapTrust.unwrapAppLink(carrier,host))
        assertEquals(descriptor(),BootstrapTrust.authenticate(BootstrapTrust.unwrapAppLink(carrier,host),anchor,ServiceFloor(),now).descriptor)
        val mismatched=BootstrapTrust.unwrapAppLink("$base#"+link(origin="https://other.example.invalid"),host)
        fail {BootstrapTrust.authenticate(mismatched,anchor,ServiceFloor(),now)}
        for(bad in listOf(carrier.replace("https://","http://"),carrier.replace(host,"other.example.invalid"),
            carrier.replace(host,"$host:443"),carrier.replace(host,"other@$host"),"$base/?code=x#$direct",
            "$base?code=x#$direct",base,"$base#","$carrier#nested","$carrier&code=duplicate",
            "$base#"+Identity.form(mapOf("link" to direct)),"$base#"+"x".repeat(BootstrapTrust.MAX_LINK+1))) {
            fail {BootstrapTrust.unwrapAppLink(bad,host)}
        }
    }
    @Test fun installationProfileIsBoundedAndHasNoImportedRotationHistory() {
        val profile=InstallationProfile(1,anchor,manifest())
        fun encode(value:InstallationProfile)=Identity.encode(Canonical.json.encodeToString(value).toByteArray())
        val restored=BootstrapTrust.installationProfile(encode(profile))
        assertEquals(profile,restored)
        assertEquals(descriptor(),BootstrapTrust.descriptor(restored.service,restored.anchor,ServiceFloor(),now).first)
        assertFalse(restored.toString().contains(profile.service))
        for(invalid in listOf(profile.copy(schemaVersion=2),profile.copy(service=""),
            profile.copy(anchor=anchor.copy(lastTransition=Identity.random())),
            profile.copy(anchor=anchor.copy(spki="invalid")))) {
            fail {BootstrapTrust.installationProfile(encode(invalid))}
        }
        fail {BootstrapTrust.installationProfile("x".repeat(12_001))}
        fail {BootstrapTrust.installationProfile(encode(profile)+"=")}
    }
    @Test fun installationUpgradeRequiresClosedVersionAndAdjacentDistinctRoots() {
        val upgrade=InstallationUpgrade(anchor,RootRotation("old.proof.signature","new.proof.signature"))
        val profile=InstallationProfile(2,nextAnchor,manifest(),upgrade)
        fun encode(value:InstallationProfile)=Identity.encode(Canonical.json.encodeToString(value).toByteArray())
        assertEquals(profile,BootstrapTrust.installationProfile(encode(profile)))
        val invalidProfiles=listOf(profile.copy(schemaVersion=1),profile.copy(schemaVersion=3),
            profile.copy(upgrade=null),profile.copy(anchor=nextAnchor.copy(epoch=3)),
            profile.copy(anchor=nextAnchor.copy(id=anchor.id)),profile.copy(anchor=nextAnchor.copy(spki=anchor.spki)),
            profile.copy(upgrade=upgrade.copy(previousAnchor=anchor.copy(lastTransition=Identity.random()))),
            profile.copy(upgrade=upgrade.copy(rotation=upgrade.rotation.copy(previous=""))),
            profile.copy(upgrade=upgrade.copy(rotation=upgrade.rotation.copy(next="x".repeat(BootstrapTrust.MAX_MANIFEST+1)))))
        for(invalid in invalidProfiles) {
            fail {BootstrapTrust.installationProfile(encode(invalid))}
        }
    }
    @Test fun installedReleaseAuthorityIsIndependentOfEnrollmentAndOnlinePolicyKeys() {
        val root = TrustAnchor("release", spki(key()), 1)
        val release = ReleaseAuthority("service-a", "pilot", root)
        val profile = InstallationProfile(3, anchor, manifest(descriptor()), releaseAuthority=release)
        fun read(value: InstallationProfile) = BootstrapTrust.installationProfile(
            Identity.encode(Canonical.json.encodeToString(value).toByteArray()))
        assertEquals(release, read(profile).releaseAuthority)
        for (version in listOf(1, 2)) fail { read(profile.copy(schemaVersion=version)) }
        fail { read(profile.copy(releaseAuthority=null)) }
        fail { read(profile.copy(releaseAuthority=release.copy(anchor=anchor))) }
        fail { release.validate(anchor, root) }
        val ordinary = AuthenticatedInvite(descriptor(), ServiceFloor(), "").bootstrap()
        assertTrue(release.appliesTo(ordinary))
        assertFalse(release.copy(serviceId="other").appliesTo(ordinary))
        assertFalse(release.copy(anchor=root.copy(spki=spki(publication))).appliesTo(ordinary))
        assertFalse(release.copy(anchor=root.copy(id="publication-a")).appliesTo(ordinary))
    }
    @Test fun sharedGoCertificatesMatchKotlinFloorsAndDualRootTransition() {
        val raw=requireNotNull(javaClass.classLoader.getResourceAsStream("bootstrap-wire-vectors.json")).use {it.readBytes().toString(Charsets.UTF_8)}
        val fixture=Canonical.parse(raw).jsonObject
        require(fixture.getValue("version").jsonPrimitive.int==1)
        val time=fixture.getValue("now").jsonPrimitive.long
        fun parts(name:String):String {val value=fixture.getValue(name).jsonObject
            return listOf("header","payload","signature").joinToString("."){value.getValue(it).jsonPrimitive.content}}
        val root=Canonical.json.decodeFromString<TrustAnchor>(fixture.getValue("anchor").toString())
        val expectedFloor=Canonical.json.decodeFromString<ServiceFloor>(fixture.getValue("floor").toString())
        val (service,floor)=BootstrapTrust.descriptor(parts("manifest"),root,ServiceFloor(),time)
        assertEquals(expectedFloor,floor)
        val advanced=BootstrapTrust.advance(RootRotation(parts("previous"),parts("next")),root,time)
        assertEquals(Canonical.json.decodeFromString<TrustAnchor>(fixture.getValue("advanced").toString()),advanced)
        val (_,newFloor)=BootstrapTrust.descriptor(parts("fresh"),advanced,floor,time)
        assertEquals(Canonical.json.decodeFromString<ServiceFloor>(fixture.getValue("newFloor").toString()),newFloor)
        fail {BootstrapTrust.descriptor(parts("manifest"),advanced,ServiceFloor(),time)}
        val code=fixture.getValue("code").jsonPrimitive.content
        val url="syn443://enroll/v1?"+Identity.form(mapOf("service" to service.serviceId,"origin" to service.apiOrigin,"code" to code,"bootstrap" to parts("manifest")))
        assertEquals(expectedFloor,BootstrapTrust.authenticate(url,root,ServiceFloor(),time).floor)
    }
}
