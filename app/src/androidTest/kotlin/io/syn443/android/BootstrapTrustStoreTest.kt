package io.syn443.android

import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.BootstrapTrustStore
import io.syn443.identity.*
import io.syn443.policy.Canonical
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.net.URLEncoder
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class BootstrapTrustStoreTest {
    private fun pair()=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
    private fun signed(key:KeyPair,id:String,payload:JsonElement,type:String):String {
        val head=Canonical.encode(buildJsonObject {put("alg","ES256");put("kid",id);put("typ",type)})
        val text=Identity.encode(head.toByteArray())+"."+Identity.encode(Canonical.encode(payload).toByteArray())
        val der=Signature.getInstance("SHA256withECDSA").run {initSign(key.private);update(text.toByteArray());sign()}
        return text+"."+Identity.encode(Identity.derToRaw(der))
    }
    private inner class AdminFixture : java.io.Closeable {
        val context=InstrumentationRegistry.getInstrumentation().targetContext
        val namespace="test-admin-"+UUID.randomUUID().toString().replace("-","").take(20)
        val root=pair()
        val online=pair()
        val anchor=TrustAnchor("admin-fixture-root",Base64.getEncoder().encodeToString(root.public.encoded),1)
        val now=System.currentTimeMillis()/1000
        var lookupNow=now
        val metadata=AdminBootstrap("https://admin-id.example.invalid/realms/control",AdminBootstrap.CLIENT_ID,
            AdminBootstrap.AUDIENCE,"https://admin-api.example.invalid",AdminBootstrap.ASSURANCE_ACR)
        val descriptor=ServiceDescriptor(1,"syn443-client-bootstrap",1,1,"service-a",
            "https://id.example.invalid/realms/device","syn443-android","https://api.example.invalid",
            mapOf("online" to Base64.getEncoder().encodeToString(online.public.encoded)),now,now,now+3600,
            adminBootstrap=metadata)
        val journal=File(context.noBackupFilesDir,"$namespace.bin")
        private val executor=Executors.newSingleThreadExecutor()
        fun store()=BootstrapTrustStore(context,namespace,testAnchor=anchor,testAdminNow={lookupNow})
        fun manifest(value:ServiceDescriptor=descriptor,key:KeyPair=root,id:String=anchor.id)=
            signed(key,id,Canonical.json.encodeToJsonElement(value),"syn443-bootstrap+jws")
        fun caches()=context.noBackupFilesDir.listFiles {file -> file.name.startsWith("$namespace-admin-") && file.name.endsWith(".bin")}
            ?.toList().orEmpty()
        fun trustBytes()=context.noBackupFilesDir.listFiles {file -> file.isFile &&
            (file.name=="$namespace.bin" || file.name.startsWith("$namespace.bin.") || file.name.startsWith("$namespace-admin-"))}
            .orEmpty().associate {it.name to it.readBytes()}
        fun unchanged(before:Map<String,ByteArray>) {
            val after=trustBytes();assertEquals(before.keys,after.keys)
            before.forEach {(name,bytes)->assertArrayEquals(name,bytes,after.getValue(name))}
        }
        fun worker(action:()->Unit) {executor.submit {action()}.get(30,TimeUnit.SECONDS)}
        override fun close() {
            executor.shutdownNow();check(executor.awaitTermination(5,TimeUnit.SECONDS))
            context.noBackupFilesDir.listFiles {file -> file.name=="$namespace.bin" || file.name.startsWith("$namespace.bin.") || file.name.startsWith("$namespace-admin-")}
                ?.forEach {check(it.delete())}
        }
    }

    private fun AdminFixture.trialProfile()=descriptor.copy(controlPanelOrigin=descriptor.apiOrigin,
        adminBootstrap=metadata.copy(apiOrigin=descriptor.apiOrigin))

    private fun trialAnchorHash(anchor:TrustAnchor)=Identity.hash(Canonical.encode(buildJsonObject {
        put("id",anchor.id)
        put("spki",anchor.spki)
        put("epoch",anchor.epoch)
        put("lastTransition",anchor.lastTransition)
    }).toByteArray(Charsets.UTF_8))

    @Test fun localTrialBootstrapMatchesWitnessAndBothTimeBounds() {
        assumeTrue(BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        AdminFixture().use {f -> f.worker {
            val store=f.store()
            val profile=f.trialProfile()
            val raw=f.manifest(profile)
            val device=store.acceptDefaultDescriptor(raw)
            val before=f.trustBytes()
            val lower=profile.notBefore*1000
            val expires=profile.expires*1000
            val snapshot=checkNotNull(store.localTrialBootstrap(device,lower,expires-1))
            val payloadHash=Identity.hash(Base64.getUrlDecoder().decode(raw.split('.')[1]))
            assertEquals(ServiceFloor(profile.serviceId,profile.revision,payloadHash),snapshot.floor)
            assertEquals(f.anchor,snapshot.anchor)
            assertEquals(trialAnchorHash(f.anchor),snapshot.anchorHash)
            assertTrue(snapshot.descriptor==raw)
            assertEquals("TrialBootstrap([redacted])",snapshot.toString())
            // Independent Go VerifyDeviceBootstrapAuthority projection, including the empty CA.
            val authority=Canonical.encode(buildJsonObject {
                put("serviceId",profile.serviceId)
                put("issuer",profile.issuer)
                put("clientId",profile.clientId)
                put("apiOrigin",profile.apiOrigin)
                put("roots",buildJsonObject {profile.roots.forEach {(id,key)->put(id,key)}})
                put("tlsCaDer","")
                put("controlPanelOrigin",profile.controlPanelOrigin)
            })
            assertEquals(Identity.hash(authority.toByteArray(Charsets.UTF_8)),snapshot.serviceAuthority)
            assertTrue(f.store().localTrialBootstrapCurrent(device,lower+1,expires-1,snapshot))
            for((start,end) in listOf(lower-1 to lower,lower to expires,expires to expires,lower+1 to lower)) {
                assertNull(store.localTrialBootstrap(device,start,end))
                assertFalse(store.localTrialBootstrapCurrent(device,start,end,snapshot))
            }
            InstrumentationRegistry.getInstrumentation().runOnMainSync {
                assertThrows(IllegalStateException::class.java) {store.localTrialBootstrap(device,lower,lower)}
            }
            f.unchanged(before)
        }}
    }

    @Test fun localTrialBootstrapRejectsMissingAndInterruptedStorageWithoutRepair() {
        assumeTrue(BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        AdminFixture().use {f -> f.worker {
            val raw=f.manifest(f.trialProfile())
            val store=BootstrapTrustStore(f.context,f.namespace,testProfile=InstallationProfile(1,f.anchor,raw))
            val now=f.now*1000
            val device=Bootstrap(f.descriptor.serviceId,f.descriptor.issuer,f.descriptor.clientId,
                f.descriptor.apiOrigin,f.descriptor.roots,controlPanelOrigin=f.descriptor.apiOrigin)
            assertNull(store.localTrialBootstrap(device,now,now))
            assertTrue(f.trustBytes().isEmpty())
            assertEquals(device,store.defaultBootstrap())
            val snapshot=checkNotNull(store.localTrialBootstrap(device,now,now))
            fun reject() {
                val before=f.trustBytes()
                assertNull(store.localTrialBootstrap(device,now,now))
                assertFalse(store.localTrialBootstrapCurrent(device,now,now,snapshot))
                f.unchanged(before)
            }
            for(file in listOf(f.journal,f.caches().single())) {
                val bytes=file.readBytes()
                for(suffix in listOf(".bak",".new")) {
                    val pending=File(file.path+suffix)
                    pending.writeBytes(bytes)
                    reject()
                    check(pending.delete())
                }
                check(file.delete())
                reject()
                file.writeBytes(bytes.copyOf().also {it[it.lastIndex]=(it.last().toInt() xor 1).toByte()})
                reject()
                file.writeBytes(bytes)
            }
            assertTrue(store.localTrialBootstrapCurrent(device,now,now,snapshot))
        }}
    }

    @Test fun localTrialBootstrapFencesReplacedFloorDescriptorAndRoot() {
        assumeTrue(BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        AdminFixture().use {f -> f.worker {
            val store=f.store()
            val now=f.now*1000
            val profile=f.trialProfile()
            val device=store.acceptDefaultDescriptor(f.manifest(profile))
            fun snapshot()=checkNotNull(f.store().localTrialBootstrap(device,now,now))
            val first=snapshot()
            assertTrue(store.refreshAdminDescriptor(f.manifest(profile),device))
            val resigned=snapshot()
            assertEquals(first.floor,resigned.floor)
            assertFalse(first.descriptor==resigned.descriptor)
            assertFalse(store.localTrialBootstrapCurrent(device,now,now,first))
            val retained=f.caches().single()
            val old=retained.readBytes()
            assertTrue(store.refreshAdminDescriptor(f.manifest(profile.copy(revision=2)),device))
            val updated=snapshot()
            assertEquals(2L,updated.floor.revision)
            assertEquals(resigned.serviceAuthority,updated.serviceAuthority)
            assertFalse(store.localTrialBootstrapCurrent(device,now,now,resigned))
            val fresh=retained.readBytes()
            retained.writeBytes(old)
            val mismatched=f.trustBytes()
            assertNull(store.localTrialBootstrap(device,now,now))
            f.unchanged(mismatched)
            retained.writeBytes(fresh)

            val next=pair()
            val anchor=TrustAnchor("next",Base64.getEncoder().encodeToString(next.public.encoded),2)
            val transition=RootTransition(1,"syn443-root-transition",f.anchor.id,anchor.id,anchor.spki,2,f.now,f.now,f.now+3600)
            val body=Canonical.json.encodeToJsonElement(transition)
            val rotation=RootRotation(signed(f.root,f.anchor.id,body,"syn443-root-transition+jws"),
                signed(next,anchor.id,body,"syn443-root-transition+jws"))
            val replacement=f.manifest(profile.copy(revision=3,rootEpoch=2),next,anchor.id)
            val upgrade=InstallationProfile(2,anchor,replacement,InstallationUpgrade(f.anchor,rotation))
            val pending=BootstrapTrustStore(f.context,f.namespace,testProfile=upgrade)
            val before=f.trustBytes()
            assertNull(pending.localTrialBootstrap(device,now,now))
            f.unchanged(before)
            assertTrue(store.localTrialBootstrapCurrent(device,now,now,updated))
            store.rotate(Canonical.json.encodeToString(rotation))
            assertNull(store.localTrialBootstrap(device,now,now))
            assertFalse(store.localTrialBootstrapCurrent(device,now,now,updated))
            assertEquals(device,store.acceptDefaultDescriptor(replacement))
            val rotated=snapshot()
            assertEquals(anchor,rotated.anchor.copy(lastTransition=""))
            assertTrue(rotated.anchor.lastTransition.isNotEmpty())
            assertEquals(trialAnchorHash(rotated.anchor),rotated.anchorHash)
            assertNotEquals(trialAnchorHash(anchor),rotated.anchorHash)
            assertEquals(updated.serviceAuthority,rotated.serviceAuthority)
        }}
    }

    @Test fun localTrialBootstrapRequiresExactDeviceAndSharedServiceOrigin() {
        assumeTrue(BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        AdminFixture().use {f -> f.worker {
            val store=f.store()
            val profile=f.trialProfile()
            val now=f.now*1000
            val device=store.acceptDefaultDescriptor(f.manifest(profile))
            val snapshot=checkNotNull(store.localTrialBootstrap(device,now,now))
            val before=f.trustBytes()
            for(other in listOf(device.copy(serviceId="other"),device.copy(clientId="other"),
                device.copy(issuer="https://other.example.invalid/realms/device"),
                device.copy(roots=mapOf("other" to device.roots.values.single())),
                device.copy(tlsCaDer="AA=="))) {
                assertNull(store.localTrialBootstrap(other,now,now))
                assertFalse(store.localTrialBootstrapCurrent(other,now,now,snapshot))
            }
            f.unchanged(before)
            for(bad in listOf(profile.copy(revision=2,adminBootstrap=f.metadata),
                profile.copy(revision=3,controlPanelOrigin="https://other.example.invalid"),
                profile.copy(revision=4,adminBootstrap=null))) {
                val expected=store.acceptDefaultDescriptor(f.manifest(bad))
                val saved=f.trustBytes()
                assertNull(store.localTrialBootstrap(expected,now,now))
                f.unchanged(saved)
            }
        }}
    }

    @Test fun reusableServicePinsAuthorityAndRechecksRootFloorAndLifetimeOnReopen() {
        assumeTrue(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        AdminFixture().use {f -> f.worker {
            val store=f.store()
            val d=f.descriptor.copy(controlPanelOrigin="https://panel.example.invalid",adminBootstrap=null)
            val first=f.manifest(d)
            assertEquals(d,store.previewService(first))
            assertTrue(f.trustBytes().isEmpty())
            assertTrue(runCatching {store.defaultBootstrap()}.isFailure)
            assertEquals(d,store.selectService(first))
            assertEquals(d,f.store().selectedService())
            assertEquals(d.controlPanelOrigin,f.store().defaultBootstrap().controlPanelOrigin)
            val newer=d.copy(revision=2)
            store.refreshAdminDescriptor(f.manifest(newer),store.defaultBootstrap())
            assertEquals(newer,f.store().selectedService())
            val saved=f.trustBytes()
            for(bad in listOf(first,f.manifest(d.copy(revision=3,apiOrigin="https://other.example.invalid")),
                f.manifest(d.copy(revision=3,controlPanelOrigin="https://other.example.invalid")),
                f.manifest(d.copy(revision=3),pair()),f.manifest(d.copy(revision=3,clientId="other")))) {
                assertTrue(runCatching {store.selectService(bad)}.isFailure)
            }
            f.lookupNow=d.expires
            assertTrue(runCatching {f.store().defaultBootstrap()}.isFailure)
            f.unchanged(saved)
            val renewed=d.copy(revision=3,issuedAt=f.lookupNow,notBefore=f.lookupNow,expires=f.lookupNow+3600)
            store.selectService(f.manifest(renewed))
            assertEquals(renewed,f.store().selectedService())
        }}
    }

    private fun AdminFixture.selectedTicket(expected:ServiceDescriptor,source:BootstrapTrustStore=store()):AdminDiscovery? {
        val before=trustBytes()
        return source.selectedAdminDiscovery(expected).also {unchanged(before)}
    }

    @Test fun selectedAdminDiscoveryRequiresExactStoredServiceAndNeverRepairsFiles() {
        assumeTrue(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        AdminFixture().use {f -> f.worker {
            val store=f.store()
            val profile=f.descriptor.copy(controlPanelOrigin="https://panel.example.invalid")
            val raw=f.manifest(profile)
            assertNull(f.selectedTicket(store.previewService(raw)))
            assertTrue(f.trustBytes().isEmpty())
            val selected=store.selectService(raw)
            val first=checkNotNull(f.selectedTicket(selected,store))
            assertEquals(f.metadata,first.metadata)
            assertEquals(first.binding,checkNotNull(f.selectedTicket(f.store().selectedService())).binding)
            val bootstrap=store.defaultBootstrap()
            assertEquals(first.binding,checkNotNull(store.adminDiscovery(bootstrap)).binding)
            for(other in listOf(selected.copy(revision=2),selected.copy(expires=selected.expires+1),
                selected.copy(controlPanelOrigin="https://other.example.invalid"),
                selected.copy(adminBootstrap=f.metadata.copy(apiOrigin="https://other-admin.example.invalid")),
                selected.copy(roots=mapOf("other" to selected.roots.values.single())))) {
                assertNull(f.selectedTicket(other))
            }
            InstrumentationRegistry.getInstrumentation().runOnMainSync {
                assertThrows(IllegalStateException::class.java) {store.selectedAdminDiscovery(selected)}
            }
            val binder=Executors.newSingleThreadExecutor {r->Thread(r,"Binder:synthetic-service")}
            try {
                binder.submit {assertThrows(IllegalStateException::class.java) {store.selectedAdminDiscovery(selected)}}
                    .get(5,TimeUnit.SECONDS)
            } finally {binder.shutdownNow();check(binder.awaitTermination(5,TimeUnit.SECONDS))}

            val cache=f.caches().single()
            for(file in listOf(cache,f.journal)) {
                val complete=file.readBytes()
                for(suffix in listOf(".bak",".new")) {
                    val pending=File(file.path+suffix)
                    pending.writeBytes(complete)
                    assertNull(f.selectedTicket(selected))
                    check(pending.delete())
                }
                check(file.delete())
                assertNull(f.selectedTicket(selected))
                file.writeBytes(byteArrayOf(1))
                assertNull(f.selectedTicket(selected))
                file.writeBytes(complete)
            }
            assertEquals(first.binding,checkNotNull(f.selectedTicket(selected)).binding)
            // Independently signed identical content has the same floor and device projection.
            // An ordinary cache refresh must not silently replace the selected signed bytes.
            val otherSignature=f.manifest(profile)
            assertTrue(raw!=otherSignature)
            assertEquals(bootstrap,store.acceptDefaultDescriptor(otherSignature))
            assertEquals(first.binding,checkNotNull(store.adminDiscovery(bootstrap)).binding)
            assertNull(f.selectedTicket(selected))
            assertEquals(first.binding,checkNotNull(f.selectedTicket(store.selectService(otherSignature))).binding)
        }}
    }

    @Test fun selectedAdminDiscoveryRejectsUnselectedProfilesAndStaleTrust() {
        assumeTrue(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        AdminFixture().use {f -> f.worker {
            val store=f.store()
            val withoutPanel=store.selectService(f.manifest())
            assertNotNull(store.adminDiscovery(store.defaultBootstrap()))
            assertNull(f.selectedTicket(withoutPanel))
        }}
        AdminFixture().use {f -> f.worker {
            val store=f.store()
            val profile=f.descriptor.copy(controlPanelOrigin="https://panel.example.invalid")
            val bootstrap=store.acceptDefaultDescriptor(f.manifest(profile))
            assertNotNull(store.adminDiscovery(bootstrap))
            assertNull(f.selectedTicket(profile))
            val browserOnly=profile.copy(revision=2,adminBootstrap=null)
            assertNull(f.selectedTicket(store.selectService(f.manifest(browserOnly))))
            val full=profile.copy(revision=3)
            val raw=f.manifest(full)
            store.selectService(raw)
            val bundled=BootstrapTrustStore(f.context,f.namespace,testProfile=InstallationProfile(1,f.anchor,raw))
            assertNull(f.selectedTicket(full,bundled))
            f.lookupNow=f.now-60
            val first=checkNotNull(f.selectedTicket(full)) // committed signed time floor
            f.lookupNow=full.expires-1
            assertEquals(first.binding,checkNotNull(f.selectedTicket(full)).binding)
            f.lookupNow=full.expires
            assertNull(f.selectedTicket(full))
            f.lookupNow=f.now
            val newer=full.copy(revision=4)
            val update=f.manifest(newer)
            assertEquals(bootstrap,store.acceptDefaultDescriptor(update))
            assertNull(f.selectedTicket(full))
            assertNull(f.selectedTicket(newer))
            val current=checkNotNull(f.selectedTicket(store.selectService(update)))
            assertNotEquals(first.binding,current.binding)

            val next=pair()
            val anchor=TrustAnchor("next",Base64.getEncoder().encodeToString(next.public.encoded),2)
            val transition=RootTransition(1,"syn443-root-transition",f.anchor.id,anchor.id,anchor.spki,2,f.now,f.now,f.now+3600)
            val body=Canonical.json.encodeToJsonElement(transition)
            val rotation=RootRotation(signed(f.root,f.anchor.id,body,"syn443-root-transition+jws"),
                signed(next,anchor.id,body,"syn443-root-transition+jws"))
            val replacement=f.manifest(newer.copy(revision=5,rootEpoch=2),next,anchor.id)
            val upgrade=InstallationProfile(2,anchor,replacement,InstallationUpgrade(f.anchor,rotation))
            assertNull(f.selectedTicket(newer,BootstrapTrustStore(f.context,f.namespace,testProfile=upgrade)))
            assertEquals(current.binding,checkNotNull(f.selectedTicket(newer)).binding)
            store.rotate(Canonical.json.encodeToString(rotation))
            assertNull(f.selectedTicket(newer))
        }}
    }

    @Test fun realmChangeRequiresAnExactNewerSignatureAndCannotUseNormalSelection() {
        assumeTrue(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        AdminFixture().use {f -> f.worker {
            val store=f.store()
            val old=f.descriptor.copy(controlPanelOrigin="https://panel.example.invalid")
            val next=old.copy(revision=3,issuer="https://id.example.invalid/realms/member")
            val raw=f.manifest(next)
            assertTrue(runCatching {store.previewRealmChange(raw)}.isFailure)
            store.selectService(f.manifest(old))
            val saved=f.trustBytes()
            assertTrue(runCatching {store.previewService(raw)}.isFailure)
            assertTrue(runCatching {store.selectService(raw)}.isFailure)
            val change=store.previewRealmChange(raw)
            assertEquals(old,change.previous)
            assertEquals(next,change.next)
            for(bad in listOf(
                next.copy(issuer=old.issuer),next.copy(revision=1),next.copy(rootEpoch=2),
                next.copy(serviceId="another"),next.copy(apiOrigin="https://other.example.invalid"),
                next.copy(clientId="other"),next.copy(controlPanelOrigin=""),next.copy(adminBootstrap=null),
                next.copy(roots=mapOf("replacement" to old.roots.values.single())),
                next.copy(issuer="https://other.example.invalid/realms/member"),
                next.copy(issuer="https://id.example.invalid:8443/realms/member"),
                next.copy(issuer="https://id.example.invalid/realms/member/extra"),
                next.copy(issuer="https://id.example.invalid/authorize"),
                next.copy(issuer="http://id.example.invalid/realms/member"),
                next.copy(notBefore=f.now+1),next.copy(expires=f.now))) {
                assertTrue(runCatching {store.previewRealmChange(f.manifest(bad))}.isFailure)
            }
            assertTrue(runCatching {store.previewRealmChange(f.manifest(next,pair()))}.isFailure)
            assertTrue(runCatching {store.confirmRealmChange(raw,change){error("VPN resumed")}}.isFailure)
            val alternate=f.manifest(next.copy(revision=4))
            assertTrue(runCatching {store.confirmRealmChange(alternate,change){it()}}.isFailure)
            f.unchanged(saved)
            store.selectService(f.manifest(old.copy(revision=2)))
            val updated=f.trustBytes()
            assertTrue(runCatching {store.confirmRealmChange(raw,change){it()}}.isFailure)
            f.unchanged(updated)
            val fresh=store.previewRealmChange(raw)
            assertEquals(next,store.confirmRealmChange(raw,fresh){it()})
            assertEquals(next,f.store().selectedService())
            assertTrue(runCatching {store.confirmRealmChange(raw,fresh){it()}}.isFailure)
            assertTrue(runCatching {store.selectService(f.manifest(old))}.isFailure)
            assertTrue(runCatching {store.selectService(f.manifest(old.copy(revision=4)))}.isFailure)
            assertEquals(next,f.store().selectedService())
        }}
    }

    @Test fun realmChangeExpiryAtCommitDoesNotAdvanceTheFloor() {
        assumeTrue(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        AdminFixture().use {f -> f.worker {
            val store=f.store()
            store.selectService(f.manifest())
            val before=f.trustBytes()
            val next=f.descriptor.copy(revision=2,issuer="https://id.example.invalid/realms/new",expires=f.now+10)
            val raw=f.manifest(next)
            val review=store.previewRealmChange(raw)
            assertTrue(runCatching {store.confirmRealmChange(raw,review){commit->
                f.lookupNow=next.expires
                commit()
            }}.isFailure)
            assertEquals(f.descriptor,f.store().selectedService())
            f.unchanged(before)
        }}
    }

    @Test fun signedAdminDescriptorRefreshAddsRemovesAndRepairsMetadataWithoutChangingDeviceAuthority() {
        assumeTrue(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        AdminFixture().use {f -> f.worker {
            val store=f.store();val legacy=f.descriptor.copy(adminBootstrap=null)
            val ordinary=Bootstrap(legacy.serviceId,legacy.issuer,legacy.clientId,legacy.apiOrigin,legacy.roots.toMap(),
                controlPanelOrigin=legacy.controlPanelOrigin)
            val authority=Identity.bootstrapAuthority(ordinary)
            assertTrue(store.refreshAdminDescriptor(f.manifest(legacy),ordinary)) // first committed service floor, metadata absent.
            assertNull(store.adminDiscovery(ordinary))
            val root=store.adaptiveAuthorityFingerprint();assertNotNull(root)
            val enriched=legacy.copy(revision=2,adminBootstrap=f.metadata)
            val raw=f.manifest(enriched)
            assertTrue(store.refreshAdminDescriptor(raw,ordinary))
            val first=checkNotNull(store.adminDiscovery(ordinary));assertEquals(f.metadata,first.metadata)
            val cache=f.caches().single();val older=cache.readBytes();val committed=f.journal.readBytes()
            assertTrue(cache.delete());assertNull(store.adminDiscovery(ordinary))
            assertTrue(store.refreshAdminDescriptor(raw,ordinary)) // exact signed floor repairs availability only.
            assertArrayEquals(committed,f.journal.readBytes())
            assertEquals(first.binding,checkNotNull(store.adminDiscovery(ordinary)).binding)
            assertEquals(root,store.adaptiveAuthorityFingerprint())
            val removed=legacy.copy(revision=3)
            assertTrue(store.refreshAdminDescriptor(f.manifest(removed),ordinary));assertTrue(f.caches().isEmpty())
            assertNull(store.adminDiscovery(ordinary))
            cache.writeBytes(older)
            val removedBytes=f.trustBytes()
            assertNull(store.adminDiscovery(ordinary))
            assertTrue(runCatching {store.refreshAdminDescriptor(raw,ordinary)}.isFailure)
            f.unchanged(removedBytes)
            val newer=enriched.copy(revision=4,adminBootstrap=f.metadata.copy(apiOrigin="https://next-admin-api.example.invalid"))
            assertTrue(store.refreshAdminDescriptor(f.manifest(newer),ordinary))
            assertNotEquals(first.binding,checkNotNull(store.adminDiscovery(ordinary)).binding)
            assertEquals(authority,Identity.bootstrapAuthority(ordinary));assertEquals(root,store.adaptiveAuthorityFingerprint())
            val nextKey=pair();val next=TrustAnchor("admin-refresh-next",Base64.getEncoder().encodeToString(nextKey.public.encoded),2)
            val transition=RootTransition(1,"syn443-root-transition",f.anchor.id,next.id,next.spki,2,f.now,f.now,f.now+3600)
            val body=Canonical.json.encodeToJsonElement(transition)
            store.rotate(Canonical.json.encodeToString(RootRotation(
                signed(f.root,f.anchor.id,body,"syn443-root-transition+jws"),signed(nextKey,next.id,body,"syn443-root-transition+jws"))))
            val rotatedRoot=store.adaptiveAuthorityFingerprint();val rotatedBytes=f.trustBytes()
            assertNull(store.adminDiscovery(ordinary))
            assertTrue(runCatching {store.refreshAdminDescriptor(f.manifest(newer.copy(revision=5)),ordinary)}.isFailure)
            f.unchanged(rotatedBytes)
            assertTrue(store.refreshAdminDescriptor(f.manifest(newer.copy(rootEpoch=2,revision=5),nextKey,next.id),ordinary))
            assertEquals(newer.adminBootstrap,checkNotNull(store.adminDiscovery(ordinary)).metadata)
            assertEquals(rotatedRoot,store.adaptiveAuthorityFingerprint());assertEquals(authority,Identity.bootstrapAuthority(ordinary))
        }}
    }
    @Test fun adminDescriptorRefreshRejectsEveryProjectionChangeBeforeAnyFloorOrCacheWrite() {
        assumeTrue(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        AdminFixture().use {f -> f.worker {
            val store=f.store();val baseline=f.descriptor.copy(apiOrigin="https://127.0.0.1")
            val ordinary=Bootstrap(baseline.serviceId,baseline.issuer,baseline.clientId,baseline.apiOrigin,baseline.roots.toMap(),
                controlPanelOrigin=baseline.controlPanelOrigin)
            assertTrue(runCatching {store.refreshAdminDescriptor(f.manifest(baseline.copy(serviceId="foreign-service")),ordinary)}.isFailure)
            assertFalse(f.journal.exists());assertTrue(f.caches().isEmpty())
            assertTrue(store.refreshAdminDescriptor(f.manifest(baseline),ordinary))
            val root=store.adaptiveAuthorityFingerprint();val authority=Identity.bootstrapAuthority(ordinary)
            val committed=f.trustBytes()
            val other=pair();val otherSpki=Base64.getEncoder().encodeToString(other.public.encoded)
            val changes=listOf(baseline.copy(serviceId="foreign-service"),baseline.copy(issuer="https://foreign-id.example.invalid/realms/device"),
                baseline.copy(clientId="foreign-device-client"),baseline.copy(apiOrigin="https://foreign-api.example.invalid"),
                baseline.copy(roots=mapOf("online" to otherSpki)),baseline.copy(roots=mapOf("renamed-online" to baseline.roots.values.single())),
                baseline.copy(controlPanelOrigin="https://foreign-panel.example.invalid"))
            changes.forEachIndexed {index,value->
                assertTrue(runCatching {store.refreshAdminDescriptor(f.manifest(value.copy(revision=100+index.toLong())),ordinary)}.isFailure)
                f.unchanged(committed)
            }
            // The signed descriptor cannot introduce or borrow the ordinary
            // development CA field, even when a loopback bootstrap permits it.
            val higher=f.manifest(baseline.copy(revision=200))
            val withCa=ordinary.copy(tlsCaDer="synthetic-ordinary-ca").also {it.validate()}
            assertTrue(runCatching {store.refreshAdminDescriptor(higher,withCa)}.isFailure);f.unchanged(committed)
            val foreign=pair()
            assertTrue(runCatching {store.refreshAdminDescriptor(f.manifest(baseline.copy(revision=201),foreign,"foreign-root"),ordinary)}.isFailure)
            f.unchanged(committed)
            assertTrue(runCatching {store.refreshAdminDescriptor(f.manifest(baseline.copy(revision=202,expires=f.now)),ordinary)}.isFailure)
            f.unchanged(committed)
            val nextKey=pair();val next=TrustAnchor("admin-refresh-upgrade",Base64.getEncoder().encodeToString(nextKey.public.encoded),2)
            val transition=RootTransition(1,"syn443-root-transition",f.anchor.id,next.id,next.spki,2,f.now,f.now,f.now+3600)
            val body=Canonical.json.encodeToJsonElement(transition)
            val rotation=RootRotation(signed(f.root,f.anchor.id,body,"syn443-root-transition+jws"),
                signed(nextKey,next.id,body,"syn443-root-transition+jws"))
            val nextDescriptor=f.manifest(baseline.copy(rootEpoch=2,revision=300),nextKey,next.id)
            val profile=InstallationProfile(2,next,nextDescriptor,InstallationUpgrade(f.anchor,rotation))
            val pending=BootstrapTrustStore(f.context,f.namespace,testProfile=profile)
            assertNull(pending.adminDiscovery(ordinary))
            f.unchanged(committed)
            assertNull(pending.adminBootstrap(ordinary))
            f.unchanged(committed)
            assertTrue(runCatching {pending.refreshAdminDescriptor(nextDescriptor,ordinary)}.isFailure)
            f.unchanged(committed) // Lookup and fetched metadata cannot commit a pending installation root upgrade.
            assertNull(pending.adminDiscovery(ordinary))
            f.unchanged(committed)
            assertEquals(root,store.adaptiveAuthorityFingerprint());assertEquals(authority,Identity.bootstrapAuthority(ordinary))
            assertNotNull(store.adminDiscovery(ordinary))
        }}
    }
    @Test fun adminDiscoveryTicketMatchesOneVerifiedSnapshotAndLeavesDeviceJournalUnchanged() {
        assumeTrue(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        AdminFixture().use {f -> f.worker {
            val store=f.store();val manifest=f.manifest()
            val bootstrap=store.acceptDefaultDescriptor(manifest)
            val (_,floor)=BootstrapTrust.descriptor(manifest,f.anchor,ServiceFloor(),f.now)
            val direct=checkNotNull(BootstrapTrust.adminDiscovery(manifest,f.anchor,floor,bootstrap,f.now))
            val journal=f.journal.readBytes();val authority=Identity.bootstrapAuthority(bootstrap)
            val root=store.adaptiveAuthorityFingerprint()
            val ticket=checkNotNull(store.adminDiscovery(bootstrap))
            assertEquals(f.metadata,ticket.metadata);assertEquals(direct.binding,ticket.binding)
            assertEquals(ticket.binding,checkNotNull(f.store().adminDiscovery(bootstrap)).binding)
            assertEquals(ticket.metadata,store.adminBootstrap(bootstrap))
            assertEquals(authority,Identity.bootstrapAuthority(bootstrap));assertEquals(root,store.adaptiveAuthorityFingerprint())
            assertArrayEquals(journal,f.journal.readBytes())
            for(detached in listOf(bootstrap.copy(serviceId="service-b"),
                bootstrap.copy(issuer="https://other-id.example.invalid/realms/device"),
                bootstrap.copy(clientId="foreign-device-client"),bootstrap.copy(apiOrigin="https://other-api.example.invalid"),
                bootstrap.copy(controlPanelOrigin="https://other-console.example.invalid"),
                bootstrap.copy(roots=mapOf("foreign-online" to bootstrap.roots.values.single())))) {
                assertNull(store.adminDiscovery(detached));assertArrayEquals(journal,f.journal.readBytes())
            }
        }}
    }
    @Test fun signedAdminRevisionChangesDiscoveryBindingWithoutChangingDeviceIdentity() {
        assumeTrue(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        AdminFixture().use {f -> f.worker {
            val store=f.store();val bootstrap=store.acceptDefaultDescriptor(f.manifest())
            val authority=Identity.bootstrapAuthority(bootstrap);val root=store.adaptiveAuthorityFingerprint()
            val first=checkNotNull(store.adminDiscovery(bootstrap))
            // Revision itself belongs to discovery authority, even if both
            // administrative values and the ordinary device projection match.
            val sameValues=f.descriptor.copy(revision=2)
            assertEquals(bootstrap,store.acceptDefaultDescriptor(f.manifest(sameValues)))
            val journal=f.journal.readBytes();val renewed=checkNotNull(store.adminDiscovery(bootstrap))
            assertEquals(first.metadata,renewed.metadata);assertNotEquals(first.binding,renewed.binding)
            assertArrayEquals(journal,f.journal.readBytes())
            val changed=sameValues.copy(revision=3,adminBootstrap=f.metadata.copy(apiOrigin="https://other-admin-api.example.invalid"))
            assertEquals(bootstrap,store.acceptDefaultDescriptor(f.manifest(changed)))
            val current=f.journal.readBytes();val next=checkNotNull(f.store().adminDiscovery(bootstrap))
            assertEquals(changed.adminBootstrap,next.metadata);assertNotEquals(renewed.binding,next.binding)
            assertEquals(authority,Identity.bootstrapAuthority(bootstrap));assertEquals(root,store.adaptiveAuthorityFingerprint())
            assertArrayEquals(current,f.journal.readBytes())
        }}
    }
    @Test fun adminDiscoveryRejectsAbsentRemovedExpiredForeignCorruptAndRetiredRootSnapshots() {
        assumeTrue(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        AdminFixture().use {f -> f.worker {
            val store=f.store()
            val bootstrap=store.acceptDefaultDescriptor(f.manifest(f.descriptor.copy(adminBootstrap=null)))
            fun lookup(expected:Bootstrap=bootstrap):AdminDiscovery? {
                val journal=f.journal.readBytes()
                return store.adminDiscovery(expected).also {assertArrayEquals(journal,f.journal.readBytes())}
            }
            assertNull(lookup())
            val withAdmin=f.descriptor.copy(revision=2)
            val manifest=f.manifest(withAdmin)
            assertEquals(bootstrap,store.acceptDefaultDescriptor(manifest))
            assertNotNull(lookup())
            val cache=f.caches().single();val authentic=cache.readBytes();val existing=f.caches().toSet()
            val other=store.acceptDefaultDescriptor(f.manifest(withAdmin.copy(serviceId="service-b")))
            val foreign=(f.caches().toSet()-existing).single()
            foreign.writeBytes(authentic);assertNull(lookup(other)) // same key, wrong service AAD and signed floor.
            val current=f.journal.readBytes()
            cache.writeBytes(authentic.copyOf().apply {this[lastIndex]=(this[lastIndex].toInt() xor 1).toByte()})
            assertNull(lookup())
            assertEquals(bootstrap,store.acceptDefaultDescriptor(manifest));assertArrayEquals(current,f.journal.readBytes())
            cache.writeBytes(ByteArray(8193));assertNull(lookup())
            assertEquals(bootstrap,store.acceptDefaultDescriptor(manifest));assertArrayEquals(current,f.journal.readBytes())
            f.lookupNow=withAdmin.expires
            assertNull(lookup())
            val removed=withAdmin.copy(revision=3,expires=f.now+7200,adminBootstrap=null)
            assertEquals(bootstrap,store.acceptDefaultDescriptor(f.manifest(removed)));assertNull(lookup())
            cache.writeBytes(authentic) // authentic older floor must not be a fallback after removal.
            assertNull(lookup())
            val restored=removed.copy(revision=4,adminBootstrap=f.metadata)
            assertEquals(bootstrap,store.acceptDefaultDescriptor(f.manifest(restored)))
            val beforeRoot=checkNotNull(lookup())
            val next=pair();val nextAnchor=TrustAnchor("admin-fixture-next",Base64.getEncoder().encodeToString(next.public.encoded),2)
            val transition=RootTransition(1,"syn443-root-transition",f.anchor.id,nextAnchor.id,nextAnchor.spki,2,f.now,f.now,f.now+7200)
            val body=Canonical.json.encodeToJsonElement(transition)
            val rotation=RootRotation(signed(f.root,f.anchor.id,body,"syn443-root-transition+jws"),
                signed(next,nextAnchor.id,body,"syn443-root-transition+jws"))
            store.rotate(Canonical.json.encodeToString(rotation));assertNull(lookup())
            val fresh=restored.copy(rootEpoch=2,revision=5)
            assertEquals(bootstrap,store.acceptDefaultDescriptor(f.manifest(fresh,next,nextAnchor.id)))
            val ticket=checkNotNull(lookup());assertEquals(f.metadata,ticket.metadata)
            assertNotEquals(beforeRoot.binding,ticket.binding)
        }}
    }
    @Test fun adminDescriptorCacheIsEncryptedProjectionBoundAndIndependentOfDeviceAuthority() {
        assumeTrue(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        AdminFixture().use {f -> f.worker {
            val store=f.store()
            val manifest=f.manifest()
            val bootstrap=store.acceptDefaultDescriptor(manifest)
            val authority=Identity.bootstrapAuthority(bootstrap)
            val journal=f.journal.readBytes()
            val rootIdentity=store.adaptiveAuthorityFingerprint()
            assertEquals(f.metadata,store.adminBootstrap(bootstrap))
            assertEquals(f.metadata,f.store().adminBootstrap(bootstrap))
            val cache=f.caches().single();val bytes=cache.readBytes()
            assertFalse(bytes.toString(Charsets.ISO_8859_1).contains(f.metadata.issuer))
            assertFalse(bytes.toString(Charsets.ISO_8859_1).contains(manifest))
            for(detached in listOf(bootstrap.copy(serviceId="service-b"),bootstrap.copy(issuer="https://other-id.example.invalid/realms/device"),
                bootstrap.copy(clientId="foreign-device-client"),bootstrap.copy(apiOrigin="https://other-api.example.invalid"),
                bootstrap.copy(controlPanelOrigin="https://other-console.example.invalid"),
                bootstrap.copy(roots=mapOf("foreign-online" to bootstrap.roots.values.single())))) {
                assertNull(store.adminBootstrap(detached))
            }
            assertArrayEquals(journal,f.journal.readBytes())
            val changed=f.descriptor.copy(revision=2,adminBootstrap=f.metadata.copy(issuer="https://other-admin.example.invalid/realms/control"))
            val stillDevice=store.acceptDefaultDescriptor(f.manifest(changed))
            assertEquals(bootstrap,stillDevice);assertEquals(authority,Identity.bootstrapAuthority(stillDevice))
            assertEquals(rootIdentity,store.adaptiveAuthorityFingerprint())
            assertEquals(changed.adminBootstrap,store.adminBootstrap(bootstrap))
            val before=f.caches().toSet()
            val other=store.acceptDefaultDescriptor(f.manifest(changed.copy(serviceId="service-b")))
            val otherCache=(f.caches().toSet()-before).single()
            otherCache.writeBytes(cache.readBytes()) // same AES key, foreign service AAD/floor.
            assertNull(store.adminBootstrap(other));assertEquals(changed.adminBootstrap,store.adminBootstrap(bootstrap))
        }}
    }
    @Test fun removedAdminMetadataAndCacheReplayCannotBypassCommittedRevisionOrRetiredRoot() {
        assumeTrue(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        AdminFixture().use {f -> f.worker {
            val store=f.store();val first=f.manifest()
            val bootstrap=store.acceptDefaultDescriptor(first)
            val cache=f.caches().single();val old=cache.readBytes()
            val removed=store.acceptDefaultDescriptor(f.manifest(f.descriptor.copy(revision=2,adminBootstrap=null)))
            assertEquals(bootstrap,removed);assertNull(store.adminBootstrap(removed));assertTrue(f.caches().isEmpty())
            val committed=f.journal.readBytes()
            cache.writeBytes(old)
            assertNull(f.store().adminBootstrap(bootstrap));assertArrayEquals(committed,f.journal.readBytes())
            assertTrue(runCatching {store.acceptDefaultDescriptor(first)}.isFailure)
            val fresh=f.manifest(f.descriptor.copy(revision=3))
            assertEquals(bootstrap,store.acceptDefaultDescriptor(fresh));assertEquals(f.metadata,store.adminBootstrap(bootstrap))
            val current=f.journal.readBytes();val cipher=cache.readBytes()
            cache.writeBytes(cipher.copyOf().apply {this[lastIndex]=(this[lastIndex].toInt() xor 1).toByte()})
            assertNull(store.adminBootstrap(bootstrap));assertArrayEquals(current,f.journal.readBytes())
            assertEquals(bootstrap,store.acceptDefaultDescriptor(fresh)) // same-floor cache repair changes no device journal.
            assertArrayEquals(current,f.journal.readBytes());assertEquals(f.metadata,store.adminBootstrap(bootstrap))
            val next=pair();val nextAnchor=TrustAnchor("admin-fixture-next",Base64.getEncoder().encodeToString(next.public.encoded),2)
            val transition=RootTransition(1,"syn443-root-transition",f.anchor.id,nextAnchor.id,nextAnchor.spki,2,f.now,f.now,f.now+3600)
            val body=Canonical.json.encodeToJsonElement(transition)
            val rotation=RootRotation(signed(f.root,f.anchor.id,body,"syn443-root-transition+jws"),
                signed(next,nextAnchor.id,body,"syn443-root-transition+jws"))
            store.rotate(Canonical.json.encodeToString(rotation))
            assertNull(store.adminBootstrap(bootstrap))
            val updated=f.manifest(f.descriptor.copy(rootEpoch=2,revision=4),next,nextAnchor.id)
            assertEquals(bootstrap,store.acceptDefaultDescriptor(updated));assertEquals(f.metadata,store.adminBootstrap(bootstrap))
        }}
    }
    @Test fun adminCacheExpiryAbsenceAndOversizeFailClosedWithoutChangingDeviceJournal() {
        assumeTrue(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        AdminFixture().use {f -> f.worker {
            assertTrue(runCatching {BootstrapTrustStore(f.context,f.namespace+"-bad",testAdminNow={f.now})}.isFailure)
            val store=f.store()
            val legacy=store.acceptDefaultDescriptor(f.manifest(f.descriptor.copy(adminBootstrap=null)))
            assertNull(store.adminBootstrap(legacy));assertTrue(f.caches().isEmpty())
            val bootstrap=store.acceptDefaultDescriptor(f.manifest(f.descriptor.copy(revision=2)))
            val before=f.journal.readBytes();val cache=f.caches().single()
            f.lookupNow=f.now-3600 // committed signed issuance floor clamps the fixture clock.
            assertEquals(f.metadata,store.adminBootstrap(bootstrap))
            f.lookupNow=f.descriptor.expires
            assertNull(store.adminBootstrap(bootstrap));assertArrayEquals(before,f.journal.readBytes())
            val renewed=f.manifest(f.descriptor.copy(revision=3,expires=f.now+7200))
            assertEquals(bootstrap,store.acceptDefaultDescriptor(renewed));assertEquals(f.metadata,store.adminBootstrap(bootstrap))
            val active=f.journal.readBytes()
            cache.writeBytes(ByteArray(8193))
            assertNull(store.adminBootstrap(bootstrap));assertArrayEquals(active,f.journal.readBytes())
            assertEquals(bootstrap,store.acceptDefaultDescriptor(renewed));assertArrayEquals(active,f.journal.readBytes())
            assertEquals(f.metadata,store.adminBootstrap(bootstrap))
        }}
    }
    @Test fun installationUpgradeCommitsBothSignaturesAndKeepsTheRevisionFloor() {
        assumeTrue(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        val context=InstrumentationRegistry.getInstrumentation().targetContext
        val namespace="test-upgrade-"+UUID.randomUUID().toString().replace("-","").take(20)
        val file=File(context.noBackupFilesDir,"$namespace.bin")
        val freshNamespace="$namespace-new"
        val freshFile=File(context.noBackupFilesDir,"$freshNamespace.bin")
        val oldKey=pair();val nextKey=pair();val online=pair()
        fun spki(key:KeyPair)=Base64.getEncoder().encodeToString(key.public.encoded)
        val old=TrustAnchor("root-old",spki(oldKey),1)
        val next=TrustAnchor("root-new",spki(nextKey),2)
        val now=System.currentTimeMillis()/1000
        fun manifest(anchor:TrustAnchor,key:KeyPair,revision:Long):String {
            val descriptor=ServiceDescriptor(1,"syn443-client-bootstrap",anchor.epoch,revision,"service-a",
                "https://id.example.invalid/realms/test","syn443-android","https://api.example.invalid",
                mapOf("online" to spki(online)),now,now,now+3600)
            return signed(key,anchor.id,Canonical.json.encodeToJsonElement(descriptor),"syn443-bootstrap+jws")
        }
        fun rotation(issued:Long,expiry:Long):RootRotation {
            val transition=RootTransition(1,"syn443-root-transition",old.id,next.id,next.spki,2,issued,issued,expiry)
            val body=Canonical.json.encodeToJsonElement(transition)
            return RootRotation(signed(oldKey,old.id,body,"syn443-root-transition+jws"),
                signed(nextKey,next.id,body,"syn443-root-transition+jws"))
        }
        val prior=InstallationProfile(1,old,manifest(old,oldKey,2))
        val proof=rotation(now,now+3600)
        val upgraded=InstallationProfile(2,next,manifest(next,nextKey,3),InstallationUpgrade(old,proof))
        val expired=InstallationUpgrade(old,rotation(now-3600,now-1))
        val executor=Executors.newSingleThreadExecutor()
        try {
            executor.submit {
                fun store(profile:InstallationProfile)=BootstrapTrustStore(context,namespace,testProfile=profile)
                assertEquals("service-a",store(prior).defaultBootstrap().serviceId)
                val original=file.readBytes()
                for(invalid in listOf(upgraded.copy(upgrade=expired),upgraded.copy(service=prior.service),
                    upgraded.copy(service=manifest(next,nextKey,2)),
                    upgraded.copy(upgrade=InstallationUpgrade(old,proof.copy(next=proof.previous))))) {
                    assertTrue(runCatching {store(invalid).defaultBootstrap()}.isFailure)
                    assertArrayEquals(original,file.readBytes())
                }
                assertEquals("service-a",store(upgraded).defaultBootstrap().serviceId)
                val migrated=file.readBytes()
                assertFalse(original.contentEquals(migrated))
                assertEquals("service-a",store(upgraded).defaultBootstrap().serviceId)
                assertArrayEquals(migrated,file.readBytes())
                assertTrue(runCatching {store(prior).defaultBootstrap()}.isFailure)
                assertArrayEquals(migrated,file.readBytes())
                val refreshed=InstallationProfile(1,next,manifest(next,nextKey,4))
                assertEquals("service-a",store(refreshed).defaultBootstrap().serviceId)
                assertEquals("service-a",BootstrapTrustStore(context,freshNamespace,
                    testProfile=upgraded.copy(upgrade=expired)).defaultBootstrap().serviceId)
            }.get(20,TimeUnit.SECONDS)
        }finally{executor.shutdownNow();file.delete();freshFile.delete()}
    }
    @Test fun floorsPersistAcrossRecreationAndCorruptionNeverResetsToInstallationRoot(){
        assumeTrue(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        val context=InstrumentationRegistry.getInstrumentation().targetContext
        val namespace="test-trust-"+UUID.randomUUID().toString().replace("-","").take(20)
        val root=pair();val online=pair();val anchor=TrustAnchor("test-root",Base64.getEncoder().encodeToString(root.public.encoded),1)
        val now=System.currentTimeMillis()/1000
        fun service(revision:Long,trust:TrustAnchor=anchor)=
            ServiceDescriptor(1,"syn443-client-bootstrap",trust.epoch,revision,"service-a","https://id.example.invalid/realms/test","syn443-android","https://api.example.invalid",
                mapOf("online" to Base64.getEncoder().encodeToString(online.public.encoded)),now,now,now+3600)
        fun descriptor(revision:Long,signer:KeyPair=root,trust:TrustAnchor=anchor)=
            signed(signer,trust.id,Canonical.json.encodeToJsonElement(service(revision,trust)),"syn443-bootstrap+jws")
        fun link(revision:Long,signer:KeyPair=root,trust:TrustAnchor=anchor):String {
            val value=service(revision,trust)
            val manifest=descriptor(revision,signer,trust)
            fun url(s:String)=URLEncoder.encode(s,"UTF-8")
            return "syn443://enroll/v1?service=service-a&origin="+url(value.apiOrigin)+"&code="+Identity.random()+"&bootstrap="+url(manifest)
        }
        val executor=Executors.newSingleThreadExecutor()
        try {
            val first=link(1);val second=link(2)
            executor.submit {
                val store=BootstrapTrustStore(context,namespace,anchor)
                assertEquals(service(1).issuer,store.acceptDefaultDescriptor(descriptor(1)).issuer)
                assertEquals(1L,store.preview(first).floor.revision)
                assertEquals(2L,store.accept(second).floor.revision)
                val reopened=BootstrapTrustStore(context,namespace,anchor)
                try {reopened.preview(first);fail("bootstrap rollback accepted")}catch(_:IllegalArgumentException){}
                try {reopened.acceptDefaultDescriptor(descriptor(1));fail("default descriptor rollback accepted")}catch(_:IllegalArgumentException){}
                assertEquals(2L,reopened.accept(second).floor.revision)
                val next=pair();val nextAnchor=TrustAnchor("test-root-next",Base64.getEncoder().encodeToString(next.public.encoded),2)
                val transition=RootTransition(1,"syn443-root-transition",anchor.id,nextAnchor.id,nextAnchor.spki,2,now,now,now+3600)
                val payload=Canonical.json.encodeToJsonElement(transition)
                val rotation=RootRotation(signed(root,anchor.id,payload,"syn443-root-transition+jws"),signed(next,nextAnchor.id,payload,"syn443-root-transition+jws"))
                reopened.rotate(Canonical.json.encodeToString(rotation))
                val third=link(3,next,nextAnchor)
                assertEquals(3L,BootstrapTrustStore(context,namespace,anchor).accept(third).floor.revision)
                val unrelated=TrustAnchor("unrelated",Base64.getEncoder().encodeToString(pair().public.encoded),1)
                try {BootstrapTrustStore(context,namespace,unrelated).acceptDefaultDescriptor(descriptor(3,next,nextAnchor));fail("old rotation crossed installations")}catch(_:IllegalArgumentException){}
                try {reopened.preview(link(4));fail("retired installation root accepted")}catch(_:IllegalArgumentException){}
                val file=File(context.noBackupFilesDir,"$namespace.bin")
                val raw=file.readBytes();assertFalse(raw.toString(Charsets.ISO_8859_1).contains("api.example.invalid"))
                file.writeBytes(raw.copyOf().apply {this[lastIndex]=(this[lastIndex].toInt() xor 1).toByte()})
                try {BootstrapTrustStore(context,namespace,anchor).preview(third);fail("corruption reset trust")}catch(_:Exception){}
            }.get(20,TimeUnit.SECONDS)
        }finally{executor.shutdownNow();File(context.noBackupFilesDir,"$namespace.bin").delete()}
    }
}
