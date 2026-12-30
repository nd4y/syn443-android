package io.syn443.android.vpn

import android.content.Context
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import io.syn443.identity.*
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import io.syn443.policy.TrustedTime
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@Serializable private data class TrustRecord(val revision:Long=0,val anchor:TrustAnchor,
    val floors:Map<String,ServiceFloor> = emptyMap(),val timeFloor:Long=0,val installationHash:String="",
    val selectedService:String="",val selectedAuthority:String="") {
    override fun toString()="TrustRecord([redacted])"
}
@Serializable private data class RetainedAdminDescriptor(val floor:ServiceFloor,val manifest:String) {
    override fun toString()="RetainedAdminDescriptor([redacted])"
}

/** Controller worker only. Corruption is a blocked state, never a fresh install.
 * The installation asset is public and cannot be replaced by an incoming URI.
 * Root/floor state survives logout and is excluded from Android backup. */
class BootstrapTrustStore(private val context:Context,private val namespace:String="installation-trust-v1",
    private val testAnchor:TrustAnchor?=null,private val testProfile:InstallationProfile?=null,
    private val testAdminNow:(()->Long)?=null) {
    private val file:AtomicFile
    init {
        require(namespace.matches(Regex("[a-z0-9-]{1,48}")))
        if(testAnchor!=null || testProfile!=null)require((testAnchor==null || testProfile==null) &&
            io.syn443.android.BuildConfig.DEBUG && namespace.startsWith("test-") && android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        // Only the existing synthetic emulator trust fixture may override this
        // metadata lookup clock. Device admission and VPN lease clocks stay real.
        if(testAdminNow!=null)require(testAnchor!=null || testProfile!=null)
        file=AtomicFile(File(context.noBackupFilesDir,"$namespace.bin"))
    }
    companion object {
        private val lock=Any()
        private const val alias="syn443-bootstrap-trust-v1"
        private const val adminCacheLimit=8192
        private val realmPath=Regex("/realms/[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
        internal fun sameOriginRealmChange(previous:String,next:String):Boolean {
            val a=Identity.https(previous)
            val b=Identity.https(next)
            return a.rawAuthority==b.rawAuthority && a.rawPath!=b.rawPath &&
                realmPath.matches(a.rawPath) && realmPath.matches(b.rawPath)
        }
    }
    private val installationProfile by lazy {
        testProfile?:io.syn443.android.BuildConfig.INSTALLATION_PROFILE.takeIf {testAnchor==null && it.isNotEmpty()}
            ?.let(BootstrapTrust::installationProfile)
    }
    private fun worker(){check(Looper.myLooper()!=Looper.getMainLooper() && !Thread.currentThread().name.startsWith("Binder:"))}
    private fun aad()="SYN443-BOOTSTRAP-TRUST-1\n$namespace".toByteArray(Charsets.US_ASCII)
    private fun adminFile(service:String):AtomicFile {
        require(service.matches(Regex("[A-Za-z0-9_-]{1,64}")))
        val id=Identity.hash(service.toByteArray(Charsets.US_ASCII))
        return AtomicFile(File(context.noBackupFilesDir,"$namespace-admin-$id.bin"))
    }
    private fun adminAAD(service:String)="SYN443-ADMIN-DESCRIPTOR-1\n$namespace\n$service".toByteArray(Charsets.US_ASCII)
    private fun key(create:Boolean):SecretKey {
        val store=KeyStore.getInstance("AndroidKeyStore").apply {load(null)}
        (store.getKey(alias,null) as? SecretKey)?.let {return it};check(create)
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(false).build())
        }.generateKey()
    }
    private fun bounded(input:java.io.InputStream,limit:Int):ByteArray=input.use {
        val bytes=ByteArray(limit+1);var count=0
        while(count<bytes.size){val n=it.read(bytes,count,bytes.size-count);if(n<0)break;check(n>0);count+=n}
        require(count<=limit);bytes.copyOf(count).also {bytes.fill(0)}
    }
    private fun installed()=testAnchor?:installationProfile?.anchor?:
        Canonical.json.decodeFromString<TrustAnchor>(Policy.utf8(bounded(context.assets.open("installation-trust.json"),4096)))
    private fun installationHash(anchor:TrustAnchor)=Identity.hash(
        Canonical.encode(Canonical.parse(Canonical.json.encodeToString(anchor))).toByteArray(Charsets.UTF_8))
    private fun validate(record:TrustRecord,installation:TrustAnchor) {
        BootstrapTrust.validateAnchor(installation);BootstrapTrust.validateAnchor(record.anchor)
        require(record.revision in 0..9_007_199_254_740_991L && record.anchor.epoch>=installation.epoch && record.timeFloor>=0 && record.floors.size<=32)
        if(record.anchor.epoch==installation.epoch)require(record.anchor.copy(lastTransition="")==installation)
        if(record.installationHash.isNotEmpty())require(record.installationHash==installationHash(installation))
        else if(installationProfile!=null)require(record.anchor==installation)
        require(record.selectedService.length<=BootstrapTrust.MAX_MANIFEST &&
            if(record.selectedService.isEmpty())record.selectedAuthority.isEmpty()
            else record.selectedAuthority.matches(Regex("[A-Za-z0-9_-]{43}")))
        record.floors.forEach {(id,floor)->require(id==floor.serviceId && id.matches(Regex("[A-Za-z0-9_-]{1,64}")) &&
            floor.revision in 1..9_007_199_254_740_991L && floor.hash.matches(Regex("[A-Za-z0-9_-]{43}")))}
    }
    internal fun registeredRealmTrust():Pair<TrustAnchor,Long> {
        worker()
        return synchronized(lock) {
            val record=read()
            record.anchor to maxOf(record.timeFloor,System.currentTimeMillis()/1000)
        }
    }
    private fun read():TrustRecord {
        val installation=installed().also(BootstrapTrust::validateAnchor)
        val record=readRecord()?:return TrustRecord(anchor=installation)
        val profile=installationProfile
        val upgrade=profile?.upgrade
        if(upgrade==null || record.installationHash==installationHash(installation)) {
            validate(record,installation)
            return record
        }
        validate(record,upgrade.previousAnchor)
        val now=maxOf(System.currentTimeMillis()/1000,record.timeFloor)
        val next=BootstrapTrust.advance(upgrade.rotation,record.anchor,now)
        require(next.copy(lastTransition="")==installation)
        val (descriptor,floor)=defaultDescriptor(checkNotNull(profile).service,record.copy(anchor=next),now)
        val committed=write(record.copy(revision=Math.addExact(record.revision,1),anchor=next,
            floors=record.floors+(floor.serviceId to floor),timeFloor=maxOf(record.timeFloor,descriptor.issuedAt)))
        retainAdminDescriptor(profile.service,descriptor,floor)
        return committed
    }
    private fun storedBytes(target:AtomicFile,limit:Int,readOnly:Boolean):ByteArray? {
        val base=target.baseFile
        if(readOnly) {
            // AtomicFile.openRead may restore a backup or delete an interrupted write.
            // Only ordinary trust operations may recover either file.
            if(!base.isFile || File(base.path+".bak").exists() || File(base.path+".new").exists())return null
            return bounded(base.inputStream(),limit)
        }
        if(!base.exists() && !File(base.path+".bak").exists() && !File(base.path+".new").exists())return null
        return bounded(target.openRead(),limit)
    }
    private fun readRecord(readOnly:Boolean=false):TrustRecord? {
        val bytes=storedBytes(file,65_536,readOnly) ?: return null
        require(bytes.size>=30 && bytes[0]==1.toByte())
        val plain=try {Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE,key(false),GCMParameterSpec(128,bytes.copyOfRange(1,13)));updateAAD(aad());doFinal(bytes.copyOfRange(13,bytes.size))
        }}finally {bytes.fill(0)}
        return try {Canonical.json.decodeFromString<TrustRecord>(Policy.utf8(plain))}finally{plain.fill(0)}
    }
    private fun write(record:TrustRecord,guard:((()->Unit)->Unit)={it()}):TrustRecord {
        val installation=installed()
        val bound=record.copy(installationHash=installationHash(installation))
        validate(bound,installation)
        val plain=Canonical.encode(Canonical.parse(Canonical.json.encodeToString(bound))).toByteArray(Charsets.UTF_8)
        require(plain.size<=65_000)
        val data=try {Cipher.getInstance("AES/GCM/NoPadding").run {init(Cipher.ENCRYPT_MODE,key(true));updateAAD(aad());byteArrayOf(1)+iv+doFinal(plain)}}finally{plain.fill(0)}
        // Keep Keystore operations outside the short controller admission fence.
        try {
            guard {
                val output=file.startWrite()
                try {output.write(data);file.finishWrite(output)}catch(e:Exception){file.failWrite(output);throw e}
            }
        }finally{data.fill(0)}
        require(readRecord()==bound)
        return bound
    }
    /** The committed floor is authoritative. This optional cache is written
     * afterwards, so an interrupted/missing write can only remove admin metadata
     * availability. It cannot change a valid device bootstrap or its journal. */
    private fun retainAdminDescriptor(raw:String,descriptor:ServiceDescriptor,floor:ServiceFloor) {
        try {
            require(floor.serviceId==descriptor.serviceId && raw.length in 1..BootstrapTrust.MAX_MANIFEST)
            val target=adminFile(descriptor.serviceId)
            if(descriptor.adminBootstrap==null) {target.delete();return}
            val plain=Canonical.encode(Canonical.parse(Canonical.json.encodeToString(RetainedAdminDescriptor(floor,raw))))
                .toByteArray(Charsets.UTF_8)
            val data=try {
                require(plain.size<=adminCacheLimit-29)
                Cipher.getInstance("AES/GCM/NoPadding").run {
                    init(Cipher.ENCRYPT_MODE,key(false));updateAAD(adminAAD(descriptor.serviceId));byteArrayOf(1)+iv+doFinal(plain)
                }
            }finally {plain.fill(0)}
            try {
                val output=target.startWrite()
                try {output.write(data);target.finishWrite(output)}catch(e:Exception){target.failWrite(output);throw e}
            }finally {data.fill(0)}
        }catch(_:Exception) {
            // The next reader requires the exact current committed floor and
            // full signed projection. An old/partial cache is never a fallback.
        }
    }
    private fun readAdminDescriptor(service:String,readOnly:Boolean=false):RetainedAdminDescriptor? {
        val bytes=storedBytes(adminFile(service),adminCacheLimit,readOnly) ?: return null
        val plain=try {
            require(bytes.size>=30 && bytes[0]==1.toByte())
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE,key(false),GCMParameterSpec(128,bytes.copyOfRange(1,13)));updateAAD(adminAAD(service))
                doFinal(bytes.copyOfRange(13,bytes.size))
            }
        }finally {bytes.fill(0)}
        return try {Canonical.json.decodeFromString<RetainedAdminDescriptor>(Policy.utf8(plain))}finally {plain.fill(0)}
    }
    private fun deviceBootstrap(descriptor:ServiceDescriptor)=
        Bootstrap(descriptor.serviceId,descriptor.issuer,descriptor.clientId,descriptor.apiOrigin,
            descriptor.roots.toMap(),controlPanelOrigin=descriptor.controlPanelOrigin).also {it.validate()}

    /** Worker-only ticket from one locked root/floor/cache snapshot. This
     * authenticates discovery, not an administrative grant or session. */
    internal fun adminDiscovery(expected:Bootstrap):AdminDiscovery? {
        worker()
        return synchronized(lock) {try {
            expected.validate()
            val state=adminStateWithoutUpgrade()
            val current=state.floors[expected.serviceId] ?: return@synchronized null
            val retained=readAdminDescriptor(expected.serviceId) ?: return@synchronized null
            require(retained.floor==current && retained.manifest.length in 1..BootstrapTrust.MAX_MANIFEST)
            val now=maxOf(testAdminNow?.invoke() ?: (System.currentTimeMillis()/1000),state.timeFloor)
            BootstrapTrust.adminDiscovery(retained.manifest,state.anchor,current,expected,now)
        }catch(_:Exception){null}}
    }
    /** Compatibility projection only. Device Bootstrap and its authority are unchanged. */
    internal fun adminBootstrap(expected:Bootstrap):AdminBootstrap?=adminDiscovery(expected)?.metadata

    internal class TrialBootstrap(
        val anchor:TrustAnchor, val floor:ServiceFloor, val descriptor:String,
        val anchorHash:String, val serviceAuthority:String,
    ) {
        override fun toString()="TrialBootstrap([redacted])"
    }

    /** Observe only committed trust. A preview, packaged default or pending installation
     * upgrade cannot stand in for the exact retained descriptor of the logged-in device. */
    internal fun localTrialBootstrap(expected:Bootstrap,lowerMs:Long,upperMs:Long):TrialBootstrap? {
        worker()
        return synchronized(lock) {trialBootstrapLocked(expected,lowerMs,upperMs)}
    }

    internal fun localTrialBootstrapCurrent(
        expected:Bootstrap,lowerMs:Long,upperMs:Long,snapshot:TrialBootstrap,
    ):Boolean {
        worker()
        return synchronized(lock) {
            val current=trialBootstrapLocked(expected,lowerMs,upperMs) ?: return@synchronized false
            current.anchor==snapshot.anchor && current.floor==snapshot.floor &&
                current.descriptor==snapshot.descriptor && current.anchorHash==snapshot.anchorHash &&
                current.serviceAuthority==snapshot.serviceAuthority
        }
    }

    private fun trialBootstrapLocked(expected:Bootstrap,lowerMs:Long,upperMs:Long):TrialBootstrap? {
        return try {
            require(lowerMs in 1..upperMs && upperMs<=TrustedTime.MAX)
            val device=expected.copy(roots=expected.roots.toMap())
            require(device.tlsCaDer.isEmpty() && device.apiOrigin==device.controlPanelOrigin)
            Identity.controlOrigin(device.apiOrigin)
            val authority=Identity.bootstrapAuthority(device)
            val state=readRecord(readOnly=true) ?: return null
            val installation=installed()
            validate(state,installation)
            require(state.installationHash==installationHash(installation) && lowerMs/1000>=state.timeFloor)
            val floor=state.floors[device.serviceId] ?: return null
            val retained=readAdminDescriptor(device.serviceId,readOnly=true) ?: return null
            require(retained.floor==floor)
            // Match LocalTrialPreflight.Evidence.authority at both trusted time bounds.
            fun discovery(ms:Long)=checkNotNull(BootstrapTrust.adminDiscovery(
                retained.manifest,state.anchor,floor,device,ms/1000))
            val first=discovery(lowerMs)
            val last=discovery(upperMs)
            require(first.binding==last.binding && first.metadata==last.metadata &&
                first.metadata.apiOrigin==device.apiOrigin)
            // The witness hashes the live four-field anchor, including lastTransition.
            TrialBootstrap(state.anchor,floor,retained.manifest,installationHash(state.anchor),authority)
        }catch(_:Exception){null}
    }

    /** Administrative lookup and refresh cannot drive an installation upgrade.
     * A pending upgrade must first pass the existing ordinary trust flow. */
    private fun adminStateWithoutUpgrade():TrustRecord {
        val installation=installed().also(BootstrapTrust::validateAnchor)
        return (readRecord()?:TrustRecord(anchor=installation)).also {validate(it,installation)}
    }
    /** Signed metadata-only publication. Reject every ordinary projection
     * difference before committing a floor, advancing time or touching cache. */
    internal fun refreshAdminDescriptor(raw:String,expected:Bootstrap):Boolean {
        worker()
        val owned=expected.copy(roots=expected.roots.toMap()).also {it.validate()}
        return synchronized(lock) {
            val state=adminStateWithoutUpgrade()
            val now=maxOf(System.currentTimeMillis()/1000,state.timeFloor)
            val (descriptor,floor)=defaultDescriptor(raw,state,now)
            require(deviceBootstrap(descriptor)==owned)
            val timeFloor=maxOf(state.timeFloor,descriptor.issuedAt)
            if(floor!=state.floors[floor.serviceId] || timeFloor!=state.timeFloor)
                write(state.copy(revision=Math.addExact(state.revision,1),
                    floors=state.floors+(floor.serviceId to floor),timeFloor=timeFloor,
                    selectedService=if(state.selectedAuthority.isNotEmpty() && state.selectedAuthority==authority(descriptor))
                        raw else state.selectedService))
            retainAdminDescriptor(raw,descriptor,floor)
            true
        }
    }
    fun preview(raw:String):AuthenticatedInvite {worker();return synchronized(lock){
        val state=read();val link=BootstrapTrust.parse(raw)
        BootstrapTrust.authenticate(raw,state.anchor,state.floors[link.serviceId]?:ServiceFloor(),maxOf(System.currentTimeMillis()/1000,state.timeFloor))
    }}
    fun accept(raw:String):AuthenticatedInvite {worker();return synchronized(lock){
        val state=read();val link=BootstrapTrust.parse(raw)
        val verified=BootstrapTrust.authenticate(raw,state.anchor,state.floors[link.serviceId]?:ServiceFloor(),maxOf(System.currentTimeMillis()/1000,state.timeFloor))
        require(verified.floor.serviceId in state.floors || state.floors.size<32)
        val next=state.copy(revision=Math.addExact(state.revision,1),floors=state.floors+(verified.floor.serviceId to verified.floor),timeFloor=maxOf(state.timeFloor,verified.descriptor.issuedAt))
        write(next);retainAdminDescriptor(link.manifest,verified.descriptor,verified.floor);verified
    }}

    // Keep the signed service and its anti-rollback floor in the same encrypted
    // transaction. No browser token, claim, new anchor or user identity is imported.
    private fun authority(descriptor:ServiceDescriptor):String {
        val b=deviceBootstrap(descriptor)
        return Identity.hash(Canonical.encode(Canonical.parse(Canonical.json.encodeToString(b)))
            .toByteArray(Charsets.UTF_8))
    }
    private fun profileNow(state:TrustRecord)=maxOf(testAdminNow?.invoke() ?: (System.currentTimeMillis()/1000),state.timeFloor)
    private fun checkedService(raw:String,state:TrustRecord,now:Long=profileNow(state)):Pair<ServiceDescriptor,ServiceFloor> {
        require(installationProfile==null)
        val result=defaultDescriptor(raw,state,now)
        require(state.selectedAuthority.isEmpty() || state.selectedAuthority==authority(result.first))
        return result
    }
    internal fun previewService(raw:String):ServiceDescriptor {
        worker()
        return synchronized(lock) {checkedService(raw,adminStateWithoutUpgrade()).first}
    }
    internal fun selectService(raw:String):ServiceDescriptor {
        worker()
        return synchronized(lock) {
            val state=adminStateWithoutUpgrade()
            val (descriptor,floor)=checkedService(raw,state)
            write(state.copy(revision=Math.addExact(state.revision,1),selectedService=raw,
                selectedAuthority=authority(descriptor),floors=state.floors+(floor.serviceId to floor),
                timeFloor=maxOf(state.timeFloor,descriptor.issuedAt)))
            retainAdminDescriptor(raw,descriptor,floor)
            descriptor
        }
    }
    internal data class RealmChange(
        val previous:ServiceDescriptor,val next:ServiceDescriptor,val floor:ServiceFloor,
        val previousFloor:ServiceFloor,val trustRevision:Long,val anchor:TrustAnchor,
    ) {
        override fun toString()="RealmChange([redacted])"
    }
    // A strict alternative to ordinary selection, never an exception to its authority pin.
    private fun checkedRealmChange(raw:String,state:TrustRecord):RealmChange {
        require(installationProfile==null && state.selectedService.isNotEmpty())
        val (old,prior)=checkedService(state.selectedService,state)
        require(prior==state.floors[old.serviceId] && state.selectedAuthority==authority(old))
        val (next,floor)=defaultDescriptor(raw,state,profileNow(state))
        require(next.revision>old.revision && sameOriginRealmChange(old.issuer,next.issuer))
        require(old.copy(issuer=next.issuer,revision=next.revision,issuedAt=next.issuedAt,
            notBefore=next.notBefore,expires=next.expires)==next)
        return RealmChange(old,next,floor,prior,state.revision,state.anchor)
    }
    internal fun previewRealmChange(raw:String):RealmChange {
        worker()
        return synchronized(lock) {checkedRealmChange(raw,adminStateWithoutUpgrade())}
    }
    internal fun confirmRealmChange(raw:String,expected:RealmChange,guard:((()->Unit)->Unit)):ServiceDescriptor {
        worker()
        return synchronized(lock) {
            val state=adminStateWithoutUpgrade()
            val change=checkedRealmChange(raw,state)
            require(expected==change)
            val next=change.next
            write(state.copy(revision=Math.addExact(state.revision,1),selectedService=raw,
                selectedAuthority=authority(next),floors=state.floors+(next.serviceId to change.floor),
                timeFloor=maxOf(state.timeFloor,next.issuedAt))) {commit->
                guard {
                    val now=profileNow(state)
                    require(now in next.notBefore until next.expires && now in change.previous.notBefore until change.previous.expires)
                    commit()
                }
            }
            retainAdminDescriptor(raw,next,change.floor)
            next
        }
    }
    /** No ordinary session is required. Only the exact saved selection can
     * supply metadata, never a default profile, a preview or a newer cache. */
    internal fun selectedAdminDiscovery(expected:ServiceDescriptor):AdminDiscovery? {
        worker()
        return synchronized(lock) {try {
            require(installationProfile==null)
            val state=readRecord(readOnly=true) ?: return@synchronized null
            validate(state,installed())
            require(state.selectedService.isNotEmpty() && state.selectedAuthority.isNotEmpty())
            val now=profileNow(state)
            val (selected,floor)=checkedService(state.selectedService,state,now)
            require(selected==expected && selected.controlPanelOrigin.isNotEmpty() && selected.adminBootstrap!=null)
            require(state.floors[selected.serviceId]==floor)
            val retained=readAdminDescriptor(selected.serviceId,readOnly=true) ?: return@synchronized null
            require(retained.floor==floor && retained.manifest==state.selectedService)
            BootstrapTrust.adminDiscovery(retained.manifest,state.anchor,floor,deviceBootstrap(selected),now)
        }catch(_:Exception){null}}
    }
    internal fun selectedService():ServiceDescriptor {
        worker()
        return synchronized(lock) {
            val state=adminStateWithoutUpgrade()
            require(state.selectedService.isNotEmpty())
            val (d,floor)=checkedService(state.selectedService,state)
            require(floor==state.floors[d.serviceId])
            d
        }
    }
    fun defaultBootstrap():Bootstrap = installationProfile?.let {acceptDefaultDescriptor(it.service)}
        ?: deviceBootstrap(selectedService())

    /** Worker-only semantic root identity. Store revision, descriptor floors
     * and trusted-time refreshes are deliberately not part of this stamp.
     * Missing persisted trust is not evidence of stable root continuity. */
    internal fun adaptiveAuthorityFingerprint():String? {
        worker()
        return synchronized(lock) {
            if(!file.baseFile.exists() && !File(file.baseFile.path+".bak").exists() && !File(file.baseFile.path+".new").exists())return@synchronized null
            val state=read()
            val anchor=Canonical.encode(Canonical.parse(Canonical.json.encodeToString(state.anchor)))
            Policy.hash("syn443/adaptive-bootstrap-authority/v1\n"+anchor+"\n"+installationHash(installed()))
        }
    }

    private fun defaultDescriptor(raw:String,state:TrustRecord,now:Long):Pair<ServiceDescriptor,ServiceFloor> {
        val (descriptor,floor)=BootstrapTrust.descriptor(raw,state.anchor,ServiceFloor(),now)
        installationProfile?.upgrade?.previousAnchor?.let {require(it.spki !in descriptor.roots.values)}
        val previous=state.floors[floor.serviceId]
        require(if(previous==null) state.floors.size<32 else floor==previous || floor.revision>previous.revision)
        return descriptor to floor
    }

    internal fun acceptDefaultDescriptor(raw:String):Bootstrap {
        worker()
        return synchronized(lock) {
            val state=read()
            val now=maxOf(System.currentTimeMillis()/1000,state.timeFloor)
            val (descriptor,floor)=defaultDescriptor(raw,state,now)
            val bootstrap=deviceBootstrap(descriptor)
            if(floor!=state.floors[floor.serviceId])write(state.copy(revision=Math.addExact(state.revision,1),
                floors=state.floors+(floor.serviceId to floor),timeFloor=maxOf(state.timeFloor,descriptor.issuedAt)))
            retainAdminDescriptor(raw,descriptor,floor)
            bootstrap
        }
    }
    fun rotate(raw:String) {worker();require(raw.toByteArray(Charsets.UTF_8).size<=16_384);synchronized(lock){
        val state=read();val rotation=Canonical.json.decodeFromString<RootRotation>(Canonical.encode(Identity.objectJSON(raw)))
        val next=BootstrapTrust.advance(rotation,state.anchor,maxOf(System.currentTimeMillis()/1000,state.timeFloor))
        if(next!=state.anchor)write(state.copy(revision=Math.addExact(state.revision,1),anchor=next))
    }}
}
