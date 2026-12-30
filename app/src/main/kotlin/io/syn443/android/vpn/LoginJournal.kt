package io.syn443.android.vpn

import android.content.Context
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import io.syn443.identity.Identity
import io.syn443.identity.LoginIntent
import io.syn443.identity.LoginPhase
import io.syn443.identity.LoginRecovery
import io.syn443.identity.AssignmentState
import io.syn443.identity.AssignmentIdentity
import io.syn443.identity.OfflineReauthContinuation
import io.syn443.identity.LoginPayload
import io.syn443.identity.CapabilityNegotiation
import java.nio.ByteBuffer
import io.syn443.policy.Policy
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.decodeFromStream
import java.io.ByteArrayInputStream
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

enum class LoginStorageFailure { STALE, UNAVAILABLE, CORRUPT, WRONG_THREAD }
class LoginStorageException(val reason:LoginStorageFailure):Exception(reason.name)

/**
 * Public intent is the cancellation fence. Crypto runs outside its short lock; only bounded
 * AtomicFile writes hold it. A normal new login commits the intent first. Reauthentication
 * and realm changes stage both old and new ciphertexts until the intent selects the new one.
 * One process owns this journal, like StateStore; it must not be opened by a native host process.
 */
@OptIn(ExperimentalSerializationApi::class)
class LoginJournal private constructor(context:Context,private val namespace:String,
    private val testBeforeOfflineReauthWrite:((LoginPhase)->Unit)?,
    private val testBeforeRealmIntent:(()->Unit)?=null) {
    constructor(context:Context,namespace:String="device-login-v1"):this(context,namespace,null)

    companion object {
        internal fun isolatedWithOfflineWriteFault(context:Context,namespace:String,beforeWrite:(LoginPhase)->Unit):LoginJournal {
            require(io.syn443.android.BuildConfig.DEBUG && namespace.matches(Regex("test-[a-z0-9-]{1,40}")))
            return LoginJournal(context,namespace,beforeWrite)
        }

        internal fun isolatedWithRealmWriteFault(context:Context,namespace:String,beforeIntent:()->Unit):LoginJournal {
            require(io.syn443.android.BuildConfig.DEBUG && namespace.matches(Regex("test-[a-z0-9-]{1,40}")))
            return LoginJournal(context,namespace,null,beforeIntent)
        }

        private const val maximum=65_536
        private const val assignmentMaximum=2_097_152
        private const val assignmentLimit=assignmentMaximum+29
        private const val pairHeader=1+4+43+43
        private const val approvalWireBytes=30
        private const val expiryWireBytes=1+12+8+16
        private const val keyAlias="syn443-auth-store-v1"
        private val intentLock=Any()
        // Per-instance tokens stay non-transferable. Two handles that point
        // at the same files must nevertheless observe each other's writes.
        // Weak keys hold no Context or account data and are used under intentLock.
        private class JournalFence(val directory:File) {
            @Volatile var token=Any()
        }
        private val liveFences=java.util.WeakHashMap<JournalFence,Unit>()
        private val cryptoLock=Any()
        private fun worker() {
            if(Looper.myLooper()==Looper.getMainLooper() || Thread.currentThread().name.startsWith("Binder:"))
                throw LoginStorageException(LoginStorageFailure.WRONG_THREAD)
        }
        private inline fun <T> guarded(block:()->T):T = try {block()}
            catch(e:LoginStorageException) {throw e}
            catch(_:Exception) {throw LoginStorageException(LoginStorageFailure.UNAVAILABLE)}
        private fun key(create:Boolean):SecretKey = synchronized(cryptoLock) {
            val store=KeyStore.getInstance("AndroidKeyStore").apply {load(null)}
            (store.getKey(keyAlias,null) as? SecretKey)?.let {return@synchronized it}
            check(create)
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore").apply {
                init(KeyGenParameterSpec.Builder(keyAlias,KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setUserAuthenticationRequired(false).build())
            }.generateKey()
        }
    }
    private val directory:File
    private val intent:AtomicFile
    private val protected:AtomicFile
    private val previousProtected:AtomicFile
    private val assignment:AtomicFile
    private val subscriptionExpiry:AtomicFile
    private val offlineReauth:AtomicFile
    private class CapabilityApproval(val file:AtomicFile,val purpose:String,val version:Byte)
    private val adaptiveXMux:CapabilityApproval
    private val cellularDetection:CapabilityApproval
    private val httpsBody:CapabilityApproval
    private val restrictedNetBird:CapabilityApproval
    private val storageFence:JournalFence
    private val diagnosticFence:Any get()=storageFence.token
    private fun invalidateFencesLocked() {
        for(fence in liveFences.keys)if(fence.directory==directory)fence.token=Any()
    }
    init {
        require(namespace.matches(Regex("[a-z0-9-]{1,48}")))
        directory=File(context.noBackupFilesDir,"login/$namespace")
        storageFence=JournalFence(directory)
        synchronized(intentLock) { liveFences[storageFence]=Unit }
        intent=AtomicFile(File(directory,"intent.json"));protected=AtomicFile(File(directory,"protected.bin"))
        assignment=AtomicFile(File(directory,"assignment.bin"))
        subscriptionExpiry=AtomicFile(File(directory,"subscription-expiry.bin"))
        offlineReauth=AtomicFile(File(directory,"offline-reauth.bin"))
        previousProtected=AtomicFile(File(directory,"protected.previous.bin"))
        adaptiveXMux=CapabilityApproval(AtomicFile(File(directory,"adaptive-xmux.bin")),"SYN443-XMUX-CAPABILITY-1",1)
        cellularDetection=CapabilityApproval(AtomicFile(File(directory,"cellular-detection.bin")),"SYN443-CELLULAR-DETECTION-CAPABILITY-2",2)
        restrictedNetBird=CapabilityApproval(AtomicFile(File(directory,"netbird-restricted.bin")),"SYN443-NETBIRD-RESTRICTED-1",4)
        httpsBody=CapabilityApproval(AtomicFile(File(directory,"https-body.bin")),"SYN443-HTTPS-BODY-CAPABILITY-1",3)
    }
    class Prepared internal constructor(internal val generation:Long,internal val authority:String,
        internal val namespace:String,internal val data:ByteArray) : AutoCloseable {
        val hash=Identity.hash(data)
        internal var closed=false
        override fun close() {synchronized(this) {closed=true;data.fill(0)}}
        override fun toString()="PreparedLogin([redacted])"
    }
    private fun exists(file:AtomicFile)=file.baseFile.exists() || File(file.baseFile.path+".bak").exists() || File(file.baseFile.path+".new").exists()
    private fun read(file:AtomicFile,limit:Int):ByteArray = file.openRead().use {input->
        val size=input.channel.size()
        if(size<0 || size>limit)throw LoginStorageException(LoginStorageFailure.CORRUPT)
        val bytes=ByteArray(size.toInt());var count=0;var complete=false
        try {
            while(count<bytes.size) {
                val n=input.read(bytes,count,bytes.size-count)
                if(n<=0)throw LoginStorageException(LoginStorageFailure.CORRUPT)
                count+=n
            }
            if(input.read()!=-1)throw LoginStorageException(LoginStorageFailure.CORRUPT)
            complete=true;bytes
        } finally {if(!complete)bytes.fill(0)}
    }
    private fun write(file:AtomicFile,bytes:ByteArray) {
        check(directory.isDirectory || directory.mkdirs())
        val output=file.startWrite()
        try {output.write(bytes);file.finishWrite(output)} catch(e:Exception) {file.failWrite(output);throw e}
    }
    private fun snapshotLocked():LoginIntent {
        if(!exists(intent)) {
            if(exists(protected) || exists(previousProtected) || exists(assignment))throw LoginStorageException(LoginStorageFailure.CORRUPT)
            return LoginIntent()
        }
        return try {LoginRecovery.decode(Policy.utf8(read(intent,maximum))).also {
            if(it.phase==LoginPhase.SIGNED_OUT && (exists(protected) || exists(previousProtected) || exists(assignment)))throw LoginStorageException(LoginStorageFailure.CORRUPT)
        }}
            catch(_:Exception) {throw LoginStorageException(LoginStorageFailure.CORRUPT)}
    }
    fun snapshot():LoginIntent = guarded {synchronized(intentLock) {snapshotLocked()}}
    fun isCurrent(expected:LoginIntent):Boolean = guarded {synchronized(intentLock) {snapshotLocked()==expected}}
    internal fun captureDiagnosticFence(expected:LoginIntent):Any = guarded {synchronized(intentLock) {
        requireCurrent(expected)
        diagnosticFence
    }}
    internal fun ownsDiagnosticFence(fence:Any):Boolean = diagnosticFence===fence
    private fun requireCurrent(expected:LoginIntent) {
        if(snapshotLocked()!=expected)throw LoginStorageException(LoginStorageFailure.STALE)
    }
    private fun aad(generation:Long,authority:String)="SYN443-LOGIN-1\n$namespace\n$generation\n$authority".toByteArray(Charsets.US_ASCII)
    /** No disk mutation. A stale crypto result is disposable and cannot recreate a retired session. */
    fun prepare(expected:LoginIntent,json:String):Prepared = guarded {
        worker();LoginRecovery.validate(expected)
        require(expected.phase !in setOf(LoginPhase.SIGNED_OUT,LoginPhase.RETIRING))
        Identity.objectJSON(json)
        synchronized(intentLock) {requireCurrent(expected)}
        val plain=json.toByteArray(Charsets.UTF_8)
        val cipher=Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE,key(true));updateAAD(aad(expected.generation,expected.authority))
        }
        try {Prepared(expected.generation,expected.authority,namespace,byteArrayOf(1)+cipher.iv+cipher.doFinal(plain))}
        finally {plain.fill(0)}
    }
    private fun encrypted(file:AtomicFile,hash:String):ByteArray? {
        if(!exists(file))return null
        val bytes=runCatching {read(file,maximum+29)}.getOrNull() ?: return null
        if(bytes.size in 30..maximum+29 && bytes[0]==1.toByte() && Identity.hash(bytes)==hash)return bytes
        bytes.fill(0)
        return null
    }
    private fun encrypted(hash:String):ByteArray = encrypted(protected,hash) ?: encrypted(previousProtected,hash)
        ?: throw LoginStorageException(LoginStorageFailure.CORRUPT)
    /** CAS and public metadata only on the controller thread; no Keystore operation under this lock. */
    fun commit(expected:LoginIntent,next:LoginIntent,prepared:Prepared?=null):LoginIntent = guarded {
        val raw=LoginRecovery.encode(next).toByteArray(Charsets.UTF_8);require(raw.size<=maximum)
        require(next.revision==expected.revision+1 && next.generation in expected.generation..expected.generation+1)
        synchronized(intentLock) {
            requireCurrent(expected)
            invalidateFencesLocked()
            // Retirement acknowledgement follows successful erasure, including a retry after I/O
            // failure. Cancel itself still persists its generation before attempting erasure.
            if(next.phase==LoginPhase.SIGNED_OUT)eraseLocked()
            if(prepared==null) {
                require(next.protectedHash==expected.protectedHash || next.protectedHash.isEmpty())
                write(intent,raw)
            } else synchronized(prepared) {
                require(!prepared.closed && prepared.generation==next.generation && prepared.authority==next.authority &&
                    prepared.namespace==namespace && prepared.hash==next.protectedHash)
                if(next.reauthRevision>0) {
                    // Keep the old ciphertext addressable until the intent
                    // commits the new hash. A crash cannot erase the binding.
                    val backup=encrypted(previousProtected,expected.protectedHash)
                    if(backup==null) {
                        val old=encrypted(expected.protectedHash)
                        try {write(previousProtected,old)} finally {old.fill(0)}
                        (encrypted(previousProtected,expected.protectedHash)
                            ?: throw LoginStorageException(LoginStorageFailure.CORRUPT)).fill(0)
                    } else backup.fill(0)
                    write(protected,prepared.data)
                    (encrypted(protected,prepared.hash) ?: throw LoginStorageException(LoginStorageFailure.CORRUPT)).fill(0)
                    write(intent,raw)
                } else {
                    write(intent,raw)
                    write(protected,prepared.data)
                }
            }
            if(next.protectedHash.isEmpty())eraseLocked()
            // AtomicFile.finishWrite logs some platform I/O errors. Independently read back both files.
            if(snapshotLocked()!=next)throw LoginStorageException(LoginStorageFailure.CORRUPT)
            if(next.protectedHash.isNotEmpty())encrypted(next.protectedHash).fill(0)
            if(prepared!=null && next.reauthRevision>0)previousProtected.delete()
            next
        }
    }
    /** Decrypt outside intent lock and fence again after Keystore returns. No stale plaintext escapes. */
    fun readProtected(expected:LoginIntent):String = guarded {
        worker()
        val bytes=synchronized(intentLock) {
            requireCurrent(expected)
            if(expected.protectedHash.isEmpty())throw LoginStorageException(LoginStorageFailure.CORRUPT)
            encrypted(expected.protectedHash)
        }
        val plain=try {
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE,key(false),GCMParameterSpec(128,bytes.copyOfRange(1,13)))
                updateAAD(aad(expected.generation,expected.authority));doFinal(bytes.copyOfRange(13,bytes.size))
            }
        } catch(_:Exception) {throw LoginStorageException(LoginStorageFailure.CORRUPT)} finally {bytes.fill(0)}
        try {
            synchronized(intentLock) {requireCurrent(expected)}
            Policy.utf8(plain).also {Identity.objectJSON(it)}
        } finally {plain.fill(0)}
    }

    private fun capabilityApprovalAad(receipt:CapabilityApproval,expected:LoginIntent) =
        ("${receipt.purpose}\n$namespace\n" +
            "${expected.generation}\n${expected.authority}\n${expected.deviceId}\n${expected.thumbprint}\n" +
            "${expected.sessionGeneration}\n${expected.protectedHash}").toByteArray(Charsets.US_ASCII)

    private fun LoginIntent.canUseCapabilityApproval(): Boolean =
        phase in setOf(LoginPhase.PROVISIONING, LoginPhase.POLICY_CACHED, LoginPhase.REFRESHING) &&
            deviceId.isNotEmpty() && protectedHash.isNotEmpty()

    // The legacy credential commit wins even if this optional receipt cannot be stored.
    // A missed write leaves the new client able to re-observe server approval using that session.
    private fun retainCapabilityApproval(receipt:CapabilityApproval,expected:LoginIntent):Boolean = guarded {
        worker()
        require(expected.canUseCapabilityApproval())
        val wire=try {
            val cipher=Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE,key(false))
            cipher.updateAAD(capabilityApprovalAad(receipt,expected))
            byteArrayOf(receipt.version)+cipher.iv+cipher.doFinal(byteArrayOf(receipt.version))
        } catch(_:Exception) {return@guarded false}
        try {
            synchronized(intentLock) {
                requireCurrent(expected)
                try {
                    write(receipt.file,wire)
                    val written=read(receipt.file,wire.size)
                    try {written.contentEquals(wire)} finally {written.fill(0)}
                } catch(_:Exception) {false}
            }
        } finally {wire.fill(0)}
    }

    private fun hasCapabilityApproval(receipt:CapabilityApproval,expected:LoginIntent):Boolean = guarded {
        worker()
        val wire=synchronized(intentLock) {
            requireCurrent(expected)
            if(!expected.canUseCapabilityApproval() || !exists(receipt.file))return@guarded false
            try {read(receipt.file,approvalWireBytes)} catch(_:Exception) {return@guarded false}
        }
        val valid=try {
            if(wire.size!=approvalWireBytes || wire[0]!=receipt.version)false
            else Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE,key(false),GCMParameterSpec(128,wire.copyOfRange(1,13)))
                updateAAD(capabilityApprovalAad(receipt,expected))
                val marker=doFinal(wire,13,wire.size-13)
                try {marker.size==1 && marker[0]==receipt.version} finally {marker.fill(0)}
            }
        } catch(_:Exception) {false} finally {wire.fill(0)}
        synchronized(intentLock) {requireCurrent(expected)}
        valid
    }

    internal fun retainAdaptiveXMux(expected:LoginIntent)=retainCapabilityApproval(adaptiveXMux,expected)
    internal fun hasAdaptiveXMux(expected:LoginIntent)=hasCapabilityApproval(adaptiveXMux,expected)
    internal fun retainCellularDetection(expected:LoginIntent)=retainCapabilityApproval(cellularDetection,expected)
    internal fun hasCellularDetection(expected:LoginIntent)=hasCapabilityApproval(cellularDetection,expected)
    internal fun retainHTTPSBody(expected:LoginIntent)=retainCapabilityApproval(httpsBody,expected)
    internal fun hasHTTPSBody(expected:LoginIntent)=hasCapabilityApproval(httpsBody,expected)

    // One more separately sealed receipt rather than changing the login wire
    // format. A partial write never grants either path or the paired header.
    private fun hasRestrictedPrerequisites(s:LoginIntent):Boolean =
        hasAdaptiveXMux(s) && hasHTTPSBody(s) && hasCellularDetection(s)
    internal fun retainRestrictedNetBird(s:LoginIntent):Boolean =
        hasRestrictedPrerequisites(s) && retainCapabilityApproval(restrictedNetBird,s) && hasRestrictedNetBird(s)
    internal fun hasRestrictedNetBird(s:LoginIntent):Boolean =
        hasCapabilityApproval(restrictedNetBird,s) && hasRestrictedPrerequisites(s)

    private fun offlineReauthAad(expected: LoginIntent) = ("SYN443-OFFLINE-REAUTH-1\n$namespace\n" +
        "${expected.generation}\n${expected.authority}\n${expected.ownerTag}\n${expected.deviceId}\n${expected.thumbprint}\n" +
        "${expected.reauthRevision}\n${expected.protectedHash}").toByteArray(Charsets.US_ASCII)

    internal fun stageOfflineReauth(expected: LoginIntent, successor: LoginIntent, value: OfflineReauthContinuation) = guarded {
        worker()
        LoginRecovery.validate(successor)
        require(successor.generation == expected.generation && successor.revision == expected.revision + 1 &&
            successor.authority == expected.authority && successor.thumbprint == expected.thumbprint &&
            successor.deviceId == expected.deviceId && successor.ownerTag == expected.ownerTag &&
            successor.phase in setOf(LoginPhase.BROWSER, LoginPhase.NEEDS_REAUTH))
        val plain = value.encode().toByteArray(Charsets.UTF_8)
        val wire = try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, key(false)); updateAAD(offlineReauthAad(successor))
            }
            byteArrayOf(1) + cipher.iv + cipher.doFinal(plain)
        } finally { plain.fill(0) }
        try {
            synchronized(intentLock) {
                requireCurrent(expected)
                testBeforeOfflineReauthWrite?.invoke(successor.phase)
                write(offlineReauth, wire)
                val stored = read(offlineReauth, wire.size)
                try { check(stored.contentEquals(wire)) } finally { stored.fill(0) }
            }
        } finally { wire.fill(0) }
    }

    internal fun readOfflineReauth(expected: LoginIntent): OfflineReauthContinuation? = guarded {
        worker()
        require(expected.phase in setOf(LoginPhase.BROWSER, LoginPhase.NEEDS_REAUTH))
        val wire = synchronized(intentLock) {
            requireCurrent(expected)
            if (!exists(offlineReauth)) return@guarded null
            read(offlineReauth, 4096 + 29)
        }
        val plain = try {
            require(wire.size in 30..(4096 + 29) && wire[0] == 1.toByte())
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, wire.copyOfRange(1, 13)))
                updateAAD(offlineReauthAad(expected)); doFinal(wire, 13, wire.size - 13)
            }
        } catch (_: Exception) {
            throw LoginStorageException(LoginStorageFailure.CORRUPT)
        } finally { wire.fill(0) }
        try {
            val value = OfflineReauthContinuation.decode(Policy.utf8(plain))
            synchronized(intentLock) { requireCurrent(expected) }
            value
        } finally { plain.fill(0) }
    }

    internal fun clearOfflineReauth(expected: LoginIntent) = guarded { synchronized(intentLock) {
        requireCurrent(expected)
        offlineReauth.delete()
        check(!exists(offlineReauth))
    } }

    /** Only an already registered OIDC device, with its callback consumed, may migrate.
     * The browser attempt still belongs to the old authority until the public intent CAS. */
    private fun realmIdentity(expected:LoginIntent):AssignmentIdentity {
        LoginRecovery.validate(expected)
        require(expected.phase==LoginPhase.EXCHANGING && expected.method=="oidc" &&
            expected.reauthRevision>0 && expected.maybeRegistered && expected.deviceId.isNotEmpty())
        return AssignmentIdentity(expected.authority,expected.generation,expected.deviceId,expected.thumbprint)
    }

    internal fun readRealmAssignment(expected:LoginIntent):AssignmentState? = guarded {
        readAssignment(expected,realmIdentity(expected))?.also {require(matchesReceipt(expected,it))}
    }

    private fun matchesReceipt(s:LoginIntent,state:AssignmentState):Boolean {
        val desired=state.journal.desired ?: return false
        return desired.isNotEmpty() && s.policyHash==Identity.hash(desired.toByteArray(Charsets.UTF_8))
    }

    /** Caller stopped the runtime and checked the identity transfer, session and signed policy.
     * No key is created here. Both prior slots survive every write up to the final intent.
     * The next ordinary assignment write naturally drops the unused transition slot. */
    internal fun commitRealm(expected:LoginIntent,next:LoginIntent,value:LoginPayload,state:AssignmentState,
                             subscriptionUntilMs:Long?=null):LoginIntent = guarded {
        worker()
        realmIdentity(expected)
        require(next.phase==LoginPhase.POLICY_CACHED && next.sessionGeneration==0L &&
            next.revision==Math.addExact(expected.revision,1L) && next.authority!=expected.authority &&
            next.ownerTag!=expected.ownerTag && next==expected.copy(phase=next.phase,revision=next.revision,
                authority=next.authority,ownerTag=next.ownerTag,sessionGeneration=0,policyHash=next.policyHash,
                protectedHash=next.protectedHash))
        val old=LoginPayload.decode(readProtected(expected),expected)
        require(old.pending!=null && old.bootstrap.copy(issuer=value.bootstrap.issuer)==value.bootstrap &&
            BootstrapTrustStore.sameOriginRealmChange(old.bootstrap.issuer,value.bootstrap.issuer))
        val caps=checkNotNull(value.advertisedCapabilities)
        require(!CapabilityNegotiation.hasRestrictedAvailability(caps))
        val sidecars=setOf(Policy.ROUTE_XHTTP_XMUX,CapabilityNegotiation.CELLULAR_DETECTION,Policy.ROUTE_HTTPS_BODY)
        val durable=value.copy(advertisedCapabilities=caps.filterNot {it in sidecars}.sorted())
        var priorCipherHash=""
        val prior=checkNotNull(readAssignment(expected,realmIdentity(expected)){priorCipherHash=Identity.hash(it)})
        require(matchesReceipt(expected,prior) && matchesReceipt(next,state))
        val before=prior.journal
        val after=state.journal
        require(after.floor>=before.floor && after.epoch>=before.epoch && after.maxRevision>=before.maxRevision &&
            after.floor<=after.maxRevision && (after.maxRevision>before.maxRevision || after.desired==before.desired))

        val plain=durable.encode().toByteArray(Charsets.UTF_8)
        val wire=try {
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE,key(false))
                updateAAD(aad(next.generation,next.authority))
                byteArrayOf(1)+iv+doFinal(plain)
            }
        }finally {plain.fill(0)}
        val target=next.copy(protectedHash=Identity.hash(wire))
        try {
            value.requireBound(target)
            durable.requireBound(target)
            require(state.identity==assignmentIdentity(target) && state.time!=null)
            val raw=LoginRecovery.encode(target).toByteArray(Charsets.UTF_8)
            require(raw.size<=maximum)
            sealAssignment(target,state,create=false,subscriptionUntilMs=subscriptionUntilMs).use {staged->
                synchronized(intentLock) {
                    requireCurrent(expected)
                    invalidateFencesLocked()
                    stageRealmAssignment(expected,target,staged.data,priorCipherHash)
                    val previous=encrypted(expected.protectedHash)
                    try {
                        // A prior interrupted attempt can already have its only old copy here.
                        val backup=encrypted(previousProtected,expected.protectedHash)
                        if(backup==null)write(previousProtected,previous) else backup.fill(0)
                        (encrypted(previousProtected,expected.protectedHash)
                            ?: throw LoginStorageException(LoginStorageFailure.CORRUPT)).fill(0)
                    }finally {previous.fill(0)}
                    write(protected,wire)
                    (encrypted(protected,target.protectedHash)
                        ?: throw LoginStorageException(LoginStorageFailure.CORRUPT)).fill(0)
                    testBeforeRealmIntent?.invoke()
                    write(intent,raw)
                    if(snapshotLocked()!=target)throw LoginStorageException(LoginStorageFailure.CORRUPT)
                    // The old authority still selects its own slot until the intent commits.
                    storeExpiry(staged)
                    previousProtected.delete()
                }
            }
        }finally {wire.fill(0)}
        // Recreate only approvals observed in this session. Old receipts cannot pass
        // their AAD check. A missed optional write requires normal renegotiation.
        if(Policy.ROUTE_XHTTP_XMUX in caps)retainAdaptiveXMux(target)
        if(CapabilityNegotiation.CELLULAR_DETECTION in caps)retainCellularDetection(target)
        if(Policy.ROUTE_HTTPS_BODY in caps)retainHTTPSBody(target)
        synchronized(intentLock) {requireCurrent(target)}
        target
    }

    // v2 = tag, old length, two fixed-width AAD hashes, two ordinary v1 AEAD records.
    // The hashes select a single slot. Only its original authenticated AAD authorizes it.
    private fun assignmentSelector(login:LoginIntent)=Identity.hash(assignmentAad(login)).toByteArray(Charsets.US_ASCII)
    private fun stageRealmAssignment(old:LoginIntent,next:LoginIntent,newBytes:ByteArray,expectedHash:String) {
        val oldBytes=selectedAssignment(old)
        try {
            require(Identity.hash(oldBytes)==expectedHash)
            val pair=ByteBuffer.allocate(pairHeader+oldBytes.size+newBytes.size)
                .put(2.toByte()).putInt(oldBytes.size).put(assignmentSelector(old)).put(assignmentSelector(next))
                .put(oldBytes).put(newBytes).array()
            try {write(assignment,pair)} finally {pair.fill(0)}
            for((s,want) in listOf(old to oldBytes,next to newBytes)) {
                val actual=selectedAssignment(s)
                try {
                    if(!actual.contentEquals(want))throw LoginStorageException(LoginStorageFailure.CORRUPT)
                }finally {actual.fill(0)}
            }
        }finally {oldBytes.fill(0)}
    }
    private fun selectedAssignment(expected:LoginIntent):ByteArray {
        val wire=read(assignment,pairHeader+2*assignmentLimit)
        if(wire.size in 30..assignmentLimit && wire[0]==1.toByte())return wire
        try {
            if(wire.size<pairHeader+60 || wire[0]!=2.toByte())throw LoginStorageException(LoginStorageFailure.CORRUPT)
            val buffer=ByteBuffer.wrap(wire)
            buffer.get()
            val oldSize=buffer.int
            if(oldSize !in 30..assignmentLimit || wire.size-pairHeader-oldSize !in 30..assignmentLimit)
                throw LoginStorageException(LoginStorageFailure.CORRUPT)
            val first=ByteArray(43)
            val second=ByteArray(43)
            buffer.get(first).get(second)
            val selector=assignmentSelector(expected)
            val split=pairHeader+oldSize
            if(first.contentEquals(second) || wire[pairHeader]!=1.toByte() || wire[split]!=1.toByte())
                throw LoginStorageException(LoginStorageFailure.CORRUPT)
            return when {
                selector.contentEquals(first)->wire.copyOfRange(pairHeader,split)
                selector.contentEquals(second)->wire.copyOfRange(split,wire.size)
                else->throw LoginStorageException(LoginStorageFailure.CORRUPT)
            }
        }finally {wire.fill(0)}
    }

    /** Optional display evidence only. Keep the canonical v1 assignment readable by older APKs. */
    internal class AssignmentSnapshot(val state:AssignmentState,val subscriptionUntilMs:Long?) {
        override fun toString()="AssignmentSnapshot([redacted])"
    }
    internal class SubscriptionExpiry(val untilMs:Long,val wire:ByteArray) {
        override fun toString()="SubscriptionExpiry([redacted])"
    }

    private fun expiryAad(login:LoginIntent,state:AssignmentState,recordHash:String):ByteArray {
        require(matchesReceipt(login,state))
        val j=state.journal
        require(when(j.phase) {
            "prepared","applying" -> j.candidate==j.desired
            "committed","degraded" -> j.candidate==null && j.active==j.desired
            else -> false
        })
        return ("SYN443-SUBSCRIPTION-EXPIRY-1\n$namespace\n" +
            "${login.generation}\n${login.authority}\n${login.deviceId}\n${login.thumbprint}\n" +
            "${login.ownerTag}\n${login.reauthRevision}\n${login.policyHash}\n" +
            "${j.activationGeneration}\n$recordHash").toByteArray(Charsets.US_ASCII)
    }
    private fun sealExpiry(login:LoginIntent,state:AssignmentState,recordHash:String,untilMs:Long):SubscriptionExpiry? {
        if(untilMs<=0L)return null
        val raw=ByteBuffer.allocate(8).putLong(untilMs).array()
        return try {
            val aad=expiryAad(login,state,recordHash)
            val cipher=Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE,key(false))
            cipher.updateAAD(aad)
            val wire=byteArrayOf(1)+cipher.iv+cipher.doFinal(raw)
            require(wire.size==expiryWireBytes)
            SubscriptionExpiry(untilMs,wire)
        } catch(_:Exception) {null} finally {raw.fill(0)}
    }
    // Caller checks the current intent and assignment fence after this worker-only read.
    // On carry, verify the old marker against the incoming envelope and activation too.
    private fun readExpiry(login:LoginIntent,state:AssignmentState,recordHash:String?=null):Long? {
        return try {
            val (wire,prior)=synchronized(intentLock) {
                requireCurrent(login)
                if(!exists(subscriptionExpiry))return null
                val marker=read(subscriptionExpiry,expiryWireBytes)
                marker to if(recordHash==null)selectedAssignment(login) else null
            }
            try {
                require(wire.size==expiryWireBytes && wire[0]==1.toByte())
                val hash=recordHash ?: Identity.hash(checkNotNull(prior))
                val aad=expiryAad(login,state,hash)
                val cipher=Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE,key(false),GCMParameterSpec(128,wire,1,12))
                cipher.updateAAD(aad)
                val raw=cipher.doFinal(wire,13,wire.size-13)
                try {ByteBuffer.wrap(raw).long.takeIf {it>0L}} finally {raw.fill(0)}
            } finally {wire.fill(0);prior?.fill(0)}
        } catch(_:Exception) {null}
    }
    // Called under intentLock after the selected assignment is durable. A crash or
    // failed optional write leaves the previous marker bound to the old ciphertext.
    private fun storeExpiry(prepared:PreparedAssignment) {
        try {
            val marker=prepared.expiry
            if(marker==null)subscriptionExpiry.delete() else write(subscriptionExpiry,marker.wire)
        } catch(_:Exception) { /* The assignment has already committed. */ }
    }

    class PreparedAssignment internal constructor(internal val identity:AssignmentIdentity,
        internal val namespace:String,internal val data:ByteArray,internal val fence:Any,
        sealExpiry:(String)->SubscriptionExpiry?):AutoCloseable {
        internal var closed=false
        internal val hash=Identity.hash(data)
        internal val expiry=sealExpiry(hash)
        internal val subscriptionUntilMs:Long? get()=expiry?.untilMs
        override fun close() {synchronized(this) {closed=true;data.fill(0);expiry?.wire?.fill(0)}}
        override fun toString()="PreparedAssignment([redacted])"
    }
    private fun assignmentIdentity(expected:LoginIntent):AssignmentIdentity {
        LoginRecovery.validate(expected)
        require(expected.phase in setOf(LoginPhase.PROVISIONING,LoginPhase.POLICY_CACHED,LoginPhase.REFRESHING))
        return AssignmentIdentity(expected.authority,expected.generation,expected.deviceId,expected.thumbprint)
    }
    private fun assignmentAad(expected:LoginIntent)=("SYN443-ASSIGNMENT-1\n$namespace\n"+
        "${expected.generation}\n${expected.authority}\n${expected.deviceId}\n${expected.thumbprint}").toByteArray(Charsets.US_ASCII)
    /** Separate bounded ciphertext: activation snapshots must not inflate the credential record. */
    fun prepareAssignment(expected:LoginIntent,value:AssignmentState):PreparedAssignment =
        prepareAssignment(expected,value,expected)
    internal fun prepareAssignment(expected:LoginIntent,value:AssignmentState,target:LoginIntent,
                                   subscriptionUntilMs:Long?=null,carrySubscriptionExpiry:Boolean=false):PreparedAssignment = guarded {
        worker();val identity=assignmentIdentity(expected);require(value.identity==identity && value.time!=null)
        require(assignmentIdentity(target)==identity && target.ownerTag==expected.ownerTag &&
            target.reauthRevision==expected.reauthRevision)
        val fence=captureDiagnosticFence(expected)
        // A delivery without a verified expiry never inherits an earlier receipt,
        // even if it delivered the exact same policy envelope again.
        val until=if(carrySubscriptionExpiry) {
            require(target==expected && subscriptionUntilMs==null)
            readExpiry(expected,value)
        } else subscriptionUntilMs
        sealAssignment(target,value,create=true,subscriptionUntilMs=until,fence=fence)
    }
    private fun sealAssignment(expected:LoginIntent,value:AssignmentState,create:Boolean,
                                subscriptionUntilMs:Long?,fence:Any=diagnosticFence):PreparedAssignment {
        val data=AssignmentJsonBuffer(assignmentMaximum).use {plain->
            AssignmentJsonEncoder.encode(value,plain)
            val cipher=Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE,key(create));updateAAD(assignmentAad(expected))
            }
            plain.encrypt(cipher)
        }
        return PreparedAssignment(assignmentIdentity(expected),namespace,data,fence) { hash->
            subscriptionUntilMs?.let {sealExpiry(expected,value,hash,it)}
        }
    }
    /** Caller holds its command fence; the login receipt is committed only after this readback. */
    fun commitAssignment(expected:LoginIntent,prepared:PreparedAssignment) = guarded {synchronized(intentLock) {
        requireCurrent(expected)
        synchronized(prepared) {
            require(!prepared.closed && prepared.namespace==namespace && prepared.identity==assignmentIdentity(expected))
            if(!ownsDiagnosticFence(prepared.fence))throw LoginStorageException(LoginStorageFailure.STALE)
            invalidateFencesLocked()
            write(assignment,prepared.data)
            if(Identity.hash(read(assignment,assignmentMaximum+29))!=prepared.hash)throw LoginStorageException(LoginStorageFailure.CORRUPT)
            storeExpiry(prepared)
        }
    }}
    fun readAssignment(expected:LoginIntent):AssignmentState? = guarded {
        readAssignment(expected, assignmentIdentity(expected))
    }

    internal fun readAssignmentWithExpiry(expected:LoginIntent):AssignmentSnapshot? = guarded {
        worker()
        val fence=captureDiagnosticFence(expected)
        var hash:String?=null
        val state=readAssignment(expected,assignmentIdentity(expected)) {
            if(runCatching {exists(subscriptionExpiry)}.getOrDefault(false))hash=Identity.hash(it)
        } ?: return@guarded null
        val until=hash?.let {readExpiry(expected,state,it)}
        synchronized(intentLock) {
            requireCurrent(expected)
            if(!ownsDiagnosticFence(fence))throw LoginStorageException(LoginStorageFailure.STALE)
            AssignmentSnapshot(state,until)
        }
    }

    internal fun readOfflineAssignment(expected: LoginIntent): AssignmentState? = guarded {
        LoginRecovery.validate(expected)
        require(expected.phase == LoginPhase.NEEDS_REAUTH)
        readAssignment(expected, AssignmentIdentity(expected.authority, expected.generation, expected.deviceId, expected.thumbprint))
    }

    private fun readAssignment(expected: LoginIntent, identity: AssignmentIdentity,
                               observe:((ByteArray)->Unit)?=null): AssignmentState? = guarded {
        worker()
        val bytes=synchronized(intentLock) {
            requireCurrent(expected)
            if(!exists(assignment)) {
                if(expected.policyHash.isNotEmpty())throw LoginStorageException(LoginStorageFailure.CORRUPT)
                return@guarded null
            }
            selectedAssignment(expected)
        }
        val plain=try {
            observe?.invoke(bytes)
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE,key(false),GCMParameterSpec(128,bytes.copyOfRange(1,13)))
                updateAAD(assignmentAad(expected));doFinal(bytes,13,bytes.size-13)
            }
        } catch(_:Exception) {throw LoginStorageException(LoginStorageFailure.CORRUPT)} finally {bytes.fill(0)}
        try {
            val value=try {ByteArrayInputStream(plain).use {Policy.json.decodeFromStream(AssignmentState.serializer(),it)}.also {
                require(it.identity==identity && it.time!=null)
                AssignmentJsonBuffer.requireCanonical(it,plain)
            }} catch(_:Exception) {throw LoginStorageException(LoginStorageFailure.CORRUPT)}
            synchronized(intentLock) {requireCurrent(expected)};value
        } finally {plain.fill(0)}
    }
    private fun eraseLocked() {
        invalidateFencesLocked()
        protected.delete();previousProtected.delete();assignment.delete()
        subscriptionExpiry.delete()
        adaptiveXMux.file.delete();cellularDetection.file.delete();httpsBody.file.delete();restrictedNetBird.file.delete()
        offlineReauth.delete()
        check(!exists(protected) && !exists(previousProtected) && !exists(assignment) && !exists(offlineReauth) && !exists(restrictedNetBird.file))
    }
    /** Retry erasure after a persisted Cancel; retirement cannot be acknowledged until it succeeds. */
    fun eraseRetired(expected:LoginIntent):Boolean = guarded {synchronized(intentLock) {
        requireCurrent(expected);require(expected.phase in setOf(LoginPhase.RETIRING,LoginPhase.SIGNED_OUT))
        eraseLocked();true
    }}
}
