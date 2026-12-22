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
 * AtomicFile writes hold it. Intent is committed before its referenced ciphertext. An interrupted
 * pair therefore fails closed, rather than replaying a credential from the previous revision.
 * One process owns this journal, like StateStore; it must not be opened by a native host process.
 */
@OptIn(ExperimentalSerializationApi::class)
class LoginJournal private constructor(context:Context,private val namespace:String,
    private val testBeforeOfflineReauthWrite:((LoginPhase)->Unit)?) {
    constructor(context:Context,namespace:String="device-login-v1"):this(context,namespace,null)

    companion object {
        internal fun isolatedWithOfflineWriteFault(context:Context,namespace:String,beforeWrite:(LoginPhase)->Unit):LoginJournal {
            require(io.syn443.android.BuildConfig.DEBUG && namespace.matches(Regex("test-[a-z0-9-]{1,40}")))
            return LoginJournal(context,namespace,beforeWrite)
        }

        private const val maximum=65_536
        private const val assignmentMaximum=2_097_152
        private const val approvalWireBytes=30
        private const val keyAlias="syn443-auth-store-v1"
        private val intentLock=Any()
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
    private val offlineReauth:AtomicFile
    private class CapabilityApproval(val file:AtomicFile,val purpose:String,val version:Byte)
    private val adaptiveXMux:CapabilityApproval
    private val cellularDetection:CapabilityApproval
    private val httpsBody:CapabilityApproval
    private val restrictedNetBird:CapabilityApproval
    @Volatile private var diagnosticFence=Any()
    init {
        require(namespace.matches(Regex("[a-z0-9-]{1,48}")))
        directory=File(context.noBackupFilesDir,"login/$namespace")
        intent=AtomicFile(File(directory,"intent.json"));protected=AtomicFile(File(directory,"protected.bin"))
        assignment=AtomicFile(File(directory,"assignment.bin"))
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
            diagnosticFence=Any()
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

    class PreparedAssignment internal constructor(internal val identity:AssignmentIdentity,
        internal val namespace:String,internal val data:ByteArray):AutoCloseable {
        internal var closed=false
        internal val hash=Identity.hash(data)
        override fun close() {synchronized(this) {closed=true;data.fill(0)}}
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
    fun prepareAssignment(expected:LoginIntent,value:AssignmentState):PreparedAssignment = guarded {
        worker();val identity=assignmentIdentity(expected);require(value.identity==identity && value.time!=null)
        synchronized(intentLock) {requireCurrent(expected)}
        AssignmentJsonBuffer(assignmentMaximum).use {plain->
            AssignmentJsonEncoder.encode(value,plain)
            val cipher=Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE,key(true));updateAAD(assignmentAad(expected))
            }
            PreparedAssignment(identity,namespace,plain.encrypt(cipher))
        }
    }
    /** Caller holds its command fence; the login receipt is committed only after this readback. */
    fun commitAssignment(expected:LoginIntent,prepared:PreparedAssignment) = guarded {synchronized(intentLock) {
        requireCurrent(expected)
        synchronized(prepared) {
            require(!prepared.closed && prepared.namespace==namespace && prepared.identity==assignmentIdentity(expected))
            diagnosticFence=Any()
            write(assignment,prepared.data)
            if(Identity.hash(read(assignment,assignmentMaximum+29))!=prepared.hash)throw LoginStorageException(LoginStorageFailure.CORRUPT)
        }
    }}
    fun readAssignment(expected:LoginIntent):AssignmentState? = guarded {
        readAssignment(expected, assignmentIdentity(expected))
    }

    internal fun readOfflineAssignment(expected: LoginIntent): AssignmentState? = guarded {
        LoginRecovery.validate(expected)
        require(expected.phase == LoginPhase.NEEDS_REAUTH)
        readAssignment(expected, AssignmentIdentity(expected.authority, expected.generation, expected.deviceId, expected.thumbprint))
    }

    private fun readAssignment(expected: LoginIntent, identity: AssignmentIdentity): AssignmentState? = guarded {
        worker()
        val bytes=synchronized(intentLock) {
            requireCurrent(expected)
            if(!exists(assignment)) {
                if(expected.policyHash.isNotEmpty())throw LoginStorageException(LoginStorageFailure.CORRUPT)
                return@guarded null
            }
            read(assignment,assignmentMaximum+29).also {
                if(it.size !in 30..assignmentMaximum+29 || it[0]!=1.toByte())throw LoginStorageException(LoginStorageFailure.CORRUPT)
            }
        }
        val plain=try {Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE,key(false),GCMParameterSpec(128,bytes.copyOfRange(1,13)))
            updateAAD(assignmentAad(expected));doFinal(bytes,13,bytes.size-13)
        }} catch(_:Exception) {throw LoginStorageException(LoginStorageFailure.CORRUPT)} finally {bytes.fill(0)}
        try {
            val value=try {ByteArrayInputStream(plain).use {Policy.json.decodeFromStream(AssignmentState.serializer(),it)}.also {
                require(it.identity==identity && it.time!=null)
                AssignmentJsonBuffer.requireCanonical(it,plain)
            }} catch(_:Exception) {throw LoginStorageException(LoginStorageFailure.CORRUPT)}
            synchronized(intentLock) {requireCurrent(expected)};value
        } finally {plain.fill(0)}
    }
    private fun eraseLocked() {
        diagnosticFence=Any()
        protected.delete();previousProtected.delete();assignment.delete()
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
