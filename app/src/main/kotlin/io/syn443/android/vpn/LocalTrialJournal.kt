package io.syn443.android.vpn

import android.content.Context
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import io.syn443.identity.*
import java.io.*
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Standalone spent-ID journal. Never stores candidate/ordinary policy bytes,
 * session tokens or keys. No production caller is installed. This is local
 * crash/replay resistance, not external anti-rollback authority. */
internal class LocalTrialJournal private constructor(context:Context,private val namespace:String,
    private val alias:String):LocalTrialJournalPort {
    constructor(context:Context):this(context,"local-trial-v1","syn443-local-trial-store-v1")
    private val root=context.noBackupFilesDir
    private val directory=File(root,namespace)
    private val file=AtomicFile(File(directory,"spent.bin"))
    private data class Disk(val floor:Long,val boot:Int,val elapsed:Long,val entries:List<LocalTrialEntry>)
    private fun worker() {check(Looper.myLooper()!=Looper.getMainLooper() && !Thread.currentThread().name.startsWith("Binder:")) {"trial_worker_required"}}
    private fun keys()=KeyStore.getInstance("AndroidKeyStore").apply {load(null)}
    private fun key(create:Boolean):SecretKey {
        val store=keys()
        if(store.containsAlias(alias))return checkNotNull(store.getKey(alias,null) as? SecretKey)
        check(create)
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setUserAuthenticationRequired(false).build())
        }.generateKey()
    }
    private fun aad()="SYN443-LOCAL-TRIAL-JOURNAL-1\n$namespace".toByteArray(Charsets.US_ASCII)
    private fun present()=file.baseFile.exists() || File(file.baseFile.path+".bak").exists() || File(file.baseFile.path+".new").exists()
    private fun ownedPaths() {
        check(directory.canonicalFile==File(root.canonicalFile,namespace))
        for(name in listOf("spent.bin","spent.bin.bak","spent.bin.new")) {
            val path=File(directory,name)
            check(path.canonicalFile==File(directory.canonicalFile,name))
        }
    }
    private fun read():Disk? {
        ownedPaths()
        if(!directory.exists()) {check(!keys().containsAlias(alias));return null}
        check(directory.isDirectory && directory.canonicalFile.parentFile==root.canonicalFile && present())
        val encrypted=file.openRead().use {input->
            val size=input.channel.size();require(size in 30L..MAX_FRAME.toLong())
            val bytes=ByteArray(size.toInt())
            try {var offset=0;while(offset<bytes.size) {val n=input.read(bytes,offset,bytes.size-offset);require(n>0);offset+=n}
                require(input.read()==-1);bytes
            }catch(error:Exception){bytes.fill(0);throw error}
        }
        val plain=try {
            require(encrypted[0]==1.toByte())
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE,key(false),GCMParameterSpec(128,encrypted.copyOfRange(1,13)))
                updateAAD(aad());doFinal(encrypted.copyOfRange(13,encrypted.size))
            }
        }finally {encrypted.fill(0)}
        return try {decode(plain)}finally {plain.fill(0)}
    }
    private fun write(disk:Disk,create:Boolean) {
        ownedPaths()
        val plain=encode(disk);var encrypted:ByteArray?=null
        try {
            if(create)check(directory.mkdir())else check(directory.isDirectory)
            val frame=Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE,key(create));updateAAD(aad());require(iv.size==12)
                byteArrayOf(1)+iv+doFinal(plain)
            };encrypted=frame;require(frame.size<=MAX_FRAME)
            val output=file.startWrite()
            try {output.write(frame);file.finishWrite(output)}catch(error:Exception) {file.failWrite(output);throw error}
            check(read()==disk)
        }finally {plain.fill(0);encrypted?.fill(0)}
    }
    override fun consume(entry:LocalTrialEntry,lowerMs:Long):LocalTrialEntry=checked {
        worker();valid(entry);require(entry.revision==1L && entry.phase==LocalTrialPhase.CONSUMED && entry.cause==null && !entry.restored)
        require(lowerMs in 1 until entry.trialUntilMs)
        synchronized(lock) {
            val previous=read()
            require(previous==null || lowerMs>=previous.floor && entry.boot>=previous.boot &&
                (entry.boot!=previous.boot || entry.issuedElapsed>=previous.elapsed))
            // Never evict an unexpired spent ID or an unresolved prior owner.
            require(previous?.entries.orEmpty().none {it.phase!=LocalTrialPhase.FINISHED})
            require(previous?.entries.orEmpty().none {it.trialId==entry.trialId})
            val retained=previous?.entries.orEmpty().filter {it.trialUntilMs>lowerMs}
            require(retained.size<MAX_ENTRIES)
            write(Disk(lowerMs,entry.boot,entry.issuedElapsed,retained+entry),previous==null)
            entry
        }
    }
    override fun update(expected:LocalTrialEntry,next:LocalTrialEntry):LocalTrialEntry=checked {
        worker();valid(expected);valid(next)
        require(next.revision==Math.addExact(expected.revision,1) && next.copy(revision=expected.revision,
            phase=expected.phase,cause=expected.cause,restored=expected.restored)==expected)
        require(expected.phase!=LocalTrialPhase.FINISHED && transition(expected.phase,next.phase))
        require(!next.restored || expected.phase==LocalTrialPhase.RESTORING && next.cause==expected.cause)
        synchronized(lock) {
            val disk=checkNotNull(read());val index=disk.entries.indexOfFirst {it.trialId==expected.trialId}
            require(index>=0 && disk.entries[index]==expected)
            write(disk.copy(entries=disk.entries.toMutableList().also {it[index]=next}),false);next
        }
    }
    /** Startup marks every interrupted execution spent/abandoned. It grants no
     * restore permission and never resumes candidate or changes desiredOn. */
    fun abandonInterrupted():List<LocalTrialEntry> = checked {
        worker();synchronized(lock) {
            val disk=read() ?:return@synchronized emptyList()
            val abandoned=disk.entries.filter {it.phase!=LocalTrialPhase.FINISHED}.map {
                it.copy(revision=Math.addExact(it.revision,1),phase=LocalTrialPhase.FINISHED,cause=LocalTrialEnd.PROCESS_DIED,restored=false)
            }
            if(abandoned.isNotEmpty())write(disk.copy(entries=disk.entries.map {old->abandoned.firstOrNull {it.trialId==old.trialId}?:old}),false)
            abandoned
        }
    }
    private fun encode(d:Disk):ByteArray {
        require(d.floor in 1..MAX && d.boot>=0 && d.elapsed>=0 && d.entries.size in 1..MAX_ENTRIES)
        d.entries.forEach(::valid);require(d.entries.map {it.trialId}.distinct().size==d.entries.size)
        val bytes=ByteArrayOutputStream()
        DataOutputStream(bytes).use {out->
            out.writeInt(MAGIC);out.writeInt(1);out.writeLong(d.floor);out.writeInt(d.boot);out.writeLong(d.elapsed);out.writeInt(d.entries.size)
            for(e in d.entries) {
                for(s in listOf(e.trialId,e.trialHash,e.permitHash,e.authority,e.device,e.keyThumbprint))out.writeUTF(s)
                out.writeLong(e.trialUntilMs);out.writeLong(e.restoreUntilMs);out.writeInt(e.boot);out.writeLong(e.issuedElapsed)
                out.writeLong(e.revision);out.writeInt(e.phase.ordinal);out.writeInt(e.cause?.ordinal?:-1);out.writeBoolean(e.restored)
            }
        }
        return bytes.toByteArray().also {require(it.size<=MAX_PLAIN)}
    }
    private fun decode(raw:ByteArray):Disk {
        require(raw.size in 1..MAX_PLAIN)
        DataInputStream(ByteArrayInputStream(raw)).use {input->
            require(input.readInt()==MAGIC && input.readInt()==1)
            val floor=input.readLong();val boot=input.readInt();val elapsed=input.readLong();val count=input.readInt()
            require(count in 1..MAX_ENTRIES)
            val entries=List(count) {
                val id=input.readUTF();val hash=input.readUTF();val permit=input.readUTF();val authority=input.readUTF();val device=input.readUTF();val key=input.readUTF()
                val until=input.readLong();val restore=input.readLong();val ownerBoot=input.readInt();val issued=input.readLong();val revision=input.readLong()
                val phase=input.readInt();val cause=input.readInt();val restored=input.readUnsignedByte()
                require(phase in LocalTrialPhase.entries.indices && cause in -1..LocalTrialEnd.entries.lastIndex && restored in 0..1)
                LocalTrialEntry(id,hash,permit,authority,device,key,until,restore,ownerBoot,issued,revision,
                    LocalTrialPhase.entries[phase],if(cause==-1)null else LocalTrialEnd.entries[cause],restored==1).also(::valid)
            }
            require(input.read()==-1)
            return Disk(floor,boot,elapsed,entries).also {val encoded=encode(it);try {require(encoded.contentEquals(raw))}finally {encoded.fill(0)}}
        }
    }
    companion object {
        private val lock=Any()
        private const val MAX=9_007_199_254_740_991L
        internal const val MAX_ENTRIES=16
        private const val MAX_PLAIN=12_288
        private const val MAX_FRAME=MAX_PLAIN+29
        private const val MAGIC=0x534c5431
        private fun digest(value:String)=value.matches(Regex("[A-Za-z0-9_-]{43}")) && runCatching {
            val bytes=Base64.getUrlDecoder().decode(value)
            bytes.size==32 && Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)==value
        }.getOrDefault(false)
        private fun valid(e:LocalTrialEntry) {
            require(listOf(e.trialId,e.trialHash,e.permitHash,e.authority,e.keyThumbprint).all(::digest) &&
                e.device.matches(Regex("[A-Za-z0-9_-]{1,64}")) && e.trialUntilMs in 1..MAX &&
                e.restoreUntilMs in (e.trialUntilMs+1)..MAX && e.restoreUntilMs-e.trialUntilMs<=120_000 &&
                e.boot>=0 && e.issuedElapsed>=0 && e.revision in 1..MAX)
            require(!e.restored || e.phase==LocalTrialPhase.FINISHED && e.cause!=null &&
                e.cause !in setOf(LocalTrialEnd.STOP,LocalTrialEnd.POLICY_CHANGED,LocalTrialEnd.DEVICE_REVOKED,LocalTrialEnd.PROCESS_DIED))
            require(e.phase!=LocalTrialPhase.FINISHED || e.cause!=null)
        }
        private fun transition(from:LocalTrialPhase,to:LocalTrialPhase)=to==LocalTrialPhase.FINISHED || when(from) {
            LocalTrialPhase.CONSUMED->to==LocalTrialPhase.PREPARING
            LocalTrialPhase.PREPARING->to in setOf(LocalTrialPhase.STARTING,LocalTrialPhase.DRAINING)
            LocalTrialPhase.STARTING->to in setOf(LocalTrialPhase.TESTING,LocalTrialPhase.DRAINING)
            LocalTrialPhase.TESTING->to==LocalTrialPhase.DRAINING
            LocalTrialPhase.DRAINING->to==LocalTrialPhase.RESTORING
            else->false
        }
        private inline fun <T> checked(block:()->T):T=try {block()}catch(_:Exception){throw IllegalStateException("local_trial_journal_unavailable")}
        internal fun isolatedForTest(context:Context,namespace:String,alias:String):LocalTrialJournal {
            require(io.syn443.android.BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu","goldfish") &&
                namespace.matches(Regex("local-trial-test-[a-f0-9]{32}")) && alias.matches(Regex("syn443-local-trial-test-[a-f0-9]{32}")))
            return LocalTrialJournal(context,namespace,alias)
        }
    }
}
