package io.syn443.android.vpn

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import io.syn443.identity.TechnicalTelemetry
import io.syn443.policy.Canonical
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import java.io.File
import java.io.FileNotFoundException
import java.security.KeyStore
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Accessed by the identity worker, never the VPN packet or controller loop. */
internal class TechnicalTelemetryDisk(context:Context,private val namespace:String="telemetry-queue-v1") {
    init {require(namespace.matches(Regex("[a-z0-9-]{8,64}")))}
    private val file=AtomicFile(File(context.noBackupFilesDir,"$namespace.bin"))
    private val gaps=AtomicFile(File(context.noBackupFilesDir,"$namespace.bin.gaps"))
    private val alias="syn443-$namespace"
    private fun store()=KeyStore.getInstance("AndroidKeyStore").apply {load(null)}
    private fun key(create:Boolean):SecretKey {
        (store().getKey(alias,null) as? SecretKey)?.let {return it}
        check(create)
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).build())
        }.generateKey()
    }
    private fun aad(target:AtomicFile):ByteArray {
        val suffix=if(target===gaps)"/source-gaps-v1" else ""
        return "syn443/technical-telemetry/$namespace$suffix".toByteArray(Charsets.US_ASCII)
    }
    private fun empty(scope:String)=TechnicalTelemetry.Snapshot(1,scope,emptyList()).also {it.validate()}
    private inline fun <reified T> decode(target:AtomicFile,limit:Int):T? {
        val raw=try {target.openRead().use {input->
            val bounded=ByteArray(limit+1)
            try {
                var size=0
                while(size<bounded.size) {
                    val n=input.read(bounded,size,bounded.size-size)
                    if(n<0)break
                    require(n>0);size+=n
                }
                require(size<=limit)
                bounded.copyOf(size)
            }finally {bounded.fill(0)}
        }}
            catch(_:FileNotFoundException){return null}
        require(raw.size in 30..limit && raw[0]==1.toByte())
        val plaintext=try {
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE,key(false),GCMParameterSpec(128,raw,1,12))
                updateAAD(aad(target));doFinal(raw,13,raw.size-13)
            }
        }finally {raw.fill(0)}
        return try {Canonical.json.decodeFromString<T>(plaintext.decodeToString())}
        finally {plaintext.fill(0)}
    }
    private inline fun <reified T> encode(target:AtomicFile,limit:Int,value:T):ByteArray {
        val plain=Canonical.json.encodeToString(value).toByteArray(Charsets.UTF_8)
        return try {
            require(plain.size<=limit-29)
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE,key(target===file));require(iv.size==12);updateAAD(aad(target))
                byteArrayOf(1)+iv+doFinal(plain)
            }
        }finally {plain.fill(0)}
    }
    private fun commit(target:AtomicFile,frame:ByteArray) {
        val output=target.startWrite()
        try {output.write(frame);target.finishWrite(output)}
        catch(error:Throwable){target.failWrite(output);throw error}
    }

    // The v1 reader rejects unknown fields. Keep only the local counter separately,
    // under the same erasable key but distinct AAD. The main queue remains authoritative.
    @Serializable private data class Gap(val scope:String,val through:Long,val count:Long) {
        constructor(snapshot:TechnicalTelemetry.Snapshot):
            this(snapshot.scope,snapshot.capturedThrough,snapshot.losses.sourceGap)
        fun appliesTo(snapshot:TechnicalTelemetry.Snapshot)=
            scope==snapshot.scope && through<=snapshot.capturedThrough && count in 0..through
        override fun toString()="Gap([redacted])"
    }
    @Serializable private data class Checkpoints(val previous:Gap?,val next:Gap)

    private fun checkpoints():Checkpoints? = try {
        decode<Checkpoints>(gaps,512)
    } catch(_:AEADBadTagException) {
        // A rolled-back client can purge the key and recreate the queue without
        // knowing this file. Never use an unauthenticated counter or block its queue.
        null
    } catch(_:IllegalArgumentException) {null}

    private fun load(readGaps:()->Checkpoints?=::checkpoints):TechnicalTelemetry.Snapshot? {
        val snapshot=decode<TechnicalTelemetry.Snapshot>(file,65_536)?.also {it.validate()} ?: return null
        val records=readGaps() ?: return snapshot
        val gap=records.next.takeIf {it.appliesTo(snapshot)}
            ?: records.previous?.takeIf {it.appliesTo(snapshot)} ?: return snapshot
        if(gap.count<=snapshot.losses.sourceGap)return snapshot
        return snapshot.copy(losses=snapshot.losses.copy(sourceGap=gap.count)).also {it.validate()}
    }
    private fun stage(snapshot:TechnicalTelemetry.Snapshot) {
        if(snapshot.losses.sourceGap==0L && !gaps.baseFile.exists())return
        val next=Gap(snapshot)
        val saved=checkpoints()
        if(saved!=null && saved.next.appliesTo(snapshot) && saved.next.count==next.count)return
        val previous=load {saved}?.let {Gap(it)}
        if(previous?.scope==next.scope) {
            require(previous.through<=next.through && previous.count<=next.count)
            require(previous.count==next.count || previous.through<next.through)
        }
        // Keep the committed value until the queue cursor reaches the staged one.
        // A crash before the queue rename must not count this gap a second time.
        val staged=Checkpoints(previous?.takeIf {it.count>0},next)
        val frame=encode(gaps,512,staged)
        try {
            commit(gaps,frame)
            require(checkpoints()==staged)
        }finally {frame.fill(0)}
    }
    @Synchronized fun read(scope:String):TechnicalTelemetry.Snapshot =
        load()?.takeIf {it.scope==scope} ?: empty(scope)
    @Synchronized fun write(scope:String,snapshot:TechnicalTelemetry.Snapshot) {
        require(snapshot.scope==scope);snapshot.validate()
        val legacy=snapshot.copy(losses=snapshot.losses.copy(sourceGap=0))
        val frame=encode(file,65_536,legacy)
        try {
            stage(snapshot)
            commit(file,frame)
            require(load()==snapshot)
            if(snapshot.losses.sourceGap==0L)gaps.delete()
        }finally {frame.fill(0)}
    }
    @Synchronized fun erase() {
        file.delete()
        gaps.delete()
        store().deleteEntry(alias)
    }
}
