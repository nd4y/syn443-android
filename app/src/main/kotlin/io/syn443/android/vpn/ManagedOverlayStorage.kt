package io.syn443.android.vpn

import android.content.Context
import android.os.Looper
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructStat
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.*
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.attribute.BasicFileAttributes

/** SDK directories only; the setup-credential vault has a separate lifetime.
 * Neither imported paths nor directory contents can select a namespace. The
 * caller supplies its authenticated derivation and durable retirement fence. */
internal class ManagedOverlayStorage(private val context:Context,area:String="") {
    private companion object {
        const val MANIFEST="syn443-managed-identity.json"
        const val START="syn443-managed-start-v1"
        const val ATTEMPT="syn443-registration-attempt-v1"
        const val PREFIX="attempt-v1:"
    }
    private val base:File
    private val root:File
    init {
        require(area.isEmpty() || io.syn443.android.BuildConfig.DEBUG && area.matches(Regex("test-[a-z0-9-]{1,40}")))
        val app=context.noBackupFilesDir.canonicalFile
        base=if(area.isEmpty())app else File(app,area)
        root=File(base,"managed-netbird")
    }
    fun directory(namespace:String):File {
        require(namespace.startsWith("managed-netbird/"))
        val digest=namespace.removePrefix("managed-netbird/")
        require(digest.length==43 && Policy.decode64(digest).size==32)
        return File(root,digest)
    }
    private fun worker() {
        if(Looper.myLooper()==Looper.getMainLooper() || Thread.currentThread().name.startsWith("Binder:"))
            throw LoginStorageException(LoginStorageFailure.WRONG_THREAD)
    }
    private fun attributes(file:File)=Files.readAttributes(file.toPath(),BasicFileAttributes::class.java,LinkOption.NOFOLLOW_LINKS)
    private fun exists(file:File)=Files.exists(file.toPath(),LinkOption.NOFOLLOW_LINKS)
    private fun inspect(file:File):StructStat? = try { Os.lstat(file.path) } catch(e:ErrnoException) {
        if(e.errno!=OsConstants.ENOENT)throw e
        null
    }
    private fun sameFile(a:StructStat,b:StructStat)=a.st_dev==b.st_dev && a.st_ino==b.st_ino &&
        a.st_uid==b.st_uid && a.st_mode==b.st_mode
    private fun privateRecord(file:File,before:StructStat,size:Int):ByteArray {
        fun matches(value:StructStat)=sameFile(before,value) && value.st_nlink.toLong()==1L && value.st_size==size.toLong()
        require(OsConstants.S_ISREG(before.st_mode) && before.st_uid==Process.myUid() &&
            (before.st_mode and 63)==0 && matches(before))
        val flags=OsConstants.O_RDONLY or OsConstants.O_NOFOLLOW or OsConstants.O_NONBLOCK or OsConstants.O_CLOEXEC
        val fd=Os.open(file.path,flags,0)
        try {
            require(matches(Os.fstat(fd)))
            val bytes=ByteArray(size+1)
            var count=0
            while(count<bytes.size) {
                val n=Os.read(fd,bytes,count,bytes.size-count)
                if(n==0)break
                require(n>0);count+=n
            }
            require(count==size && matches(Os.fstat(fd)) && matches(checkNotNull(inspect(file))))
            return bytes.copyOf(size)
        }finally {Os.close(fd)}
    }
    /** Both markers forbid another grant. Only Start can accompany a live
     * registration proof. An unmarked legacy SDK keeps its previous behavior. */
    private class Registration(val evidence:String,val started:Boolean)
    fun startedEvidence(namespace:String):String? = registration(namespace)?.takeIf{it.started}?.evidence
    fun recoveryEvidence(namespace:String):String? = registration(namespace)?.evidence
    fun requireStartedIfMarked(namespace:String,evidence:String) {
        registration(namespace)?.let{require(it.started && it.evidence==evidence)}
    }
    private fun registration(namespace:String):Registration? {
        worker()
        try {
            val selected=directory(namespace)
            val parents=listOf(base,root,selected).map { dir->
                val info=inspect(dir) ?: return null
                require(OsConstants.S_ISDIR(info.st_mode) && info.st_uid==Process.myUid())
                dir to info
            }
            val start=File(selected,START)
            val attempt=File(selected,ATTEMPT)
            val started=inspect(start)
            val attempted=inspect(attempt)
            if(started==null && attempted==null)return null
            val pending=attempted?.let {
                // Native accepts only a regular 0600 registration record.
                require(it.st_mode==(OsConstants.S_IFREG or OsConstants.S_IRUSR or OsConstants.S_IWUSR))
                val record=Policy.utf8(privateRecord(attempt,it,PREFIX.length+43))
                require(record.startsWith(PREFIX))
                record.substring(PREFIX.length)
            }
            val evidence=started?.let{Policy.utf8(privateRecord(start,it,43))} ?: checkNotNull(pending)
            require(evidence.length==43 && Policy.decode64(evidence).size==32 && (pending==null || pending==evidence))
            // Native v1 accepts only this exact wire encoding, including field order.
            val expected="""{"schemaVersion":1,"namespace":"$namespace","initialized":true,"identityEvidence":"$evidence"}""".toByteArray(Charsets.US_ASCII)
            val manifest=File(selected,MANIFEST)
            val actual=privateRecord(manifest,checkNotNull(inspect(manifest)),expected.size)
            require(actual.contentEquals(expected))
            if(started!=null)require(sameFile(started,checkNotNull(inspect(start))))
            if(attempted!=null)require(sameFile(attempted,checkNotNull(inspect(attempt))))
            for((dir,info) in parents)require(sameFile(info,checkNotNull(inspect(dir))))
            return Registration(evidence,started!=null)
        } catch(_:Exception){throw LoginStorageException(LoginStorageFailure.CORRUPT)}
    }
    private fun ownedManifest(file:File,namespace:String,evidence:String?) {
        val bytes=file.inputStream().use{it.readBytesBounded(1024)}
        val o=Canonical.parse(Policy.utf8(bytes)).jsonObject
        require(o.keys==setOf("schemaVersion","namespace","initialized","identityEvidence"))
        fun text(k:String)=o.getValue(k).jsonPrimitive.let{require(it.isString);it.content}
        val version=o.getValue("schemaVersion").jsonPrimitive
        require(!version.isString && version.long==1L && text("namespace")==namespace)
        val initialized=o.getValue("initialized").jsonPrimitive.let{require(!it.isString);it.boolean}
        val actual=text("identityEvidence")
        require(initialized==(actual.isNotEmpty()))
        if(initialized)require(actual.length==43 && Policy.decode64(actual).size==32)
        if(evidence!=null)require(initialized && actual==evidence)
    }
    private fun java.io.InputStream.readBytesBounded(limit:Int):ByteArray {
        val bytes=ByteArray(limit+1);var count=0
        while(count<bytes.size) {val n=read(bytes,count,bytes.size-count);if(n<0)break;check(n>0);count+=n}
        require(count<=limit);return bytes.copyOf(count)
    }
    /** No root selection or recursive delete API is exposed. Preflight the
     * complete owned tree before the first deletion; never follow a link.
     * A partial I/O failure remains pending and can retry only this namespace. */
    fun retire(namespace:String,identityEvidence:String?,stillRetiring:()->Boolean):Boolean {
        worker()
        val selected=directory(namespace)
        identityEvidence?.let{require(it.length==43 && Policy.decode64(it).size==32)}
        return NativeRetirement.withReleased(context) {
            if(!stillRetiring())return@withReleased false
            recoveryEvidence(namespace)?.let{require(identityEvidence==null || identityEvidence==it)}
            if(!exists(root))return@withReleased true
            require(attributes(root).isDirectory && !attributes(root).isSymbolicLink)
            if(!exists(selected))return@withReleased true
            val entries=ArrayList<Pair<File,BasicFileAttributes>>()
            var total=0L
            fun visit(file:File,depth:Int) {
                require(depth<=8 && entries.size<512)
                val a=attributes(file)
                require(!a.isSymbolicLink && (a.isDirectory || a.isRegularFile))
                total=Math.addExact(total,a.size());require(total<=64L*1024*1024)
                entries.add(file to a)
                if(a.isDirectory)checkNotNull(file.listFiles()).sortedBy{it.name}.forEach{visit(it,depth+1)}
            }
            visit(selected,0)
            require(entries.first().second.isDirectory)
            val manifest=File(selected,MANIFEST)
            if(exists(manifest))ownedManifest(manifest,namespace,identityEvidence)
            else {
                // Native reserves the manifest before creating SDK keys. An
                // unclaimed config is never adopted, even during logout.
                // An interrupted retirement can leave just the empty directory.
                require(entries.size==1 || identityEvidence==null && entries.drop(1).all{(file,a)->
                    file.parentFile==selected && a.isRegularFile && file.name in setOf("identity.lock","syn443-retry.json")})
            }
            // Keep the replay fence until the SDK files are gone. A retry can
            // validate either remaining marker against the retained manifest.
            val last=listOf(File(selected,START),File(selected,ATTEMPT),manifest,selected)
            val order=entries.asReversed().filter{it.first !in last}+
                last.mapNotNull{file->entries.firstOrNull{it.first==file}}
            for((file,before)in order) {
                if(!stillRetiring())return@withReleased false
                val now=attributes(file)
                require(!now.isSymbolicLink && now.isDirectory==before.isDirectory && now.fileKey()==before.fileKey())
                check(file.delete())
            }
            !exists(selected) && stillRetiring()
        }
    }
}
