package io.syn443.android.vpn

import android.app.ActivityManager
import android.content.Context
import android.os.Process
import android.provider.Settings
import android.util.AtomicFile
import io.syn443.host.NativeOwnerReceipt
import java.io.DataInputStream
import java.io.File

/** Private to the supervisor. This record is never part of a status or support export. */
internal class NativeOwnerFile(private val context: Context) {
    private val file = AtomicFile(File(context.noBackupFilesDir, "native-dispatch-owner.bin"))
    private fun boot() = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT)

    private fun read(): NativeOwnerReceipt? = runCatching {
        DataInputStream(file.openRead()).use { stream ->
            val bytes = ByteArray(NativeOwnerReceipt.SIZE)
            stream.readFully(bytes)
            if (stream.read() != -1) return null
            NativeOwnerReceipt.decode(bytes)
        }
    }.getOrNull()

    // Persist before passing a duplicate to the service. A crash at any later
    // instruction may leave an engine that owns the fd without the SDK lock.
    fun record(pid: Int, ticks: Long, generation: Long) {
        val expected = NativeOwnerReceipt(Process.myUid(), boot(), pid, ticks, generation).encode()
        val output = file.startWrite()
        try {
            output.write(expected)
            file.finishWrite(output)
        } catch (failure: Exception) {
            file.failWrite(output)
            throw failure
        }
        check(read()?.encode()?.contentEquals(expected) == true)
    }

    /** Called before a new bind and while stopping without an in-memory dispatch.
     * Even a successful kill requires another observation of process absence
     * and acquisition of the identity lock. */
    fun releasePreviousOwner(generation: Long, startTicks: (Int) -> Long?): Boolean {
        val previous = read()
        if (previous != null && matchingProcess(previous, generation, startTicks)) {
            if (startTicks(previous.pid) == previous.startTicks) Process.killProcess(previous.pid)
            return false
        }
        return NativeRetirement.withReleased(context) {
            // Never remove a receipt or admit a new owner based on the file lock alone.
            if (previous != null && previous.boot == boot() && startTicks(previous.pid) == previous.startTicks) {
                false
            } else {
                if (previous != null) file.delete()
                true
            }
        }
    }

    private fun matchingProcess(record: NativeOwnerReceipt, generation: Long, startTicks: (Int) -> Long?): Boolean =
        runCatching {
            val pid = record.pid
            if (pid == Process.myPid()) return false
            val process = context.getSystemService(ActivityManager::class.java).runningAppProcesses
                ?.singleOrNull { it.uid == Process.myUid() && it.processName == "${context.packageName}:engine" }
                ?: return false
            record.matches(process.uid, boot(), process.pid, startTicks(pid) ?: return false, generation)
        }.getOrDefault(false)
}
