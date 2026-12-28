package io.syn443.android.vpn

import android.util.AtomicFile
import java.io.File
import java.io.FileInputStream
import java.io.IOException

/** Called under the owning store lock. A legacy AtomicFile may have only its
 * last committed backup after a crash. A lone .new has never been committed. */
internal fun AtomicFile.openRouteRecord(): FileInputStream? {
    val backup = File(baseFile.path + ".bak")
    if (!baseFile.exists() && !backup.exists()) return null
    val stream = openRead()
    if (backup.exists()) {
        // AtomicFile can log a failed rename and still open the incomplete base.
        stream.close()
        throw IOException("route_record_recovery_failed")
    }
    return stream
}
