package io.syn443.android.vpn

import android.os.Looper
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructStat
import io.syn443.policy.Policy
import java.io.File
import java.nio.file.Files

/** Called by the controller under the stopped local-profile fence, including
 * on its Binder thread. A result only forbids setup for this identity. The
 * engine still owns the SDK files and must prove a successful live start. */
internal object LocalMeshAttempt {
    private const val MANIFEST = "syn443-local-identity.json"
    private const val ATTEMPT = "syn443-registration-attempt-v1"
    private const val PREFIX = "attempt-v1:"
    private val namespacePattern = Regex("netbird/[0-9a-f]{64}")
    // Exact bytes written by Go's json.Marshal(localManifest), including order.
    private val manifestPattern = Regex(
        """\{"version":1,"localNamespace":"(netbird/[0-9a-f]{64})","identityEvidence":"([A-Za-z0-9_-]{43})?","registered":(true|false)\}"""
    )

    fun recovery(base: File, namespace: String, requireRegistered: Boolean = false): String? {
        try {
            require(Looper.myLooper() != Looper.getMainLooper())
            require(base.isAbsolute && namespacePattern.matches(namespace))
            val app = checkNotNull(directory(base, appRoot = true))
            val root = File(base, "netbird")
            val parent = directory(root)
            val peer = File(base, namespace)
            val selected = if (parent == null) null else directory(peer)
            val result = if (selected == null) null else inspectPeer(peer, namespace, requireRegistered)
            if (requireRegistered) requireNotNull(result)
            require(same(app, directory(base, appRoot = true)) && same(parent, directory(root)))
            if (parent != null) require(same(selected, directory(peer)))
            return result
        } catch (_: Exception) {
            // ErrnoException and decoders may include a private path or input.
            throw IllegalArgumentException()
        }
    }

    private fun inspectPeer(peer: File, namespace: String, requireRegistered: Boolean): String? {
        fun child(name: String) = File(peer, name)
        require(stat(child("syn443-managed-identity.json")) == null && stat(child("syn443-managed-start-v1")) == null)
        val manifest = child(MANIFEST)
        val attempt = child(ATTEMPT)
        val before = stat(manifest)
        val marker = stat(attempt)
        val result = if (before == null) {
            require(marker == null)
            // Before the first manifest Go permits only its lock and retry
            // checkpoint. No unclaimed SDK directory can authorize a setup.
            Files.newDirectoryStream(peer.toPath()).use { entries ->
                var count = 0
                for (path in entries) {
                    require(++count <= 2)
                    val name = path.fileName.toString()
                    require(name == "identity.lock" || name == "syn443-retry.json")
                    requirePrivate(checkNotNull(stat(child(name))))
                }
            }
            null
        } else {
            // Check aliases of the paths reserved by validLocalStorage. Never
            // open SDK configuration, keys, or the retry state.
            for (name in listOf("identity.lock", "config.json", "state.json", "syn443-retry.json",
                    "syn443-direct-retry.json", "syn443-vless-retry.json")) {
                val info = stat(child(name)) ?: continue
                // The SDK owns the state file's format and mode. Go's lock,
                // retry records and private config must be owner-only.
                if (name == "state.json") requireRegular(info) else requirePrivate(info)
            }
            val config = child("config.json")
            val ownerFile = stat(config)
            val fields = checkNotNull(manifestPattern.matchEntire(read(manifest, before, 1024))).groupValues
            require(fields[1] == namespace)
            val evidence = fields[2]
            val registered = fields[3] == "true"
            if (evidence.isEmpty()) require(!registered && marker == null)
            else {
                require(Policy.decode64(evidence).size == 32)
                requirePrivate(checkNotNull(ownerFile))
                require(ownerFile.st_size in 1L..262_144L)
            }
            if (requireRegistered) require(registered)
            if (marker != null) {
                require(marker.st_mode == (OsConstants.S_IFREG or OsConstants.S_IRUSR or OsConstants.S_IWUSR))
                require(read(attempt, marker, PREFIX.length + 43) == PREFIX + evidence)
            }
            require(same(ownerFile, stat(config)))
            evidence.takeIf { registered || marker != null }
        }
        require(same(before, stat(manifest)) && same(marker, stat(attempt)))
        return result
    }

    private fun stat(file: File): StructStat? = try {
        Os.lstat(file.path)
    } catch (e: ErrnoException) {
        if (e.errno != OsConstants.ENOENT) throw e
        null
    }

    private fun directory(file: File, appRoot: Boolean = false): StructStat? = stat(file)?.also {
        require(OsConstants.S_ISDIR(it.st_mode) && it.st_uid == Process.myUid())
        // The app supplies its own noBackupFilesDir. Go creates both children 0700.
        if (!appRoot) require((it.st_mode and 511) == 448)
    }

    // Metadata-only checks. Android may deny creating a hard link even
    // inside app storage, so instrumentation also supplies known stat values.
    internal fun requireRegular(info: StructStat) {
        require(OsConstants.S_ISREG(info.st_mode) && info.st_uid == Process.myUid() && info.st_nlink.toLong() == 1L)
    }

    internal fun requirePrivate(info: StructStat) {
        requireRegular(info)
        require((info.st_mode and 63) == 0)
    }

    private fun same(a: StructStat?, b: StructStat?): Boolean {
        if (a == null || b == null) return a == null && b == null
        return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_uid == b.st_uid && a.st_mode == b.st_mode &&
            (OsConstants.S_ISDIR(a.st_mode) || a.st_nlink == b.st_nlink && a.st_size == b.st_size &&
                a.st_ctim.tv_sec == b.st_ctim.tv_sec && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec &&
                a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec)
    }

    private fun read(file: File, before: StructStat, limit: Int): String {
        requirePrivate(before)
        require(before.st_size in 1L..limit.toLong())
        val flags = OsConstants.O_RDONLY or OsConstants.O_NOFOLLOW or OsConstants.O_NONBLOCK or OsConstants.O_CLOEXEC
        val fd = Os.open(file.path, flags, 0)
        try {
            require(same(before, Os.fstat(fd)))
            val bytes = ByteArray(before.st_size.toInt() + 1)
            var count = 0
            while (count < bytes.size) {
                val n = Os.read(fd, bytes, count, bytes.size - count)
                if (n == 0) break
                require(n > 0)
                count += n
            }
            require(count.toLong() == before.st_size && same(before, Os.fstat(fd)) && same(before, stat(file)))
            return Policy.utf8(bytes.copyOf(count))
        } finally {
            Os.close(fd)
        }
    }
}
