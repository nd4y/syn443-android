package io.syn443.android

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructStat
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.LocalMeshAttempt
import java.io.File
import java.nio.file.Files
import java.util.Base64
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class LocalMeshAttemptTest {
    private class Fixture : AutoCloseable {
        private val cache = InstrumentationRegistry.getInstrumentation().targetContext.cacheDir
        val base = Files.createTempDirectory(cache.toPath(), "local-mesh-attempt-").toFile()
        val namespace = "netbird/" + "ab".repeat(32)
        val root = File(base, "netbird")
        val peer = File(base, namespace)
        val manifest = File(peer, "syn443-local-identity.json")
        val config = File(peer, "config.json")
        fun sdk() = write(config, "synthetic owner")
        val attempt = File(peer, "syn443-registration-attempt-v1")
        val evidence = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { (it - 4).toByte() })
        val other = "A".repeat(43)

        fun create(directory: File) {
            check(directory.mkdir())
            Os.chmod(directory.path, 448)
        }

        fun prepare() {
            create(root)
            create(peer)
        }

        fun write(file: File, data: String) {
            file.writeText(data)
            Os.chmod(file.path, 384)
        }

        fun document(registered: Boolean = false, proof: String = evidence) =
            """{"version":1,"localNamespace":"$namespace","identityEvidence":"$proof","registered":$registered}"""

        fun read() = LocalMeshAttempt.recovery(base, namespace)

        fun reject(name: String = namespace) {
            val error = assertThrows(IllegalArgumentException::class.java) {
                LocalMeshAttempt.recovery(base, name)
            }
            assertNull(error.message)
            assertNull(error.cause)
        }

        override fun close() {
            check(base.parentFile == cache && base.name.startsWith("local-mesh-attempt-"))
            fun remove(file: File) {
                if (!Files.isSymbolicLink(file.toPath()) && file.isDirectory) {
                    checkNotNull(file.listFiles()).forEach(::remove)
                }
                check(file.delete())
            }
            remove(base)
        }
    }

    @Test fun emptyAndBeforeRpcAreReadOnly() {
        Fixture().use { f ->
            assertNull(f.read())
            assertFalse(f.root.exists())
            f.create(f.root)
            assertNull(f.read())
            assertFalse(f.peer.exists())
            f.create(f.peer)
            assertNull(f.read())
            f.write(File(f.peer, "identity.lock"), "")
            f.write(File(f.peer, "syn443-retry.json"), "{}")
            assertNull(f.read())
            assertFalse(f.manifest.exists())
            val lock = File(f.peer, "identity.lock")
            Os.chmod(lock.path, 416)
            f.reject()
            Os.chmod(lock.path, 384)
            f.sdk()
            for (proof in listOf("", f.evidence)) {
                val original = f.document(proof = proof)
                f.write(f.manifest, original)
                assertNull(f.read())
                assertEquals(original, f.manifest.readText())
                assertFalse(f.attempt.exists())
            }
        }
    }

    @Test fun attemptOrRegisteredManifestRestrictsSetup() {
        Fixture().use { f ->
            f.prepare()
            f.sdk()
            val pending = f.document()
            val marker = "attempt-v1:" + f.evidence
            f.write(f.manifest, pending)
            f.write(f.attempt, marker)
            repeat(2) { assertEquals(f.evidence, f.read()) }
            assertEquals(pending, f.manifest.readText())
            assertEquals(marker, f.attempt.readText())
            f.write(f.manifest, f.document(registered = true))
            assertEquals(f.evidence, f.read())
            check(f.attempt.delete())
            assertEquals(f.evidence, f.read())
            assertFalse(f.attempt.exists())
        }
    }

    @Test fun dispatchDoesNotReplaceMissingSdkMaterialOrCompletedRegistration() {
        Fixture().use { f ->
            f.prepare()
            f.write(f.manifest, f.document())
            f.write(f.attempt, "attempt-v1:" + f.evidence)
            f.reject()
            f.write(f.config, "")
            f.reject()
            f.write(f.config, "x".repeat(262145))
            f.reject()
            f.sdk()
            assertEquals(f.evidence, f.read())
            fun confirmed() = LocalMeshAttempt.recovery(f.base, f.namespace, requireRegistered = true)
            assertThrows(IllegalArgumentException::class.java) { confirmed() }
            f.write(f.manifest, f.document(registered = true))
            assertEquals(f.evidence, confirmed())
            check(f.attempt.delete())
            assertEquals(f.evidence, confirmed())
            check(f.config.delete())
            f.reject()
            assertThrows(IllegalArgumentException::class.java) { confirmed() }
        }
    }

    @Test fun orphanedOrManagedRecordsRejectRecovery() {
        Fixture().use { f ->
            f.prepare()
            f.write(f.attempt, "attempt-v1:" + f.evidence)
            f.reject()
            check(f.attempt.delete())
            for (name in listOf("state.json", "syn443-direct-retry.json", "other")) {
                val file = File(f.peer, name)
                f.write(file, "")
                f.reject()
                check(file.delete())
            }
            f.sdk()
            f.write(f.manifest, f.document(registered = true))
            for (name in listOf("syn443-managed-identity.json", "syn443-managed-start-v1")) {
                val file = File(f.peer, name)
                f.write(file, "")
                f.reject()
                check(file.delete())
            }
            assertEquals(f.evidence, f.read())
        }
    }

    @Test fun canonicalEvidenceAndExactManifestAreMandatory() {
        Fixture().use { f ->
            f.prepare()
            f.sdk()
            val valid = f.document(registered = true)
            val nonCanonical = "A".repeat(42) + "B"
            for (bad in listOf(
                "", "x".repeat(1025), valid + "\n", valid.dropLast(1) + ",\"registered\":true}",
                valid.replace("\"version\":1", "\"version\":2"),
                valid.replace(f.namespace, "netbird/" + "cd".repeat(32)),
                valid.replace("true", "\"true\""), f.document(true, ""), f.document(true, f.evidence + "="),
                f.document(false, nonCanonical), f.document(true, nonCanonical),
            )) {
                f.write(f.manifest, bad)
                f.reject()
            }
            f.write(f.manifest, f.document(proof = ""))
            f.write(f.attempt, "attempt-v1:" + f.evidence)
            f.reject()
            for (registered in listOf(false, true)) {
                f.write(f.manifest, f.document(registered))
                for (bad in listOf("", "attempt-v1:" + f.other, "attempt-v2:" + f.evidence,
                        "attempt-v1:" + f.evidence + "\n", "attempt-v1:" + f.evidence.dropLast(1))) {
                    f.write(f.attempt, bad)
                    f.reject()
                }
            }
        }
    }

    private fun Fixture.rejectHardLink(file: File, validate: (StructStat) -> Unit) {
        // AOSP app_neverallows.te forbids app UIDs to create hard links.
        // Exercise the real metadata check regardless of filesystem policy.
        val stat = Os.lstat(file.path)
        assertEquals(1L, stat.st_nlink.toLong())
        validate(stat)
        val aliased = StructStat(stat.st_dev, stat.st_ino, stat.st_mode, 2L, stat.st_uid, stat.st_gid,
            stat.st_rdev, stat.st_size, stat.st_atim, stat.st_mtim, stat.st_ctim, stat.st_blksize, stat.st_blocks)
        assertThrows(IllegalArgumentException::class.java) { validate(aliased) }

        val link = File(base, "alias")
        try {
            Os.link(file.path, link.path)
        } catch (e: ErrnoException) {
            if (e.errno != OsConstants.EACCES && e.errno != OsConstants.EPERM) throw e
            assertEquals(OsConstants.ENOENT, assertThrows(ErrnoException::class.java) { Os.lstat(link.path) }.errno)
            assertEquals(1L, Os.lstat(file.path).st_nlink.toLong())
            assertEquals(evidence, read())
            return
        }
        try {
            val actual = Os.lstat(link.path)
            assertEquals(stat.st_dev, actual.st_dev)
            assertEquals(stat.st_ino, actual.st_ino)
            assertEquals(2L, actual.st_nlink.toLong())
            reject()
        } finally {
            check(link.delete())
        }
        assertEquals(1L, Os.lstat(file.path).st_nlink.toLong())
        assertEquals(evidence, read())
    }

    @Test fun privateFilesAndDirectoriesCannotBeAliased() {
        Fixture().use { f ->
            f.prepare()
            f.sdk()
            f.write(f.manifest, f.document())
            f.write(f.attempt, "attempt-v1:" + f.evidence)
            for (file in listOf(f.manifest, f.attempt, f.config)) {
                Os.chmod(file.path, 416)
                f.reject()
                Os.chmod(file.path, 384)
                f.rejectHardLink(file, LocalMeshAttempt::requirePrivate)
            }
            // The SDK chooses the mode of its state file. It must still be a
            // single regular file owned by the app.
            val state = File(f.peer, "state.json")
            f.write(state, "{}")
            Os.chmod(state.path, 416)
            assertEquals(f.evidence, f.read())
            f.rejectHardLink(state, LocalMeshAttempt::requireRegular)
            Os.chmod(f.attempt.path, 256)
            f.reject()
            Os.chmod(f.attempt.path, 384)
            for (dir in listOf(f.root, f.peer)) {
                Os.chmod(dir.path, 488)
                f.reject()
                Os.chmod(dir.path, 448)
            }
            for (file in listOf(f.root, f.peer, f.manifest, f.attempt, f.config, state)) {
                val original = File(f.base, "original")
                check(file.renameTo(original))
                Files.createSymbolicLink(file.toPath(), original.toPath())
                f.reject()
                check(file.delete() && original.renameTo(file))
            }
            assertEquals(f.evidence, f.read())
        }
    }

    @Test fun invalidNamespaceAndMainThreadNeverInspectStorage() {
        Fixture().use { f ->
            for (bad in listOf("", "managed-" + f.namespace, "/" + f.namespace, "../" + f.namespace,
                    f.namespace.dropLast(1), f.namespace + "a", f.namespace + "\n",
                    "netbird/" + "A".repeat(64), "netbird/../" + f.namespace)) f.reject(bad)
            var failure: Throwable? = null
            InstrumentationRegistry.getInstrumentation().runOnMainSync {
                failure = runCatching { f.read() }.exceptionOrNull()
            }
            assertTrue(failure is IllegalArgumentException)
            assertFalse(f.root.exists())
        }
    }
}
