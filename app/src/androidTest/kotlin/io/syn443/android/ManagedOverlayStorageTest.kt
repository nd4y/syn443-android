package io.syn443.android

import android.content.Context
import android.system.Os
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.*
import io.syn443.identity.Identity
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.RandomAccessFile
import java.nio.file.Files
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class ManagedOverlayStorageTest {
    private val context=ApplicationProvider.getApplicationContext<Context>()
    private inner class Fixture:AutoCloseable {
        val area="test-"+UUID.randomUUID().toString()
        val root=File(context.noBackupFilesDir,area).canonicalFile
        val storage=ManagedOverlayStorage(context,area)
        val namespace="managed-netbird/"+Identity.hash(area.toByteArray())
        val directory=storage.directory(namespace)
        val evidence=Identity.hash("synthetic SDK public keys".toByteArray())
        fun populate(initialized:Boolean=true) {
            check(directory.mkdirs())
            File(directory,"syn443-managed-identity.json").writeText("""{"schemaVersion":1,"namespace":"$namespace","initialized":$initialized,"identityEvidence":"${if(initialized)evidence else ""}"}""")
            File(directory,"identity.lock").writeText("")
            File(directory,"config.json").writeText("synthetic app-private SDK state")
            File(directory,"nested").mkdir()
            File(directory,"nested/state.json").writeText("synthetic state")
        }
        override fun close() {
            check(root.parentFile==context.noBackupFilesDir.canonicalFile && root.name==area && area.startsWith("test-"))
            // Test teardown never follows a malicious link created by a case.
            fun remove(file:File) {
                if(Files.isSymbolicLink(file.toPath()))check(file.delete())
                else if(file.isDirectory){checkNotNull(file.listFiles()).forEach(::remove);check(file.delete())}
                else if(file.exists())check(file.delete())
            }
            if(root.exists())remove(root)
        }
    }
    private fun Fixture.rejectMarker() {
        for(error in listOf(
            assertThrows(LoginStorageException::class.java){storage.startedEvidence(namespace)},
            assertThrows(LoginStorageException::class.java){storage.recoveryEvidence(namespace)}
        )) {
            assertEquals(LoginStorageFailure.CORRUPT,error.reason)
            assertNull(error.cause)
        }
    }
    @Test fun startedMarkerRequiresExactPrivateInitializedOwner() {
        Fixture().use{f->
            assertNull(f.storage.startedEvidence(f.namespace))
            assertNull(f.storage.recoveryEvidence(f.namespace))
            assertFalse(f.directory.exists())
            f.populate()
            val manifest=File(f.directory,"syn443-managed-identity.json")
            val marker=File(f.directory,"syn443-managed-start-v1")
            Os.chmod(manifest.path,384)
            assertNull(f.storage.startedEvidence(f.namespace))
            assertNull(f.storage.recoveryEvidence(f.namespace))
            val attempt=File(f.directory,"syn443-registration-attempt-v1")
            val valid="attempt-v1:${f.evidence}"
            for(invalid in listOf("",f.evidence,valid.dropLast(1),valid+"\n",valid+"=",valid.replace("v1:","v2:"),
                "attempt-v1:"+Identity.random(),"attempt-v1:"+"A".repeat(42)+"B")) {
                attempt.writeText(invalid);Os.chmod(attempt.path,384)
                f.rejectMarker()
            }
            attempt.writeText(valid)
            for(mode in listOf(256,448,416)) { // 0400, 0700, 0640
                Os.chmod(attempt.path,mode)
                f.rejectMarker()
            }
            assertFalse(f.storage.retire(f.namespace,null){true})
            assertTrue(File(f.directory,"config.json").isFile)
            Os.chmod(attempt.path,384)
            assertNull(f.storage.startedEvidence(f.namespace))
            assertEquals(f.evidence,ManagedOverlayStorage(context,f.area).recoveryEvidence(f.namespace))
            check(attempt.delete())
            for(invalid in listOf("",f.evidence.dropLast(1),f.evidence+"\n",f.evidence+"=",Identity.random(),
                "A".repeat(42)+"B","A".repeat(42)+"!")) {
                marker.writeText(invalid);Os.chmod(marker.path,384)
                f.rejectMarker()
            }
            marker.writeText(f.evidence)
            Os.chmod(marker.path,416) // owner read/write plus group read
            f.rejectMarker()
            Os.chmod(marker.path,384)
            Os.chmod(manifest.path,416)
            f.rejectMarker()
            Os.chmod(manifest.path,384)
            assertEquals(f.evidence,ManagedOverlayStorage(context,f.area).startedEvidence(f.namespace))
            assertEquals(f.evidence,f.storage.recoveryEvidence(f.namespace))
            attempt.writeText("attempt-v1:"+Identity.random());Os.chmod(attempt.path,384)
            f.rejectMarker()
            attempt.writeText(valid)
            assertEquals(f.evidence,f.storage.startedEvidence(f.namespace))
            assertEquals(f.evidence,f.storage.recoveryEvidence(f.namespace))
            InstrumentationRegistry.getInstrumentation().runOnMainSync {
                val error=assertThrows(LoginStorageException::class.java){f.storage.startedEvidence(f.namespace)}
                assertEquals(LoginStorageFailure.WRONG_THREAD,error.reason)
                val attemptError=assertThrows(LoginStorageException::class.java){f.storage.recoveryEvidence(f.namespace)}
                assertEquals(LoginStorageFailure.WRONG_THREAD,attemptError.reason)
            }
            assertTrue(f.storage.retire(f.namespace,f.evidence){true})
            assertFalse(f.directory.exists())
        }
    }
    @Test fun startedMarkerRejectsLinksAndForeignManifestBeforeRetirement() {
        Fixture().use{f->
            f.populate()
            val marker=File(f.directory,"syn443-managed-start-v1")
            val manifest=File(f.directory,"syn443-managed-identity.json")
            val valid=manifest.readText()
            val attempt=File(f.directory,"syn443-registration-attempt-v1")
            attempt.writeText("attempt-v1:${f.evidence}");Os.chmod(attempt.path,384)
            marker.writeText(f.evidence);Os.chmod(marker.path,384);Os.chmod(manifest.path,384)
            for(bad in listOf(valid.replace(f.namespace,"managed-netbird/"+Identity.random()),
                valid.replace(f.evidence,Identity.random()),valid.replace("true","false").replace(f.evidence,""),
                valid.replace("\"schemaVersion\":1","\"schemaVersion\":2"),valid+"\n")) {
                manifest.writeText(bad);f.rejectMarker()
            }
            assertFalse(f.storage.retire(f.namespace,f.evidence){true})
            assertTrue(marker.isFile)
            check(manifest.delete());f.rejectMarker()
            manifest.writeText(valid);Os.chmod(manifest.path,384)
            for(file in listOf(attempt,marker,manifest,f.directory)) {
                val target=File(f.root,"moved")
                check(file.renameTo(target))
                try {
                    Files.createSymbolicLink(file.toPath(),target.toPath())
                    f.rejectMarker()
                    assertFalse(f.storage.retire(f.namespace,f.evidence){true})
                    assertTrue(target.exists())
                }finally {
                    if(Files.isSymbolicLink(file.toPath()))check(file.delete())
                    check(target.renameTo(file))
                }
            }
            assertEquals(f.evidence,f.storage.startedEvidence(f.namespace))
        }
    }
    @Test fun ownedNamespaceRetiresUnderLockAndLeavesEverySiblingAndOperatorFileUntouched() {
        Fixture().use{f->
            f.populate()
            val sibling=f.storage.directory("managed-netbird/"+Identity.hash("other identity".toByteArray()))
            check(sibling.mkdirs());val siblingFile=File(sibling,"config.json").apply{writeText("sibling")}
            val operator=File(f.root,"netbird/operator").apply{check(mkdirs())};val operatorFile=File(operator,"config.json").apply{writeText("operator")}
            assertTrue(f.storage.retire(f.namespace,f.evidence){true})
            assertFalse(f.directory.exists());assertEquals("sibling",siblingFile.readText());assertEquals("operator",operatorFile.readText())
            assertTrue(f.storage.retire(f.namespace,f.evidence){true})
        }
    }
    @Test fun heldNativeOwnershipPreventsAllDeletionAndCancellationCannotBorrowIt() {
        Fixture().use{f->
            f.populate();val before=File(f.directory,"config.json").readText()
            RandomAccessFile(File(context.noBackupFilesDir,"engine-owner.lock"),"rw").use{file->file.channel.lock().use{
                assertFalse(f.storage.retire(f.namespace,f.evidence){true})
                assertFalse(NativeRetirement.withReleased(context){fail("owned cleanup callback ran");true})
            }}
            assertEquals(before,File(f.directory,"config.json").readText())
            assertFalse(f.storage.retire(f.namespace,f.evidence){false})
            assertEquals(before,File(f.directory,"config.json").readText())
            assertTrue(f.storage.retire(f.namespace,f.evidence){true})
        }
    }
    @Test fun wrongEvidenceUnclaimedSDKAndAmbiguousManifestNeverAuthorizeErasure() {
        Fixture().use{f->
            f.populate();val manifest=File(f.directory,"syn443-managed-identity.json");val original=manifest.readText()
            assertFalse(f.storage.retire(f.namespace,Identity.hash("wrong".toByteArray())){true})
            assertTrue(File(f.directory,"config.json").isFile)
            for(bad in listOf("null","{}",original.dropLast(1)+",\"extra\":true}",original.replace("\"schemaVersion\":1","\"schemaVersion\":1,\"schemaVersion\":1"),original.replace(f.namespace,"managed-netbird/other"),"x".repeat(1025))) {
                manifest.writeText(bad);assertFalse(f.storage.retire(f.namespace,f.evidence){true});assertTrue(File(f.directory,"config.json").isFile)
            }
            check(manifest.delete());assertFalse(f.storage.retire(f.namespace,null){true});assertTrue(File(f.directory,"config.json").isFile)
            manifest.writeText(original);assertTrue(f.storage.retire(f.namespace,f.evidence){true})
        }
    }
    @Test fun symlinkAndOversizedTreesFailBeforeDeletingAnyOwnedFile() {
        Fixture().use{f->
            f.populate();val foreign=File(f.root,"foreign").apply{writeText("unchanged")}
            val alias=File(f.directory,"alias");Files.createSymbolicLink(alias.toPath(),foreign.toPath())
            assertFalse(f.storage.retire(f.namespace,f.evidence){true});assertEquals("unchanged",foreign.readText());assertTrue(File(f.directory,"config.json").isFile)
            check(alias.delete())
            val huge=File(f.directory,"huge");RandomAccessFile(huge,"rw").use{it.setLength(64L*1024*1024+1)}
            assertFalse(f.storage.retire(f.namespace,f.evidence){true});assertTrue(File(f.directory,"config.json").isFile);check(huge.delete())
            val nested=File(f.directory,"too-many").apply{check(mkdir())};repeat(513){File(nested,"f$it").writeText("")}
            assertFalse(f.storage.retire(f.namespace,f.evidence){true});assertTrue(File(f.directory,"config.json").isFile)
        }
    }
    @Test fun interruptedDeletionKeepsOwnershipUntilTheSameRetirementCompletes() {
        Fixture().use{f->
            f.populate();var checks=0
            val manifest=File(f.directory,"syn443-managed-identity.json")
            val start=File(f.directory,"syn443-managed-start-v1")
            val attempt=File(f.directory,"syn443-registration-attempt-v1")
            start.writeText(f.evidence);attempt.writeText("attempt-v1:${f.evidence}")
            for(file in listOf(manifest,start,attempt))Os.chmod(file.path,384)
            assertFalse(f.storage.retire(f.namespace,f.evidence){++checks<4})
            assertTrue(manifest.isFile && start.isFile && attempt.isFile)
            assertFalse(f.storage.retire(f.namespace,f.evidence){start.exists()})
            assertNull(f.storage.startedEvidence(f.namespace))
            assertEquals(f.evidence,f.storage.recoveryEvidence(f.namespace))
            assertFalse(f.storage.retire(f.namespace,f.evidence){manifest.exists()})
            assertTrue(checkNotNull(f.directory.list()).isEmpty())
            assertTrue(f.storage.retire(f.namespace,f.evidence){true});assertFalse(f.directory.exists())
            check(f.directory.mkdirs());File(f.directory,"identity.lock").writeText("");File(f.directory,"syn443-retry.json").writeText("{}")
            assertTrue(f.storage.retire(f.namespace,null){true})
        }
    }
    @Test fun nativeOwnershipIsHeldThroughoutCleanupAndMainThreadCannotErase() {
        Fixture().use{f->
            f.populate();var blocked=false
            assertTrue(NativeRetirement.withReleased(context) {
                RandomAccessFile(File(context.noBackupFilesDir,"engine-owner.lock"),"rw").use{file->
                    blocked=runCatching{file.channel.tryLock()?.use{false}?:true}.getOrDefault(true)
                };blocked
            });assertTrue(blocked)
            InstrumentationRegistry.getInstrumentation().runOnMainSync {
                val error=runCatching{f.storage.retire(f.namespace,f.evidence){true}}.exceptionOrNull()
                assertTrue(error is LoginStorageException && error.reason==LoginStorageFailure.WRONG_THREAD)
            }
            for(bad in listOf("netbird/operator",f.namespace+"=","managed-netbird/../escape"))
                assertTrue(runCatching{f.storage.directory(bad)}.isFailure)
            assertTrue(f.storage.retire(f.namespace,f.evidence){true})
        }
    }
}
