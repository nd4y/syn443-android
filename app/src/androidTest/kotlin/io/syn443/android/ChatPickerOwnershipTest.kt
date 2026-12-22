package io.syn443.android

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import io.syn443.android.chat.ChatDialogOwner
import io.syn443.android.chat.ChatLimits
import io.syn443.android.chat.ChatMedia
import io.syn443.android.chat.ChatOutbox
import io.syn443.android.chat.attachmentDisplayName
import io.syn443.android.chat.stagePickedChatFile
import java.io.File
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class ChatPickerOwnershipTest {
    private val owner = ChatDialogOwner(7L, "a".repeat(32))

    @Test fun pickedNamesKeepWholeScalarsAndRoundTripTheDraftSnapshot() {
        val prefix = "a".repeat(59)
        val fits = "a".repeat(58) + "😀"
        assertEquals(fits, ChatMedia.safeName("$fits.mp4"))
        assertEquals(prefix, ChatMedia.safeName(prefix + "😀.mp4"))
        assertEquals("ok", ChatMedia.safeName("\uD800/o\uDB40\uDC01k\\\uDC00"))
        assertEquals("attachment", ChatMedia.safeName("\uD800\u202E/.."))
        val original = JSONObject().put("name", ChatMedia.safeName(prefix + "😀.mp4"))
            .put("conversation", owner.conversation)
        val saved = JSONObject(original.toString().toByteArray().toString(Charsets.UTF_8))
        assertEquals(original.toString(), saved.toString())
    }

    @Test fun committedChipRemovalSurvivesCancellationWithoutTouchingAnotherDialog() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val namespace = "test-" + ChatLimits.id()
        val input = File.createTempFile("fixture-", ".txt", context.cacheDir)
        try {
            input.writeText("synthetic")
            ChatOutbox(context, owner.generation, namespace).use { db ->
                val file = db.importFile(input, "fixture.txt", "text/plain", "file")
                var displayed = owner
                var removed = 0
                val attempt = launch {
                    val job = currentCoroutineContext().job
                    owner.removePickedFile(file, { displayed }, { id ->
                        db.removeFile(id)
                        job.cancel()
                    }) { removed++ }
                }
                attempt.join()
                assertTrue(attempt.isCancelled)
                assertEquals(1, removed)
                assertThrows(IllegalStateException::class.java) { db.chunk(file.getString("localId"), 0) }
                val other = db.importFile(input, "fixture.txt", "text/plain", "file")
                owner.removePickedFile(other, { displayed }, { id ->
                    db.removeFile(id)
                    displayed = ChatDialogOwner(owner.generation, owner.conversation)
                }) { fail("cleared a replacement composer") }
                owner.removePickedFile(other, { displayed }, { fail("stale delete") }) { fail("stale removal") }
            }
        } finally {
            input.delete()
            ChatOutbox.erase(context, namespace)
            context.deleteDatabase(File(context.noBackupFilesDir, "$namespace.db").path)
        }
    }

    @Test fun downloadNeverSuggestsRemotePathsOrControlCharacters() {
        for (invalid in listOf<Any>("", ".", "..", "  ", "a/b", "a\\b", "x\u0000", "a\u202Eb", 12,
            "x".repeat(161), "ф".repeat(128), "x\uD800")) {
            assertEquals("attachment.bin", attachmentDisplayName(JSONObject().put("name", invalid)))
        }
        assertEquals("attachment.bin", attachmentDisplayName(JSONObject()))
        val valid = "Пример 1.jpg"
        assertEquals(valid, attachmentDisplayName(JSONObject().put("name", valid)))
    }

    @Test fun pickerResultIsSingleUseAndCannotConsumeANewerLaunch() {
        owner.open(compress = true)
        val first = requireNotNull(owner.picker)
        owner.open()
        assertSame(first, owner.picker)
        assertTrue(owner.take(first))
        assertFalse(owner.take(first))
        val attachment = JSONObject().put("name", "fixture.txt")
        owner.open(download = attachment)
        val next = requireNotNull(owner.picker)
        assertFalse(owner.take(first))
        assertSame(attachment, owner.picker?.download)
        assertFalse(ChatDialogOwner(7L, owner.conversation).take(next))
        assertTrue(owner.take(next))
        assertNull(owner.picker)
    }

    @Test fun logoutSwitchAndReopeningTheSameDialogRejectStalePicksBeforeImport() = runBlocking {
        var selected: ChatDialogOwner? = owner
        var session = -1L
        suspend fun reject() = stagePickedChatFile(
            current = { owner.current({ selected }) { session } },
            stage = { error("stale import") }, discard = { fail("unexpected cleanup") },
            publish = { fail("stale file attached") },
        )
        reject()
        session = 8L
        reject()
        session = 7L
        selected = ChatDialogOwner(7L, "b".repeat(32))
        reject()
        selected = ChatDialogOwner(7L, owner.conversation)
        reject()
        selected = owner
        assertFalse(owner.current({ selected }) { selected = null; session })
    }

    @Test fun sessionChangeAfterImportRemovesOnlyThisRowAndPreservesNewComposer() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val namespace = "test-" + ChatLimits.id()
        val input = File.createTempFile("fixture-", ".txt", context.cacheDir)
        try {
            input.writeText("synthetic")
            ChatOutbox(context, owner.generation, namespace).use { db ->
                var generation = owner.generation
                val files = mutableListOf<JSONObject>()
                var staleId = ""
                suspend fun pick(changeAfterCommit: Boolean) = stagePickedChatFile(
                    current = { owner.current({ owner }) { generation } },
                    stage = { active ->
                        db.importFile(input, "fixture.txt", "text/plain", "file", active).also {
                            if (changeAfterCommit) {
                                staleId = it.getString("localId")
                                generation++
                            }
                        }
                    },
                    discard = db::removeFile,
                    publish = { files.add(it) },
                )
                pick(false)
                val first = files.single()
                pick(true)
                assertTrue(staleId.isNotEmpty())
                assertSame(first, files.single())
                assertArrayEquals(input.readBytes(), db.chunk(first.getString("localId"), 0))
                assertTrue(runCatching { db.chunk(staleId, 0) }.exceptionOrNull() is IllegalStateException)
            }
        } finally {
            input.delete()
            ChatOutbox.erase(context, namespace)
            context.deleteDatabase(File(context.noBackupFilesDir, "$namespace.db").path)
        }
    }

    @Test fun cancellationAfterFileCommitReclaimsRowWithoutPublishing() = runBlocking {
        val removed = mutableListOf<String>()
        val attempt = launch {
            val job = currentCoroutineContext().job
            stagePickedChatFile(
                current = { true },
                stage = { JSONObject().put("localId", "old").also { job.cancel() } },
                discard = { removed.add(it) },
                publish = { fail("cancelled file published") },
            )
        }
        attempt.join()
        assertTrue(attempt.isCancelled)
        assertEquals(listOf("old"), removed)
    }

    @Test fun delayedDraftCannotFollowNewRecipientOrClearReplacementText() = runBlocking {
        var selected = owner
        var session = owner.generation
        var text = "original"
        var commits = 0
        suspend fun queue(onSave: () -> Unit) = owner.queue(
            selected = { selected }, session = { session }, unchanged = { text == "original" },
            save = { commits++; onSave() }, consume = { text = "" },
        )
        assertFalse(queue { selected = ChatDialogOwner(7L, "b".repeat(32)) })
        assertEquals("original", text)
        assertFalse(queue { fail("wrong recipient") })
        assertEquals(1, commits)
        selected = owner
        assertFalse(queue { session++; text = "replacement" })
        assertEquals("replacement", text)
        assertFalse(queue { fail("stale session") })
        session = owner.generation
        assertFalse(queue { fail("replacement text") })
        text = "original"
        assertTrue(queue {})
        assertEquals("", text)
        assertEquals(3, commits)
    }
}
