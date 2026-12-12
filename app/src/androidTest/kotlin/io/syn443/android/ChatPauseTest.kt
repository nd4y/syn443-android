package io.syn443.android

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteException
import android.util.Base64
import androidx.test.core.app.ApplicationProvider
import io.syn443.android.chat.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class ChatPauseTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val conversation = "a".repeat(32)
    private val other = "b".repeat(32)
    private val remote = "e".repeat(32)
    private val bytes = ByteArray(ChatLimits.chunk + 3) { (it % 251).toByte() }

    private inner class Scenario(val namespace: String) {
        val id = ChatLimits.id()
        lateinit var file: JSONObject
        val path = File(context.noBackupFilesDir, "$namespace.db").path
        fun open() = ChatOutbox(context, 7, namespace)
        fun key(db: ChatOutbox) = DraftSelection(7, conversation, id, checkNotNull(db.draft(id)))
        fun body(target: String, files: JSONArray = JSONArray()) = JSONObject()
            .put("conversation", target).put("text", "synthetic").put("files", files)

        fun initialize() {
            val source = File.createTempFile("chat-pause-", ".txt", context.cacheDir)
            try {
                source.writeBytes(bytes)
                open().use { db ->
                    file = db.importFile(source, "fixture.txt", "text/plain", "file")
                    db.saveDraft(id, body(conversation, JSONArray().put(file)))
                }
            } finally {
                source.delete()
            }
        }

        fun begin() = JSONObject(file.toString()).apply { remove("localId"); put("conversation", conversation) }
        fun attachment() = JSONObject(file.toString()).apply { remove("localId"); remove("clientId"); put("id", remote) }
        fun status(complete: Boolean = false, parts: JSONArray = JSONArray()) =
            JSONObject().put("attachment", attachment()).put("complete", complete).put("parts", parts)
        fun receipt() = JSONObject().put("clientId", id).put("conversation", conversation).put("text", "synthetic")
            .put("sequence", 1).put("id", "f".repeat(32)).put("attachments", JSONArray().put(attachment()))

        suspend fun pauseFirstPart(db: ChatOutbox) {
            lateinit var sender: ChatSend
            val actions = mutableListOf<String>()
            sender = ChatSend(key(db), db) { action, request ->
                actions += action
                when (action) {
                    "uploads/begin" -> { assertEquals(begin().toString(), request.toString()); status() }
                    "uploads/part" -> {
                        assertEquals(0, request.getInt("part"))
                        assertTrue(sender.pause())
                        assertFalse(sender.pause())
                        JSONObject() // Simulate a late successful response despite cancellation.
                    }
                    else -> error("unexpected request after pause")
                }
            }
            assertNull(sender.send(false) {})
            assertEquals(listOf("uploads/begin", "uploads/part"), actions)
            assertEquals(Delivery.PAUSED, delivery(checkNotNull(db.draft(id))))
        }
    }

    private fun fixture(block: suspend Scenario.() -> Unit) {
        val scenario = Scenario("test-" + ChatLimits.id())
        try {
            scenario.initialize()
            runBlocking { scenario.block() }
        } finally {
            ChatOutbox.erase(context, scenario.namespace)
            context.deleteDatabase(scenario.path)
        }
    }

    @Test fun explicitPauseSurvivesReopenSkipsPollingAndContinuesOnlyMissingParts() = fixture {
        open().use { pauseFirstPart(it) }
        val raw = File(path).readBytes().toString(Charsets.ISO_8859_1)
        for (secret in listOf("PAUSED", remote, "_transfer", "fixture.txt")) assertFalse(raw.contains(secret))
        open().use { db ->
            assertNull(nextAutomatic(db.drafts(), conversation, conversation))
            assertThrows(ChatFailure::class.java) { db.acquire(key(db), false) }
            val next = ChatLimits.id()
            db.saveDraft(next, body(conversation))
            assertEquals(next, nextAutomatic(db.drafts(), conversation, conversation)?.first)
            val calls = mutableListOf<String>()
            val sender = ChatSend(key(db), db) { action, request ->
                calls += action
                when (action) {
                    "uploads/status" -> {
                        assertEquals(JSONObject().put("upload", remote).toString(), request.toString())
                        status(parts = JSONArray().put(0))
                    }
                    "uploads/part" -> {
                        assertEquals(1, request.getInt("part"))
                        assertArrayEquals(bytes.copyOfRange(ChatLimits.chunk, bytes.size), Base64.decode(request.getString("data"), Base64.NO_WRAP))
                        JSONObject()
                    }
                    "uploads/complete" -> status(true)
                    "send" -> {
                        assertEquals(id, request.getString("clientId"))
                        assertEquals(remote, request.getJSONArray("attachments").getString(0))
                        assertFalse(request.has(LOCAL))
                        receipt()
                    }
                    else -> error("begin cannot repeat for a known upload")
                }
            }
            assertNotNull(sender.send(true) {})
            assertEquals(listOf("uploads/status", "uploads/part", "uploads/complete", "send"), calls)
            assertNull(db.draft(id))
            assertNotNull(db.draft(next))
        }
    }

    @Test fun lifecycleCancellationKeepsAutomaticRetryDistinctFromUserPause() = fixture {
        open().use { db ->
            val sender = ChatSend(key(db), db) { action, _ ->
                if (action == "uploads/begin") status() else throw CancellationException("synthetic lifecycle")
            }
            try { sender.send(false) {}; fail("cancellation lost") } catch (_: CancellationException) {}
            assertFalse(sender.pause())
        }
        open().use { db ->
            assertEquals(Delivery.QUEUED, delivery(checkNotNull(db.draft(id))))
            assertEquals(id, nextAutomatic(db.drafts(), conversation, conversation)?.first)
            assertNull(nextAutomatic(db.drafts(), other, conversation))
            assertNull(nextAutomatic(db.drafts(), "", conversation))
        }
    }

    @Test fun sendDispatchWinsLatePauseAndLostResponseReplaysTheExactBodyWithoutBegin() = fixture {
        var bodySent = ""
        open().use { db ->
            lateinit var sender: ChatSend
            sender = ChatSend(key(db), db) { action, request ->
                when (action) {
                    "uploads/begin" -> status(true)
                    "send" -> {
                        assertFalse(sender.pause())
                        assertEquals(Delivery.DISPATCHED, delivery(checkNotNull(db.draft(id))))
                        bodySent = request.toString()
                        throw ChatFailure("TRANSPORT")
                    }
                    else -> error("unexpected upload")
                }
            }
            try { sender.send(false) {}; fail("missing transport failure") }
            catch (e: ChatFailure) { assertEquals("TRANSPORT", e.code) }
        }
        open().use { db ->
            assertEquals(id, nextAutomatic(db.drafts(), conversation, conversation)?.first)
            val sender = ChatSend(key(db), db) { action, request ->
                assertEquals("send", action)
                assertEquals(bodySent, request.toString())
                receipt()
            }
            assertNotNull(sender.send(false) {})
            assertTrue(db.drafts().isEmpty())
        }
    }

    @Test fun expiredRemoteUploadStopsAutomaticRetriesUntilExplicitReacquisition() = fixture {
        open().use { db ->
            pauseFirstPart(db)
            val expired = ChatSend(key(db), db) { action, _ ->
                assertEquals("uploads/status", action)
                throw ChatFailure("ACCESS_DENIED")
            }
            try { expired.send(true) {}; fail("expired upload accepted") }
            catch (e: ChatFailure) { assertEquals("ACCESS_DENIED", e.code) }
            assertNull(nextAutomatic(db.drafts(), conversation, conversation))
            for ((field, value) in listOf("name" to "other.txt", "size" to file.getString("size"))) {
                val mismatch = ChatSend(key(db), db) { action, request ->
                    assertEquals("uploads/begin", action)
                    assertEquals(begin().toString(), request.toString())
                    status(true).apply { getJSONObject("attachment").put(field, value) }
                }
                try { mismatch.send(true) {}; fail("inconsistent file accepted") }
                catch (e: ChatFailure) { assertEquals("INVALID_REPLY", e.code) }
                assertNull(nextAutomatic(db.drafts(), conversation, conversation))
            }
        }
        open().use { db ->
            assertEquals(Delivery.RETRY, delivery(checkNotNull(db.draft(id))))
            assertNull(nextAutomatic(db.drafts(), conversation, conversation))
            assertThrows(ChatFailure::class.java) { db.acquire(key(db), false) }
            val calls = mutableListOf<String>()
            val retry = ChatSend(key(db), db) { action, request ->
                calls += action
                when (action) {
                    "uploads/begin" -> {
                        assertEquals(begin().toString(), request.toString())
                        assertFalse(request.toString().contains(remote))
                        status(true)
                    }
                    "send" -> receipt()
                    else -> error("unexpected call")
                }
            }
            assertNotNull(retry.send(true) {})
            assertEquals(listOf("uploads/begin", "send"), calls)
        }
    }

    @Test fun stalePauseResumeAndReceiptCannotOwnAReplacementAttempt() = fixture {
        open().use { db ->
            val old = db.acquire(key(db), false)
            val replacement = db.acquire(key(db), false)
            assertThrows(ChatFailure::class.java) { db.pause(old) }
            assertThrows(ChatFailure::class.java) { db.seal(old) }
            db.recordUpload(replacement, 0, remote)
            assertEquals(listOf(remote), db.seal(replacement))
            assertThrows(IllegalArgumentException::class.java) { db.pause(replacement) }
            assertThrows(ChatFailure::class.java) { db.confirm(old, listOf(remote), receipt()) }
            db.requireReview(replacement, null)
            assertNull(nextAutomatic(db.drafts(), conversation, conversation))
            val retry = db.acquire(key(db), true)
            assertEquals(listOf(remote), db.seal(retry))
            assertThrows(ChatFailure::class.java) { db.confirm(replacement, listOf(remote), receipt()) }
            db.confirm(retry, listOf(remote), receipt())
            assertNull(db.draft(id))
        }
    }

    @Test fun discardRollsBackDraftAndChunksAndRejectsAnotherDialogOrGeneration() = fixture {
        val second = ChatLimits.id()
        open().use { db ->
            db.saveDraft(second, body(other))
            val before = key(db)
            pauseFirstPart(db)
            val body = checkNotNull(db.draft(id))
            assertThrows(ChatFailure::class.java) { db.discard(before) }
            for (invalid in listOf(DraftSelection(7, other, id, body), DraftSelection(8, conversation, id, body))) {
                assertThrows(ChatFailure::class.java) { db.discard(invalid) }
                assertThrows(ChatFailure::class.java) { db.acquire(invalid, true) }
            }
            SQLiteDatabase.openDatabase(path, null, SQLiteDatabase.OPEN_READWRITE).use { sql ->
                sql.execSQL("CREATE TRIGGER fail_discard BEFORE DELETE ON files BEGIN SELECT RAISE(ABORT,'synthetic'); END")
                try { assertThrows(SQLiteException::class.java) { db.discard(key(db)) } }
                finally { sql.execSQL("DROP TRIGGER fail_discard") }
            }
        }
        open().use { db ->
            val local = file.getString("localId")
            assertArrayEquals(bytes.copyOfRange(0, ChatLimits.chunk), db.chunk(local, 0))
            assertEquals(Delivery.PAUSED, delivery(checkNotNull(db.draft(id))))
            db.discard(key(db))
            assertNull(db.draft(id))
            assertNotNull(db.draft(second))
            assertThrows(IllegalStateException::class.java) { db.chunk(local, 0) }
        }
    }
}
