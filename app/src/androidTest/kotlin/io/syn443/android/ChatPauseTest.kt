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
    // The real text/plain validator rejects NUL in every chunk.
    private val bytes = ByteArray(ChatLimits.chunk + 3) { ('a'.code + it % 26).toByte() }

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
        fun attachment(upload: String = remote, source: JSONObject = file) = JSONObject(source.toString()).apply {
            remove("localId"); remove("clientId"); put("id", upload)
        }
        fun status(complete: Boolean = false, parts: JSONArray = if (complete) JSONArray().put(0).put(1) else JSONArray(),
                   upload: String = remote, source: JSONObject = file) =
            JSONObject().put("attachment", attachment(upload, source)).put("complete", complete).put("parts", parts)
        fun receipt(attachments: JSONArray = JSONArray().put(attachment())) = JSONObject()
            .put("clientId", id).put("conversation", conversation).put("text", "synthetic")
            .put("sequence", 1).put("id", "f".repeat(32)).put("attachments", attachments)

        fun acceptPart(request: JSONObject, upload: String, index: Int): JSONObject {
            assertEquals(upload, request.getString("upload"))
            assertEquals(index, request.get("part"))
            val expected = bytes.copyOfRange(index * ChatLimits.chunk, minOf(bytes.size, (index + 1) * ChatLimits.chunk))
            assertArrayEquals(expected, Base64.decode(request.getString("data"), Base64.NO_WRAP))
            assertEquals(ChatLimits.hash(expected), request.getString("sha256"))
            return JSONObject().put("ok", true)
        }

        suspend fun pauseFirstPart(db: ChatOutbox) {
            lateinit var sender: ChatSend
            val actions = mutableListOf<String>()
            sender = ChatSend(key(db), db) { action, request ->
                actions += action
                when (action) {
                    "uploads/begin" -> { assertEquals(begin().toString(), request.toString()); status() }
                    "uploads/part" -> {
                        val reply = acceptPart(request, remote, 0)
                        assertTrue(sender.pause())
                        assertFalse(sender.pause())
                        reply // Simulate a late successful response despite cancellation.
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
                    "uploads/part" -> acceptPart(request, remote, 1)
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

    @Test fun resumeRejectsChangedStatusDigestAndRequiresExplicitReacquisition() = fixture {
        open().use { pauseFirstPart(it) }
        val local = file.getString("localId")
        val changed = bytes.clone().apply { this[lastIndex] = 'Z'.code.toByte() }
        val wrongDigest = ChatLimits.hash(changed)
        assertNotEquals(file.getString("sha256"), wrongDigest)
        open().use { db ->
            val calls = mutableListOf<String>()
            val resume = ChatSend(key(db), db) { action, request ->
                calls += action
                assertEquals("uploads/status", action)
                assertEquals(remote, request.getString("upload"))
                status(parts = JSONArray().put(0)).apply {
                    getJSONObject("attachment").put("sha256", wrongDigest)
                }
            }
            try { resume.send(true) {}; fail("changed status digest accepted") }
            catch (e: ChatFailure) { assertEquals("INVALID_REPLY", e.code) }
            assertEquals(listOf("uploads/status"), calls)
        }
        open().use { db ->
            val saved = checkNotNull(db.draft(id))
            assertEquals(Delivery.RETRY, delivery(saved))
            assertEquals("", saved.getJSONObject(LOCAL).getJSONArray("uploads").getString(0))
            assertEquals(file.toString(), saved.getJSONArray("files").getJSONObject(0).toString())
            assertArrayEquals(bytes.copyOfRange(0, ChatLimits.chunk), db.chunk(local, 0))
            assertArrayEquals(bytes.copyOfRange(ChatLimits.chunk, bytes.size), db.chunk(local, 1))
            assertNull(nextAutomatic(db.drafts(), conversation, conversation))
            assertThrows(ChatFailure::class.java) { db.acquire(key(db), false) }

            val calls = mutableListOf<String>()
            val retry = ChatSend(key(db), db) { action, request ->
                calls += action
                when (action) {
                    "uploads/begin" -> {
                        assertEquals(begin().toString(), request.toString())
                        // A live reservation can be recovered by the original file client ID.
                        status(parts = JSONArray().put(0))
                    }
                    "uploads/part" -> acceptPart(request, remote, 1)
                    "uploads/complete" -> {
                        assertEquals(remote, request.getString("upload"))
                        status(true)
                    }
                    "send" -> {
                        assertEquals(id, request.getString("clientId"))
                        assertEquals(remote, request.getJSONArray("attachments").getString(0))
                        receipt()
                    }
                    else -> error("retry must reacquire before transferring")
                }
            }
            assertNotNull(retry.send(true) {})
            assertEquals(listOf("uploads/begin", "uploads/part", "uploads/complete", "send"), calls)
            assertNull(db.draft(id))
            assertThrows(IllegalStateException::class.java) { db.chunk(local, 0) }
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
            val fresh = "c".repeat(32)
            var part = 0
            val retry = ChatSend(key(db), db) { action, request ->
                calls += action
                when (action) {
                    "uploads/begin" -> {
                        assertEquals(begin().toString(), request.toString())
                        assertFalse(request.toString().contains(remote))
                        status(upload = fresh)
                    }
                    "uploads/part" -> acceptPart(request, fresh, part++)
                    "uploads/complete" -> {
                        assertEquals(fresh, request.getString("upload"))
                        assertEquals(2, part)
                        status(true, upload = fresh)
                    }
                    "send" -> {
                        assertEquals(id, request.getString("clientId"))
                        assertEquals(fresh, request.getJSONArray("attachments").getString(0))
                        receipt(JSONArray().put(attachment(fresh)))
                    }
                    else -> error("unexpected call")
                }
            }
            assertNotNull(retry.send(true) {})
            assertEquals(listOf("uploads/begin", "uploads/part", "uploads/part", "uploads/complete", "send"), calls)
            assertNull(db.draft(id))
        }
    }

    @Test fun explicitRetryAfterUnpublishedSendReusesClientIdsAndReacquiresOnlyExpiredBytes() = fixture {
        val surviving = "d".repeat(32)
        val fresh = "f".repeat(31) + "0"
        val second = open().use { db ->
            val source = File.createTempFile("chat-retry-", ".txt", context.cacheDir)
            val preserved = try {
                source.writeBytes(bytes)
                db.importFile(source, "later.txt", "text/plain", "file")
            } finally { source.delete() }
            db.saveDraft(id, body(conversation, JSONArray().put(file).put(preserved)))
            val old = db.acquire(key(db), false)
            db.recordUpload(old, 0, remote)
            db.recordUpload(old, 1, surviving)
            assertEquals(listOf(remote, surviving), db.seal(old))
            preserved // Process ends after sealing, before any publication.
        }
        val oldIds = JSONArray().put(remote).put(surviving).toString()
        open().use { db ->
            val replay = ChatSend(key(db), db) { action, request ->
                assertEquals("send", action)
                assertEquals(id, request.getString("clientId"))
                assertEquals(oldIds, request.getJSONArray("attachments").toString())
                throw ChatFailure("CHAT_UPLOAD_INCOMPLETE")
            }
            try { replay.send(false) {}; fail("unpublished message accepted") }
            catch (e: ChatFailure) { assertEquals("CHAT_UPLOAD_INCOMPLETE", e.code) }
        }
        open().use { db ->
            val saved = checkNotNull(db.draft(id))
            assertEquals(Delivery.RETRY, delivery(saved))
            assertNull(nextAutomatic(db.drafts(), conversation, conversation))
            assertThrows(ChatFailure::class.java) { db.acquire(key(db), false) }
            assertEquals(0, saved.getJSONObject(LOCAL).getJSONArray("uploads").length())
            assertEquals(JSONArray().put(file).put(second).toString(), saved.getJSONArray("files").toString())
            var begins = 0
            var part = 0
            val actions = mutableListOf<String>()
            val retry = ChatSend(key(db), db) { action, request ->
                actions += action
                when (action) {
                    "uploads/begin" -> {
                        val source = listOf(file, second)[begins++]
                        assertEquals(source.getString("clientId"), request.getString("clientId"))
                        assertEquals(conversation, request.getString("conversation"))
                        assertTrue(request.get("size") is Number)
                        assertEquals(source.getLong("size"), request.getLong("size"))
                        if (begins == 1) status(upload = fresh)
                        else status(true, upload = surviving, source = second)
                    }
                    "uploads/part" -> acceptPart(request, fresh, part++)
                    "uploads/complete" -> {
                        assertEquals(fresh, request.getString("upload"))
                        assertEquals(2, part)
                        status(true, upload = fresh)
                    }
                    "send" -> {
                        assertEquals(id, request.getString("clientId"))
                        assertEquals("synthetic", request.getString("text"))
                        assertEquals(JSONArray().put(fresh).put(surviving).toString(), request.getJSONArray("attachments").toString())
                        // Receipt order is by server attachment ID, independent of draft order.
                        receipt(JSONArray().put(attachment(surviving, second)).put(attachment(fresh)))
                    }
                    else -> error("unexpected action")
                }
            }
            assertNotNull(retry.send(true) {})
            assertEquals(listOf("uploads/begin", "uploads/part", "uploads/part", "uploads/complete", "uploads/begin", "send"), actions)
            assertNull(db.draft(id))
        }
    }

    @Test fun historyMatchesOnlyTheExactDispatchedAttachmentSetAndOwner() = fixture {
        val actor = "A".repeat(43)
        val secondId = "d".repeat(32)
        open().use { db ->
            val source = File.createTempFile("chat-history-", ".txt", context.cacheDir)
            val second = try {
                source.writeText("another attachment")
                db.importFile(source, "second.txt", "text/plain", "file")
            } finally { source.delete() }
            db.saveDraft(id, body(conversation, JSONArray().put(file).put(second)))
            val attempt = db.acquire(key(db), false)
            db.recordUpload(attempt, 0, remote)
            db.recordUpload(attempt, 1, secondId)
            // The server lists attachment IDs in ascending order, opposite to the draft.
            fun history() = receipt(JSONArray().put(attachment(secondId, second)).put(attachment()))
                .put("sender", actor).put("senderRole", "admin").put("createdAt", 1_800_000_000L)
            fun matches(message: JSONObject) =
                ChatOutbox.matchesHistory(id, checkNotNull(db.draft(id)), message, actor)
            assertFalse(matches(history()))
            assertEquals(listOf(remote, secondId), db.seal(attempt))
            assertTrue(matches(history()))
            assertTrue(matches(history().put("senderRole", "user")))
            assertFalse(matches(history().put("sender", "B".repeat(43))))
            assertFalse(matches(history().put("senderRole", "unknown")))
            assertFalse(matches(history().put("createdAt", -1)))
            assertFalse(matches(history().put("conversation", other)))
            assertFalse(matches(history().put("clientId", other)))
            assertFalse(matches(history().put("text", "changed")))
            assertFalse(matches(history().put("sequence", "1")))
            assertFalse(matches(history().put("sequence", 9_007_199_254_740_992L)))
            assertFalse(matches(history().put("attachments", JSONArray().put(attachment()))))
            for ((field, value) in listOf("id" to remote, "size" to 1, "sha256" to "0".repeat(64),
                "name" to "changed.txt", "mime" to "image/png", "kind" to "photo")) {
                val changed = history()
                changed.getJSONArray("attachments").getJSONObject(0).put(field, value)
                assertFalse(matches(changed))
            }
            db.requireReview(attempt, null)
            assertTrue(matches(history()))
            assertNull(nextAutomatic(db.drafts(), conversation, conversation))
            assertArrayEquals(bytes.copyOf(ChatLimits.chunk), db.chunk(file.getString("localId"), 0))
            db.discard(key(db))
            assertNull(db.draft(id))
        }
    }

    @Test fun ambiguousSendRepliesNeverReopenSealedUploadsOrChangeTheBody() = fixture {
        var sentBody = ""
        open().use { db ->
            val attempt = db.acquire(key(db), false)
            db.recordUpload(attempt, 0, remote)
            assertEquals(listOf(remote), db.seal(attempt))
            assertThrows(IllegalArgumentException::class.java) { db.retryUnpublished(attempt, listOf(other)) }
        }
        for (failure in listOf("CONFLICT", "INVALID_REPLY", "ACCESS_DENIED")) {
            open().use { db ->
                val sender = ChatSend(key(db), db) { action, request ->
                    assertEquals("send", action)
                    if (sentBody.isEmpty()) sentBody = request.toString()
                    assertEquals(sentBody, request.toString())
                    throw ChatFailure(failure)
                }
                try { sender.send(true) {}; fail("unexpected confirmation") }
                catch (e: ChatFailure) { assertEquals(failure, e.code) }
                assertEquals(Delivery.CHECK_RECEIPT, delivery(checkNotNull(db.draft(id))))
                assertNull(nextAutomatic(db.drafts(), conversation, conversation))
            }
        }
        open().use { db ->
            val replay = ChatSend(key(db), db) { action, request ->
                assertEquals("send", action)
                assertEquals(sentBody, request.toString())
                receipt()
            }
            assertNotNull(replay.send(true) {})
            assertNull(db.draft(id))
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
            assertThrows(ChatFailure::class.java) { db.retryUnpublished(replacement, listOf(remote)) }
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
