package io.syn443.android

import android.content.ContentResolver
import android.content.Context
import android.content.ContextWrapper
import android.os.Bundle
import android.os.Process
import android.util.Base64
import android.content.ContentProvider
import android.content.ContentValues
import android.content.pm.ProviderInfo
import android.net.Uri
import androidx.core.net.toUri
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.syn443.android.chat.*
import kotlinx.coroutines.*
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ChatIpcTest {
    private val generation = 7L
    private fun part(bytes: ByteArray) = JSONObject().put("upload", ChatLimits.id()).put("part", 0)
        .put("data", Base64.encodeToString(bytes, Base64.NO_WRAP)).put("sha256", ChatLimits.hash(bytes))
    private fun done(body: String) = ChatIpc.result(JSONObject().put("state", "done").put("body", body))

    // Keep the real ChatClient, mailbox and file writer. Only the controller's
    // replies are local to the test, with no provider registration or account.
    private fun downloadClient(context: Context, attachment: String, reply: (Int) -> Bundle): ChatClient {
        val provider = object : ContentProvider() {
            override fun onCreate() = true
            override fun query(uri: Uri, projection: Array<out String>?, selection: String?,
                               selectionArgs: Array<out String>?, sortOrder: String?): android.database.Cursor? = error("no queries")
            override fun insert(uri: Uri, values: ContentValues?): Uri? = error("no inserts")
            override fun getType(uri: Uri): String? = error("no type resolution")
            override fun update(uri: Uri, values: ContentValues?, selection: String?,
                                selectionArgs: Array<out String>?): Int = error("no updates")
            override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = error("no deletes")
            private var ticket: String? = null
            private var index = -1

            override fun call(method: String, arg: String?, extras: Bundle?): Bundle {
                when (method) {
                    "chat-start" -> {
                        assertNull(ticket)
                        ticket = requireNotNull(arg)
                        val request = ChatIpc.readStart(requireNotNull(extras))
                        assertEquals(generation, request.generation)
                        assertEquals("download", request.action)
                        val body = JSONObject(request.body)
                        assertEquals(setOf("attachment", "part"), body.keys().asSequence().toSet())
                        assertEquals(attachment, body.getString("attachment"))
                        index = body.getInt("part")
                        return Bundle().apply { putBoolean("ok", true) }
                    }
                    "chat-result" -> {
                        assertEquals(ticket, arg)
                        assertEquals(generation, requireNotNull(extras).getLong("generation"))
                        return reply(index)
                    }
                    "chat-cancel" -> {
                        assertEquals(ticket, arg)
                        ticket = null
                        return Bundle()
                    }
                    else -> error("unexpected chat operation")
                }
            }
        }
        // Attach only to the local object. Do not register a provider or
        // resolve the application's real account on any API level.
        provider.attachInfo(context, ProviderInfo().apply { authority = "io.syn443.control" })
        val resolver = ContentResolver.wrap(provider)
        return ChatClient(object : ContextWrapper(context) {
            override fun getContentResolver() = resolver
        }, generation)
    }

    private fun downloadPart(bytes: ByteArray) = done(JSONObject()
        .put("data", Base64.encodeToString(bytes, Base64.NO_WRAP))
        .put("sha256", ChatLimits.hash(bytes)).toString())

    @Test fun chatMarkupDownloadsUseOnlyAttachmentIdAndVerifiedBytes() = runBlocking<Unit> {
        val context = ApplicationProvider.getApplicationContext<Context>()
        for ((name, content) in listOf(
            "../untrusted.html" to "<html><script>/* synthetic */</script></html>",
            "sub\\image\u202E.svg" to "<svg xmlns=\"http://www.w3.org/2000/svg\"><title>synthetic</title></svg>",
        )) {
            val id = ChatLimits.id()
            val bytes = content.toByteArray()
            val file = JSONObject().put("id", id).put("name", name)
                .put("size", bytes.size).put("sha256", ChatLimits.hash(bytes))
            assertEquals("attachment.bin", attachmentDisplayName(file))
            val parts = mutableListOf<Int>()
            val client = downloadClient(context, id) { part -> parts += part; downloadPart(bytes) }
            val target = ChatScratch.download(context.cacheDir)
            try {
                ChatTransfer.download(client, file, target) {}
                assertEquals(listOf(0), parts)
                assertEquals(context.cacheDir, target.parentFile)
                assertTrue(target.extension.isEmpty())
                assertTrue(bytes.contentEquals(target.readBytes()))
            } finally { target.delete() }
        }
    }

    @Test fun chatDeniedOrCorruptMarkupDownloadsErasePartialFiles() = runBlocking<Unit> {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val head = "<html>".padEnd(ChatLimits.chunk).toByteArray()
        val tail = "</html>".toByteArray()
        for (denied in listOf(true, false)) {
            val id = ChatLimits.id()
            val file = JSONObject().put("id", id).put("name", "../fixture.html")
                .put("size", head.size + tail.size).put("sha256", ChatLimits.hash(head + tail))
            val target = ChatScratch.download(context.cacheDir)
            val parts = mutableListOf<Int>()
            val client = downloadClient(context, id) { index ->
                parts += index
                when {
                    index == 0 -> downloadPart(head)
                    denied -> ChatIpc.result(JSONObject().put("state", "failed").put("reason", "ACCESS_DENIED"))
                    // This part has a valid individual digest, but changes the complete file.
                    else -> downloadPart("</HTML>".toByteArray())
                }
            }
            try {
                var verifiedParts = 0
                val failure = runCatching {
                    ChatTransfer.download(client, file, target) { verifiedParts++ }
                }.exceptionOrNull()
                assertEquals(listOf(0, 1), parts)
                assertEquals(if (denied) 1 else 2, verifiedParts)
                if (denied) assertEquals("ACCESS_DENIED", (failure as? ChatFailure)?.code)
                else assertTrue(failure is IllegalArgumentException)
                assertFalse(target.exists())
            } finally { target.delete() }
        }
    }

    @Test fun fullSlashHeavyPartCrossesRealControllerBinderBothWays() {
        val bytes = ByteArray(ChatLimits.chunk) { -1 }
        val body = part(bytes)
        val request = ChatIpc.start(generation, "uploads/part", body)
        val decoded = ChatIpc.readStart(request)
        assertEquals(generation, decoded.generation)
        assertEquals("uploads/part", decoded.action)
        assertTrue(request.getByteArray("body")!!.size <= 360_448)
        val upload = JSONObject(decoded.body)
        assertEquals(body.getString("upload"), upload.getString("upload"))
        assertEquals(0, upload.getInt("part"))
        assertTrue(bytes.contentEquals(Base64.decode(upload.getString("data"), Base64.NO_WRAP)))

        val context = ApplicationProvider.getApplicationContext<Context>()
        val answer = requireNotNull(context.contentResolver.call(
            "content://io.syn443.control".toUri(), "test-chat-attachment", null, request))
        val remote = answer.getInt("fixturePid")
        assertTrue(remote > 0 && remote != Process.myPid())
        assertTrue(answer.getByteArray("body")!!.size <= 524_288)
        val download = ChatIpc.readResult(answer) as JSONObject
        assertTrue(bytes.contentEquals(Base64.decode(download.getString("data"), Base64.NO_WRAP)))
        assertEquals(ChatLimits.hash(bytes), download.getString("sha256"))
    }

    @Test fun mailboxEnforcesBothUtf8BudgetsAndRejectsOversizePart() {
        val field = "é".repeat((32_768 - 8) / 2)
        val small = ChatIpc.start(generation, "send", JSONObject().put("x", field))
        assertEquals(32_768, small.getByteArray("body")!!.size)
        assertEquals(field, JSONObject(ChatIpc.readStart(small).body).getString("x"))
        assertThrows(IllegalArgumentException::class.java) {
            ChatIpc.start(generation, "send", JSONObject().put("x", field + "a"))
        }
        // A one-byte overrun has the same Base64 character count, with less padding.
        assertThrows(IllegalArgumentException::class.java) {
            ChatIpc.start(generation, "uploads/part", part(ByteArray(ChatLimits.chunk + 1)))
        }
        small.putByteArray("body", ByteArray(32_769))
        assertThrows(IllegalArgumentException::class.java) { ChatIpc.readStart(small) }
        small.putString("action", "uploads/part")
        small.putByteArray("body", ByteArray(360_449))
        assertThrows(IllegalArgumentException::class.java) { ChatIpc.readStart(small) }
        small.putByteArray("body", byteArrayOf(-1))
        assertThrows(java.nio.charset.CharacterCodingException::class.java) { ChatIpc.readStart(small) }

        val boundary = JSONObject().put("x", "a".repeat(524_288 - 8)).toString()
        val result = done(boundary)
        assertEquals(524_288, result.getByteArray("body")!!.size)
        assertEquals(524_288 - 8, (ChatIpc.readResult(result) as JSONObject).getString("x").length)
        assertThrows(IllegalArgumentException::class.java) { done(boundary + " ") }
        for (bad in listOf(ByteArray(524_289), ByteArray(0), byteArrayOf(-1), "true".toByteArray())) {
            result.putByteArray("body", bad)
            assertEquals("INVALID_REPLY", assertThrows(ChatFailure::class.java) { ChatIpc.readResult(result) }.code)
        }
    }

    @Test fun mailboxPollSendsOnlyGenerationAndNeverPublishesFailedBody() = runBlocking<Unit> {
        val body = part(ByteArray(ChatLimits.chunk) { -1 })
        var ticket = ""
        var polls = 0
        var cancelled = 0
        val result = ChatIpc.exchange(generation, "uploads/part", body) { method, id, args ->
            when (method) {
                "chat-start" -> {
                    assertTrue(ticket.isEmpty())
                    ticket = id
                    assertEquals("uploads/part", ChatIpc.readStart(requireNotNull(args)).action)
                    Bundle().apply { putBoolean("ok", true) }
                }
                "chat-result" -> {
                    assertEquals(ticket, id)
                    assertEquals(setOf("generation"), requireNotNull(args).keySet())
                    assertEquals(generation, args.getLong("generation"))
                    if (++polls == 1) ChatIpc.result(JSONObject().put("state", "pending"))
                    else done("""{"ok":true}""")
                }
                "chat-cancel" -> {
                    assertEquals(ticket, id)
                    assertNull(args)
                    cancelled++
                    null
                }
                else -> error("unexpected method")
            }
        }
        assertTrue((result as JSONObject).getBoolean("ok"))
        assertEquals(2, polls)
        assertEquals(1, cancelled)
        for ((state, expected) in listOf("failed" to "ACCESS_DENIED", "gone" to "ACCOUNT_CHANGED")) {
            val rejected = ChatIpc.result(JSONObject().put("state", state)
                .put("reason", "ACCESS_DENIED").put("body", """{"ok":true}"""))
            assertFalse(rejected.containsKey("body"))
            assertEquals(expected, assertThrows(ChatFailure::class.java) { ChatIpc.readResult(rejected) }.code)
        }
    }

    @Test fun mailboxOwnDeadlineRemainsRetryableAndCallerCancellationDropsLateSuccess() = runBlocking<Unit> {
        var cancelled = 0
        var pending = 0
        val failure = runCatching {
            ChatIpc.exchange(generation, "self", JSONObject(), timeoutMillis = 1_000) { method, _, _ ->
                when (method) {
                    "chat-start" -> Bundle().apply { putBoolean("ok", true) }
                    "chat-result" -> { pending++; ChatIpc.result(JSONObject().put("state", "pending")) }
                    "chat-cancel" -> { cancelled++; null }
                    else -> error("unexpected method")
                }
            }
        }.exceptionOrNull()
        assertEquals("TRANSPORT", (failure as ChatFailure).code)
        assertTrue(pending > 0)
        assertEquals(1, cancelled)
        assertTrue(currentCoroutineContext().isActive)
        val retry = ChatIpc.exchange(generation, "inbox", JSONObject()) { method, _, _ ->
            when (method) {
                "chat-start" -> Bundle().apply { putBoolean("ok", true) }
                "chat-result" -> done("[]")
                "chat-cancel" -> { cancelled++; null }
                else -> error("unexpected method")
            }
        }
        assertEquals(0, (retry as JSONArray).length())
        val attempt = launch {
            val owner = currentCoroutineContext().job
            ChatIpc.exchange(generation, "self", JSONObject()) { method, _, _ ->
                when (method) {
                    "chat-start" -> Bundle().apply { putBoolean("ok", true) }
                    "chat-result" -> { owner.cancel(); done("{}") }
                    "chat-cancel" -> { cancelled++; null }
                    else -> error("unexpected method")
                }
            }
            fail("cancelled attempt published a response")
        }
        attempt.join()
        assertTrue(attempt.isCancelled)
        assertEquals(3, cancelled)
    }
}
