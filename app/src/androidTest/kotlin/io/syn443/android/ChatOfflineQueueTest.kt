package io.syn443.android

import android.content.ContentProvider
import android.content.ContentResolver
import android.content.ContentValues
import android.content.Context
import android.content.ContextWrapper
import android.content.pm.ProviderInfo
import android.net.Uri
import android.os.Bundle
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.lifecycle.LifecycleOwner
import androidx.test.core.app.ApplicationProvider
import io.syn443.android.chat.*
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList

class ChatOfflineQueueTest {
    @get:Rule val compose = createComposeRule()
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val namespace = "test-" + ChatLimits.id()
    private val conversation = "a".repeat(32)
    private val model = mutableStateOf<ChatRetryModel?>(null)
    private val calls = CopyOnWriteArrayList<Pair<Long, String>>()
    private enum class Reply { OFFLINE, DENIED, CHANGED, ONLINE }
    @Volatile private var reply = Reply.OFFLINE
    @Volatile private var generation = 7L

    // Keep the real screen, ChatClient and encrypted store. Only this composition
    // sees the synthetic session and mailbox, with no access to a device account.
    private val mailbox = object : ContentProvider() {
        override fun onCreate() = true
        override fun query(uri: Uri, projection: Array<out String>?, selection: String?,
            selectionArgs: Array<out String>?, sortOrder: String?): android.database.Cursor? = error("unused")
        override fun insert(uri: Uri, values: ContentValues?): Uri? = error("unused")
        override fun getType(uri: Uri): String? = error("unused")
        override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?): Int = error("unused")
        override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = error("unused")
        override fun call(method: String, arg: String?, extras: Bundle?) = Bundle().apply {
            when (method) {
                "auth-status" -> putString("json", JSONObject().put("phase", "POLICY_CACHED").put("generation", generation).toString())
                "chat-start" -> {
                    val request = ChatIpc.readStart(requireNotNull(extras))
                    calls += request.generation to request.action
                    putBoolean("ok", true)
                }
                "chat-result" -> {
                    val action = calls.last().second
                    if (reply == Reply.OFFLINE || reply == Reply.DENIED) {
                        putString("state", "failed")
                        putString("reason", if (reply == Reply.DENIED) "ACCESS_DENIED" else "TRANSPORT")
                    } else {
                        if (reply == Reply.CHANGED) generation = 8L // late successful self for generation 7
                        val body = when (action) {
                            "self" -> JSONObject().put("admin", false).put("conversation",
                                JSONObject().put("id", conversation).put("owner", "A".repeat(43)).put("readSeq", 0))
                            "messages" -> JSONObject().put("messages", JSONArray()).put("peerRead", 0)
                            else -> error("unexpected operation")
                        }
                        putString("state", "done")
                        putByteArray("body", body.toString().toByteArray())
                    }
                }
                "chat-cancel" -> Unit
                else -> error("unexpected controller call")
            }
        }
    }

    @Before fun prepare() {
        val source = File.createTempFile("fixture-", ".txt", context.cacheDir)
        try {
            source.writeText("synthetic")
            ChatOutbox(context, generation, namespace).use { db ->
                val file = db.importFile(source, "fixture-private.txt", "text/plain", "file")
                val id = ChatLimits.id()
                val draft = JSONObject().put("conversation", conversation).put("text", "synthetic first")
                    .put("files", JSONArray().put(file))
                db.saveDraft(id, draft)
                db.pause(db.acquire(DraftSelection(generation, conversation, id, draft), manual = false))
                db.saveDraft(ChatLimits.id(), JSONObject().put("conversation", "b".repeat(32))
                    .put("text", "synthetic second").put("files", JSONArray()))
            }
        } finally { source.delete() }
        mailbox.attachInfo(context, ProviderInfo().apply { authority = "io.syn443.control" })
        val resolver = ContentResolver.wrap(mailbox)
        compose.setContent {
            val host = LocalContext.current
            val local = remember(host) {
                object : ContextWrapper(host), LifecycleOwner by (host as LifecycleOwner) {
                    override fun getContentResolver() = resolver
                }
            }
            CompositionLocalProvider(LocalContext provides local) {
                MaterialTheme {
                    model.value?.let { retries ->
                        SupportChat(false, retries, { ChatOutbox(context, it, namespace) }) {}
                    }
                }
            }
        }
    }

    private fun closeScreen() {
        compose.runOnIdle { model.value = null }
        compose.waitForIdle()
    }

    @After fun cleanup() {
        closeScreen()
        ChatOutbox.erase(context, namespace)
        context.deleteDatabase(File(context.noBackupFilesDir, "$namespace.db").path)
    }

    private fun open(retries: ChatRetryModel, expectedTag: String) {
        compose.runOnIdle { model.value = retries }
        compose.waitUntil(15_000) {
            compose.onAllNodesWithTag(expectedTag).fetchSemanticsNodes().isNotEmpty()
        }
    }

    private fun assertPrivate() {
        for (tag in listOf("chat-text", "chat-send", "chat-retry-draft", "chat-pause"))
            compose.onNodeWithTag(tag).assertDoesNotExist()
        for (text in listOf("synthetic first", "synthetic second", "fixture-private.txt", "Удалить попытку"))
            compose.onNodeWithText(text, substring = true).assertDoesNotExist()
    }

    @Test fun coldOfflineChatShowsOnlyPendingCountAndRestoresItDuringBackoff() {
        val retries = ChatRetryModel()
        open(retries, "chat-retry")
        repeat(2) {
            if (it == 1) open(retries, "chat-unconfirmed-count")
            compose.onNodeWithTag("chat-unconfirmed-count").assertIsDisplayed()
                .assertTextEquals("Сообщений без подтверждения отправки: 2").assertHasNoClickAction()
            assertPrivate()
            assertEquals(listOf(7L to "self"), calls.toList())
            closeScreen()
        }
        reply = Reply.ONLINE
        open(ChatRetryModel(), "chat-retry-draft")
        compose.waitUntil(15_000) {
            compose.onAllNodesWithText("На связи").fetchSemanticsNodes().isNotEmpty()
        }
        compose.onNodeWithTag("chat-unconfirmed-count").assertDoesNotExist()
        compose.onNodeWithText("synthetic first").assertExists()
        compose.onNodeWithText("fixture-private.txt").assertExists()
        compose.onNodeWithText("synthetic second").assertDoesNotExist()
        assertEquals(listOf(7L to "self", 7L to "self", 7L to "messages"), calls.toList())
    }

    @Test fun changedOrDeniedSessionCannotRevealOrDispatchOfflineDrafts() {
        reply = Reply.DENIED
        open(ChatRetryModel(), "chat-retry")
        compose.onNodeWithTag("chat-unconfirmed-count").assertDoesNotExist()
        assertPrivate()
        closeScreen()
        reply = Reply.CHANGED
        open(ChatRetryModel(), "chat-retry")
        compose.onNodeWithTag("chat-unconfirmed-count").assertDoesNotExist()
        assertPrivate()
        closeScreen()
        reply = Reply.OFFLINE
        open(ChatRetryModel(), "chat-retry")
        compose.onNodeWithTag("chat-unconfirmed-count").assertDoesNotExist()
        assertPrivate()
        assertEquals(listOf(7L to "self", 7L to "self", 8L to "self"), calls.toList())
    }
}
