package io.syn443.android

import android.content.Context
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.text.BasicText
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.platform.UriHandler
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.assertHasNoClickAction
import androidx.compose.ui.test.click
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToIndex
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ApplicationProvider
import io.syn443.android.chat.*
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

class ChatReadReceiptsTest {
    @get:Rule val compose = createComposeRule()
    private val owner = ChatDialogOwner(7L, "a".repeat(32))
    private val actor = "synthetic-account"
    private fun row(sequence: Int, sender: String = actor, role: String = "admin") = JSONObject()
        .put("id", sequence.toString().padStart(32, '0')).put("sequence", sequence)
        .put("conversation", owner.conversation).put("createdAt", 1_800_000_000L)
        .put("sender", sender).put("senderRole", role)
    private val page = ChatMessageWindow(rows = (1..8).map { row(it) })

    @Composable
    private fun History(list: LazyListState) {
        Box {
            LazyColumn(Modifier.width(160.dp).height(105.dp).testTag("fixture"), state = list) {
                item(key = "navigation") { BasicText("History", Modifier.height(10.dp)) }
                items(page.rows, key = ::chatMessageKey) { BasicText("Message", Modifier.height(80.dp)) }
            }
        }
    }

    @Test fun chatUntrustedHistoryStaysLiteralUntilAnExplicitSave() {
        val text = "<svg onload=alert(1)> https://example.invalid/ <script>1</script>"
        val file = JSONObject().put("id", ChatLimits.id()).put("name", "../index.html").put("size", 1024)
        val message = row(1, "another-admin").put("text", text)
            .put("attachments", JSONArray().put(file))
        val history = ChatMessageWindow(rows = listOf(message))
        val downloads = mutableListOf<JSONObject>()
        val opened = mutableListOf<String>()
        val handler = object : UriHandler {
            override fun openUri(uri: String) { opened.add(uri) }
        }
        compose.setContent {
            CompositionLocalProvider(LocalUriHandler provides handler) {
                MaterialTheme { LazyColumn {
                    chatDeliveryRows(history, actor, 0L, emptyList(), true, { downloads.add(it) }, {}) { _, _, _ ->
                        error("unexpected local draft")
                    }
                } }
            }
        }
        compose.onNodeWithText(text).assertTextEquals(text).assertHasNoClickAction().performTouchInput { click() }
        compose.onNodeWithText("index.html", substring = true).assertDoesNotExist()
        compose.runOnIdle { assertTrue(opened.isEmpty()); assertTrue(downloads.isEmpty()) }
        compose.onNodeWithText("Сохранить: attachment.bin (1 КБ)").performClick()
        compose.runOnIdle { assertTrue(opened.isEmpty()); assertSame(file, downloads.single()) }
    }

    @Test fun sentAndReadLabelsRequireTheExactSenderRegardlessOfRole() {
        val message = mutableStateOf(row(5))
        val peer = mutableLongStateOf(4L)
        compose.setContent { MaterialTheme { ChatMessageStamp(message.value, actor, peer.longValue) } }
        val sent = compose.onNodeWithText("отправлено", substring = true)
        val read = compose.onNodeWithText("прочитано", substring = true)
        sent.assertExists()
        read.assertDoesNotExist()
        compose.runOnIdle { peer.longValue = 5L }
        sent.assertDoesNotExist()
        read.assertExists()
        compose.onNodeWithText(actor, substring = true).assertDoesNotExist()
        compose.runOnIdle { message.value = row(5, sender = "another-admin") }
        sent.assertDoesNotExist()
        read.assertDoesNotExist()
        compose.runOnIdle { message.value = row(5, role = "user") }
        read.assertExists()
        compose.runOnIdle { message.value = row(5).apply { remove("sender") } }
        sent.assertDoesNotExist()
        read.assertDoesNotExist()
    }

    @Test fun lostSendRetryAndHistoryOnlyMarkReadAfterPeerCursorAdvances() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val namespace = "test-" + ChatLimits.id()
        val id = ChatLimits.id()
        val self = "A".repeat(43)
        val text = "synthetic message"
        val receipt = row(5, self, "user").put("clientId", id).put("text", text).put("attachments", JSONArray())
        val drafts = mutableStateOf(emptyList<Pair<String, JSONObject>>())
        val history = mutableStateOf(ChatMessageWindow())
        val peer = mutableLongStateOf(0L)
        val saving = mutableStateOf(true)
        val status = mutableStateOf("Отправлено")
        var retry: DraftSelection? = null
        compose.setContent { MaterialTheme { Column {
            ChatSendStatus(status.value, saving.value)
            LazyColumn {
                chatDeliveryRows(history.value, self, peer.longValue, drafts.value, false, {}, {}) { key, draft, paired ->
                    ChatQueuedMessage(draft, true, retry = {
                        retry = DraftSelection(owner.generation, owner.conversation, key, draft)
                    }, discard = { error("unexpected discard") }, inHistory = paired)
                }
            }
        } } }
        val label = compose.onNodeWithTag("chat-status")
        val sent = compose.onNodeWithText(" - отправлено", substring = true)
        val read = compose.onNodeWithText(" - прочитано", substring = true)
        val unconfirmed = compose.onNodeWithText("Отправка не подтверждена", substring = true)
        label.assertTextEquals("Подготовка сообщения")
        fun open() = ChatOutbox(context, owner.generation, namespace)
        fun display(db: ChatOutbox) {
            val rows = db.drafts()
            compose.runOnIdle { saving.value = false; status.value = "На связи"; drafts.value = rows }
        }
        suspend fun poll(after: Long, cursor: Long, current: Boolean = true) {
            loadChatMessagePage(owner.conversation, history.value, HistoryMove.POLL, fetch = { query ->
                assertEquals(after, query.getLong("after"))
                val rows = if (after == 0L) JSONArray().put(receipt) else JSONArray()
                JSONObject().put("messages", rows).put("peerRead", cursor)
            }, current = { current }, publish = { page, seen ->
                compose.runOnIdle { history.value = page; peer.longValue = seen }
            })
        }
        try {
            runBlocking {
                var sentBody = ""
                open().use { db ->
                    val draft = JSONObject().put("conversation", owner.conversation).put("text", text).put("files", JSONArray())
                    db.saveDraft(id, draft)
                    display(db)
                    compose.onNodeWithText("Ожидает отправки").assertExists()
                    val selection = DraftSelection(owner.generation, owner.conversation, id, draft)
                    val sender = ChatSend(selection, db) { action, body ->
                        assertEquals("send", action)
                        label.assertTextEquals("Отправка сообщения")
                        assertEquals(id, body.getString("clientId"))
                        sentBody = body.toString()
                        throw ChatFailure("TRANSPORT")
                    }
                    try {
                        sender.send(false) { progress -> compose.runOnIdle { status.value = progress } }
                        fail("lost response treated as confirmed")
                    } catch (failure: ChatFailure) { assertEquals("TRANSPORT", failure.code) }
                }
                open().use { db ->
                    display(db)
                    unconfirmed.assertExists()
                    val pending = checkNotNull(nextAutomatic(db.drafts(), owner.conversation, owner.conversation))
                    val selection = DraftSelection(owner.generation, owner.conversation, pending.first, pending.second)
                    poll(0, 4)
                    compose.onAllNodesWithText(text).assertCountEquals(1)
                    unconfirmed.assertDoesNotExist()
                    sent.assertExists()
                    read.assertDoesNotExist()
                    assertEquals(Delivery.DISPATCHED, delivery(checkNotNull(db.draft(id))))
                    val wrong = ChatSend(selection, db) { action, body ->
                        assertEquals("send", action)
                        assertEquals(sentBody, body.toString())
                        JSONObject(receipt.toString()).put("text", "other")
                    }
                    try { wrong.send(false) {}; fail("mismatched receipt accepted") }
                    catch (failure: ChatFailure) { assertEquals("INVALID_REPLY", failure.code) }
                    assertNull(nextAutomatic(db.drafts(), owner.conversation, owner.conversation))
                    display(db)
                    compose.onNodeWithText("Удалить локальную попытку").assertExists()
                    compose.onNodeWithText("Проверить отправку").performClick()
                    val manual = ChatSend(checkNotNull(retry), db) { action, body ->
                        assertEquals("send", action)
                        assertEquals(sentBody, body.toString())
                        receipt
                    }
                    assertNotNull(manual.send(true) {})
                    assertTrue(db.drafts().isEmpty())
                    display(db)
                    compose.onNodeWithTag("chat-retry-draft").assertDoesNotExist()
                    owner.reads.observe(5)
                    poll(5, 5, current = false)
                    sent.assertExists()
                    read.assertDoesNotExist()
                    poll(5, 5)
                    sent.assertDoesNotExist()
                    read.assertExists()
                    compose.onAllNodesWithText(text).assertCountEquals(1)
                }
            }
        } finally {
            ChatOutbox.erase(context, namespace)
            context.deleteDatabase(File(context.noBackupFilesDir, "$namespace.db").path)
        }
    }

    @Test fun lazyListSkipsClippedTailAndNavigationAndCoalescesRepeatedRefreshes() {
        val receipts = CopyOnWriteArrayList<Long>()
        val refresh = mutableLongStateOf(0L)
        val shown = mutableStateOf(true)
        val queue = Mutex()
        compose.setContent {
            val list = rememberLazyListState()
            History(list)
            if (shown.value) ChatReadObserver(owner, page, list, refresh.longValue, queue,
                current = { shown.value }, session = { owner.generation }, read = {
                    assertEquals(owner.conversation, it.getString("conversation"))
                    receipts.add(it.getLong("sequence"))
                })
        }
        compose.waitUntil(5_000) { receipts.isNotEmpty() }
        assertEquals(listOf(1L), receipts)
        compose.runOnIdle { refresh.longValue++ }
        compose.mainClock.advanceTimeBy(500)
        compose.runOnIdle { shown.value = false }
        compose.onNodeWithTag("fixture").performScrollToIndex(3)
        compose.mainClock.advanceTimeBy(500)
        assertEquals(listOf(1L), receipts)
        compose.runOnIdle { shown.value = true }
        compose.waitUntil(5_000) { receipts.size >= 2 }
        assertEquals(listOf(1L, 3L), receipts)
    }

    @Test fun leavingThePageCancelsInFlightReadWithoutConfirmingItsCursor() {
        val shown = mutableStateOf(true)
        val events = CopyOnWriteArrayList<String>()
        val queue = Mutex()
        compose.setContent {
            if (shown.value) {
                val list = rememberLazyListState()
                History(list)
                ChatReadObserver(owner, page, list, 1L, queue, current = { shown.value },
                    session = { owner.generation }, read = {
                        events.add("started")
                        try { awaitCancellation() } finally { events.add("cancelled") }
                    })
            }
        }
        compose.waitUntil(5_000) { events.isNotEmpty() }
        compose.runOnIdle { shown.value = false }
        compose.waitUntil(5_000) { events.size == 2 && !queue.isLocked }
        assertEquals(listOf("started", "cancelled"), events)
        assertEquals(0L, owner.reads.confirmed)
    }

    @Test fun staleForeignAndFailedReadsDoNotConsumeTheCurrentPage() = runBlocking {
        val cursor = owner.reads
        cursor.observe(2L)
        cursor.observe(1L)
        val requests = mutableListOf<Long>()
        var visible = 3L
        suspend fun advance(
            model: ChatMessageWindow = page, selected: ChatDialogOwner = owner,
            session: suspend () -> Long = { owner.generation },
        ) = cursor.advance(selected, model, visible, { visible }, session) { requests.add(it.getLong("sequence")) }
        advance(page.copy(historical = true))
        advance(ChatMessageWindow(listOf(row(3).put("conversation", "b".repeat(32)))))
        advance(selected = ChatDialogOwner(owner.generation, owner.conversation))
        advance { owner.generation + 1 }
        advance { visible = 4L; owner.generation }
        val job = launch {
            val attempt = currentCoroutineContext().job
            advance { attempt.cancel(); owner.generation }
        }
        job.join()
        assertTrue(job.isCancelled)
        assertTrue(requests.isEmpty())
        assertTrue(runCatching {
            cursor.advance(owner, page, visible, { visible }, { owner.generation }) { throw ChatFailure("TRANSPORT") }
        }.exceptionOrNull() is ChatFailure)
        assertEquals(2L, cursor.confirmed)
        advance()
        advance()
        assertEquals(listOf(4L), requests)
        assertEquals(4L, cursor.confirmed)
    }
}
