@file:androidx.annotation.OptIn(androidx.media3.common.util.UnstableApi::class)
package io.syn443.android

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.media.MediaExtractor
import android.media.MediaFormat
import android.media.MediaMetadataRetriever
import android.media.ExifInterface
import android.system.ErrnoException
import android.system.OsConstants
import androidx.core.content.FileProvider
import androidx.media3.transformer.Composition
import androidx.media3.transformer.ExportException
import androidx.media3.transformer.ExportResult
import androidx.media3.transformer.Transformer
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.syn443.android.chat.*
import kotlinx.coroutines.*
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.util.zip.CRC32
import java.util.zip.DeflaterOutputStream

internal fun chatVideoFixture(context: Context, asset: String): File {
    val dir = File(context.cacheDir, "chat-test").apply { mkdirs() }
    return File(dir, "source-${ChatLimits.id()}.mp4").also { file ->
        androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().context.assets.open(asset).use { input ->
            file.outputStream().use { input.copyTo(it) }
        }
    }
}

internal fun chatMediaScratch(context: Context) = context.cacheDir.listFiles().orEmpty()
    .filter { it.name.startsWith("chat-") && (it.name.endsWith(".input") || it.name.endsWith(".output")) }
    .map { it.name }.toSet()

@RunWith(AndroidJUnit4::class)
class ChatStorageTest {
    private val context=ApplicationProvider.getApplicationContext<Context>()
    private fun name()="test-"+ChatLimits.id()
    private inline fun fixture(block:(String)->Unit) {
        val name=name();try {block(name)} finally {ChatOutbox.erase(context,name);context.deleteDatabase(File(context.noBackupFilesDir,"$name.db").path)}
    }
    private fun draft()=JSONObject().put("conversation","a".repeat(32)).put("text","synthetic confidential message").put("files",JSONArray())
    @Test fun sendReceiptPreservesPendingBytesAcrossWrongRepliesAndStorageFailure()=fixture {name->
        val id=ChatLimits.id()
        val another=ChatLimits.id()
        val remoteIds=listOf("f".repeat(32),"1".repeat(32))
        val source=File.createTempFile("chat-receipt-", ".txt", context.cacheDir)
        try {
            val files=ChatOutbox(context,1,name).use {store->
                val imported=listOf("first","second").map {value->
                    source.writeText(value)
                    store.importFile(source,"$value.txt","text/plain","file")
                }
                store.saveDraft(id,draft().put("files",JSONArray(imported)))
                store.saveDraft(another,draft().put("conversation","b".repeat(32)))
                imported
            }
            fun receipt():JSONObject {
                val attached=JSONArray()
                for(i in files.indices.reversed()) {
                    val file=JSONObject(files[i].toString())
                    file.remove("clientId");file.remove("localId")
                    attached.put(file.put("id",remoteIds[i]))
                }
                return JSONObject().put("id","c".repeat(32)).put("clientId",id).put("sequence",7L)
                    .put("conversation",draft().getString("conversation")).put("text",draft().getString("text")).put("attachments",attached)
            }
            val missingFile=receipt().put("attachments",JSONArray())
            val wrongHash=receipt().apply {getJSONArray("attachments").getJSONObject(1).put("sha256","0".repeat(64))}
            val duplicate=receipt().apply {getJSONArray("attachments").getJSONObject(0).put("id",remoteIds[0])}
            ChatOutbox(context,1,name).use {store->
                for(bad in listOf(JSONObject(),receipt().put("id",""),receipt().put("clientId",another),
                    receipt().put("conversation","b".repeat(32)),receipt().put("text","changed"),receipt().put("sequence",0),
                    receipt().put("sequence","7"),missingFile,wrongHash,duplicate)) {
                    assertEquals("INVALID_REPLY",assertThrows(ChatFailure::class.java){store.acknowledgeSent(id,remoteIds,bad)}.code)
                }
                val path=File(context.noBackupFilesDir,"$name.db").path
                android.database.sqlite.SQLiteDatabase.openDatabase(path,null,android.database.sqlite.SQLiteDatabase.OPEN_READWRITE).use {sql->
                    sql.execSQL("CREATE TRIGGER fail_cleanup BEFORE DELETE ON files BEGIN SELECT RAISE(ABORT,'synthetic'); END")
                    try {assertThrows(android.database.sqlite.SQLiteException::class.java){store.acknowledgeSent(id,remoteIds,receipt())}}
                    finally {sql.execSQL("DROP TRIGGER fail_cleanup")}
                }
            }
            ChatOutbox(context,1,name).use {store->
                assertEquals(setOf(id,another),store.drafts().map { it.first }.toSet())
                assertEquals(listOf("first","second"),files.map {store.chunk(it.getString("localId"),0).toString(Charsets.UTF_8)})
                store.acknowledgeSent(id,remoteIds,receipt())
                assertNull(store.draft(id))
                for(file in files) assertTrue(runCatching {store.chunk(file.getString("localId"),0)}.isFailure)
                assertNotNull(store.draft(another))
            }
        } finally {source.delete()}
    }
    @Test fun visiblePendingMessagesStayInTheSelectedConversationUntilAcknowledged()=fixture {name->
        val selected="a".repeat(32);val other="b".repeat(32)
        val first=ChatLimits.id();val second=ChatLimits.id()
        ChatOutbox(context,1,name).use {store->
            store.saveDraft(first,draft().put("conversation",selected))
            store.saveDraft(second,draft().put("conversation",other))
            assertEquals(listOf(first),pendingInConversation(store.drafts(),selected).map {it.first})
            assertEquals(listOf(second),pendingInConversation(store.drafts(),other).map {it.first})
            assertTrue(pendingInConversation(store.drafts(),"").isEmpty())
            val reply=JSONObject().put("id","e".repeat(32)).put("clientId",first).put("sequence",1)
                .put("conversation",selected).put("text",draft().getString("text")).put("attachments",JSONArray())
            store.acknowledgeSent(first,emptyList(),reply)
            assertTrue(pendingInConversation(store.drafts(),selected).isEmpty())
            assertEquals(listOf(second),store.drafts().map {it.first})
        }
    }
    @Test fun invalidUnicodeCannotReplaceOrCreateEncryptedChatDrafts() = fixture { name ->
        val saved = ChatLimits.id()
        val fresh = ChatLimits.id()
        val text = "🚀".repeat(4095) + "\uFFFD"
        ChatOutbox(context, 1, name).use { store ->
            store.saveDraft(saved, draft().put("text", text))
            for (invalid in listOf("\uD800", "x\uDC00", "\uD800x", "a\u0000b", text + "z")) {
                for (id in listOf(saved, fresh)) {
                    assertThrows(IllegalArgumentException::class.java) {
                        store.saveDraft(id, draft().put("text", invalid))
                    }
                }
            }
        }
        ChatOutbox(context, 1, name).use { store ->
            assertEquals(text, store.draft(saved)?.getString("text"))
            assertNull(store.draft(fresh))
        }
    }
    @Test fun chatSqlOutboxPersistsCiphertextAndFencesAccountGeneration()=fixture {name->
        val id=ChatLimits.id()
        ChatOutbox(context,7,name).use {it.saveDraft(id,draft())}
        ChatOutbox(context,7,name).use {assertEquals(draft().toString(),it.draft(id).toString());assertEquals(1,it.drafts().size)}
        val bytes=File(context.noBackupFilesDir,"$name.db").readBytes().toString(Charsets.ISO_8859_1)
        assertFalse(bytes.contains("synthetic confidential"));assertFalse(bytes.contains("conversation"))
        ChatOutbox(context,8,name).use {assertTrue(it.drafts().isEmpty());assertNull(it.draft(id))}
        ChatOutbox(context,7,name).use {assertTrue(it.drafts().isEmpty())}
    }
    @Test fun chatSqlChunksPreserveTwentyFiveMiBAndRejectOversize()=fixture {name->
        val file=File(context.cacheDir,"chat-test-${ChatLimits.id()}")
        try {
            val part = ByteArray(ChatLimits.chunk) { (it % 251).toByte() }
            val digest = java.security.MessageDigest.getInstance("SHA-256")
            file.outputStream().use { out ->
                repeat(100) { index ->
                    part[0] = index.toByte()
                    out.write(part)
                    digest.update(part)
                }
            }
            ChatOutbox(context,1,name).use {store->
                val info=store.importFile(file,"synthetic.bin","application/octet-stream","file")
                assertEquals(ChatLimits.file.toLong(),info.getLong("size"))
                assertEquals(digest.digest().joinToString("") { "%02x".format(it) }, info.getString("sha256"))
                repeat(100) { index ->
                    part[0] = index.toByte()
                    assertArrayEquals(part, store.chunk(info.getString("localId"), index))
                }
                store.removeFile(info.getString("localId"));assertTrue(runCatching {store.chunk(info.getString("localId"),0)}.isFailure)
                RandomAccessFile(file,"rw").use {it.setLength(ChatLimits.file.toLong()+1)}
                assertTrue(runCatching {store.importFile(file,"large.bin","application/octet-stream","file")}.isFailure)
            }
        } finally {file.delete()}
    }
    @Test fun chatOutboxQuotaAndLogoutEraseTheOwnedKey()=fixture {name->
        val ids=List(8){ChatLimits.id()}
        ChatOutbox(context,1,name).use {store->
            ids.forEach {store.saveDraft(it,draft())};store.saveDraft(ids.first(),draft().put("text","updated"))
            assertTrue(runCatching {store.saveDraft(ChatLimits.id(),draft())}.isFailure)
            store.removeDraft(ids.first());assertEquals(7,store.drafts().size)
            ChatOutbox.erase(context,name);assertTrue(store.drafts().isEmpty())
            assertTrue(runCatching {store.saveDraft(ids.first(),draft())}.isFailure)
        }
    }
    @Test fun chatPhotoCompressionAppliesOrientationAndStripsGps()=runBlocking {
        val dir=File(context.cacheDir,"chat-test").apply {mkdirs()};val input=File(dir,"source-${ChatLimits.id()}.jpg")
        try {
            val bitmap=Bitmap.createBitmap(640,480,Bitmap.Config.ARGB_8888)
            try {bitmap.eraseColor(android.graphics.Color.BLUE);input.outputStream().use {bitmap.compress(Bitmap.CompressFormat.JPEG,95,it)}} finally {bitmap.recycle()}
            ExifInterface(input.path).apply {setAttribute(ExifInterface.TAG_ORIENTATION,"6");setAttribute(ExifInterface.TAG_GPS_LATITUDE,"0/1,6/1,0/1");setAttribute(ExifInterface.TAG_GPS_LATITUDE_REF,"N");saveAttributes()}
            ChatMedia.prepare(context,FileProvider.getUriForFile(context,"io.syn443.chat.fixture",input),true) {}.use {output->
                assertEquals("image/jpeg",output.mime);assertTrue(output.file.length() in 1..ChatLimits.file.toLong())
                val result=BitmapFactory.decodeFile(output.file.path);try {assertEquals(480,result.width);assertEquals(640,result.height)} finally {result.recycle()}
                assertNull(ExifInterface(output.file.path).getAttribute(ExifInterface.TAG_GPS_LATITUDE))
            }
        } finally {input.delete()}
    }

    @Test fun chatPngPhotoDownscalesAndPreservesOriginal() = runBlocking {
        verifyPhotoResize("png", Bitmap.CompressFormat.PNG, 4096, 512, 1600, 200)
    }

    @Suppress("DEPRECATION") // The same WebP encoder constant is available on every tested API.
    @Test fun chatWebpPhotoDownscalesAndPreservesOriginal() = runBlocking {
        verifyPhotoResize("webp", Bitmap.CompressFormat.WEBP, 512, 4096, 200, 1600)
    }

    private suspend fun verifyPhotoResize(
        extension: String,
        format: Bitmap.CompressFormat,
        width: Int,
        height: Int,
        expectedWidth: Int,
        expectedHeight: Int,
    ) {
        val directory = File(context.cacheDir, "chat-test").apply { mkdirs() }
        val input = File.createTempFile("photo-", ".$extension", directory)
        val scratchBefore = mediaScratch()
        try {
            val original = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
            try {
                original.eraseColor(Color.BLUE)
                input.outputStream().use { assertTrue(original.compress(format, 95, it)) }
            } finally {
                original.recycle()
            }
            val sourceBytes = input.readBytes()
            val uri = FileProvider.getUriForFile(context, "io.syn443.chat.fixture", input)
            assertEquals("image/$extension", context.contentResolver.getType(uri))

            ChatMedia.prepare(context, uri, true) {}.use { output ->
                assertEquals("photo", output.kind)
                assertEquals("image/jpeg", output.mime)
                assertEquals(input.nameWithoutExtension + ".jpg", output.name)
                assertTrue(output.file.length() in 1..ChatLimits.file.toLong())
                assertNotEquals(input, output.file)
                val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                BitmapFactory.decodeFile(output.file.path, bounds)
                assertEquals("image/jpeg", bounds.outMimeType)
                val decoded = checkNotNull(BitmapFactory.decodeFile(output.file.path))
                try {
                    assertEquals(expectedWidth, decoded.width)
                    assertEquals(expectedHeight, decoded.height)
                    assertTrue(Color.blue(decoded.getPixel(expectedWidth / 2, expectedHeight / 2)) > 200)
                } finally {
                    decoded.recycle()
                }
                assertEquals(scratchBefore + output.file.name, mediaScratch())
            }
            assertArrayEquals(sourceBytes, input.readBytes())
            assertEquals(scratchBefore, mediaScratch())
        } finally {
            input.delete()
        }
    }

    @Test fun chatPhotoRejectsOverLimitPixelsAndCleansScratch() = runBlocking {
        val directory = File(context.cacheDir, "chat-test").apply { mkdirs() }
        val input = File.createTempFile("photo-limit-", ".png", directory)
        val scratchBefore = mediaScratch()
        try {
            val size = 8192
            writeMonochromePng(input, size)
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeFile(input.path, bounds)
            assertEquals("image/png", bounds.outMimeType)
            assertEquals(size, bounds.outWidth)
            assertEquals(size, bounds.outHeight)
            val sourceBytes = input.readBytes()
            val uri = FileProvider.getUriForFile(context, "io.syn443.chat.fixture", input)
            val result = runCatching { ChatMedia.prepare(context, uri, true) {} }
            result.getOrNull()?.close()
            assertTrue("A recognized photo above the pixel limit must be rejected",
                result.exceptionOrNull() is IllegalArgumentException)
            assertArrayEquals(sourceBytes, input.readBytes())
            assertEquals(scratchBefore, mediaScratch())
        } finally {
            input.delete()
        }
    }

    private fun writeMonochromePng(file: File, size: Int) {
        // A valid one-bit grayscale source exercises the decoder's dimension
        // check without allocating a full-sized bitmap to build the fixture.
        val pixels = ByteArrayOutputStream()
        DeflaterOutputStream(pixels).use { compressed ->
            val row = ByteArray(1 + size / 8)
            repeat(size) { compressed.write(row) }
        }
        val header = ByteBuffer.allocate(13).putInt(size).putInt(size)
            .put(byteArrayOf(1, 0, 0, 0, 0)).array()
        DataOutputStream(file.outputStream()).use { png ->
            fun chunk(type: String, data: ByteArray) {
                val tag = type.toByteArray(Charsets.US_ASCII)
                val crc = CRC32().apply { update(tag); update(data) }
                png.writeInt(data.size)
                png.write(tag)
                png.write(data)
                png.writeInt(crc.value.toInt())
            }
            png.write(byteArrayOf(137.toByte(), 80, 78, 71, 13, 10, 26, 10))
            chunk("IHDR", header)
            chunk("IDAT", pixels.toByteArray())
            chunk("IEND", byteArrayOf())
        }
    }

    private fun mediaScratch() = chatMediaScratch(context)

    @Test fun chatTextAndDocumentBoundariesDoNotAcceptInvalidMedia()=runBlocking {
        assertTrue(ChatLimits.text("😀".repeat(4096)));assertFalse(ChatLimits.text("😀".repeat(4097)));assertFalse(ChatLimits.text("bad\u0000text"))
        val dir=File(context.cacheDir,"chat-test").apply {mkdirs()};val input=File(dir,"bad-${ChatLimits.id()}.jpg")
        try {input.writeText("not an image");val uri=FileProvider.getUriForFile(context,"io.syn443.chat.fixture",input)
            assertTrue(runCatching {ChatMedia.prepare(context,uri,true) {}}.isFailure)
            ChatMedia.prepare(context,uri,false) {}.use {assertEquals("file",it.kind);assertEquals("not an image",it.file.readText())}
        } finally {input.delete()}
    }
    @Test fun chatMarkupImportsStayOpaqueAndPathFreeAcrossEncryptedReopen() = fixture { namespace ->
        val dir = File(context.cacheDir, "chat-test").apply { mkdirs() }
        val samples = listOf(
            "html" to "<html><script>/* synthetic-html-content */</script></html>",
            "svg" to "<svg xmlns=\"http://www.w3.org/2000/svg\"><title>synthetic-svg-content</title></svg>",
        )
        val text = "<script>/* synthetic-chat-text */</script> & \"quoted\""
        val id = ChatLimits.id()
        val scratch = mediaScratch()
        ChatOutbox(context, 7, namespace).use { store ->
            val files = JSONArray()
            for ((extension, markup) in samples) {
                val input = File.createTempFile("markup-", ".$extension", dir)
                try {
                    input.writeText(markup)
                    val display = "dir/sub\\untrusted\u202E.$extension"
                    val uri = FileProvider.getUriForFile(context, "io.syn443.chat.fixture", input, display)
                    runBlocking {
                        ChatMedia.prepare(context, uri, false) {}.use { media ->
                            assertEquals("file", media.kind)
                            assertEquals("application/octet-stream", media.mime)
                            assertEquals("dirsubuntrusted.$extension", media.name)
                            assertTrue(media.file.readBytes().contentEquals(markup.toByteArray()))
                            files.put(store.importFile(media.file, media.name, media.mime, media.kind))
                        }
                    }
                } finally { input.delete() }
            }
            store.saveDraft(id, draft().put("text", text).put("files", files))
        }
        assertEquals(scratch, mediaScratch())
        ChatOutbox(context, 7, namespace).use { store ->
            val saved = checkNotNull(store.draft(id))
            assertTrue(saved.getString("text") == text)
            val files = saved.getJSONArray("files")
            assertEquals(samples.size, files.length())
            samples.forEachIndexed { index, (extension, markup) ->
                val file = files.getJSONObject(index)
                assertEquals("dirsubuntrusted.$extension", attachmentDisplayName(file))
                assertEquals("application/octet-stream", file.getString("mime"))
                assertEquals("file", file.getString("kind"))
                val bytes = store.chunk(file.getString("localId"), 0)
                assertTrue(bytes.contentEquals(markup.toByteArray()))
                assertTrue(ChatLimits.hash(bytes) == file.getString("sha256"))
            }
        }
        for (suffix in listOf("", "-wal", "-journal")) {
            val db = File(context.noBackupFilesDir, "$namespace.db$suffix")
            if (suffix.isEmpty()) assertTrue(db.isFile)
            if (!db.isFile) continue
            val disk = db.readBytes().toString(Charsets.ISO_8859_1)
            for (marker in listOf("synthetic-chat-text", "synthetic-html-content", "synthetic-svg-content", "dirsubuntrusted"))
                assertFalse(disk.contains(marker))
        }
    }

    @Test fun chatRestartReclaimsUnsentFilesButPreservesDraftAttachments()=fixture {name->
        val file=File(context.cacheDir,"chat-test-${ChatLimits.id()}").apply {writeText("synthetic document")}
        try {
            var kept="";var orphan=""
            ChatOutbox(context,1,name).use {store->
                val info=store.importFile(file,"kept.txt","text/plain","file");kept=info.getString("localId")
                orphan=store.importFile(file,"orphan.txt","text/plain","file").getString("localId")
                store.saveDraft(ChatLimits.id(),draft().put("files",JSONArray().put(info)))
            }
            ChatOutbox(context,1,name).use {store->
                assertEquals("synthetic document",store.chunk(kept,0).toString(Charsets.UTF_8))
                assertTrue(runCatching {store.chunk(orphan,0)}.isFailure)
            }
        } finally {file.delete()}
    }
    @Test fun chatCancelledImportRollsBackPartialSqlAndCanBeRetried()=fixture {name->
        val file=File(context.cacheDir,"chat-test-${ChatLimits.id()}").apply {writeBytes(ByteArray(ChatLimits.chunk*3){37})}
        try {ChatOutbox(context,1,name).use {store->
            fun assertRolledBack() {
                val snapshot = File(context.noBackupFilesDir, "$name.db")
                android.database.sqlite.SQLiteDatabase.openDatabase(snapshot.path, null,
                    android.database.sqlite.SQLiteDatabase.OPEN_READONLY).use { db ->
                    for (table in listOf("files", "chunks")) {
                        db.rawQuery("SELECT count(*) FROM $table", null).use { c ->
                            assertTrue(c.moveToFirst())
                            assertEquals(0, c.getInt(0))
                        }
                    }
                }
            }
            // The third check occurs after the first encrypted chunk is in the transaction.
            var checks = 0
            assertThrows(CancellationException::class.java) {
                store.importFile(file, "cancelled.bin", "application/octet-stream", "file") {
                    if (++checks == 3) throw CancellationException()
                }
            }
            assertRolledBack()
            val info=store.importFile(file,"retry.bin","application/octet-stream","file")
            assertEquals(file.length(),info.getLong("size"));assertEquals(37,store.chunk(info.getString("localId"),2)[0].toInt())
            store.removeFile(info.getString("localId"))

            val original = ByteArray(ChatLimits.chunk + 1) { 37 }
            fun resizeAfterFirstChunk(delta: Int, bytes: ByteArray = original) {
                file.writeBytes(bytes)
                var calls = 0
                store.importFile(file, "resized.bin", "application/octet-stream", "file") {
                    if (++calls == 3) RandomAccessFile(file, "rw").use { it.setLength(bytes.size.toLong() + delta) }
                }
            }
            assertThrows(IllegalArgumentException::class.java) { resizeAfterFirstChunk(1) }
            assertRolledBack()
            assertThrows(java.io.EOFException::class.java) { resizeAfterFirstChunk(-1) }
            assertRolledBack()

            // A shorter file can also reach EOF after the entire original block was read.
            assertThrows(IllegalArgumentException::class.java) {
                resizeAfterFirstChunk(-1, byteArrayOf(1, 2))
            }
            assertRolledBack()
            file.writeBytes(byteArrayOf(17))
            checks = 0
            assertThrows(CancellationException::class.java) {
                store.importFile(file, "cancel-at-commit.bin", "application/octet-stream", "file") {
                    if (++checks == 4) throw CancellationException()
                }
            }
            assertRolledBack()

            // The first byte is already stored. The final byte still belongs to the next read.
            file.writeBytes(original)
            checks = 0
            val changed = store.importFile(file, "changed.bin", "application/octet-stream", "file") {
                if (++checks == 3) RandomAccessFile(file, "rw").use {
                    it.write(99)
                    it.seek(ChatLimits.chunk.toLong())
                    it.write(42)
                }
            }
            val expected = original.copyOf().apply { this[lastIndex] = 42 }
            val id = changed.getString("localId")
            val restored = store.chunk(id, 0) + store.chunk(id, 1)
            assertArrayEquals(expected, restored)
            assertEquals(restored.size.toLong(), changed.getLong("size"))
            assertEquals(ChatLimits.hash(restored), changed.getString("sha256"))
            assertNotEquals(ChatLimits.hash(file.readBytes()), changed.getString("sha256"))
        }} finally {file.delete()}
    }
    private fun videoFixture(asset: String = "chat-fixture.mp4") = chatVideoFixture(context, asset)
    @Test fun chatVideoBitrateRejectsUnsupportedDurationsAtTheActualBudgetBoundary() {
        assertEquals(2_000_000, ChatMedia.videoBitrate(1))
        assertEquals(160_000, ChatMedia.videoBitrate(737_280))
        for (ms in listOf(-1L, 0L, 737_281L, 900_000L, 900_001L, Long.MAX_VALUE)) {
            val failure = assertThrows(ChatFailure::class.java) { ChatMedia.videoBitrate(ms) }
            assertEquals("MEDIA_UNSUPPORTED", failure.code)
        }
    }

    @Test fun chatMalformedVideoCannotFallBackToOriginal() = runBlocking {
        val dir = File(context.cacheDir, "chat-test").apply { mkdirs() }
        val input = File(dir, "source-${ChatLimits.id()}.mp4")
        val before = mediaScratch()
        try {
            val uri = FileProvider.getUriForFile(context, "io.syn443.chat.fixture", input)
            for (bytes in listOf(byteArrayOf(), "invalid MP4 container".toByteArray())) {
                input.writeBytes(bytes)
                val error = runCatching { ChatMedia.prepare(context, uri, true) {}.use {} }.exceptionOrNull()
                assertEquals("MEDIA_UNSUPPORTED", (error as? ChatFailure)?.code)
                assertEquals(AttachmentProblem.UNSUPPORTED_MEDIA, AttachmentProblem.from(requireNotNull(error)))
                assertEquals(before, mediaScratch())
                assertArrayEquals(bytes, input.readBytes())
            }
            // Only a separate, explicit file selection may return the unchanged original.
            ChatMedia.prepare(context, uri, false) {}.use {
                assertEquals("file", it.kind)
                assertArrayEquals(input.readBytes(), it.file.readBytes())
            }
            assertEquals(before, mediaScratch())
        } finally { input.delete() }
    }

    @Test fun chatVideoEncoderStartFailureAndNoSpaceCleanUpBeforeRetry() = runBlocking {
        val input = videoFixture("chat-rotated.mp4")
        val before = mediaScratch()
        try {
            val uri = FileProvider.getUriForFile(context, "io.syn443.chat.fixture", input)
            val original = input.readBytes()
            val noSpace = IOException("synthetic write", ErrnoException("write", OsConstants.ENOSPC))
            for ((failure, expected) in listOf(
                IllegalStateException("synthetic encoder refusal") to "MEDIA_UNSUPPORTED",
                noSpace to "MEDIA_STORAGE_FULL",
                CancellationException("synthetic cancellation").apply { initCause(noSpace) } to null,
            )) {
                var attempted = false
                val error = runCatching {
                    ChatMedia.prepare(context, uri, true, {}) { _, _, output ->
                        output.writeBytes(byteArrayOf(1, 2, 3))
                        attempted = true
                        throw failure
                    }.use {}
                }.exceptionOrNull()
                assertTrue(attempted)
                if (expected == null) assertTrue(error is CancellationException)
                else assertEquals(expected, (error as? ChatFailure)?.code)
                assertEquals(before, mediaScratch())
                assertArrayEquals(original, input.readBytes())
            }
            ChatMedia.prepare(context, uri, true) {}.use {
                assertEquals("video", it.kind)
                assertEquals("video/mp4", it.mime)
                assertTrue(it.file.length() in 1..ChatLimits.file.toLong())
                assertFalse(original.contentEquals(it.file.readBytes()))
            }
            assertArrayEquals(original, input.readBytes())
            assertEquals(before, mediaScratch())
        } finally { input.delete() }
    }

    @Test fun chatVideoLateExportFailureDiscardsLargeOriginalBeforeRetry() = runBlocking {
        val input = videoFixture("chat-rotated.mp4")
        val before = mediaScratch()
        try {
            val uri = FileProvider.getUriForFile(context, "io.syn443.chat.fixture", input)
            val original = input.readBytes()
            // A legal trailing MP4 free-space box keeps a real, readable movie above the file limit.
            val size = ChatLimits.file.toLong() + 1
            RandomAccessFile(input, "rw").use { movie ->
                movie.seek(movie.length())
                movie.writeInt((size - movie.length()).toInt())
                movie.writeBytes("free")
                movie.setLength(size)
            }
            val callback = CompletableDeferred<Unit>()
            val progress = mutableListOf<String>()
            var prepared = false
            val error = runCatching {
                ChatMedia.prepare(context, uri, true, { progress.add(it) }) { transformer, item, output ->
                    transformer.addListener(object : Transformer.Listener {
                        override fun onError(composition: Composition, result: ExportResult, error: ExportException) {
                            callback.complete(Unit)
                        }
                    })
                    // A regular file cannot contain a child. Force the real asynchronous muxer
                    // to fail opening its destination and leave a partial file for cleanup.
                    output.writeBytes(byteArrayOf(1, 2, 3))
                    transformer.start(item, File(output, "partial.mp4").path)
                }.use { prepared = true }
            }.exceptionOrNull()
            assertTrue("Expected a Media3 error callback after start returned", callback.isCompleted)
            assertTrue(progress.contains("Сжатие видео: 0%"))
            assertFalse(progress.contains("Сжатие видео: 100%"))
            assertEquals("MEDIA_UNSUPPORTED", (error as? ChatFailure)?.code)
            assertFalse(prepared)
            assertEquals(before, mediaScratch())
            assertTrue(runCatching { ChatMedia.prepare(context, uri, false) {}.use {} }.isFailure)
            assertEquals(before, mediaScratch())
            ChatMedia.prepare(context, uri, true) {}.use { output ->
                assertEquals("video", output.kind)
                assertTrue(output.file.length() in 1..ChatLimits.file.toLong())
            }
            assertEquals(size, input.length())
            assertArrayEquals(original, RandomAccessFile(input, "r").use { file -> ByteArray(original.size).also { file.readFully(it) } })
            assertEquals(before, mediaScratch())
        } finally { input.delete() }
    }

    @Test fun chatDecoderSelectionPreservesPhysicalCodecsAndExcludesBrokenVirtualDecoder() {
        val defaults=androidx.media3.exoplayer.mediacodec.MediaCodecSelector.DEFAULT
        for(mime in listOf("video/avc","audio/mp4a-latm")) {
            val original=defaults.getDecoderInfos(mime,false,false).map {it.name}
            val selected=ChatMedia.decoderSelector.getDecoderInfos(mime,false,false).map {it.name}
            assertEquals(if(android.os.Build.VERSION.SDK_INT>=37)original.filterNot {it=="c2.goldfish.h264.decoder"} else original,selected)
            assertTrue(selected.isNotEmpty())
        }
    }
    @Test fun chatVideoCompressionProducesBoundedMp4AndStripsLocation()=runBlocking {
        val input=videoFixture()
        try {
            ChatMedia.prepare(context,FileProvider.getUriForFile(context,"io.syn443.chat.fixture",input),true) {}.use {output->
                assertEquals("video/mp4",output.mime);assertEquals("video",output.kind)
                assertTrue(output.file.length() in 1..ChatLimits.file.toLong());assertTrue(output.file.length()<input.length())
                android.media.MediaMetadataRetriever().use {r->
                    r.setDataSource(output.file.path)
                    assertTrue(r.extractMetadata(android.media.MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH)!!.toInt()<=1280)
                    assertTrue(r.extractMetadata(android.media.MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT)!!.toInt()<=720)
                    assertNull(r.extractMetadata(android.media.MediaMetadataRetriever.METADATA_KEY_LOCATION))
                }
                val extractor=android.media.MediaExtractor()
                try {
                    extractor.setDataSource(output.file.path)
                    val types=(0 until extractor.trackCount).map {extractor.getTrackFormat(it).getString(android.media.MediaFormat.KEY_MIME)}
                    assertTrue(types.contains("video/avc"));assertTrue(types.contains("audio/mp4a-latm"))
                } finally {extractor.release()}
            }
        } finally {input.delete()}
    }
    @Test fun chatSquareVideoFillsTheExportedFrame() = runBlocking {
        verifyVideoGeometry("chat-square.mp4", 720, 720)
    }

    @Test fun chatRotatedSmallVideoRetainsDisplayOrientationAndSize() = runBlocking {
        verifyVideoGeometry("chat-rotated.mp4", 240, 320)
    }

    @Test fun chatRotatedVideoExportsAudioWithBoundedProgress() = runBlocking {
        val input = videoFixture("chat-rotated.mp4")
        val before = mediaScratch()
        val updates = mutableListOf<Int>()
        val caller = Thread.currentThread()
        try {
            val uri = FileProvider.getUriForFile(context, "io.syn443.chat.fixture", input)
            ChatMedia.prepare(context, uri, true) { status ->
                assertSame(caller, Thread.currentThread())
                if (status.endsWith("%")) {
                    updates += status.removePrefix("Сжатие видео: ").removeSuffix("%").toInt()
                }
            }.use { output ->
                assertEquals("video/mp4", output.mime)
                assertTrue(output.file.length() in 1..ChatLimits.file.toLong())
                assertEquals(0, updates.first())
                assertEquals(100, updates.last())
                assertTrue(updates.zipWithNext().all { (a, b) -> a < b })
                val extractor = MediaExtractor()
                try {
                    extractor.setDataSource(output.file.path)
                    val types = (0 until extractor.trackCount).map {
                        extractor.getTrackFormat(it).getString(MediaFormat.KEY_MIME)
                    }
                    assertEquals(2, types.size)
                    val video = types.indexOf("video/avc")
                    val audio = types.indexOf("audio/mp4a-latm")
                    assertTrue(video >= 0 && audio >= 0)
                    extractor.selectTrack(video)
                    extractor.selectTrack(audio)
                    val counts = IntArray(2)
                    while (extractor.sampleTrackIndex >= 0) {
                        assertTrue(extractor.sampleSize > 0)
                        counts[extractor.sampleTrackIndex]++
                        if (!extractor.advance()) break
                    }
                    // One second of video. Check samples, not just track declarations.
                    assertTrue(counts[video] in 2..30)
                    assertTrue(counts[audio] > 1)
                } finally { extractor.release() }
            }
            assertEquals(before, mediaScratch())
        } finally { input.delete() }
    }

    private suspend fun verifyVideoGeometry(asset: String, width: Int, height: Int) {
        val input = videoFixture(asset)
        fun frameColors(retriever: MediaMetadataRetriever): List<Int> {
            val frame = requireNotNull(retriever.getFrameAtTime(0))
            try {
                return listOf(4 to 4, 96 to 4, 4 to 96, 96 to 96, 63 to 63).map { (x, y) ->
                    val pixel = frame.getPixel(x * frame.width / 100, y * frame.height / 100)
                    val channels = listOf(Color.red(pixel), Color.green(pixel), Color.blue(pixel))
                    val highest = channels.maxOrNull()!!
                    assertTrue("Expected a colored region in the exported picture",
                        channels.count { highest - it > 40 } == 2)
                    channels.indexOf(highest)
                }
            } finally {
                frame.recycle()
            }
        }
        try {
            val reference = MediaMetadataRetriever().use {
                it.setDataSource(input.path)
                frameColors(it)
            }
            assertEquals(3, reference.toSet().size)
            val uri = FileProvider.getUriForFile(context, "io.syn443.chat.fixture", input)
            ChatMedia.prepare(context, uri, true) {}.use { output ->
                assertEquals("video/mp4", output.mime)
                assertTrue(output.file.length() in 1..ChatLimits.file.toLong())
                MediaMetadataRetriever().use { retriever ->
                    retriever.setDataSource(output.file.path)
                    val codedWidth = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH)!!.toInt()
                    val codedHeight = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT)!!.toInt()
                    val angle = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_ROTATION)?.toInt() ?: 0
                    val swap = angle % 180 != 0
                    assertEquals(width, if (swap) codedHeight else codedWidth)
                    assertEquals(height, if (swap) codedWidth else codedHeight)
                    assertEquals(reference, frameColors(retriever))
                }
            }
        } finally {
            input.delete()
        }
    }

    @Test fun chatCancellingActiveVideoExportRemovesPrivateTemporaryFiles() = runBlocking {
        val input = videoFixture()
        val before = mediaScratch()
        try {
            val original = input.readBytes()
            val uri = FileProvider.getUriForFile(context, "io.syn443.chat.fixture", input)
            val percentages = mutableListOf<String>()
            var prepared = false
            var cancelled = false
            val job = launch {
                try {
                    ChatMedia.prepare(context, uri, true) { status ->
                        if (status.endsWith("%")) percentages += status
                        if (status == "Сжатие видео: 0%") cancel()
                    }.use { prepared = true }
                } catch (failure: CancellationException) {
                    cancelled = true
                    throw failure
                }
            }
            withTimeout(30_000) { job.join() }
            assertEquals(listOf("Сжатие видео: 0%"), percentages)
            assertTrue(job.isCancelled)
            assertTrue(cancelled)
            assertFalse(prepared)
            assertArrayEquals(original, input.readBytes())
            assertEquals(before, mediaScratch())
        } finally { input.delete() }
    }
}
