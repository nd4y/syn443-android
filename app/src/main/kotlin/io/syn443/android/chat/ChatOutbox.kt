package io.syn443.android.chat

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import androidx.core.database.sqlite.transaction
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONObject
import java.io.DataInputStream
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal fun pendingInConversation(drafts:List<Pair<String,JSONObject>>, conversation:String) =
    drafts.filter { conversation.isNotEmpty() && it.second.getString("conversation")==conversation }

/** Single UI-process writer, ciphertext-only SQLite under noBackupFilesDir. */
class ChatOutbox(context:Context,private val generation:Long,private val namespace:String="support-chat"):AutoCloseable {
    init {
        require(generation>=0)
        require(namespace=="support-chat" || namespace.matches(Regex("test-[a-z0-9-]{1,40}")))
    }
    companion object {
        private val wireId=Regex("[0-9a-f]{32}")
        private fun wireInteger(value:Any?):Long?=when(value) {
            is Int -> value.toLong()
            is Long -> value
            else -> null
        }
        private val senderId = Regex("[A-Za-z0-9_-]{43}")

        /** A matching history row changes only the presentation. A send receipt
         * must still pass the current attempt and generation checks in confirm. */
        internal fun matchesHistory(id: String, saved: JSONObject, message: JSONObject, selfOwner: String): Boolean {
            if (message.opt("clientId") != id || message.opt("sender") != selfOwner ||
                !senderId.matches(selfOwner) || !delivery(saved).dispatched) return false
            val role = message.opt("senderRole")
            if (role != "user" && role != "admin") return false
            if ((wireInteger(message.opt("createdAt")) ?: -1L) !in 0L..9_007_199_254_740_991L ||
                (wireInteger(message.opt("sequence")) ?: 0L) !in 1L..9_007_199_254_740_991L) return false
            val uploads = saved.getJSONObject(LOCAL).getJSONArray("uploads")
            val ids = List(uploads.length()) { uploads.getString(it) }
            return matchesReceipt(id, ids, message, saved)
        }

        // The server orders attachments by ID, independently of the draft order.
        private fun matchesReceipt(id: String, uploaded: List<String>, receipt: JSONObject, saved: JSONObject): Boolean {
            val local = saved.getJSONArray("files")
            val remote = receipt.optJSONArray("attachments") ?: return false
            val messageId = receipt.opt("id") as? String ?: return false
            if (!wireId.matches(messageId) || (wireInteger(receipt.opt("sequence")) ?: 0L) <= 0L ||
                receipt.opt("clientId") != id || receipt.opt("conversation") != saved.getString("conversation") ||
                receipt.opt("text") != saved.getString("text") || remote.length() != local.length() ||
                uploaded.size != local.length() || uploaded.toSet().size != uploaded.size || uploaded.any { !wireId.matches(it) })
                return false
            val remaining = uploaded.withIndex().associate { it.value to local.getJSONObject(it.index) }.toMutableMap()
            for (i in 0 until remote.length()) {
                val file = remote.optJSONObject(i) ?: return false
                val remoteId = file.opt("id") as? String ?: return false
                val expected = remaining.remove(remoteId) ?: return false
                if (wireInteger(file.opt("size")) != expected.getLong("size") ||
                    listOf("sha256", "name", "mime", "kind").any { field -> file.opt(field) != expected.getString(field) })
                    return false
            }
            return true
        }

        fun erase(context:Context,namespace:String="support-chat") {
            require(namespace=="support-chat" || namespace.matches(Regex("test-[a-z0-9-]{1,40}")))
            try {
                val file=File(context.noBackupFilesDir,"$namespace.db")
                if(file.exists())SQLiteDatabase.openDatabase(file.path,null,SQLiteDatabase.OPEN_READWRITE).use {db->
                    db.transaction {execSQL("DELETE FROM chunks");execSQL("DELETE FROM files");execSQL("DELETE FROM drafts")}
                }
            } finally {
                val keys=KeyStore.getInstance("AndroidKeyStore").apply {load(null)}
                keys.aliases().toList().filter {it.startsWith("syn443-chat-$namespace-")}.forEach(keys::deleteEntry)
            }
        }
    }
    private val helper=object:SQLiteOpenHelper(context,File(context.noBackupFilesDir,"$namespace.db").path,null,1) {
        override fun onConfigure(db:SQLiteDatabase) {db.setForeignKeyConstraintsEnabled(true)}
        override fun onCreate(db:SQLiteDatabase) {
            db.execSQL("CREATE TABLE drafts(id TEXT PRIMARY KEY,generation INTEGER NOT NULL,body BLOB NOT NULL)")
            db.execSQL("CREATE TABLE files(id TEXT PRIMARY KEY,generation INTEGER NOT NULL,size INTEGER NOT NULL,body BLOB NOT NULL)")
            db.execSQL("CREATE TABLE chunks(file TEXT REFERENCES files(id) ON DELETE CASCADE,part INTEGER,data BLOB NOT NULL,PRIMARY KEY(file,part))")
        }
        override fun onUpgrade(db:SQLiteDatabase,old:Int,new:Int) {error("chat_schema_version")}
    }
    private val db=helper.writableDatabase
    private val alias="syn443-chat-$namespace-$generation"
    private val key:SecretKey
    init {
        // A new login never resumes a previous account's sends. All local contents
        // are ciphertext; deleting old keys also covers SQLite free pages/WAL.
        val keys=KeyStore.getInstance("AndroidKeyStore").apply {load(null)}
        keys.aliases().toList().filter {it.startsWith("syn443-chat-$namespace-") && it!=alias}.forEach(keys::deleteEntry)
        db.delete("drafts","generation<>?",arrayOf(generation.toString()));db.delete("files","generation<>?",arrayOf(generation.toString()))
        key=(keys.getKey(alias,null) as? SecretKey)?:KeyGenerator.getInstance("AES","AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
        }.generateKey()
        // A process restart loses the unsent composer, but keeps durable drafts.
        // Reclaim only files that are not referenced by any encrypted draft.
        val referenced=drafts().flatMap {(_,body)->val files=body.getJSONArray("files");(0 until files.length()).map {files.getJSONObject(it).getString("localId")}}.toSet()
        val orphaned=db.rawQuery("SELECT id FROM files WHERE generation=?",arrayOf(generation.toString())).use {c->buildList {while(c.moveToNext())if(c.getString(0) !in referenced)add(c.getString(0))}}
        db.transaction {orphaned.forEach {removeFile(it)}}
    }
    private fun crypt(id:String,bytes:ByteArray,decrypt:Boolean=false):ByteArray {
        val c=Cipher.getInstance("AES/GCM/NoPadding")
        if(decrypt) {require(bytes.size>=28);c.init(Cipher.DECRYPT_MODE,key,GCMParameterSpec(128,bytes.copyOfRange(0,12)))}
        else c.init(Cipher.ENCRYPT_MODE,key)
        c.updateAAD("$generation/$id".toByteArray())
        return if(decrypt)c.doFinal(bytes,12,bytes.size-12) else c.iv+c.doFinal(bytes)
    }
    fun saveDraft(id:String,body:JSONObject) {
        val message = body.opt("text") as? String
        require(wireId.matches(id) && message != null && ChatLimits.text(message) && !body.has(LOCAL))
        val encoded = body.toString().toByteArray(Charsets.UTF_8)
        require(encoded.size <= 32768)
        db.transaction {
            val saved = draft(id)
            if (saved != null) {
                require(!saved.has(LOCAL))
                replace(id, body)
            } else {
                val count = db.rawQuery("SELECT count(*) FROM drafts", null).use { it.moveToFirst(); it.getInt(0) }
                require(count < 8)
                db.insertOrThrow("drafts", null, ContentValues().apply {
                    put("id", id); put("generation", generation); put("body", crypt("draft/$id", encoded))
                })
            }
        }
    }
    internal fun queueIncident(incident: SupportIncident) = db.transaction {
        val saved = draft(incident.clientId)
        if (saved != null) {
            require(saved.opt("incident") == true && saved.opt("text") == incident.message)
        } else {
            saveDraft(incident.clientId, JSONObject().put("incident", true).put("conversation", "")
                .put("text", incident.message).put("files", org.json.JSONArray()))
        }
    }

    /** An unaddressed incident can be bound only by the authenticated self response. */
    internal fun bindOwnIncidents(self: JSONObject) = db.transaction {
        val own = self.getJSONObject("conversation").getString("id")
        require(wireId.matches(own) && self.opt("admin") is Boolean)
        for ((id, draft) in drafts()) {
            if (draft.opt("incident") == true && draft.opt("conversation") == "") {
                saveDraft(id, draft.put("conversation", own))
            }
        }
    }

    fun draft(id:String):JSONObject?=db.rawQuery("SELECT body FROM drafts WHERE id=? AND generation=?",arrayOf(id,generation.toString())).use {
        if(it.moveToFirst())JSONObject(crypt("draft/$id",it.getBlob(0),true).toString(Charsets.UTF_8)) else null
    }
    fun drafts():List<Pair<String,JSONObject>> = db.rawQuery("SELECT id,body FROM drafts WHERE generation=? ORDER BY rowid",arrayOf(generation.toString())).use {c->
        buildList {while(c.moveToNext()) {val id=c.getString(0);add(id to JSONObject(crypt("draft/$id",c.getBlob(1),true).toString(Charsets.UTF_8)))}}
    }
    private fun replace(id: String, body: JSONObject) {
        val bytes = body.toString().toByteArray(Charsets.UTF_8)
        require(bytes.size <= 32_768 + 512) // bounded private state for at most four IDs
        val values = ContentValues().apply { put("body", crypt("draft/$id", bytes)) }
        check(db.update("drafts", values, "id=? AND generation=?", arrayOf(id, generation.toString())) == 1)
    }

    private fun selected(key: DraftSelection): JSONObject {
        if (key.generation != generation) throw ChatFailure("ACCOUNT_CHANGED")
        return draft(key.id)?.takeIf(key::matches) ?: throw ChatFailure("CONFLICT")
    }

    internal fun acquire(key: DraftSelection, manual: Boolean): ChatAttempt = db.transaction {
        val body = selected(key)
        val previous = delivery(body)
        if (previous.manual && !manual) throw ChatFailure("CONFLICT")
        require(body.getJSONArray("files").length() in 0..4)
        val nonce = ChatLimits.id()
        val local = body.optJSONObject(LOCAL) ?: JSONObject().put("uploads", org.json.JSONArray())
        local.put("nonce", nonce).put("state", if (previous.dispatched) Delivery.DISPATCHED.name else Delivery.QUEUED.name)
        body.put(LOCAL, local)
        replace(key.id, body)
        ChatAttempt(key, nonce, body)
    }

    private fun owned(attempt: ChatAttempt): JSONObject {
        val key = attempt.key
        if (key.generation != generation) throw ChatFailure("ACCOUNT_CHANGED")
        return draft(key.id)?.takeIf {
            it.opt("conversation") == key.conversation && it.optJSONObject(LOCAL)?.opt("nonce") == attempt.nonce
        } ?: throw ChatFailure("CONFLICT")
    }

    internal fun recordUpload(attempt: ChatAttempt, index: Int, remote: String) = db.transaction {
        val body = owned(attempt)
        require(delivery(body) == Delivery.QUEUED && wireId.matches(remote))
        val uploads = body.getJSONObject(LOCAL).getJSONArray("uploads")
        require(index in 0 until body.getJSONArray("files").length() && index <= uploads.length())
        require(uploads.optString(index).isEmpty() && (0 until uploads.length()).none { uploads.opt(it) == remote })
        uploads.put(index, remote)
        replace(attempt.key.id, body)
    }

    internal fun pause(attempt: ChatAttempt) = db.transaction {
        val body = owned(attempt)
        require(delivery(body) == Delivery.QUEUED && body.getJSONArray("files").length() > 0)
        body.getJSONObject(LOCAL).put("state", Delivery.PAUSED.name)
        replace(attempt.key.id, body)
    }

    internal fun requireReview(attempt: ChatAttempt, failedUpload: Int?) = db.transaction {
        val body = owned(attempt)
        val phase = delivery(body)
        require(!phase.manual)
        val local = body.getJSONObject(LOCAL)
        local.put("state", if (phase.dispatched) Delivery.CHECK_RECEIPT.name else Delivery.RETRY.name)
        if (!phase.dispatched && failedUpload != null) {
            val uploads = local.getJSONArray("uploads")
            if (failedUpload in 0 until uploads.length()) uploads.put(failedUpload, "")
        }
        replace(attempt.key.id, body)
    }

    // The authenticated send endpoint has explicitly rejected this exact set
    // before publication. A manual retry calls begin with the same per-file
    // client IDs, so the server can return surviving parts or new reservations.
    internal fun retryUnpublished(attempt: ChatAttempt, rejected: List<String>) = db.transaction {
        val body = owned(attempt)
        require(delivery(body) == Delivery.DISPATCHED && rejected.isNotEmpty())
        val local = body.getJSONObject(LOCAL)
        val uploads = local.getJSONArray("uploads")
        require(rejected == List(uploads.length()) { uploads.getString(it) })
        require(rejected.size == body.getJSONArray("files").length())
        local.put("state", Delivery.RETRY.name).put("uploads", org.json.JSONArray())
        replace(attempt.key.id, body)
    }

    // Persist the send boundary before requesting delivery, including empty-text attachments.
    internal fun seal(attempt: ChatAttempt): List<String> = db.transaction {
        val body = owned(attempt)
        require(!delivery(body).manual)
        val local = body.getJSONObject(LOCAL)
        val uploads = local.getJSONArray("uploads")
        val ids = List(uploads.length()) { uploads.getString(it) }
        require(ids.size == body.getJSONArray("files").length() && ids.all(wireId::matches) && ids.distinct().size == ids.size)
        if (!delivery(body).dispatched) {
            local.put("state", Delivery.DISPATCHED.name)
            replace(attempt.key.id, body)
        }
        ids
    }

    internal fun confirm(attempt: ChatAttempt, uploaded: List<String>, receipt: JSONObject) = db.transaction {
        val body = owned(attempt)
        require(delivery(body) == Delivery.DISPATCHED)
        val ids = body.getJSONObject(LOCAL).getJSONArray("uploads")
        require(uploaded == List(ids.length()) { ids.getString(it) })
        verifyAndDelete(attempt.key.id, uploaded, receipt, body)
    }

    internal fun discard(key: DraftSelection) = db.transaction {
        deleteSaved(key.id, selected(key))
    }

    private fun deleteSaved(id: String, body: JSONObject) {
        val files = body.getJSONArray("files")
        val ids = List(files.length()) { files.getJSONObject(it).getString("localId") }
        require(ids.distinct().size == ids.size)
        check(db.delete("drafts", "id=? AND generation=?", arrayOf(id, generation.toString())) == 1)
        val retained = if (ids.isEmpty()) emptySet() else drafts().flatMap { (_, other) ->
            val references = other.getJSONArray("files")
            List(references.length()) { references.getJSONObject(it).getString("localId") }
        }.toSet()
        for (file in ids) {
            if (file in retained) continue
            check(db.delete("files", "id=? AND generation=?", arrayOf(file, generation.toString())) == 1)
        }
    }

    /** The server returns attachments ordered by its IDs, independently of the draft order. */
    fun acknowledgeSent(id:String, uploaded:List<String>, receipt:JSONObject) = db.transaction {
        val saved=draft(id) ?: throw ChatFailure("INVALID_REPLY")
        require(!saved.has(LOCAL))
        verifyAndDelete(id, uploaded, receipt, saved)
    }

    private fun verifyAndDelete(id: String, uploaded: List<String>, receipt: JSONObject, saved: JSONObject) {
        if (!matchesReceipt(id, uploaded, receipt, saved)) throw ChatFailure("INVALID_REPLY")
        deleteSaved(id, saved)
    }
    internal fun removeDraft(id: String) = db.transaction {
        val saved = requireNotNull(draft(id))
        require(!saved.has(LOCAL) && saved.getJSONArray("files").length() == 0)
        deleteSaved(id, saved)
    }
    fun importFile(file: File, name: String, mime: String, kind: String, checkActive: () -> Unit = {}): JSONObject {
        checkActive()
        val size = file.length()
        require(size in 1..ChatLimits.file.toLong())
        val id = ChatLimits.id()
        val hash = java.security.MessageDigest.getInstance("SHA-256")
        return db.transaction {
            val used = rawQuery("SELECT COALESCE(sum(size),0) FROM files", null).use {
                check(it.moveToFirst())
                it.getLong(0)
            }
            require(used in 0L..(100L * 1024 * 1024 - size))
            checkActive()
            // Reserve the foreign key inside this transaction. No metadata is visible
            // until the encrypted body and all its chunks can be committed together.
            execSQL("INSERT INTO files(id,generation,size,body) VALUES(?,?,?,zeroblob(0))",
                arrayOf<Any>(id, generation, size))
            file.inputStream().use { source ->
                val input = DataInputStream(source)
                var remaining = size
                var part = 0
                val buffer = ByteArray(minOf(size, ChatLimits.chunk.toLong()).toInt())
                while (remaining > 0) {
                    val data = if (remaining < buffer.size) ByteArray(remaining.toInt()) else buffer
                    try {
                        input.readFully(data)
                        hash.update(data)
                        check(insertOrThrow("chunks", null, ContentValues().apply {
                            put("file", id)
                            put("part", part)
                            put("data", crypt("$id/$part", data))
                        }) != -1L)
                    } finally {
                        data.fill(0)
                    }
                    checkActive()
                    remaining -= data.size
                    part++
                }
                // Refuse growth and truncation, including a change after the last block.
                require(input.read() == -1 && source.channel.size() == size)
            }
            val info = JSONObject().put("localId", id).put("clientId", id).put("name", name)
                .put("mime", mime).put("kind", kind).put("size", size)
                .put("sha256", hash.digest().joinToString("") { "%02x".format(it) })
            check(update("files", ContentValues().apply {
                put("body", crypt("file/$id", info.toString().toByteArray()))
            }, "id=? AND generation=?", arrayOf(id, generation.toString())) == 1)
            checkActive()
            info
        }
    }
    fun chunk(id:String,part:Int):ByteArray=db.rawQuery("SELECT c.data FROM chunks c JOIN files f ON f.id=c.file WHERE f.id=? AND f.generation=? AND c.part=?",arrayOf(id,generation.toString(),part.toString())).use {
        check(it.moveToFirst());crypt("$id/$part",it.getBlob(0),true)
    }
    fun removeFile(id:String) {db.delete("files","id=? AND generation=?",arrayOf(id,generation.toString()))}
    override fun close() {helper.close()}
}
