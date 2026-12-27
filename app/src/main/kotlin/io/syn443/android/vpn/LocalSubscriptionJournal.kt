package io.syn443.android.vpn

import android.util.AtomicFile
import java.io.File
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONArray
import org.json.JSONObject

/** Called while holding StateStore. This journal cannot change the approved route
 * definition or its revision. It is read only when constructing a new engine. */
internal class LocalSubscriptionJournal(directory: File, private val key: () -> SecretKey) {
    private val file = AtomicFile(File(directory, "vpn-local-addresses.enc"))
    private val aad = "syn443/approved-addresses/v1".toByteArray()

    private fun read(): JSONObject {
        if (!file.baseFile.exists()) return JSONObject()
        val encrypted = file.openRead().use {
            require(it.channel.size() in 30L..131072L)
            it.readBytes()
        }
        val raw = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, encrypted.copyOf(12)))
            updateAAD(aad)
            doFinal(encrypted, 12, encrypted.size - 12)
        }
        return try { JSONObject(raw.decodeToString(throwOnInvalidSequence = true)) }
        finally { raw.fill(0) }
    }

    private fun write(state: JSONObject) {
        val raw = state.toString().toByteArray()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, key())
            updateAAD(aad)
        }
        val data = try { cipher.doFinal(raw) } finally { raw.fill(0) }
        require(cipher.iv.size == 12 && data.size + 12 <= 131072)
        val out = file.startWrite()
        try {
            out.write(cipher.iv)
            out.write(data)
            file.finishWrite(out)
        } catch (e: Exception) {
            file.failWrite(out)
            throw e
        }
    }

    private fun JSONObject.entry(source: LocalSubscription): JSONObject =
        optJSONObject(source.id) ?: JSONObject()

    fun describe(plan: LocalRoutePlan): JSONArray {
        val result = JSONArray()
        if (plan.subscriptions.isEmpty()) return result
        val state = try { read() } catch (_: Exception) {
            plan.subscriptions.forEach { result.put(it.describe().put("result", "failed")) }
            return result
        }
        for (s in plan.subscriptions) {
            val row = state.entry(s)
            val item = s.describe().put("updatedAt", row.optLong("updatedAt", 0))
            if (row.optString("mode") == s.mode || row.optString("result") == "denied") {
                item.put("result", row.optString("result", "waiting"))
            }
            result.put(item)
        }
        return result
    }

    fun due(source: LocalSubscription, now: Long): Long? {
        val row = read().entry(source)
        if (row.optString("result") == "denied") return null
        val last = row.optLong("attempt", 0)
        val status = row.optString("result")
        val interval = if (status == "failed") 15L else source.minutes.toLong()
        if (row.optString("mode") == source.mode && last > 0 && now - last in 0L until interval * 60_000L) return null
        return row.optLong("until", 0)
    }

    fun project(plan: LocalRoutePlan, nowSeconds: Long = System.currentTimeMillis() / 1000): LocalRoutePlan {
        if (plan.subscriptions.isEmpty()) return plan
        val state = read()
        val patches = linkedMapOf<Int, Map<String, String>>()
        for (s in plan.subscriptions) {
            val row = state.entry(s)
            val expiry = row.optLong("until", 0)
            if (row.optString("result") == "denied" || expiry > 0 && expiry <= nowSeconds) continue
            val body = row.optJSONObject("addresses") ?: continue
            patches[s.index] = body.keys().asSequence().associateWith { body.getString(it) }
        }
        return plan.withAddresses(patches)
    }

    fun record(plan: LocalRoutePlan, index: Int, result: String, now: Long,
               expiry: Long = 0, patch: Map<String, String>? = null) {
        val source = plan.subscriptions[index]
        require(result in setOf("ok", "changed", "failed", "denied"))
        require((patch != null) == (result == "ok") && now > 0 && expiry >= 0)
        val state = read()
        val clean = JSONObject()
        // Discard all previous source scopes on the next commit.
        plan.subscriptions.forEach { clean.put(it.id, state.entry(it)) }
        val row = clean.entry(source)
        require(row.optString("result") != "denied")
        if (patch != null) {
            require(expiry == 0L || expiry > now / 1000)
            plan.withAddresses(mapOf(index to patch))
            row.put("addresses", JSONObject(patch)).put("updatedAt", now)
        }
        if (expiry > 0) row.put("until", expiry)
        row.put("attempt", now).put("mode", source.mode).put("result", result)
        write(clean)
    }
}
