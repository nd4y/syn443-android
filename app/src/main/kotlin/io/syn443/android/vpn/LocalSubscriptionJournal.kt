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

    private fun JSONObject.blocked(nowSeconds: Long): String? {
        val expiry = optLong("until", 0)
        return when {
            optString("result") == "denied" -> "denied"
            expiry > 0 && expiry <= nowSeconds -> "expired"
            optBoolean("quotaBlocked") -> "exhausted"
            else -> null
        }
    }

    fun describe(plan: LocalRoutePlan, nowSeconds: Long = System.currentTimeMillis() / 1000): JSONArray {
        val result = JSONArray()
        if (plan.subscriptions.isEmpty()) return result
        val state = try { read() } catch (_: Exception) {
            plan.subscriptions.forEach { result.put(it.describe().put("result", "failed")) }
            return result
        }
        for (s in plan.subscriptions) {
            val row = state.entry(s)
            val item = s.describe().put("updatedAt", row.optLong("updatedAt", 0))
            val status = row.blocked(nowSeconds)
                ?: row.optString("result", "waiting").takeIf { row.optString("mode") == s.mode }
            if (status != null) item.put("result", status)
            result.put(item)
        }
        return result
    }

    fun due(source: LocalSubscription, now: Long): Long? {
        val row = read().entry(source)
        if (row.optString("result") == "denied") return null
        val last = row.optLong("attempt", 0)
        // Expiry and quota exhaustion still permit a scheduled check for renewal.
        if (row.optString("mode") == source.mode && last > 0 && now - last in 0L until source.minutes * 60_000L) return null
        return row.optLong("until", 0)
    }

    fun project(plan: LocalRoutePlan, nowSeconds: Long = System.currentTimeMillis() / 1000): LocalRoutePlan {
        if (plan.subscriptions.isEmpty()) return plan
        val state = read()
        val patches = linkedMapOf<Int, Map<String, String>>()
        for (s in plan.subscriptions) {
            val row = state.entry(s)
            if (row.blocked(nowSeconds) != null) continue
            val body = row.optJSONObject("addresses") ?: continue
            patches[s.index] = body.keys().asSequence().associateWith { body.getString(it) }
        }
        return plan.withAddresses(patches)
    }

    fun record(plan: LocalRoutePlan, index: Int, result: String, now: Long,
               expiry: Long = 0, patch: Map<String, String>? = null, quotaVerified: Boolean = false) {
        val source = plan.subscriptions[index]
        require(result in setOf("ok", "changed", "failed", "denied", "expired", "exhausted"))
        require((patch != null) == (result == "ok") && now > 0 && expiry >= 0)
        if (result == "expired") require(expiry in 1..(now / 1000))
        val state = read()
        val clean = JSONObject()
        // Discard all previous source scopes on the next commit.
        plan.subscriptions.forEach { clean.put(it.id, state.entry(it)) }
        val row = clean.entry(source)
        require(row.optString("result") != "denied")
        val previous = row.optLong("until", 0)
        if (result == "exhausted") row.put("quotaBlocked", true)
        if (result == "denied" || result == "expired" || result == "exhausted") row.remove("addresses")
        val verified = !row.optBoolean("quotaBlocked") || quotaVerified
        if (patch != null && verified) {
            require(expiry > now / 1000 || expiry == 0L && previous == 0L)
            plan.withAddresses(mapOf(index to patch))
            row.remove("quotaBlocked")
            row.put("addresses", JSONObject(patch)).put("updatedAt", now)
            row.put("until", expiry)
        } else if (expiry > 0 && (previous == 0L || expiry < previous)) {
            // An unaccepted replacement can shorten, but never extend, the old lease.
            row.put("until", expiry)
        }
        val status = if (patch != null && !verified) "exhausted" else result
        row.put("attempt", now).put("mode", source.mode).put("result", status)
        write(clean)
    }
}
