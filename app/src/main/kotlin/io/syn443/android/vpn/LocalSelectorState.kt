package io.syn443.android.vpn

import android.util.AtomicFile
import java.io.File
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONObject

/**
 * Selectors are runtime preferences. They do not publish a new configuration revision or
 * invalidate the controller generation. A different route document cannot inherit indices.
 * Owned and serialized by StateStore.
 */
internal class LocalSelectorState(directory: File, private val key: () -> SecretKey) {
    private val file = AtomicFile(File(directory, "vpn-local-selectors.enc"))
    private val context = "syn443/selector-state/v1".toByteArray()

    fun apply(plan: LocalRoutePlan): LocalRoutePlan {
        if (!file.baseFile.exists()) return plan
        val bytes = file.openRead().use { it.readBytes() }
        require(bytes.size in 29..4096)
        val plain = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, bytes.copyOfRange(0, 12)))
            updateAAD(context)
            doFinal(bytes, 12, bytes.size - 12)
        }
        try {
            val state = JSONObject(plain.decodeToString(throwOnInvalidSequence = true))
            if (state.getString("base") != plan.digest) return plan
            return plan.withSelections(state.getJSONObject("positions"))
        } finally {
            plain.fill(0)
        }
    }

    fun save(base: LocalRoutePlan, selected: LocalRoutePlan) {
        val positions = selected.positions()
        require(base.withSelections(positions).positions().toString() == positions.toString())
        val data = JSONObject().put("base", base.digest).put("positions", positions).toString().toByteArray()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, key())
            updateAAD(context)
        }
        val payload = try { cipher.doFinal(data) } finally { data.fill(0) }
        require(cipher.iv.size == 12 && payload.size + 12 <= 4096)
        val output = file.startWrite()
        try {
            output.write(cipher.iv)
            output.write(payload)
            file.finishWrite(output)
        } catch (e: Exception) {
            file.failWrite(output)
            throw e
        }
    }
}
