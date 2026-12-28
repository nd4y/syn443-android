package io.syn443.android.vpn

import android.util.AtomicFile
import java.io.File
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONObject

/** Read-only compatibility with the first local route imports. New profiles keep their
 * choices in the same authenticated record as the configuration. */
internal class LocalSelectorState(directory: File, private val key: () -> SecretKey) {
    private val file = AtomicFile(File(directory, "vpn-local-selectors.enc"))
    private val context = "syn443/selector-state/v1".toByteArray()

    fun apply(plan: LocalRoutePlan): LocalRoutePlan {
        if (!file.baseFile.exists()) return plan
        val bytes = file.openRead().use {
            require(it.channel.size() in 29L..4096L)
            it.readBytes()
        }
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
}
