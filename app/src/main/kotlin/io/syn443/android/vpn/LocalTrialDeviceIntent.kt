package io.syn443.android.vpn

import android.content.Context
import io.syn443.identity.Identity
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import io.syn443.recovery.Checkpoint
import io.syn443.recovery.Recovery
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.json.JSONObject

/** Read-only evidence of the original Connect. Neither a matching hash nor a
 * successful read replaces the live OS gate at the next effect. */
internal object LocalTrialDeviceIntent {
    fun current(context: Context, login: LocalTrialLogin, generation: Long): Checkpoint? = runCatching {
        LocalTrialPreflight.worker()
        if (!login.onWorker()) return@runCatching null
        val store = StateStore.get(context)
        observe(login.boot, generation, login::onWorker, { OsIntentGate.allowed(context, store) },
            store::read, store::checkpoint)
    }.getOrNull()

    internal fun observe(
        boot: Int, generation: Long, live: () -> Boolean, allowed: () -> Boolean,
        read: () -> JSONObject, checkpoint: (JSONObject) -> Checkpoint,
    ): Checkpoint? = runCatching {
        fun sample(): Checkpoint {
            val value = read()
            val sourceBoot = value.opt("intentBoot")
            require(value.opt("desiredOn") == true && value.vpnIntentGeneration() == generation &&
                (sourceBoot == boot || sourceBoot == boot.toLong()) &&
                (!value.has("resumeRequired") || value.opt("resumeRequired") == false))
            return checkpoint(value).also { require(Recovery.current(it, generation)) }
        }

        require(boot >= 0 && generation >= 0 && live() && allowed() && live())
        sample()
        require(live() && allowed() && live())
        // The second marker lookup itself can span Stop and a new Connect.
        // Return the latest retry budget without making it part of the identity.
        sample().also { require(live()) }
    }.getOrNull()

    fun hash(login: LocalTrialLogin, checkpoint: Checkpoint): String =
        hash(login.adminContextBinding, login.journal.activationGeneration, login.boot,
            checkpoint, login.baselineEnvelopeHash)

    /** Recovery can reproduce this from the verified login, committed assignment
     * and current checkpoint even when the previous VPN process is gone. */
    fun hash(
        adminContextBinding: String, activationGeneration: Long, boot: Int, checkpoint: Checkpoint,
        baselineEnvelopeHash: String,
    ): String {
        require(boot >= 0 && checkpoint.desiredOn && activationGeneration > 0)
        for (digest in listOf(adminContextBinding, baselineEnvelopeHash))
            require(digest.length == 43 && Policy.decode64(digest).size == 32)
        val fields = buildJsonObject {
            put("domain", "syn443.local-trial-vpn-intent.v1")
            put("adminContextBinding", adminContextBinding)
            put("baselineEnvelopeHash", baselineEnvelopeHash)
            put("activationGeneration", activationGeneration)
            put("intentBoot", boot)
            put("generation", checkpoint.generation)
            put("desiredOn", checkpoint.desiredOn)
        }
        return Identity.hash(Canonical.encode(fields).toByteArray(Charsets.UTF_8))
    }
}
