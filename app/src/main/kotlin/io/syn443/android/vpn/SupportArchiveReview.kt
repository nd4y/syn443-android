package io.syn443.android.vpn

import android.os.Build
import io.syn443.android.BuildConfig
import io.syn443.android.support.DiagnosticProjection
import io.syn443.identity.AssignmentPermit
import io.syn443.identity.AuthProtocol
import io.syn443.identity.RemoteSupportArchive
import io.syn443.identity.SessionReply
import io.syn443.identity.SupportArchiveOffer
import io.syn443.identity.SupportArchivePreview
import org.json.JSONObject

/** One foreground dialogue, one immutable projection. Never read local logs or create a file. */
internal class SupportArchiveReview(
    val client: AuthProtocol,
    val session: SessionReply,
    val offer: SupportArchiveOffer,
    val policy: AssignmentPermit,
) : AutoCloseable {
    private var reviewed: SupportArchivePreview? = null
    private var components: String? = null

    // Only publish the preview once preparation and the second ownership check both succeeded.
    fun publish(preview: SupportArchivePreview, fields: JSONObject) {
        check(reviewed == null)
        components = fields.toString()
        reviewed = preview
    }

    fun appendPreview(view: JSONObject) {
        val archive = checkNotNull(reviewed).archive
        view.put("archiveBytes", archive.size).put("archiveSha256", archive.sha256)
            .put("components", JSONObject(checkNotNull(components)))
    }

    fun preview(): SupportArchivePreview = checkNotNull(reviewed)

    override fun close() {
        offer.close()
        reviewed = null
        components = null
    }

    override fun toString() = "SupportArchiveReview([redacted])"

    companion object {
        fun fields(status: JSONObject): JSONObject {
            val safe = DiagnosticProjection.operatorStatus(status)
            val versions = JSONObject().put("schemaVersion", 1)
                .put("versionName", BuildConfig.VERSION_NAME).put("versionCode", BuildConfig.VERSION_CODE)
                .put("sdk", Build.VERSION.SDK_INT)
            val health = JSONObject().put("schemaVersion", 1)
                .put("phase", safe.getString("phase")).put("reason", safe.getString("reason"))
            if (!status.has("resumeRequired")) safe.put("resumeRequired", false)
            // An inaccessible engine process has no confirmed Boolean state.
            if (!status.isNull("engineActive")) health.put("engineActive", safe.getBoolean("engineActive"))
            for (flag in listOf("desiredOn", "resumeRequired")) {
                health.put(flag, safe.getBoolean(flag))
            }
            return JSONObject().put("versions.json", versions).put("health.json", health)
        }

        fun pack(fields: JSONObject): RemoteSupportArchive = RemoteSupportArchive.create(
            fields.keys().asSequence().associateWith { fields.getJSONObject(it).toString().toByteArray(Charsets.UTF_8) }
        )
    }
}
