package io.syn443.android.vpn

import android.content.Context
import android.content.Intent
import android.os.Bundle
import org.json.JSONObject
import io.syn443.android.admin.AdminActivity

private val serviceAdminMarker = Regex("[0-9a-f]{32}")

// Only the private selected-service reply offers this route. A web origin
// alone cannot authorize an administrative sign-in or a device enrollment.
internal fun JSONObject.serviceAdminSelection(generation: Long): String? {
    val selection = opt("serviceAdminSelection") as? String ?: return null
    val owner = when (val value = opt("generation")) {
        is Int -> value.toLong()
        is Long -> value
        else -> return null
    }
    return selection.takeIf {
        owner in 0..9_007_199_254_740_991L && owner == generation && opt("phase") == "SIGNED_OUT" &&
            opt("configured") == true && opt("profileReady") == true && opt("profilePanel") == true &&
            serviceAdminMarker.matches(it)
    }
}

/** A process-local selection, never an identity, admin grant or OIDC credential.
 * Reopening the stored signed profile mints another selection. */
internal class AdminServiceEntry(val generation:Long,val selection:String) {
    init {
        require(generation in 0..9_007_199_254_740_991L && serviceAdminMarker.matches(selection))
    }

    override fun toString()="AdminServiceEntry([redacted])"

    fun extras()=Bundle().apply {
        putLong("profileGeneration",generation)
        putString("profileSelection",selection)
    }

    fun intent(context:Context)=Intent(context,AdminActivity::class.java)
        .setAction(ACTION)
        .putExtras(extras())

    companion object {
        private const val ACTION="io.syn443.android.admin.SELECTED_SERVICE"

        fun requested(intent:Intent)=intent.action==ACTION || intent.hasExtra("profileSelection") ||
            intent.hasExtra("profileGeneration")

        fun fromIntent(intent:Intent):AdminServiceEntry? {
            if(intent.action!=ACTION || intent.component?.className!=AdminActivity::class.java.name ||
                intent.data!=null || intent.clipData!=null || intent.selector!=null)return null
            return try {decode(requireNotNull(intent.extras))} catch(_:Exception){null}
        }

        fun decode(values:Bundle):AdminServiceEntry {
            require(values.keySet()==setOf("profileGeneration","profileSelection"))
            return AdminServiceEntry(values.getLong("profileGeneration",-1),
                requireNotNull(values.getString("profileSelection")))
        }
    }
}

/** A redirect may only return to the route already owned by the controller.
 * It carries no authorization response, pending state or browser URL. */
internal class AdminReturnRoute(val service:AdminServiceEntry?) {
    fun intent(context:Context)=(service?.intent(context) ?: Intent(context,AdminActivity::class.java))
        .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)

    override fun toString()="AdminReturnRoute([redacted])"
}
