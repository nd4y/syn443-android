package io.syn443.android.chat

import android.content.Context
import androidx.core.net.toUri
import org.json.JSONObject
import java.security.MessageDigest
import java.util.UUID

class ChatFailure(val code:String):Exception(code)
object ChatLimits {
    const val file=25*1024*1024
    const val chunk=256*1024
    fun id()=UUID.randomUUID().toString().replace("-","")
    fun hash(bytes:ByteArray)=MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") {"%02x".format(it)}
    const val maxTextPoints = 4096
    const val maxTextUnits = maxTextPoints * 2

    fun text(value: String): Boolean {
        if (value.length > maxTextUnits) return false
        var index = 0
        var points = 0
        while (index < value.length) {
            val scalar = value.codePointAt(index)
            if (scalar == 0 || scalar in 0xd800..0xdfff || ++points > maxTextPoints) return false
            index += Character.charCount(scalar)
        }
        // Each Unicode scalar needs at most four UTF-8 bytes (16,384 in total).
        return true
    }
}

/** No credentials cross Binder. Cancellation closes only this operation, never the VPN. */
class ChatClient(private val context:Context,val generation:Long) {
    private val endpoint="content://io.syn443.control".toUri()
    suspend fun call(action:String,body:JSONObject=JSONObject()):Any =
        ChatIpc.exchange(generation, action, body) { method, id, args ->
            context.contentResolver.call(endpoint, method, id, args)
        }
    suspend fun objectCall(action:String,body:JSONObject=JSONObject())=call(action,body) as JSONObject
}
