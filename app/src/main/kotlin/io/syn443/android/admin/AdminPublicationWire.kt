package io.syn443.android.admin

import android.os.Looper
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.*

internal data class AdminPublicationRef(val device:String,val revision:Long,val hash:String) {
    init {require(AdminWire.id.matches(device) && revision in 1..9_007_199_254_740_991L && hash.matches(Regex("[0-9a-f]{64}")))}
    override fun toString()="AdminPublicationRef([redacted])"
}
internal data class AdminPublicationInfo(val reference:AdminPublicationRef,val authorRef:String,val publishedAtMs:Long) {
    init {require(authorRef.length==43 && Policy.decode64(authorRef).size==32 && publishedAtMs in 1..8_640_000_000_000_000L)}
    override fun toString()="AdminPublicationInfo([redacted])"
}

/** Presentation-only closed projection; the controller/core checks the real
 * scoped response and trusted time first. No raw history document reaches UI. */
internal object AdminPublicationWire {
    fun decode(raw:ByteArray,expected:AdminPublicationRef):AdminPublicationInfo {
        check(Looper.myLooper()!=Looper.getMainLooper())
        require(raw.size in 1..1024)
        val value=Canonical.parse(Policy.utf8(raw)).jsonObject
        require(value.keys==setOf("device","revision","hash","authorRef","publishedAtMs"))
        fun text(name:String)=value.getValue(name).jsonPrimitive.let {require(it.isString);it.content}
        fun number(name:String)=value.getValue(name).jsonPrimitive.let {
            require(!it.isString && it.content.matches(Regex("[1-9][0-9]*")));it.long
        }
        val reference=AdminPublicationRef(text("device"),number("revision"),text("hash"))
        require(reference==expected)
        return AdminPublicationInfo(reference,text("authorRef"),number("publishedAtMs"))
    }
}
