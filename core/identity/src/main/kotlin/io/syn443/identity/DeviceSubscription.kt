package io.syn443.identity

import io.syn443.policy.Canonical
import java.time.ZoneOffset
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.util.Locale
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

object DeviceSubscription {
    const val CLAIM_PATH="/v1/device/sources/claim"
    const val RESULT_PATH="/v1/device/sources/result"
    const val CONDITIONAL_CLAIM_PATH="/v1/device/sources/v2/claim"
    const val CONDITIONAL_RESULT_PATH="/v1/device/sources/v2/result"
    const val MAX_BODY=10*1024*1024
    const val MAX_FRAME=MAX_BODY+88
    private const val METADATA_LIMIT=4096
    const val CONDITIONAL_FRAME=MAX_FRAME+METADATA_LIMIT+8
    private val identifier=Regex("[A-Za-z0-9_-]{43}")
    private val modes=setOf("home_wifi","wifi","cellular_restricted","cellular")
    private val magic=byteArrayOf(0,'S'.code.toByte(),'4'.code.toByte(),'4'.code.toByte(),'3'.code.toByte(),2)
    fun resultLimit(path:String):Int?=when(path) {
        RESULT_PATH -> MAX_FRAME
        CONDITIONAL_RESULT_PATH -> CONDITIONAL_FRAME
        else -> null
    }
    internal fun isClaim(path:String)=path==CLAIM_PATH || path==CONDITIONAL_CLAIM_PATH
    // BoundedHttp lowercases field names and retains each occurrence. Also
    // reject case variants from other Reply producers before using a singleton.
    private fun providerHeader(reply:Reply, name:String):String? {
        val fields=reply.headers.entries.filter {it.key.equals(name,ignoreCase=true)}
        if(fields.isEmpty())return null
        require(fields.size==1 && fields.single().value.size==1)
        return fields.single().value.single()
    }

    // A single media type, not a list. Parse parameters too: an unquoted
    // comma can conceal a second type after an otherwise harmless charset.
    private fun htmlType(value:String):Boolean {
        require(value.length in 1..16_384 && value.all {it=='\t' || it.code in 32..126})
        var i=0
        fun space() {while(i<value.length && (value[i]==' ' || value[i]=='\t'))i++}
        fun token():String {
            val start=i
            while(i<value.length && (value[i].isLetterOrDigit() || value[i] in "!#$%&'*+-.^_`|~"))i++
            require(i>start)
            return value.substring(start,i)
        }
        space()
        val type=token()
        require(value.getOrNull(i++)=='/')
        val subtype=token()
        require(type!="*" && subtype!="*")
        val names=mutableSetOf<String>()
        space()
        while(i<value.length) {
            require(value[i++]==';')
            space()
            // HTTP permits empty parameter slots, including a trailing semicolon.
            if(i==value.length || value[i]==';')continue
            require(names.add(token().lowercase(Locale.ROOT)))
            space()
            require(value.getOrNull(i++)=='=')
            space()
            if(value.getOrNull(i)=='"') {
                i++
                while(i<value.length && value[i]!='"') {
                    if(value[i++]=='\\') {require(i<value.length);i++}
                }
                require(value.getOrNull(i++)=='"')
            } else token()
            space()
        }
        return type.equals("text",true) && subtype.equals("html",true)
    }

    // Only fully read, bounded HTTP 200 representations reach this check.
    // Discard provider error pages before signing or validating any metadata.
    private fun providerHtml(reply:Reply):Boolean {
        if(reply.status!=200 || reply.body.isEmpty())return false
        var retain=false
        try {
            require(reply.body.size<=MAX_BODY)
            val html=providerHeader(reply,"content-type")?.let(::htmlType) ?: false
            retain=!html
            return html
        } finally {if(!retain)reply.body.fill(0)}
    }
    private fun etag(value:String):Boolean {
        val tag=value.removePrefix("W/")
        return value.length<=512 && tag.length>=2 && tag.first()=='"' && tag.last()=='"' &&
            tag.substring(1,tag.length-1).all {it.code in 33..126 && it!='"'}
    }
    private fun date(value:String):String? {
        if(value.length !in 1..128 || !value.all {it.code in 32..126})return null
        return runCatching {
            ZonedDateTime.parse(value,DateTimeFormatter.RFC_1123_DATE_TIME).withZoneSameInstant(ZoneOffset.UTC)
                .format(DateTimeFormatter.ofPattern("EEE, dd MMM yyyy HH:mm:ss 'GMT'",Locale.US))
        }.getOrNull()
    }

    @Serializable data class Validators(val etag:String="",val lastModified:String="") {
        override fun toString()="DeviceSubscriptionValidators([redacted])"
        internal fun validate() {
            require(etag.isNotEmpty() || lastModified.isNotEmpty())
            require(etag.isEmpty() || DeviceSubscription.etag(etag))
            require(lastModified.isEmpty() || DeviceSubscription.date(lastModified)!=null)
        }
    }
    @Serializable data class Lease(val jobId:String,val lease:String,val until:Long,val networkModes:List<String>,
        val credential:SubscriptionCredential,val validators:Validators?=null) {
        override fun toString()="DeviceSubscriptionLease([redacted])"
        fun validate() {
            require(identifier.matches(jobId) && identifier.matches(lease) && until in 1L..9_007_199_254_740L)
            require(networkModes.size in 1..4 && networkModes.distinct().size==networkModes.size && modes.containsAll(networkModes))
            credential.validate()
            validators?.validate()
        }
        private fun prefix()="$jobId\n$lease\n".toByteArray(Charsets.US_ASCII)
        internal fun frame(raw:ByteArray):ByteArray {
            validate();require(raw.size in 1..MAX_BODY)
            return prefix()+raw
        }
        internal fun frame(reply:Reply):ByteArray {
            require(reply.status==200 && !providerHtml(reply))
            return frame(reply.body)
        }
        internal fun conditionalFrame(reply:Reply):ByteArray {
            validate()
            val empty=(reply.status==200 || reply.status==204) && reply.body.isEmpty()
            val html=providerHtml(reply)
            val payload=reply.status==200 && !empty && !html
            val unchanged=reply.status==304 && reply.body.isEmpty() && validators!=null
            val cacheable=payload || unchanged
            require(empty || html || cacheable || reply.status in setOf(401,403,404,410,429) || reply.status in 500..599)
            // Empty and HTML replies can still carry quota or expiry evidence.
            // Their cache validators must never replace the last working ones.
            val tag=if(cacheable)reply.single("etag")?.takeIf {DeviceSubscription.etag(it)} else null
            val modified=if(cacheable)reply.single("last-modified")?.let {DeviceSubscription.date(it)} else null
            val quota=when {
                html -> providerHeader(reply,"subscription-userinfo")?.also {require(it.isNotBlank())}
                cacheable || empty -> reply.single("subscription-userinfo")
                else -> null
            }
            require(quota==null || quota.length<=1024 && quota.all {it.code in 32..126})
            val metadata=Canonical.encode(buildJsonObject {
                put("status",reply.status)
                if(empty)put("empty",true)
                if(html)put("html",true)
                tag?.let {put("etag",it)}
                modified?.let {put("lastModified",it)}
                quota?.let {put("quota",it)}
            }).toByteArray(Charsets.UTF_8)
            try {
                require(metadata.size in 1..METADATA_LIMIT)
                val size=byteArrayOf((metadata.size ushr 8).toByte(),metadata.size.toByte())
                val frame=prefix()+magic+size+metadata
                return if(payload)frame+reply.body else frame
            } finally {metadata.fill(0)}
        }
    }

    data class Claim(val lease:Lease?,val available:Boolean,val time:TrustedTime,val conditional:Boolean=false) {
        override fun toString()="DeviceSubscriptionClaim([redacted])"
    }
}
