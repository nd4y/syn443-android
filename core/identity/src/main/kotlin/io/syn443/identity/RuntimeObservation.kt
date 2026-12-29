package io.syn443.identity

import io.syn443.policy.Canonical
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** Coarse client evidence, never a traffic attestation or an authority renewal. */
object RuntimeObservation {
    const val PATH = "/v1/device/runtime"
    const val MAX_BYTES = 1024
    private const val MAX_INTEGER = 9_007_199_254_740_991L
    private val tag = Regex("[a-zA-Z0-9_-]{1,64}")
    private val projected = setOf("direct", "block", "http", "socks", "ssh", "vless",
        "netbird", "selector", "urltest", "dns", "syn443-adaptive")
    private val fields = setOf("type", "tag", "detour", "default", "outbounds")

    private fun JsonObject.noAliases(names: Set<String>) {
        // encoding/json also accepts case-insensitive aliases. Never guess which
        // value another implementation would project.
        require(keys.none { it !in names && it.lowercase() in names })
    }

    private fun JsonObject.string(key: String): String? =
        get(key)?.let { require(it is JsonPrimitive && it.isString); it.content }

    /** Go Payload.ConsoleSettings filters unknown nodes before numbering them.
     * Always use the measured member, independently of a selector's default. */
    fun selection(engine: String, selectorTag: String, memberTag: String, observedAtMs: Long): Selection? = runCatching {
        require(observedAtMs in 1..MAX_INTEGER)
        val document = Canonical.parseEngine(engine)
        document.noAliases(setOf("outbounds"))
        val nodes = document["outbounds"] as JsonArray
        require(nodes.size in 1..256)
        val seen = mutableSetOf<String>()
        var selector = -1
        var member = -1
        for (raw in nodes) {
            val node = raw as JsonObject
            node.noAliases(fields)
            val type = requireNotNull(node.string("type"))
            if (type !in projected) continue
            val name = requireNotNull(node.string("tag"))
            val index = seen.size
            require(tag.matches(name) && seen.add(name))
            for (key in listOf("detour", "default")) {
                val value = node.string(key)
                require(value.isNullOrEmpty() || tag.matches(value))
            }
            val members = mutableSetOf<String>()
            node["outbounds"]?.let { values ->
                for (value in values as JsonArray) {
                    require(value is JsonPrimitive && value.isString && tag.matches(value.content))
                    require(members.add(value.content))
                }
            }
            if (name == selectorTag) {
                require(type == "selector" && memberTag in members)
                selector = index
            }
            if (name == memberTag) member = index
        }
        require(selector >= 0 && member >= 0 && selector != member)
        Selection(selector, member, observedAtMs)
    }.getOrNull()

    @Serializable data class Selection(val selectorIndex:Int, val memberIndex:Int, val observedAtMs:Long) {
        internal fun validate(sampledAtMs:Long) {
            require(selectorIndex in 0..255 && memberIndex in 0..255 && selectorIndex!=memberIndex)
            require(observedAtMs in 1..sampledAtMs && sampledAtMs-observedAtMs<=60_000L)
        }
        override fun toString()="RuntimeObservationSelection([redacted])"
    }
    @OptIn(ExperimentalSerializationApi::class)
    @Serializable data class Report(val version:Int, val sequence:Long, val build:Int,
        val phase:String, val policyRevision:Long, val engineKnown:Boolean,
        val engineActive:Boolean, val network:String, val sampledAtMs:Long,
        // A v1 retry must keep its original nine fields, even inside a saved snapshot.
        @EncodeDefault(EncodeDefault.Mode.NEVER) val selectedRoute:Selection?=null) {
        fun validate() {
            require(sequence in 1..MAX_INTEGER && build in 1..2_100_000_000)
            require(policyRevision in 0..MAX_INTEGER && sampledAtMs in 1..MAX_INTEGER)
            require(engineKnown || !engineActive)
            require(phase in setOf("off","starting","online","recovering","no_network","blocked","unknown"))
            require(phase!="online" || engineKnown && engineActive && policyRevision>0)
            require(phase!="off" || engineKnown && !engineActive)
            require(network in setOf("none","wifi","cellular","unknown"))
            if(selectedRoute==null)require(version==1) else {
                require(version==2 && phase=="online")
                selectedRoute.validate(sampledAtMs)
            }
        }
        fun body():ByteArray {
            validate()
            return Canonical.encode(Canonical.json.encodeToJsonElement(serializer(),this))
                .toByteArray(Charsets.UTF_8).also {require(it.size<=MAX_BYTES)}
        }
        // A new selector observation (including its own timestamp) is a new fact.
        internal fun sameFacts(other:Report)=copy(sequence=other.sequence,sampledAtMs=other.sampledAtMs)==other
        override fun toString()="RuntimeObservation([redacted])"
    }
    /** One encrypted pending body and a durable per-key cursor. Session rotation
     * does not reset this cursor. Millisecond server time also bounds recovery
     * after restoring an older queue; the phone wall clock is never consulted. */
    @Serializable data class Snapshot(val version:Int, val scope:String, val cursor:Long, val pending:Report?, val notBeforeMs:Long=0) {
        fun validate() {
            require(version==1 && scope.matches(Regex("[A-Za-z0-9_-]{43}")) && cursor in 0..MAX_INTEGER)
            require(notBeforeMs in 0..MAX_INTEGER)
            pending?.let {it.validate();require(it.sequence==cursor)}
        }
        fun offer(current:String,sample:Report):Snapshot {
            validate();require(current==scope);sample.validate()
            val old=pending
            if(old!=null && old.sameFacts(sample) && sample.sampledAtMs>=old.sampledAtMs &&
                sample.sampledAtMs-old.sampledAtMs<90_000)return this
            val next=maxOf(Math.addExact(cursor,1),sample.sampledAtMs)
            return copy(cursor=next,pending=sample.copy(sequence=next)).also {it.validate()}
        }
        fun acknowledged(current:String,sent:Report):Snapshot {
            validate();require(current==scope && pending==sent)
            return copy(pending=null)
        }
        fun discard(current:String):Snapshot {validate();require(current==scope);return copy(pending=null)}
        fun ready(current:String,lowerMs:Long):Boolean {
            validate();require(current==scope && lowerMs in 1..MAX_INTEGER)
            return lowerMs>=notBeforeMs
        }
        /** Persist before dispatch. Use upper-at-attempt and lower-at-retry so
         * neither clock uncertainty nor a new controller/boot buys radio work. */
        fun attempted(current:String,sent:Report,time:TimeWindow,intervalMs:Long):Snapshot {
            validate();require(pending==sent && ready(current,time.lowerMs))
            require(intervalMs==60_000L || intervalMs==300_000L)
            return deferred(current,time,intervalMs)
        }
        fun deferred(current:String,time:TimeWindow,delayMs:Long):Snapshot {
            validate();require(current==scope);sampleTime(time)
            require(delayMs in setOf(60_000L,300_000L,3_600_000L))
            return copy(notBeforeMs=maxOf(notBeforeMs,Math.addExact(time.upperMs,delayMs))).also {it.validate()}
        }
        override fun toString()="RuntimeObservationQueue([redacted])"
    }
    fun empty(scope:String)=Snapshot(1,scope,0,null).also {it.validate()}
    fun sampleTime(time:TimeWindow):Long {
        require(time.lowerMs>0 && time.upperMs>=time.lowerMs && time.upperMs-time.lowerMs<=50_000)
        return Math.addExact(time.lowerMs,(time.upperMs-time.lowerMs)/2)
    }
}
