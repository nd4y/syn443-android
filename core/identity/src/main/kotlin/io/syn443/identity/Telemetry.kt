package io.syn443.identity

import kotlinx.serialization.Serializable
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

object TechnicalTelemetry {
    const val PATH="/v1/device/telemetry"
    const val MAX_BYTES=16_384
    const val MAX_BATCH=32
    const val MAX_QUEUE=128
    const val SOURCE_RING_SIZE=64
    private const val MAX_TIME=9_007_199_254_740_991L
    private const val RETRY_WINDOW=7*24*60*60*1000L
    private const val FUTURE_TOLERANCE=300_000L
    private val opaque=Regex("[A-Za-z0-9_-]{43}")
    private val wire=Json { encodeDefaults=false; explicitNulls=false }
    private val modes=setOf("unknown","home_wifi","wifi","cellular_restricted","cellular")
    private val codes=mapOf(
        "network" to setOf("available","lost","changed","not_validated","captive"),
        "vpn" to setOf("online","degraded","recovering","off","permission_revoked"),
        "probe" to setOf("ok","dns_timeout","dns_failure","tcp_timeout","tls_timeout","tls_failure",
            "transport_eof","target_failure","capacity","cancelled","unknown"),
        "route" to setOf("confirmed_failure","reserve_verified","reselected","quarantined","revalidated"),
        "policy" to setOf("prepared","committed","rolled_back","expired","revoked"),
        "engine" to setOf("started","restarted","java_crash","native_crash","unexpected_exit"),
        "overlay" to setOf("direct","relay","degraded","unavailable"),
    )

    @Serializable data class Event(val id:String,val atMs:Long,val elapsedMs:Long,val networkEpoch:Long,
        val kind:String,val code:String,val mode:String,val path:String?=null,val durationMs:Int?=null) {
        override fun toString()="TechnicalEvent([redacted])"
        fun validate() {
            require(opaque.matches(id) && atMs in 1..MAX_TIME && elapsedMs in 0..MAX_TIME && networkEpoch in 0..MAX_TIME)
            require(mode in modes && code in codes[kind].orEmpty())
            require(path==null || opaque.matches(path))
            require(durationMs==null || durationMs in 0..600_000)
        }
    }

    @Serializable data class Batch(val schemaVersion:Int,val session:String,val build:Int,val policyRevision:Long,
        val algorithmRevision:Int,val events:List<Event>) {
        override fun toString()="TechnicalBatch([redacted])"
        fun body():ByteArray {
            require(schemaVersion==1 && opaque.matches(session) && build in 1..2_100_000_000 &&
                policyRevision in 0..MAX_TIME && algorithmRevision in 1..1_000_000 && events.size in 1..MAX_BATCH)
            events.forEach(Event::validate)
            require(events.map {it.id}.toSet().size==events.size)
            return wire.encodeToString(this).toByteArray(Charsets.UTF_8).also {require(it.size<=MAX_BYTES)}
        }
    }

    @Serializable data class Key(val session:String,val build:Int,val policyRevision:Long,val algorithmRevision:Int) {
        override fun toString()="TechnicalQueueKey([redacted])"
    }
    @Serializable data class Queued(val key:Key,val event:Event) {
        override fun toString()="TechnicalQueueEvent([redacted])"

        internal fun validate() {
            event.validate()
            require(opaque.matches(key.session) && key.build in 1..2_100_000_000 &&
                key.policyRevision in 0..MAX_TIME && key.algorithmRevision in 1..1_000_000)
        }
    }

    @OptIn(ExperimentalSerializationApi::class)
    @Serializable data class Losses(
        val overflow: Long = 0, val expired: Long = 0, val future: Long = 0,
        // Missing source positions, not inferred event types or upload failures.
        @EncodeDefault(EncodeDefault.Mode.NEVER) val sourceGap: Long = 0,
    ) {
        internal fun validate() {
            require(overflow in 0..MAX_TIME && expired in 0..MAX_TIME && future in 0..MAX_TIME)
            require(sourceGap in 0..MAX_TIME)
        }

        internal fun withOverflow() = copy(overflow = (overflow + 1).coerceAtMost(MAX_TIME))
        internal fun withAgeLosses(expiredCount: Int, futureCount: Int) = copy(
            expired = (expired + expiredCount).coerceAtMost(MAX_TIME),
            future = (future + futureCount).coerceAtMost(MAX_TIME),
        )
    }

    private enum class Retention { ROUTINE, CHANGE, CRASH }

    private fun retention(event: Event): Retention = when (event.kind) {
        "engine" -> when (event.code) {
            "java_crash", "native_crash", "unexpected_exit" -> Retention.CRASH
            else -> Retention.ROUTINE
        }
        "policy", "network" -> Retention.CHANGE
        "vpn" -> if (event.code == "permission_revoked") Retention.CHANGE else Retention.ROUTINE
        else -> Retention.ROUTINE
    }

    // Defaulted fields allow queues written by earlier v1 clients to load.
    @Serializable data class Snapshot(
        val version: Int,
        val scope: String,
        val entries: List<Queued>,
        val losses: Losses = Losses(),
        val capturedThrough: Long = 0,
    ) {
        override fun toString()="TechnicalQueueSnapshot([redacted])"
        fun validate() {
            require(version==1 && opaque.matches(scope) && entries.size<=MAX_QUEUE && capturedThrough>=0)
            require(entries.map {it.event.id}.toSet().size==entries.size)
            entries.forEach(Queued::validate)
            losses.validate()
            require(losses.sourceGap <= capturedThrough)
        }

        fun offer(current:String,item:Queued):Snapshot {
            validate();require(current==scope)
            if(entries.any {it.event.id==item.event.id})return this
            item.validate()
            return append(item)
        }

        private fun append(item: Queued): Snapshot {
            if (entries.size < MAX_QUEUE) return copy(entries = entries + item)
            val oldestLowest = entries.indices.minBy { retention(entries[it].event) }
            val survivors = if (retention(item.event) < retention(entries[oldestLowest].event)) entries
                else entries.filterIndexed { index, _ -> index != oldestLowest } + item
            return copy(entries = survivors, losses = losses.withOverflow())
        }

        private fun ageWindow(nowMs: Long): LongRange {
            require(nowMs in 1..(MAX_TIME - FUTURE_TOLERANCE))
            return (nowMs - RETRY_WINDOW)..(nowMs + FUTURE_TOLERANCE)
        }

        fun expired(current:String,nowMs:Long):Snapshot {
            validate();require(current==scope)
            val window = ageWindow(nowMs)
            val (retained, dropped) = entries.partition { it.event.atMs in window }
            if (dropped.isEmpty()) return this
            val stale = dropped.count { it.event.atMs < window.first }
            return copy(entries = retained, losses = losses.withAgeLosses(stale, dropped.size - stale))
        }

        /** A full ring can contain only filtered rows. No upload or clock is needed to record its gap. */
        fun recordSourceGap(current: String, through: Long, missing: Long): Snapshot {
            validate()
            require(current == scope && through in capturedThrough..MAX_TIME && missing in 1..MAX_TIME)
            if (through == capturedThrough) return this
            require(missing <= through - capturedThrough - SOURCE_RING_SIZE)
            return copy(capturedThrough = through,
                losses = losses.copy(sourceGap = (losses.sourceGap + missing).coerceAtMost(MAX_TIME)))
        }

        /** Commit the capture cursor with losses so a retry cannot recount discarded events. */
        fun capture(current: String, items: List<Queued>, through: Long, nowMs: Long, sourceGap: Long = 0): Snapshot {
            require(through >= capturedThrough)
            var queue = expired(current, nowMs)
            if (sourceGap != 0L) queue = queue.recordSourceGap(current, through, sourceGap)
            if (through == capturedThrough || items.isEmpty()) return queue

            val window = ageWindow(nowMs)
            val seen = entries.mapTo(HashSet()) { it.event.id }
            var stale = 0
            var future = 0
            for (item in items) {
                if (!seen.add(item.event.id)) continue
                item.validate()
                when {
                    item.event.atMs < window.first -> stale++
                    item.event.atMs > window.last -> future++
                    else -> queue = queue.append(item)
                }
            }
            return queue.copy(capturedThrough = through, losses = queue.losses.withAgeLosses(stale, future))
        }

        fun peek(current:String):Batch? {
            validate();require(current==scope)
            val first=entries.firstOrNull() ?: return null
            val key=first.key
            return Batch(1,key.session,key.build,key.policyRevision,key.algorithmRevision,
                entries.takeWhile {it.key==key}.take(MAX_BATCH).map {it.event})
        }
        fun acknowledged(current:String,batch:Batch):Snapshot {
            validate()
            require(current==scope && batch.schemaVersion==1 && batch.events.size in 1..MAX_BATCH)
            val key=Key(batch.session,batch.build,batch.policyRevision,batch.algorithmRevision)
            require(entries.take(batch.events.size)==batch.events.map {Queued(key,it)})
            return copy(entries=entries.drop(batch.events.size))
        }
    }
}
