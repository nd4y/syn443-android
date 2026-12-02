package io.syn443.android.vpn

import android.os.Looper
import io.syn443.identity.LocalTrialContext
import io.syn443.identity.LocalTrialPlan
import io.syn443.identity.LocalTrialReservation
import io.syn443.recovery.Checkpoint
import io.syn443.recovery.Recovery
import org.json.JSONObject
import java.util.UUID

/** Default-uninstalled owner. No file is created by construction or a no-op
 * release/abandon. The optional bounded namespace and each real admitted charge
 * share StateStore's existing AtomicFile write. Ordinary admission is unchanged:
 * outside checkpoint drift invalidates this reservation; global exclusion still
 * requires the future runner's participation by every native-start caller.
 */
internal class LocalTrialReservationStore(private val store:StateStore,private val process:String,
    private val clock:()->Clock,private val nativeOwnerExited:()->Boolean):LocalTrialReservation {
    internal data class Clock(val boot:Int,val elapsed:Long,val wall:Long) {
        init {require(boot>=0 && elapsed>=0 && wall>=0)}
    }
    private data class Hold(val process:String,val owner:String,val boot:Int,val generation:Long,
        val deadline:Long,val elapsed:Long,val wall:Long,val phase:Int,val expected:Checkpoint)
    init {require(TOKEN.matches(process))}
    private fun worker(){check(Looper.myLooper()!=Looper.getMainLooper())}
    private fun live(h:Hold,cp:Checkpoint,now:Clock)=h.process==process && h.boot==now.boot &&
        now.elapsed>=h.elapsed && now.elapsed<h.deadline && now.wall>=h.wall &&
        now.wall-h.wall in maxOf(0L,now.elapsed-h.elapsed-2_000)..(now.elapsed-h.elapsed+2_000) &&
        Recovery.current(cp,h.generation) && cp==h.expected

    override fun reserve(plan:LocalTrialPlan,context:LocalTrialContext):LocalTrialReservation.Lease {
        worker()
        require(plan.canStart(context))
        return reserveCaptured(context.readiness.intent,context.boot,context.elapsed,plan.restoreDeadlineElapsed)
    }

    // Separates the already checked identity context from the atomic storage
    // operation. This is private and never a caller-supplied admission API.
    private fun reserveCaptured(generation:Long,boot:Int,observedElapsed:Long,deadline:Long):LocalTrialReservation.Lease {
        worker()
        val now=clock()
        require(boot==now.boot && observedElapsed<=now.elapsed && observedElapsed>=0 &&
            now.elapsed-observedElapsed<=2_000 && deadline>now.elapsed && deadline-now.elapsed<=240_000)
        val owner=UUID.randomUUID().toString()
        store.serialized {
            val value=store.read();val cp=store.checkpoint(value)
            require(!value.has(KEY) && Recovery.current(cp,generation) &&
                cp.heavyWallMs.none {it>now.wall} && Recovery.replacementReady(cp,now.wall))
            val hold=Hold(process,owner,now.boot,cp.generation,deadline,now.elapsed,now.wall,0,cp)
            store.update {it.put(KEY,encode(hold))}
            require(read(store.read())==hold && store.checkpoint()==cp)
        }
        return Ticket(owner)
    }

    private inner class Ticket(private val owner:String):LocalTrialReservation.Lease {
        override fun current():Boolean=runCatching {
            worker();val now=clock()
            store.serialized {val value=store.read();val h=read(value)
                h!=null && h.owner==owner && live(h,store.checkpoint(value),now)}
        }.getOrDefault(false)

        private fun phase():Int?=store.serialized {read(store.read())?.takeIf {it.owner==owner && it.process==process}?.phase}
        override fun candidate(beforeDispatch:()->Boolean,ongoing:()->Boolean):Boolean=runCatching {
            worker()
            // Repeated final guards use ongoing ownership after the first
            // charge. They must not require two still-unspent starts again.
            val before=phase()
            require(before!=null && before in 0..1 && (if(before==0)beforeDispatch() else ongoing()))
            charge(owner,0,1)
            ongoing() && current()
        }.getOrDefault(false)
        override fun restoration(currentAuthority:()->Boolean):Boolean=runCatching {
            worker();require(currentAuthority())
            charge(owner,1,2)
            currentAuthority() && current()
        }.getOrDefault(false)
        override fun release() {
            worker()
            store.serialized {
                val h=read(store.read()) ?:return@serialized
                if(h.owner!=owner || h.process!=process)return@serialized
                store.update {it.remove(KEY)}
                require(!store.read().has(KEY))
            }
        }
    }

    private fun charge(owner:String,from:Int,to:Int) {
        val now=clock()
        store.serialized {
            val value=store.read();val cp=store.checkpoint(value);val h=checkNotNull(read(value))
            require(h.owner==owner && live(h,cp,now) && h.phase in from..to)
            if(h.phase==to)return@serialized // Same owned dispatch, never another charge.
            val (after,allowed)=Recovery.heavyAdmission(cp,now.wall)
            require(allowed)
            val next=h.copy(elapsed=now.elapsed,wall=now.wall,phase=to,expected=after)
            store.update {store.put(it,after);it.put(KEY,encode(next))}
            val saved=store.read()
            require(read(saved)==next && store.checkpoint(saved)==after)
        }
    }

    /** Explicit startup cleanup after old native ownership is known to have
     * exited. A new process/boot cannot reuse a ticket or revive a trial.
     * The callback runs outside StateStore's lock; exact metadata is fenced again.
     */
    internal fun abandonInterrupted():Boolean {
        worker();val now=clock()
        val before=store.serialized {read(store.read())} ?:return false
        if(before.process==process && before.boot==now.boot)return false
        if(!nativeOwnerExited())return false
        return store.serialized {
            if(read(store.read())!=before)return@serialized false
            store.update {it.remove(KEY)}
            require(!store.read().has(KEY));true
        }
    }

    private fun encode(h:Hold)=JSONObject().put("v",1).put("process",h.process).put("owner",h.owner)
        .put("boot",h.boot).put("generation",h.generation).put("deadline",h.deadline)
        .put("elapsed",h.elapsed).put("wall",h.wall).put("phase",h.phase)
        .put("expected",JSONObject().also {store.put(it,h.expected)})

    private fun read(value:JSONObject):Hold? {
        if(!value.has(KEY))return null
        val row=value.getJSONObject(KEY)
        require(row.toString().length<=2_048 && row.keys().asSequence().toSet()==FIELDS)
        fun number(v:JSONObject,key:String):Long {val n=v.get(key);require(n is Int || n is Long);return (n as Number).toLong()}
        fun token(key:String):String {val v=row.get(key);require(v is String && TOKEN.matches(v));return v}
        require(number(row,"v")==1L)
        val boot=number(row,"boot");val generation=number(row,"generation");val deadline=number(row,"deadline")
        val elapsed=number(row,"elapsed");val wall=number(row,"wall");val phase=number(row,"phase")
        require(boot in 0L..Int.MAX_VALUE.toLong() && generation>=0 && elapsed>=0 && deadline>elapsed &&
            deadline-elapsed<=240_000 && wall>=0 && phase in 0L..2L)
        val expected=row.getJSONObject("expected")
        require(expected.keys().asSequence().toSet()==CHECKPOINT && expected.get("desiredOn") is Boolean)
        for(key in CHECKPOINT-setOf("desiredOn","heavyWallMs"))number(expected,key)
        require(number(expected,"attempt") in 0L..30L)
        val starts=expected.getJSONArray("heavyWallMs");require(starts.length()<=3)
        for(i in 0 until starts.length()){val n=starts.get(i);require((n is Int || n is Long) && (n as Number).toLong()>=0)}
        val cp=store.checkpoint(expected)
        require(cp.desiredOn && cp.generation==generation && cp.heavyWallMs.none {it>wall})
        return Hold(token("process"),token("owner"),boot.toInt(),generation,deadline,elapsed,wall,phase.toInt(),cp)
    }

    companion object {
        internal const val KEY="localTrialReplacementV1"
        private val TOKEN=Regex("[A-Za-z0-9_-]{1,64}")
        private val FIELDS=setOf("v","process","owner","boot","generation","deadline","elapsed","wall","phase","expected")
        private val CHECKPOINT=setOf("desiredOn","generation","attempt","nextWallMs","lastEarlyWallMs","heavyWallMs")
    }
}
