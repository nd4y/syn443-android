package io.syn443.android.admin

import android.os.Looper
import io.syn443.policy.Policy
import kotlinx.serialization.json.JsonPrimitive
import java.io.ByteArrayOutputStream
import java.util.Base64

/** Private same-UID presentation values only, never session, role or native credentials.
 * No remote JSON is spliced into this closed wire. Encoding and parsing require
 * a worker; the narrow reader accepts only this model's fixed-depth grammar. */
internal object AdminEditorWire {
    const val MAX_BODY=524_288
    private const val MAX_PAGE_BYTES=262_144
    private const val MAX_DIFF_BYTES=98_304
    private const val MAX_INTEGER=9_007_199_254_740_991L
    private val id=Regex("[A-Za-z0-9_-]{1,64}")
    private val binding=Regex("[A-Za-z0-9_-]{1,128}")
    private val code=Regex("[A-Z][A-Z0-9_]{0,63}")
    private val kinds=setOf("template","group","user","device","local")
    private val fields=setOf("schemaVersion","device","privateDraftRevision","desiredHeadRevision","localRevision",
        "phase","busy","readOnly","unassigned","documentBinding","pages64","parents","reviewBinding",
        "reviewDeadlineElapsed","recipients","diffSummaries64","error","comparisonBinding","operationBinding","operationOutcome","canSeal")
    private val optionalFields=setOf("canPreparePromotion","canCheckPromotionDraft","canCheckLocalTrial","initialDrafts","initialAssignment")

    private fun utf8Size(value:String):Int {
        val raw=value.toByteArray(Charsets.UTF_8)
        return try {raw.size}finally {raw.fill(0)}
    }
    private fun encoded(value:String):String {
        val raw=value.toByteArray(Charsets.UTF_8)
        return try {Base64.getUrlEncoder().withoutPadding().encodeToString(raw)}finally {raw.fill(0)}
    }
    private fun decoded(value:String,units:Int):Pair<String,Int> {
        require(value.length<=units*4 && value.all {it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it=='_' || it=='-'})
        val raw=Base64.getUrlDecoder().decode(value)
        return try {
            require(raw.size<=units*3 && Base64.getUrlEncoder().withoutPadding().encodeToString(raw)==value)
            val text=Policy.utf8(raw)
            require(text.length<=units && editorUnicode(text));text to raw.size
        }finally {raw.fill(0)}
    }

    private fun worker() {
        if(Looper.myLooper()==Looper.getMainLooper() || Thread.currentThread().name.startsWith("Binder:"))
            throw AdminUiFailure("WRONG_THREAD")
    }
    private inline fun <T> checked(action:()->T):T=try {action()}
        catch(error:AdminUiFailure) {throw error}
        catch(_:Exception) {throw AdminUiFailure("INVALID_REPLY")}
    private fun valid(value:AdminEditorModel) {
        require(value.device.isEmpty() || id.matches(value.device))
        require(listOf(value.privateDraftRevision,value.desiredHeadRevision,value.localRevision,value.reviewDeadlineElapsed)
            .all {it in 0..MAX_INTEGER})
        require(value.documentBinding.isEmpty() || binding.matches(value.documentBinding))
        require(value.reviewBinding.isEmpty() || binding.matches(value.reviewBinding))
        require(value.comparisonBinding.isEmpty() || editorDigest(value.comparisonBinding))
        require(value.operationBinding.isEmpty() || editorDigest(value.operationBinding))
        require(value.operationOutcome in setOf("","UNKNOWN","NO_EFFECT","RECORDED","RECORDED_RESULT_UNAVAILABLE"))
        require(!value.canSeal || value.phase==AdminEditorPhase.UNCERTAIN && value.operationOutcome=="UNKNOWN" && value.operationBinding.isNotEmpty())
        require(value.pages.size<=64 && value.pages.all {it.length<=8192 && editorUnicode(it)})
        require(value.pages.sumOf(::utf8Size)<=MAX_PAGE_BYTES)
        require(value.pages.isEmpty() || value.documentBinding.isNotEmpty())
        require(value.parents.size<=20 && value.parents.all {it.kind in kinds && id.matches(it.id) && it.revision in 1..MAX_INTEGER})
        require(value.parents.map {it.kind to it.id}.toSet().size==value.parents.size)
        require(value.recipients.size<=64 && value.recipients.all {id.matches(it)} && value.recipients.toSet().size==value.recipients.size)
        require(value.diffSummaries.size<=64 && value.diffSummaries.all {it.length<=512 && editorUnicode(it)})
        require(value.diffSummaries.sumOf(::utf8Size)<=MAX_DIFF_BYTES)
        require(value.error.isEmpty() || code.matches(value.error))
    }
    private class Output {
        private val bytes=ByteArrayOutputStream(4096)
        fun raw(value:String) {
            val part=value.toByteArray(Charsets.UTF_8)
            require(part.size<=MAX_BODY-bytes.size());bytes.write(part)
        }
        fun text(value:String)=raw(JsonPrimitive(value).toString())
        fun array(values:List<String>) {
            raw("[");values.forEachIndexed {index,value->if(index>0)raw(",");text(value)};raw("]")
        }
        fun encodedArray(values:List<String>) {
            raw("[");values.forEachIndexed {index,value->if(index>0)raw(",");text(encoded(value))};raw("]")
        }
        fun body()=bytes.toByteArray()
    }
    fun encode(value:AdminEditorModel):ByteArray {
        worker()
        return checked {
            valid(value)
            val out=Output();out.raw("{\"schemaVersion\":1")
            fun field(name:String,body:()->Unit) {out.raw(",");out.text(name);out.raw(":");body()}
            field("device") {out.text(value.device)}
            field("privateDraftRevision") {out.raw(value.privateDraftRevision.toString())}
            field("desiredHeadRevision") {out.raw(value.desiredHeadRevision.toString())}
            field("localRevision") {out.raw(value.localRevision.toString())}
            field("phase") {out.text(value.phase.name)}
            field("busy") {out.raw(value.busy.toString())}
            field("readOnly") {out.raw(value.readOnly.toString())}
            field("unassigned") {out.raw(value.unassigned.toString())}
            field("documentBinding") {out.text(value.documentBinding)}
            // Per-item rawurl rounding: <=349568 page bytes +131072 diff bytes.
            // Draft choices (<9 KiB) and proposal pages are mutually exclusive;
            // all remaining bounded ASCII fields/JSON syntax fit in 16384 bytes.
            // Thus every valid prepared value fits below MAX_BODY, even NUL text.
            field("pages64") {out.encodedArray(value.pages)}
            field("parents") {
                out.raw("[")
                value.parents.forEachIndexed {index,parent->
                    if(index>0)out.raw(",")
                    out.raw("{\"kind\":");out.text(parent.kind);out.raw(",\"id\":");out.text(parent.id)
                    out.raw(",\"revision\":");out.raw(parent.revision.toString());out.raw("}")
                }
                out.raw("]")
            }
            field("reviewBinding") {out.text(value.reviewBinding)}
            field("reviewDeadlineElapsed") {out.raw(value.reviewDeadlineElapsed.toString())}
            field("recipients") {out.array(value.recipients)}
            field("diffSummaries64") {out.encodedArray(value.diffSummaries)}
            field("error") {out.text(value.error)}
            field("comparisonBinding") {out.text(value.comparisonBinding)}
            field("operationBinding") {out.text(value.operationBinding)}
            field("operationOutcome") {out.text(value.operationOutcome)}
            field("canSeal") {out.raw(value.canSeal.toString())}
            if (value.canPreparePromotion) field("canPreparePromotion") { out.raw("true") }
            if (value.canCheckLocalTrial) field("canCheckLocalTrial") { out.raw("true") }
            if (value.canCheckPromotionDraft) field("canCheckPromotionDraft") { out.raw("true") }
            if (value.initialDrafts.isNotEmpty()) field("initialDrafts") {
                out.raw("[")
                value.initialDrafts.forEachIndexed { index, draft ->
                    if(index>0)out.raw(",")
                    out.raw("{\"id\":");out.text(draft.id)
                    out.raw(",\"revision\":");out.raw(draft.revision.toString())
                    out.raw(",\"savedAtMs\":");out.raw(draft.savedAtMs.toString());out.raw("}")
                }
                out.raw("]")
            }
            if (value.initialAssignment) field("initialAssignment") { out.raw("true") }
            out.raw("}");out.body()
        }
    }
    fun decode(raw:ByteArray):AdminEditorModel {
        worker()
        return checked {
            require(raw.size in 1..MAX_BODY)
            val owned=raw.copyOf()
            try {Reader(Policy.utf8(owned)).model().also(::valid)}finally {owned.fill(0)}
        }
    }

    /** No generic tree allocation or recursive/unbounded value skipper. Unknown
     * fields, duplicate decoded keys and nested strings/arrays fail immediately. */
    private class Reader(private val source:String) {
        private var at=0
        private fun space() {while(at<source.length && source[at] in " \t\r\n")at++}
        private fun take(value:Char):Boolean {space();return if(at<source.length && source[at]==value) {at++;true}else false}
        private fun expect(value:Char) {require(take(value))}
        private fun text(maximum:Int):String {
            expect('"');val out=StringBuilder()
            while(at<source.length) {
                val next=source[at++]
                if(next=='"')return out.toString().also {require(editorUnicode(it))}
                require(next.code>=32)
                val decoded=if(next!='\\')next else {
                    require(at<source.length)
                    when(val escaped=source[at++]) {
                        '"','\\','/'->escaped
                        'b'->'\b';'f'->'\u000c';'n'->'\n';'r'->'\r';'t'->'\t'
                        'u'->{
                            require(source.length-at>=4);var value=0
                            repeat(4) {
                                val digit=source[at++];require(digit in '0'..'9' || digit in 'a'..'f' || digit in 'A'..'F')
                                value=value*16+checkNotNull(digit.digitToIntOrNull(16))
                            }
                            value.toChar()
                        }
                        else->error("invalid_escape")
                    }
                }
                require(out.length<maximum);out.append(decoded)
            }
            error("incomplete_string")
        }
        private fun integer():Long {
            space();val start=at
            require(at<source.length && source[at] in '0'..'9')
            if(source[at]=='0')at++ else while(at<source.length && source[at] in '0'..'9') {
                require(at-start<16);at++
            }
            require(at==source.length || source[at] in " \t\r\n,}]")
            return source.substring(start,at).toLong().also {require(it in 0..MAX_INTEGER)}
        }
        private fun boolean():Boolean {
            space()
            return when {
                source.startsWith("true",at)->{at+=4;true}
                source.startsWith("false",at)->{at+=5;false}
                else->error("invalid_boolean")
            }
        }
        private fun strings(maximum:Int,length:Int):List<String> {
            expect('[');val result=ArrayList<String>()
            if(take(']'))return result
            do {require(result.size<maximum);result+=text(length)}while(take(','))
            expect(']');return result
        }
        private fun encodedStrings(units:Int,maximumBytes:Int):List<String> {
            expect('[');val result=ArrayList<String>();var total=0
            if(take(']'))return result
            do {
                require(result.size<64)
                val value=decoded(text(units*4),units)
                require(value.second<=maximumBytes-total);total+=value.second;result+=value.first
            }while(take(','))
            expect(']');return result
        }
        private fun parentRows():List<AdminEditorParent> {
            expect('[');val result=ArrayList<AdminEditorParent>()
            if(take(']'))return result
            do {
                require(result.size<20);expect('{');val seen=HashSet<String>()
                var kind:String?=null;var id:String?=null;var revision:Long?=null
                do {
                    val name=text(16);require(seen.add(name));expect(':')
                    when(name) {"kind"->kind=text(16);"id"->id=text(64);"revision"->revision=integer();else->error("unknown_parent")}
                }while(take(','))
                expect('}');require(seen==setOf("kind","id","revision"))
                result+=AdminEditorParent(checkNotNull(kind),checkNotNull(id),checkNotNull(revision))
            }while(take(','))
            expect(']');return result
        }
        private fun initialRows():List<AdminInitialDraft> {
            expect('[');val result=ArrayList<AdminInitialDraft>()
            // An empty catalog has no field, exactly as on the original wire.
            do {
                require(result.size<EDITOR_MAX_INITIAL_DRAFTS);expect('{');val seen=HashSet<String>()
                var id:String?=null;var revision:Long?=null;var savedAtMs:Long?=null
                do {
                    val name=text(16);require(seen.add(name));expect(':')
                    when(name) {
                        "id"->id=text(64)
                        "revision"->revision=integer()
                        "savedAtMs"->savedAtMs=integer()
                        else->error("unknown_draft")
                    }
                }while(take(','))
                expect('}')
                result+=AdminInitialDraft(checkNotNull(id),checkNotNull(revision),checkNotNull(savedAtMs))
            }while(take(','))
            expect(']');return result
        }
        fun model():AdminEditorModel {
            expect('{');val seen=HashSet<String>()
            var device="";var privateRevision=0L;var desiredRevision=0L;var localRevision=0L
            var phase=AdminEditorPhase.INVENTORY;var busy=false;var readOnly=false;var unassigned=false
            var document="";var pages:List<String> = emptyList();var parents:List<AdminEditorParent> = emptyList()
            var review="";var deadline=0L;var recipients:List<String> = emptyList();var differences:List<String> = emptyList();var error="";var comparison=""
            var operation="";var outcome="";var canSeal=false;var canPreparePromotion=false;var canCheckPromotionDraft=false
            var initialDrafts:List<AdminInitialDraft> = emptyList();var initialAssignment=false;var canCheckLocalTrial=false
            do {
                val name=text(32);require((name in fields || name in optionalFields) && seen.add(name));expect(':')
                when(name) {
                    "schemaVersion"->require(integer()==1L)
                    "device"->device=text(64)
                    "privateDraftRevision"->privateRevision=integer()
                    "desiredHeadRevision"->desiredRevision=integer()
                    "localRevision"->localRevision=integer()
                    "phase"->phase=AdminEditorPhase.valueOf(text(32))
                    "busy"->busy=boolean()
                    "readOnly"->readOnly=boolean()
                    "unassigned"->unassigned=boolean()
                    "documentBinding"->document=text(128)
                    "pages64"->pages=encodedStrings(8192,MAX_PAGE_BYTES)
                    "parents"->parents=parentRows()
                    "reviewBinding"->review=text(128)
                    "reviewDeadlineElapsed"->deadline=integer()
                    "recipients"->recipients=strings(64,64)
                    "diffSummaries64"->differences=encodedStrings(512,MAX_DIFF_BYTES)
                    "error"->error=text(64)
                    "comparisonBinding"->comparison=text(43)
                    "operationBinding"->operation=text(43)
                    "operationOutcome"->outcome=text(32)
                    "canSeal"->canSeal=boolean()
                    "canPreparePromotion"->{ require(boolean()); canPreparePromotion=true }
                    "canCheckPromotionDraft"->{ require(boolean()); canCheckPromotionDraft=true }
                    "initialDrafts"->initialDrafts=initialRows()
                    "initialAssignment"->{ require(boolean()); initialAssignment=true }
                    "canCheckLocalTrial"->{ require(boolean()); canCheckLocalTrial=true }
                }
            }while(take(','))
            expect('}');space();require(at==source.length && seen.containsAll(fields))
            return AdminEditorModel(device=device,privateDraftRevision=privateRevision,desiredHeadRevision=desiredRevision,
                localRevision=localRevision,phase=phase,busy=busy,readOnly=readOnly,unassigned=unassigned,documentBinding=document,
                pages=pages,parents=parents,reviewBinding=review,reviewDeadlineElapsed=deadline,recipients=recipients,diffSummaries=differences,error=error,comparisonBinding=comparison,
                operationBinding=operation,operationOutcome=outcome,canSeal=canSeal,canPreparePromotion=canPreparePromotion,
                canCheckPromotionDraft=canCheckPromotionDraft,initialDrafts=initialDrafts,initialAssignment=initialAssignment,
                canCheckLocalTrial=canCheckLocalTrial)
        }
    }
}
