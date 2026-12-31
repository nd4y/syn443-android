package io.syn443.android.admin

import androidx.compose.runtime.Immutable
import io.syn443.identity.AdminDnsStrategy
import io.syn443.identity.AdminPromotionTargetKind
import java.util.Collections
import java.util.Base64

internal enum class AdminTrialStatus {
    HIDDEN, AVAILABLE, CHECKING, VERIFIED, FAILED, SUBMITTING, SUBMITTED, REJECTED,
}

/** A single foreground offer. Its identity changes with the authorization. */
internal class AdminTrialOffer(
    val untilElapsedMs: Long,
    val restoreUntilElapsedMs: Long,
    val confirm: () -> Unit,
)

internal enum class AdminEditorPhase {
    INVENTORY, EDITING, LOCAL_DIRTY, LOCAL_OFFLINE, SAVING, PREVIEWING, REVIEW, PUBLISHING,
    PUBLISHED, UNCERTAIN, CONFLICT, NEEDS_REAUTH, LIMITED, UNAVAILABLE
}

internal const val EDITOR_MAX_INITIAL_DRAFTS = 64

/** Presentation metadata only. Opening a draft requires a fresh controller check. */
@Immutable
internal class AdminInitialDraft(val id:String,val revision:Long,val savedAtMs:Long) {
    init {
        require(editorId.matches(id) && revision in 1..EDITOR_MAX_INTEGER && savedAtMs in 1..EDITOR_MAX_INTEGER)
    }
    override fun toString()="AdminInitialDraft([redacted])"
}

/** Worker-prepared value snapshots. Construction/whole-document validation must
 * happen off Main; the screen never parses or concatenates the proposal. */
@Immutable
internal class AdminEditorModel(
    val device:String="",val privateDraftRevision:Long=0,val desiredHeadRevision:Long=0,val localRevision:Long=0,
    val phase:AdminEditorPhase=AdminEditorPhase.INVENTORY,val busy:Boolean=false,
    val readOnly:Boolean=false,val unassigned:Boolean=false,val documentBinding:String="",
    pages:List<String> = emptyList(),parents:List<AdminEditorParent> = emptyList(),
    val reviewBinding:String="",val reviewDeadlineElapsed:Long=0,
    recipients:List<String> = emptyList(),diffSummaries:List<String> = emptyList(),
    val error:String="",val comparisonBinding:String="",val operationBinding:String="",val operationOutcome:String="",val canSeal:Boolean=false,
    val canPreparePromotion: Boolean = false, val canCheckPromotionDraft:Boolean=false,
    initialDrafts:List<AdminInitialDraft> = emptyList(),val initialAssignment:Boolean=false,
    val canCheckLocalTrial:Boolean=false
) {
    val pages:List<String> = Collections.unmodifiableList(ArrayList(pages))
    val parents:List<AdminEditorParent> = Collections.unmodifiableList(ArrayList(parents))
    val recipients:List<String> = Collections.unmodifiableList(ArrayList(recipients))
    val diffSummaries:List<String> = Collections.unmodifiableList(ArrayList(diffSummaries))
    val initialDrafts:List<AdminInitialDraft> = Collections.unmodifiableList(ArrayList(initialDrafts))
    init {
        require(device.isEmpty() || editorId.matches(device))
        require(privateDraftRevision in 0..EDITOR_MAX_INTEGER && desiredHeadRevision in 0..EDITOR_MAX_INTEGER && localRevision in 0..EDITOR_MAX_INTEGER)
        require(pages.size<=EDITOR_MAX_PAGES && pages.all {it.length<=EDITOR_PAGE_SIZE && editorUnicode(it)})
        require(documentBinding.isEmpty() || editorBinding.matches(documentBinding))
        require(pages.isEmpty() || documentBinding.isNotEmpty())
        require(parents.size<=20)
        require(reviewBinding.isEmpty() || editorBinding.matches(reviewBinding))
        require(comparisonBinding.isEmpty() || editorDigest(comparisonBinding))
        require(operationBinding.isEmpty() || editorDigest(operationBinding))
        require(operationOutcome in setOf("","UNKNOWN","NO_EFFECT","RECORDED","RECORDED_RESULT_UNAVAILABLE"))
        require(!canSeal || operationBinding.isNotEmpty() && operationOutcome=="UNKNOWN" && phase==AdminEditorPhase.UNCERTAIN)
        require(!canPreparePromotion || phase == AdminEditorPhase.EDITING && localRevision > 0 &&
            !readOnly && parents.any { it.kind in setOf("group", "template") })
        require(!canCheckPromotionDraft || localRevision>0 && documentBinding.isNotEmpty())
        require(!canCheckLocalTrial || phase == AdminEditorPhase.REVIEW && !initialAssignment && !unassigned &&
            device.isNotEmpty() && recipients == listOf(device) && reviewBinding.isNotEmpty() &&
            reviewDeadlineElapsed > 0 && documentBinding.isNotEmpty() && localRevision > 0)
        require(reviewDeadlineElapsed>=0 && recipients.size<=64 && recipients.all {editorId.matches(it)} && recipients.toSet().size==recipients.size)
        require(diffSummaries.size<=64 && diffSummaries.all {it.length<=512 && editorUnicode(it)})
        if (this.initialDrafts.isNotEmpty()) {
            require(this.initialDrafts.size<=EDITOR_MAX_INITIAL_DRAFTS &&
                !initialAssignment && unassigned && phase==AdminEditorPhase.INVENTORY &&
                localRevision==0L && device.isNotEmpty() && this.pages.isEmpty())
            val seen=HashSet<String>()
            this.initialDrafts.forEachIndexed { index, draft ->
                require(seen.add(draft.id))
                if (index>0) {
                    val previous=this.initialDrafts[index-1]
                    require(draft.savedAtMs<previous.savedAtMs ||
                        draft.savedAtMs==previous.savedAtMs && draft.id>previous.id)
                }
            }
        }
        // The server head may have changed since we first opened this local copy.
        require(!initialAssignment || localRevision>0 && this.pages.isNotEmpty() &&
            documentBinding.isNotEmpty() && device.isNotEmpty())
    }
    override fun toString()="AdminEditorModel([redacted])"
}

@Immutable
internal class AdminEditorParent(val kind:String,val id:String,val revision:Long) {
    init {
        require(kind in setOf("template","group","user","device","local") && editorId.matches(id) && revision in 1..EDITOR_MAX_INTEGER)
    }
    override fun toString()="AdminEditorParent([redacted])"
}

@Immutable
internal sealed interface AdminPromotionView {
    data object Unsupported : AdminPromotionView

    class Prepared(
        val kind: AdminPromotionTargetKind, val target: String, val strategy: AdminDnsStrategy, val expiresElapsedMs: Long,
        rows: List<Recipient>, val saveBinding:String=""
    ) : AdminPromotionView {
        val recipients: List<Recipient> = Collections.unmodifiableList(ArrayList(rows))

        init {
            require(editorId.matches(target) && recipients.size in 1..64)
            require(expiresElapsedMs in 1..EDITOR_MAX_INTEGER)
            require(recipients.map { it.device }.toSet().size == recipients.size)
            require(recipients.all { it.before == it.after || it.after == strategy })
            require(saveBinding.isEmpty() || editorDigest(saveBinding))
        }

        override fun toString() = "AdminPromotionView.Prepared([redacted])"
    }

    class Recipient(val device: String, val before: AdminDnsStrategy, val after: AdminDnsStrategy) {
        init { require(editorId.matches(device)) }
        override fun toString() = "AdminPromotionView.Recipient([redacted])"
    }
}

internal enum class AdminPromotionDraftStatus { SAVED, UNKNOWN, NO_EFFECT, RESULT_UNAVAILABLE, OTHER_PENDING, ABSENT }

/** Private response to a single editor command. A lookup may issue a one-use
 * confirmation for its exact unresolved operation. Never print its value. */
internal class AdminPromotionDraftResult(val status:AdminPromotionDraftStatus,val sealBinding:String="") {
    init {require(sealBinding.isEmpty() || (status==AdminPromotionDraftStatus.UNKNOWN && editorDigest(sealBinding)))}
    override fun toString()="AdminPromotionDraftResult([redacted])"
}

/** Callbacks are explicit user intentions only, never automatic network work. */
internal class AdminEditorActions(
    val edited:()->Unit={},val saveLocal:(List<String>)->Unit={},val saveDraft:()->Unit={},
    val preview:()->Unit={},val publish:(String,Long)->Unit={_,_->},
    val poll:()->Unit={},val retryExact:()->Unit={},val login:()->Unit={},
    val comparison:()->Unit={},val rebase:()->Unit={},val web:()->Unit={},val back:()->Unit={},val close:()->Unit={},val viewComparison:()->Unit={},
    val checkOutcome:()->Unit={},val sealPending:(String)->Unit={},val revalidate:()->Unit={},
    val preparePromotion: (AdminPromotionTargetKind, String) -> Unit = { _, _ -> },
    val clearPromotion: () -> Unit = {},
    val savePromotionDraft:(String,Long)->Unit={_,_->},
    val checkPromotionDraft:()->Unit={},
    val sealPromotionDraft:(String)->Unit={},
    val openInitial:(AdminInitialDraft)->Unit={},
    val checkLocalTrial: () -> Unit = {}
)

internal fun AdminEditorModel.withBusy(value:Boolean)=AdminEditorModel(device,privateDraftRevision,desiredHeadRevision,localRevision,
    phase,value,readOnly,unassigned,documentBinding,pages,parents,reviewBinding,reviewDeadlineElapsed,recipients,diffSummaries,error,comparisonBinding,operationBinding,operationOutcome,canSeal,canPreparePromotion,canCheckPromotionDraft,
    initialDrafts=initialDrafts,initialAssignment=initialAssignment,canCheckLocalTrial=canCheckLocalTrial)
internal fun AdminEditorModel.withFailure(code:String)=AdminEditorModel(device,privateDraftRevision,desiredHeadRevision,localRevision,
    AdminEditorPhase.UNAVAILABLE,false,true,unassigned,documentBinding,pages,parents,error=code,initialAssignment=initialAssignment)

internal fun adminEditorErrorText(code:String):String=when(if(code.length in 1..64)code.uppercase() else "") {
    "DENIED","ACCESS_DENIED"->"Недостаточно прав для этой операции."
    "RESTORE_IN_USE"->"Сначала завершите работу с открытой локальной копией. Для этого перейдите к редактированию конфигурации."
    "RESTORE_CHANGED"->"Назначение или версия изменились. Обновите карточку и проверьте настройки заново."
    "RESTORE_UNSUPPORTED"->"Отдельно вернуть настройки устройства нельзя. Проверьте изменения слоёв в веб-панели."
    "OTHER_DRAFT_OPEN"->"Открыта локальная копия для другого устройства. Если оно доступно, выберите его в списке устройств и завершите работу с копией."
    "INITIAL_DRAFT_CHANGED"->"Черновик или назначение изменилось. Обновите карточку и выберите черновик заново."
    "INITIAL_DRAFT_UNSUPPORTED"->"Для первого назначения нужен сохранённый план одного устройства. Проверьте черновик в веб-панели."
    "UNSUPPORTED_CHAIN"->"Цепочка прокси несовместима. Черновик сохранён. Измените цепочку и проверьте конфигурацию снова."
    "CONFLICT","CONFIGURATION_CONFLICT"->"Конфигурация изменилась на сервере. Сначала сравните версии."
    "INVALID_PROPOSAL","INVALID_REPLY"->"Не удалось проверить предложение. Исправьте локальную копию или загрузите данные заново."
    "REAUTHENTICATE","REAUTHENTICATION_REQUIRED","SESSION_EXPIRED"->"Нужно снова подтвердить административный доступ. Локальная копия сохранена."
    "REVIEW_EXPIRED"->"Срок проверки истёк. Запросите новую проверку перед публикацией."
    "OFFLINE_ONLY"->"Проверьте конфигурацию на сервере, чтобы продолжить."
    "BUSY"->"Предыдущая операция ещё выполняется."
    "OUTCOME_UNKNOWN"->"Сервер пока не подтвердил результат. Исходные запрос и локальная копия сохранены."
    "OUTCOME_CHECK_REQUIRED"->"Сначала проверьте результат этой операции."
    "RESULT_UNAVAILABLE"->"Сервер зарегистрировал операцию, но её результат уже недоступен. Сверьте текущую конфигурацию в панели; автоматический повтор не выполняется."
    else->"Данные временно недоступны. Проверьте состояние и повторите действие."
}

private const val EDITOR_MAX_INTEGER=9_007_199_254_740_991L
private val editorId=Regex("[A-Za-z0-9_-]{1,64}")
private val editorBinding=Regex("[A-Za-z0-9_-]{1,128}")
internal fun editorDigest(value:String):Boolean {
    if(!value.matches(Regex("[A-Za-z0-9_-]{43}")))return false
    val raw=try {Base64.getUrlDecoder().decode(value)}catch(_:IllegalArgumentException){return false}
    return try {raw.size==32 && Base64.getUrlEncoder().withoutPadding().encodeToString(raw)==value}finally {raw.fill(0)}
}
internal fun editorUnicode(value:String):Boolean {
    var at=0
    while(at<value.length) {
        if(value[at].isHighSurrogate()) {
            if(at+1>=value.length || !value[at+1].isLowSurrogate())return false
            at++
        } else if(value[at].isLowSurrogate())return false
        at++
    }
    return true
}

internal const val EDITOR_PAGE_SIZE = 8192
internal const val EDITOR_MAX_PAGES = 64

/** Splitting changes the viewport only. The UTF-16 sequence sent on local save stays identical. */
internal fun editorPageSplitPoint(value: String): Int? {
    val middle = value.length / 2
    val cut = if (middle in value.indices && value[middle].isLowSurrogate()) {
        if (middle == 1) middle + 1 else middle - 1
    } else middle
    return cut.takeIf { it in 1 until value.length }
}
