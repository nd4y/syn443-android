package io.syn443.android.admin

import android.os.SystemClock
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import io.syn443.identity.AdminDnsStrategy
import io.syn443.identity.AdminPromotionTargetKind
import kotlinx.coroutines.delay
import java.util.Collections

/** Guard the application callback itself. Compose semantics nodes, on the
 * other hand, may only be invoked while their Android view is attached. */
@Composable
internal fun rememberDraftConfirmation(key:Any, onConfirm:()->Unit):()->Unit {
    val current by rememberUpdatedState(onConfirm)
    val live = remember(key) { java.util.concurrent.atomic.AtomicBoolean(true) }
    DisposableEffect(live) { onDispose { live.set(false) } }
    return remember(live) { { if (live.compareAndSet(true, false)) current() } }
}

/** Presentation only. No RPC, JSON parsing, storage, OAuth or VPN action. */
@Composable
internal fun AdminEditorScreen(model:AdminEditorModel,actions:AdminEditorActions,elapsed:()->Long={SystemClock.elapsedRealtime()},
                               promotion: AdminPromotionView? = null, promotionError: String = "",
                               promotionDraftStatus:AdminPromotionDraftStatus?=null,
                               promotionSealBinding:String="") {
    val latestModel by rememberUpdatedState(model)
    val latestActions by rememberUpdatedState(actions)
    val latestElapsed by rememberUpdatedState(elapsed)
    // A worker acknowledgement/reload changes this binding. Phase/reauth/busy
    // updates alone cannot erase unacknowledged local input.
    val pages=remember(model.device,model.documentBinding) {model.pages.toMutableStateList()}
    var dirty by remember(model.device,model.documentBinding) {mutableStateOf(false)}
    var page by remember(model.device,model.documentBinding) {mutableIntStateOf(0)}
    var pageInputError by remember(model.device,model.documentBinding,page) {mutableStateOf("")}
    var confirmation by remember(model.device,model.documentBinding) {mutableStateOf<EditorConfirmation?>(null)}
    val originalReviewDeadline=remember(model.reviewBinding) {model.reviewDeadlineElapsed}
    val reviewDocumentBinding=remember(model.reviewBinding) {model.documentBinding}
    val reviewObservedAt=remember(model.reviewBinding) {elapsed()}
    var expired by remember(model.reviewBinding) {mutableStateOf(false)}
    var reviewSubmitted by remember(model.reviewBinding) {mutableStateOf(false)}
    var reviewInvalidated by remember(model.reviewBinding) {mutableStateOf(false)}
    var localError by remember(model.device,model.documentBinding,model.reviewBinding) {mutableStateOf("")}
    var leaveConfirmation by remember(model.device,model.documentBinding) {mutableStateOf(false)}
    var leaveTarget by remember(model.device,model.documentBinding) {mutableStateOf("BACK")}
    var closeConfirmation by remember(model.device,model.documentBinding) {mutableStateOf(false)}
    var sealConfirmation by remember(model.device,model.documentBinding,model.operationBinding) {mutableStateOf<String?>(null)}
    var sealSubmitted by remember(model.device,model.documentBinding,model.operationBinding) {mutableStateOf(false)}
    var promotionOpen by remember(model.device,model.documentBinding,model.localRevision) { mutableStateOf(false) }
    // A new preview clears its status. OTHER_PENDING alone may refer to a different device.
    val pendingCheck = remember(model.device, model.documentBinding, model.localRevision, model.canCheckPromotionDraft) {
        mutableStateOf(model.canCheckPromotionDraft)
    }
    val latestPendingCheck by rememberUpdatedState(pendingCheck)
    val checkDraft = when (promotionDraftStatus) {
        AdminPromotionDraftStatus.UNKNOWN, AdminPromotionDraftStatus.RESULT_UNAVAILABLE -> true
        AdminPromotionDraftStatus.OTHER_PENDING, null -> pendingCheck.value
        AdminPromotionDraftStatus.SAVED, AdminPromotionDraftStatus.NO_EFFECT, AdminPromotionDraftStatus.ABSENT -> false
    }
    SideEffect { pendingCheck.value = checkDraft }
    LaunchedEffect(model.operationBinding,model.canSeal,model.busy) {if(model.canSeal && !model.busy)sealSubmitted=false}
    val activeBusy=editorBusy(model)
    val editable=editorEditable(model) && !activeBusy && pages.isNotEmpty()
    // A lost reply alone cannot authorize sealing. Only the separate outcome
    // check supplies this binding. Invalidate open prompts even on a busy round trip.
    val canSealDestination = promotionDraftStatus == AdminPromotionDraftStatus.UNKNOWN &&
        editorDigest(promotionSealBinding) && promotionError.isEmpty() && !promotionOpen &&
        !dirty && editorMutationAllowed(model) && model.device.isNotEmpty() && model.localRevision > 0
    val sealScope = remember(model, promotionSealBinding, canSealDestination) { Any() }
    val latestSealScope by rememberUpdatedState(sealScope)
    var destinationPrompt by remember(sealScope) { mutableStateOf<Any?>(null) }
    var destinationSubmitted by remember(sealScope) { mutableStateOf(false) }
    fun splitPage(index: Int, original: String, split: Int) {
        if (!editorEditable(latestModel) || editorBusy(latestModel) ||
            latestModel.documentBinding != model.documentBinding || index != page ||
            pages.getOrNull(index) != original || pages.size >= EDITOR_MAX_PAGES) return
        pages[index] = original.substring(0, split)
        pages.add(index + 1, original.substring(split))
        pageInputError = ""
    }
    fun proceed(target:String) {when(target){"WEB"->latestActions.web();"LOGIN"->latestActions.login();else->latestActions.back()}}
    fun navigate(target:String) {
        if(dirty){leaveTarget=target;leaveConfirmation=true} else proceed(target)
    }
    BackHandler {if(!activeBusy)navigate("BACK")}
    fun reviewAllowed(current:AdminEditorModel,now:Long)=!dirty && !expired && !reviewSubmitted && !reviewInvalidated && !editorBusy(current) && !current.readOnly && !current.unassigned &&
        current.phase==AdminEditorPhase.REVIEW && current.reviewBinding.isNotEmpty() && current.recipients.isNotEmpty() && reviewObservedAt>=0 && now>=reviewObservedAt &&
        current.documentBinding==reviewDocumentBinding && current.reviewDeadlineElapsed==originalReviewDeadline && now<originalReviewDeadline
    LaunchedEffect(model.reviewBinding) {
        if(model.reviewBinding.isNotEmpty()) {
            val now=latestElapsed()
            val remaining=if(now<0 || now>=originalReviewDeadline)0 else originalReviewDeadline-now
            if(remaining>0)delay(remaining)
            // One local expiry wakeup; this never polls or calls a callback.
            expired=true
        }
    }
    LazyColumn(Modifier.fillMaxSize().safeDrawingPadding().imePadding().padding(horizontal=20.dp).testTag("editor-content"),
        verticalArrangement=Arrangement.spacedBy(12.dp),contentPadding=PaddingValues(vertical=20.dp)) {
        item {Text("Редактор конфигурации",Modifier.testTag("editor-title"),style=MaterialTheme.typography.headlineSmallEmphasized)}
        item {TextButton(shapes = ButtonDefaults.shapes(), onClick={navigate("BACK")},enabled=!activeBusy,
            modifier=Modifier.testTag("editor-back")) {Text("К карточке устройства")}}
        item {Text("Устройство: ${model.device.ifEmpty {"не выбрано"}}",Modifier.testTag("editor-device"),fontFamily=FontFamily.Monospace)}
        item {
            val revisions=if(model.phase==AdminEditorPhase.LOCAL_OFFLINE) "Локальная ревизия: ${model.localRevision}"
            else "Ревизия частного черновика: ${model.privateDraftRevision}; желаемая ревизия устройства: ${model.desiredHeadRevision}"
            Text(revisions,Modifier.testTag("editor-revisions"))
        }
        item {Text(editorPhaseText(model.phase),Modifier.testTag("editor-phase"))}
        if(activeBusy)item {LinearProgressIndicator(Modifier.fillMaxWidth().testTag("editor-progress"))}
        if(model.error.isNotEmpty() || localError.isNotEmpty())item {
            Text(adminEditorErrorText(localError.ifEmpty {model.error}),Modifier.testTag("editor-error"),color=MaterialTheme.colorScheme.error)
        }
        if(dirty)item {Text("Есть несохранённый локальный ввод. Предыдущая проверка больше не подходит для публикации.",Modifier.testTag("editor-dirty"))}
        if(model.phase==AdminEditorPhase.NEEDS_REAUTH)item {
            Button(shapes = ButtonDefaults.shapes(), onClick={navigate("LOGIN")},enabled=!activeBusy,modifier=Modifier.testTag("editor-login")) {Text("Подтвердить доступ, сохранив черновик")}
        }
        if(model.unassigned)item {
            Text("Устройство ещё не имеет конфигурации. Первую конфигурацию пока создайте в полной веб-панели.",Modifier.testTag("editor-unassigned"))
        } else if(pages.isNotEmpty()) {
            item {HorizontalDivider();Text("Полное переносимое предложение",style=MaterialTheme.typography.titleMedium)}
            item {Text("Родительские слои сохраняются отдельно. Редактор не заменяет их плоской итоговой конфигурацией.",Modifier.testTag("editor-provenance"))}
            itemsIndexed(model.parents,key={index,_->"parent-$index"}) {index,parent->
                Text("${parent.kind} / ${parent.id} / ревизия ${parent.revision} (только чтение)",
                    Modifier.testTag("editor-parent-$index"),style=MaterialTheme.typography.bodySmall)
            }
            item {FlowRow(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.spacedBy(8.dp),verticalArrangement=Arrangement.spacedBy(4.dp)) {
                TextButton(shapes = ButtonDefaults.shapes(), onClick={if(page>0)page--},enabled=page>0,modifier=Modifier.testTag("editor-page-previous")) {Text("Предыдущая")}
                Text("${page+1} / ${pages.size}",Modifier.testTag("editor-page-number"))
                TextButton(shapes = ButtonDefaults.shapes(), onClick={if(page<pages.lastIndex)page++},enabled=page<pages.lastIndex,modifier=Modifier.testTag("editor-page-next")) {Text("Следующая")}
            }}
            item {OutlinedTextField(value=pages[page],onValueChange={value->
                if(editable && value!=pages[page]) {
                    pageInputError = when {
                        value.length > EDITOR_PAGE_SIZE -> "Текст не поместился на странице. Вставьте его частями."
                        !editorUnicode(value) -> "В тексте есть неполный символ. Повторите ввод."
                        else -> ""
                    }
                    if(pageInputError.isEmpty()) {
                        pages[page]=value;confirmation=null;localError="";reviewInvalidated=true
                        if(!dirty){dirty=true;actions.edited()}
                    }
                }
            },readOnly=!editable,modifier=Modifier.fillMaxWidth().testTag("editor-page-input"),
                isError=pageInputError.isNotEmpty(),
                label={Text("Страница предложения ${page+1}")},textStyle=MaterialTheme.typography.bodySmall.copy(fontFamily=FontFamily.Monospace),minLines=8,maxLines=16)}
            if(editable && (pages[page].length == EDITOR_PAGE_SIZE || pageInputError.isNotEmpty()) && pages[page].length >= 2) {
                val originalPage = pages[page]
                val index = page
                val split = editorPageSplitPoint(originalPage)
                if (split != null && pages.size < EDITOR_MAX_PAGES) item {
                    OutlinedButton(shapes = ButtonDefaults.shapes(), onClick={splitPage(index,originalPage,split)},modifier=Modifier.testTag("editor-split-page")) {Text("Разделить страницу для ввода")}
                } else if (pages.size == EDITOR_MAX_PAGES) item {
                    Text("Достигнут предел в 64 страницы. Чтобы освободить место, сократите текст.",
                        Modifier.testTag("editor-page-limit"))
                }
            }
            if(model.readOnly)item {Text("Для этой конфигурации доступно только чтение.",Modifier.testTag("editor-read-only"))}
            if(model.phase !in setOf(AdminEditorPhase.UNCERTAIN,AdminEditorPhase.CONFLICT,AdminEditorPhase.NEEDS_REAUTH,AdminEditorPhase.LIMITED,AdminEditorPhase.UNAVAILABLE)) {
                item {Button(shapes = ButtonDefaults.shapes(), onClick={if(dirty && editable)actions.saveLocal(Collections.unmodifiableList(ArrayList(pages)))},
                    enabled=dirty && editable,modifier=Modifier.fillMaxWidth().testTag("editor-save-local")) {Text("Сохранить локальную копию")}}
                if(model.phase!=AdminEditorPhase.LOCAL_OFFLINE) {
                    item {OutlinedButton(shapes = ButtonDefaults.shapes(), onClick={if(editorMutationAllowed(latestModel) && !dirty)latestActions.saveDraft()},
                        enabled=editorMutationAllowed(model) && !dirty,modifier=Modifier.fillMaxWidth().testTag("editor-save-draft")) {Text("Сохранить черновик на сервере")}}
                    item {OutlinedButton(shapes = ButtonDefaults.shapes(), onClick={if(editorMutationAllowed(latestModel) && !dirty)latestActions.preview()},
                        enabled=editorMutationAllowed(model) && !dirty,modifier=Modifier.fillMaxWidth().testTag("editor-preview")) {Text("Проверить предложение")}}
                }
            }
        } else if(!model.unassigned)item {Text("Предложение ещё не загружено.",Modifier.testTag("editor-no-document"))}
        if (model.canPreparePromotion) item {
            OutlinedButton(shapes = ButtonDefaults.shapes(), onClick = {
                if (latestModel.canPreparePromotion && !dirty && !editorBusy(latestModel)) {
                    latestActions.clearPromotion()
                    promotionOpen = true
                }
            }, enabled = !dirty && !activeBusy, modifier = Modifier.fillMaxWidth().testTag("editor-promotion")) {
                Text("Проверить перенос стратегии DNS")
            }
        }
        if(checkDraft)item {
            OutlinedButton(shapes = ButtonDefaults.shapes(), onClick = {
                if (latestPendingCheck === pendingCheck && pendingCheck.value && !editorBusy(latestModel))
                    latestActions.checkPromotionDraft()
            }, enabled = !activeBusy,
                modifier=Modifier.fillMaxWidth().testTag("editor-promotion-draft-check")) {Text("Проверить сохранение черновика переноса")}
        }
        if(!promotionOpen && promotionDraftStatus!=null)item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(promotionDraftStatusText(promotionDraftStatus),Modifier.testTag("editor-promotion-draft-status"))
                if (canSealDestination && !destinationSubmitted) OutlinedButton(
                    shapes = ButtonDefaults.shapes(),
                    onClick = {
                        if (latestSealScope === sealScope && !dirty && !destinationSubmitted && destinationPrompt == null)
                            destinationPrompt = Any()
                    },
                    modifier = Modifier.fillMaxWidth().testTag("editor-promotion-draft-seal")
                ) { Text("Зафиксировать отсутствие сохранения") }
            }
        }
        if(!promotionOpen && checkDraft && promotionError.isNotEmpty())item {
            Text(promotionError,color=MaterialTheme.colorScheme.error)
        }
        if(model.phase==AdminEditorPhase.LOCAL_OFFLINE)item {
            OutlinedButton(shapes = ButtonDefaults.shapes(), onClick={if(latestModel.phase==AdminEditorPhase.LOCAL_OFFLINE && !dirty && !editorBusy(latestModel))latestActions.revalidate()},
                enabled=!dirty && !activeBusy,modifier=Modifier.fillMaxWidth().testTag("editor-revalidate")) {Text("Перепроверить на сервере")}
        }
        if(model.phase==AdminEditorPhase.REVIEW && !model.unassigned) {
            item {Text("Проверьте получателей и изменения перед публикацией.",Modifier.testTag("editor-review"))}
            if(model.comparisonBinding.isNotEmpty())item {
                OutlinedButton(shapes = ButtonDefaults.shapes(), onClick={if(!dirty && !editorBusy(latestModel))latestActions.viewComparison()},enabled=!activeBusy && !dirty,
                    modifier=Modifier.fillMaxWidth().testTag("editor-full-comparison")) {Text("Показать полное сравнение изменений")}
            }
            if(expired)item {Text(adminEditorErrorText("REVIEW_EXPIRED"),Modifier.testTag("editor-review-expired"))}
            item {Button(shapes = ButtonDefaults.shapes(), onClick={val current=latestModel;val now=latestElapsed()
                if(reviewAllowed(current,now))confirmation=EditorConfirmation(current.reviewBinding,current.reviewDeadlineElapsed,now)
                else localError="REVIEW_EXPIRED"
            },enabled=reviewAllowed(model,elapsed()),modifier=Modifier.fillMaxWidth().testTag("editor-publish")) {Text("Опубликовать после подтверждения")}}
        }
        if(model.phase==AdminEditorPhase.UNCERTAIN) {
            item {Text("Ответ предыдущей операции неизвестен. Повтор использует только её прежние тело и ID; новая публикация не создаётся.",Modifier.testTag("editor-uncertain"))}
            if(model.operationBinding.isNotEmpty())item {Button(shapes = ButtonDefaults.shapes(), onClick={if(!editorBusy(latestModel))latestActions.checkOutcome()},
                enabled=!activeBusy,modifier=Modifier.fillMaxWidth().testTag("editor-check-outcome")) {Text("Узнать результат на сервере")}}
            if(model.canSeal)item {OutlinedButton(shapes = ButtonDefaults.shapes(), onClick={val current=latestModel
                if(current.canSeal && !editorBusy(current) && !sealSubmitted)sealConfirmation=current.operationBinding},
                enabled=!activeBusy && !sealSubmitted,modifier=Modifier.fillMaxWidth().testTag("editor-seal-pending")) {Text("Зафиксировать отсутствие операции")}}
            item {Button(shapes = ButtonDefaults.shapes(), onClick={actions.poll()},enabled=!activeBusy,modifier=Modifier.fillMaxWidth().testTag("editor-poll")) {Text("Проверить предыдущую операцию")}}
            item {OutlinedButton(shapes = ButtonDefaults.shapes(), onClick={actions.retryExact()},enabled=!activeBusy,modifier=Modifier.fillMaxWidth().testTag("editor-retry-exact")) {Text("Повторить ту же операцию")}}
        }
        if(model.phase==AdminEditorPhase.CONFLICT) {
            item {Text("Конфликт не устранён. Загрузите сравнение версий и подготовьте новое предложение.",Modifier.testTag("editor-conflict"))}
            item {Button(shapes = ButtonDefaults.shapes(), onClick={actions.comparison()},enabled=!activeBusy,modifier=Modifier.fillMaxWidth().testTag("editor-comparison")) {Text("Загрузить сравнение")}}
            item {OutlinedButton(shapes = ButtonDefaults.shapes(), onClick={actions.rebase()},enabled=!activeBusy && !model.readOnly,modifier=Modifier.fillMaxWidth().testTag("editor-rebase")) {Text("Подготовить перенос изменений")}}
        }
        if(model.phase==AdminEditorPhase.PUBLISHED)item {
            Text("Желаемая конфигурация опубликована. Применение на устройстве и работа VPN проверяются отдельно.",Modifier.testTag("editor-published"))
        }
        if(model.phase!=AdminEditorPhase.LOCAL_OFFLINE)item {
            TextButton(shapes = ButtonDefaults.shapes(), onClick={navigate("WEB")},enabled=!activeBusy,modifier=Modifier.testTag("editor-full-web")) {Text("Полная веб-панель")}
        }
        if(model.localRevision>0 && model.phase !in setOf(AdminEditorPhase.UNCERTAIN,AdminEditorPhase.NEEDS_REAUTH,AdminEditorPhase.LOCAL_OFFLINE))item {
            TextButton(shapes = ButtonDefaults.shapes(), onClick={closeConfirmation=true},enabled=!activeBusy,modifier=Modifier.testTag("editor-close")) {Text("Закрыть локальную копию")}
        }
    }
    if (promotionOpen && model.canPreparePromotion && !dirty) {
        AdminPromotionDialog(model.parents, promotion, promotionError, promotionDraftStatus, activeBusy, elapsed,
            onPrepare = { kind, target -> latestActions.preparePromotion(kind, target) },
            onSave = { binding, deadline -> latestActions.savePromotionDraft(binding,deadline) },
            onClose = { promotionOpen = false; latestActions.clearPromotion() })
    }
    if (pageInputError.isNotEmpty() && editable) {
        val index = page
        val original = pages[index]
        val split = if (pages.size < EDITOR_MAX_PAGES) editorPageSplitPoint(original) else null
        AlertDialog(
            onDismissRequest = { pageInputError = "" },
            title = { Text("Ввод на странице") },
            text = { Text(pageInputError, Modifier.verticalScroll(rememberScrollState()).testTag("editor-page-error")) },
            confirmButton = {
                if (split != null) TextButton(
                    shapes = ButtonDefaults.shapes(),
                    onClick = { splitPage(index, original, split) },
                    modifier = Modifier.testTag("editor-error-split"),
                ) { Text("Разделить страницу") }
            },
            dismissButton = {
                TextButton(shapes = ButtonDefaults.shapes(), onClick = { pageInputError = "" }, modifier = Modifier.testTag("editor-error-dismiss")) {
                    Text("Вернуться к вводу")
                }
            },
        )
    }
    if(leaveConfirmation)AlertDialog(onDismissRequest={leaveConfirmation=false},
        title={Text("Оставить несохранённый ввод?")},text={Text("Изменения после последнего локального сохранения будут потеряны. Сохранённый черновик останется на устройстве.", Modifier.verticalScroll(rememberScrollState()))},
        confirmButton={TextButton(shapes = ButtonDefaults.shapes(), onClick={if(!editorBusy(latestModel)){leaveConfirmation=false;proceed(leaveTarget)}},
            enabled=!activeBusy,modifier=Modifier.testTag("editor-leave-confirm")) {Text("Выйти без сохранения")}},
        dismissButton={TextButton(shapes = ButtonDefaults.shapes(), onClick={leaveConfirmation=false}) {Text("Продолжить редактирование")}})
    if(closeConfirmation)AlertDialog(onDismissRequest={closeConfirmation=false},
        title={Text("Закрыть локальную копию?")},text={Text("Локальный ввод будет удалён. Серверный черновик и опубликованная конфигурация сохранятся. После этого можно открыть редактор другого устройства.", Modifier.verticalScroll(rememberScrollState()))},
        confirmButton={TextButton(shapes = ButtonDefaults.shapes(), onClick={if(closeConfirmation && !editorBusy(latestModel)){closeConfirmation=false;latestActions.close()}},
            enabled=!activeBusy,modifier=Modifier.testTag("editor-close-confirm")) {Text("Закрыть копию")}},
        dismissButton={TextButton(shapes = ButtonDefaults.shapes(), onClick={closeConfirmation=false}) {Text("Продолжить работу")}})
    destinationPrompt?.let { prompt ->
        fun dismiss() {
            if (destinationPrompt === prompt) destinationPrompt = null
        }
        val confirm = rememberDraftConfirmation(prompt) {
            if (latestSealScope === sealScope && destinationPrompt === prompt &&
                !destinationSubmitted && !dirty && editorMutationAllowed(latestModel)) {
                destinationSubmitted = true
                dismiss()
                latestActions.sealPromotionDraft(promotionSealBinding)
            }
        }
        AlertDialog(
            onDismissRequest = { dismiss() },
            modifier = Modifier.testTag("editor-promotion-seal-dialog"),
            title = { Text("Зафиксировать отсутствие сохранения?") },
            text = {
                Text("Сервер проверит запрос на сохранение черновика назначения. Если запрос ещё не зарегистрирован, " +
                    "сервер запретит его запоздалое выполнение. Уже сохранённый черновик останется на сервере. " +
                    "Ничего не будет опубликовано или удалено.", Modifier.verticalScroll(rememberScrollState()))
            },
            confirmButton = {
                Button(
                    shapes = ButtonDefaults.shapes(),
                    onClick = confirm,
                    modifier = Modifier.testTag("editor-promotion-seal-confirm")
                ) { Text("Проверить и зафиксировать") }
            },
            dismissButton = {
                TextButton(shapes = ButtonDefaults.shapes(), onClick = { dismiss() }, modifier = Modifier.testTag("editor-promotion-seal-cancel")) {
                    Text("Отмена")
                }
            }
        )
    }
    sealConfirmation?.let {captured->
        val valid=model.phase==AdminEditorPhase.UNCERTAIN && model.canSeal && model.operationBinding==captured && !activeBusy && !sealSubmitted
        AlertDialog(onDismissRequest={sealConfirmation=null},modifier=Modifier.testTag("editor-seal-dialog"),
            title={Text("Зафиксировать отсутствие операции?")},
            text={Text("Сервер проверит прежний запрос и запретит его запоздалое выполнение, если он ещё не зарегистрирован. Локальная копия сохранится. Уже зарегистрированная операция будет проверена без новой публикации.", Modifier.verticalScroll(rememberScrollState()))},
            confirmButton={Button(shapes = ButtonDefaults.shapes(), onClick={val current=latestModel
                sealConfirmation=null
                if(current.phase==AdminEditorPhase.UNCERTAIN && current.canSeal && current.operationBinding==captured && !editorBusy(current) && !sealSubmitted) {
                    sealSubmitted=true;latestActions.sealPending(captured)
                }
            },enabled=valid,modifier=Modifier.testTag("editor-seal-confirm")) {Text("Проверить и зафиксировать")}},
            dismissButton={TextButton(shapes = ButtonDefaults.shapes(), onClick={sealConfirmation=null},modifier=Modifier.testTag("editor-seal-cancel")) {Text("Отмена")}})
    }
    confirmation?.let {captured->
        val current=model
        val currentTime=elapsed()
        val valid=reviewAllowed(current,currentTime) && currentTime>=captured.openedAt && captured.binding==current.reviewBinding && captured.deadline==current.reviewDeadlineElapsed
        AlertDialog(onDismissRequest={confirmation=null},modifier=Modifier.testTag("editor-confirm-dialog"),
            title={Text("Подтвердить публикацию?")},text={Column(Modifier.heightIn(max=320.dp).verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(8.dp)) {
                Text("Будет изменена желаемая конфигурация получателей. Это не подтверждение применения и не включение VPN.")
                Text("Получатели",style=MaterialTheme.typography.titleSmall)
                current.recipients.forEachIndexed {index,id->Text(id,Modifier.testTag("editor-confirm-recipient-$index"),fontFamily=FontFamily.Monospace)}
                Text("Изменения",style=MaterialTheme.typography.titleSmall)
                if(current.diffSummaries.isEmpty())Text("Краткое описание отсутствует; сверяйте полное предложение.")
                current.diffSummaries.forEachIndexed {index,text->Text(text,Modifier.testTag("editor-confirm-diff-$index"))}
            }},confirmButton={Button(shapes = ButtonDefaults.shapes(), onClick={
                val latest=latestModel;val now=latestElapsed()
                val allowed=reviewAllowed(latest,now) && now>=captured.openedAt && captured.binding==latest.reviewBinding && captured.deadline==latest.reviewDeadlineElapsed
                confirmation=null
                if(allowed){reviewSubmitted=true;latestActions.publish(captured.binding,captured.deadline)} else localError="REVIEW_EXPIRED"
            },enabled=valid,modifier=Modifier.testTag("editor-confirm-publish")) {Text("Опубликовать желаемую конфигурацию")}},
            dismissButton={TextButton(shapes = ButtonDefaults.shapes(), onClick={confirmation=null},modifier=Modifier.testTag("editor-confirm-cancel")) {Text("Отмена")}})
    }
}

private class EditorConfirmation(val binding:String,val deadline:Long,val openedAt:Long)
@Composable
private fun AdminPromotionDialog(
    parents: List<AdminEditorParent>, preview: AdminPromotionView?, error: String, draftStatus:AdminPromotionDraftStatus?,
    busy: Boolean, elapsed: () -> Long,onPrepare: (AdminPromotionTargetKind, String) -> Unit,
    onSave:(String,Long)->Unit,onClose: () -> Unit
) {
    val targets = parents.filter { it.kind in setOf("group", "template") }
    var selected by remember { mutableStateOf<Pair<String, String>?>(null) }
    val eligible = targets.any { selected == (it.kind to it.id) }
    val deadline = (preview as? AdminPromotionView.Prepared)?.expiresElapsedMs
    var expired by remember(preview) { mutableStateOf(deadline != null && elapsed() !in 0 until deadline) }
    LaunchedEffect(preview) {
        if (deadline != null) {
            val now = elapsed()
            if (now in 0 until deadline) delay(deadline - now)
            expired = true
        }
    }
    AlertDialog(
        onDismissRequest = { if (!busy) onClose() },
        title = { Text("Перенос стратегии DNS") },
        text = {
            when (preview) {
                AdminPromotionView.Unsupported ->
                    Text("Просмотр переноса сейчас недоступен.", Modifier.verticalScroll(rememberScrollState()).testTag("editor-promotion-unsupported"))
                is AdminPromotionView.Prepared -> if (expired) {
                    Text("Срок проверки истёк. Запросите её заново.", Modifier.verticalScroll(rememberScrollState()).testTag("editor-promotion-expired"))
                } else LazyColumn(Modifier.testTag("editor-promotion-recipients")) {
                    item {
                        Text(promotionTargetLabel(preview.kind.wire, preview.target))
                        Text("Стратегия DNS: ${dnsStrategyLabel(preview.strategy)}")
                    }
                    if (error.isNotEmpty()) item { Text(error, color = MaterialTheme.colorScheme.error) }
                    if (draftStatus != null) item {
                        Text(promotionDraftStatusText(draftStatus), Modifier.testTag("editor-promotion-draft-status"))
                    }
                    itemsIndexed(preview.recipients, key = { _, row -> row.device }) { _, row ->
                        Text(row.device, style = MaterialTheme.typography.labelMedium)
                        Text(if (row.before == row.after) "${dnsStrategyLabel(row.after)} · без изменений"
                            else "${dnsStrategyLabel(row.before)} → ${dnsStrategyLabel(row.after)}")
                    }
                }
                null -> LazyColumn {
                    item { Text("Выберите слой, чтобы проверить изменения для его устройств.") }
                    if (error.isNotEmpty()) item { Text(error, color = MaterialTheme.colorScheme.error) }
                    itemsIndexed(targets, key = { _, parent -> parent.kind + "/" + parent.id }) { index, parent ->
                        val active = selected == (parent.kind to parent.id)
                        OutlinedButton(
                            shapes = ButtonDefaults.shapes(),
                            onClick = { selected = parent.kind to parent.id }, enabled = !busy,
                            modifier = Modifier.fillMaxWidth().testTag("editor-promotion-target-$index")
                        ) {
                            val label = promotionTargetLabel(parent.kind, parent.id)
                            Text(if (active) "Выбрано: $label" else label)
                        }
                    }
                }
            }
        },
        confirmButton = {
            if (preview == null) TextButton(
                shapes = ButtonDefaults.shapes(),
                onClick = {
                    val (kind, target) = selected ?: return@TextButton
                    if (!busy && targets.any { it.kind == kind && it.id == target }) {
                        onPrepare(AdminPromotionTargetKind.entries.single { it.wire == kind }, target)
                    }
                },
                enabled = eligible && !busy, modifier = Modifier.testTag("editor-promotion-prepare")
            ) { Text("Проверить получателей") }
            if(preview is AdminPromotionView.Prepared && preview.saveBinding.isNotEmpty() && !expired &&
                draftStatus !in setOf(AdminPromotionDraftStatus.SAVED,AdminPromotionDraftStatus.NO_EFFECT,
                    AdminPromotionDraftStatus.RESULT_UNAVAILABLE,AdminPromotionDraftStatus.OTHER_PENDING)) TextButton(
                shapes = ButtonDefaults.shapes(),
                onClick={
                    if(!busy && elapsed() in 0 until preview.expiresElapsedMs)
                        onSave(preview.saveBinding,preview.expiresElapsedMs)
                },
                enabled=!busy,modifier=Modifier.testTag("editor-promotion-draft-save")
            ) {Text(if(draftStatus==AdminPromotionDraftStatus.UNKNOWN)"Повторить сохранение" else "Сохранить черновик назначения")}
        },
        dismissButton = {
            TextButton(shapes = ButtonDefaults.shapes(), onClick = onClose, enabled = !busy, modifier = Modifier.testTag("editor-promotion-close")) { Text("Закрыть") }
        }
    )
}

private fun promotionDraftStatusText(status:AdminPromotionDraftStatus)=when(status) {
    AdminPromotionDraftStatus.SAVED->"Черновик назначения сохранён."
    AdminPromotionDraftStatus.UNKNOWN->"Сохранение черновика пока не подтверждено."
    AdminPromotionDraftStatus.NO_EFFECT->"Сервер подтвердил отсутствие сохранения."
    AdminPromotionDraftStatus.RESULT_UNAVAILABLE->"Результат сохранения больше недоступен. Сверьте черновик в панели."
    AdminPromotionDraftStatus.OTHER_PENDING->"Сначала проверьте предыдущее сохранение в исходном редакторе."
    AdminPromotionDraftStatus.ABSENT->"Для этого устройства нет незавершённых запросов переноса."
}

private fun promotionTargetLabel(kind: String, id: String) =
    if (kind == "group") "Группа $id" else "Шаблон $id"

private fun dnsStrategyLabel(strategy: AdminDnsStrategy): String = when (strategy) {
    AdminDnsStrategy.PREFER_IPV4 -> "Предпочитать IPv4"
    AdminDnsStrategy.PREFER_IPV6 -> "Предпочитать IPv6"
    AdminDnsStrategy.IPV4_ONLY -> "Только IPv4"
    AdminDnsStrategy.IPV6_ONLY -> "Только IPv6"
}

private fun editorBusy(model:AdminEditorModel)=model.busy || model.phase in setOf(AdminEditorPhase.SAVING,AdminEditorPhase.PREVIEWING,AdminEditorPhase.PUBLISHING)
private fun editorEditable(model:AdminEditorModel)=!model.readOnly && !model.unassigned && model.phase in setOf(
    AdminEditorPhase.INVENTORY,AdminEditorPhase.EDITING,AdminEditorPhase.LOCAL_DIRTY,AdminEditorPhase.LOCAL_OFFLINE,AdminEditorPhase.REVIEW,AdminEditorPhase.PUBLISHED)
private fun editorMutationAllowed(model:AdminEditorModel)=!model.readOnly && !model.unassigned && !editorBusy(model) && model.pages.isNotEmpty() &&
    model.phase in setOf(AdminEditorPhase.INVENTORY,AdminEditorPhase.EDITING,AdminEditorPhase.LOCAL_DIRTY)
private fun editorPhaseText(phase:AdminEditorPhase)=when(phase) {
    AdminEditorPhase.INVENTORY->"Загружена конфигурация и её происхождение"
    AdminEditorPhase.EDITING->"Локальная копия готова к редактированию"
    AdminEditorPhase.LOCAL_DIRTY->"Локальные изменения ещё не опубликованы"
    AdminEditorPhase.LOCAL_OFFLINE->"Сервер недоступен. Открыта сохранённая локальная копия."
    AdminEditorPhase.SAVING->"Сохранение черновика"
    AdminEditorPhase.PREVIEWING->"Сервер проверяет предложение"
    AdminEditorPhase.REVIEW->"Проверка готова; требуется подтверждение"
    AdminEditorPhase.PUBLISHING->"Публикация желаемой конфигурации"
    AdminEditorPhase.PUBLISHED->"Получена квитанция публикации желаемой конфигурации"
    AdminEditorPhase.UNCERTAIN->"Результат предыдущей операции неизвестен"
    AdminEditorPhase.CONFLICT->"Версии конфигурации конфликтуют"
    AdminEditorPhase.NEEDS_REAUTH->"Нужно подтвердить административный доступ"
    AdminEditorPhase.LIMITED->"Доступен ограниченный режим"
    AdminEditorPhase.UNAVAILABLE->"Редактор временно недоступен"
}
