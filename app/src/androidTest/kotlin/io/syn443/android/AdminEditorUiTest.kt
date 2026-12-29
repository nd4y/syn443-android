package io.syn443.android

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.text.AnnotatedString
import io.syn443.android.admin.*
import io.syn443.identity.AdminDnsStrategy
import io.syn443.identity.AdminPromotionTargetKind
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

/** Presentation fixtures only. No controller, HTTP, credentials, storage, keys,
 * device/VPN state, browser authentication or real publication is exercised. */
class AdminEditorUiTest {
    @get:Rule val compose=createComposeRule()
    private fun model(phase:AdminEditorPhase=AdminEditorPhase.EDITING,busy:Boolean=false,readOnly:Boolean=false,
        unassigned:Boolean=false,pages:List<String> = listOf("{\"proposal\":\"synthetic\"}"),binding:String="document-a",
        review:String="review-a",deadline:Long=60_000,error:String="",localRevision:Long=0)=AdminEditorModel(
        device="device-a",privateDraftRevision=3,desiredHeadRevision=7,phase=phase,busy=busy,readOnly=readOnly,
        unassigned=unassigned,documentBinding=binding,pages=pages,localRevision=localRevision,
        parents=listOf(AdminEditorParent("template","template-a",2)),reviewBinding=review,
        reviewDeadlineElapsed=deadline,recipients=listOf("device-a","device-b"),
        diffSummaries=listOf("/network/dnsStrategy: изменение"),error=error)
    private fun firstAssignment(phase: AdminEditorPhase, recipients: List<String> = listOf("device-a"),
        review: String = "first-review", deadline: Long = 60_000L, readOnly: Boolean = false): AdminEditorModel {
        val reviewing = phase == AdminEditorPhase.REVIEW
        return AdminEditorModel(device = "device-a", privateDraftRevision = 7, localRevision = 1, phase = phase,
            readOnly = readOnly, unassigned = phase != AdminEditorPhase.PUBLISHED, initialAssignment = true,
            desiredHeadRevision = if (phase == AdminEditorPhase.PUBLISHED) 1L else 0L, documentBinding = "first-copy",
            pages = listOf("{\"proposal\":\"first\"}"), reviewBinding = if (reviewing) review else "",
            reviewDeadlineElapsed = if (reviewing) deadline else 0L,
            recipients = if (reviewing) recipients else emptyList(),
            diffSummaries = if (reviewing) listOf("Первое назначение") else emptyList(),
            comparisonBinding = if (reviewing) "A".repeat(43) else "",
            operationBinding = if (phase == AdminEditorPhase.UNCERTAIN) "A".repeat(43) else "")
    }
    private fun scroll(tag:String)=compose.onNodeWithTag("editor-content").performScrollToNode(hasTestTag(tag))
    private fun input(value:String)=compose.onNodeWithTag("editor-page-input").assert(
        SemanticsMatcher.expectValue(SemanticsProperties.EditableText,AnnotatedString(value)))

    @Test fun dnsPromotionRequiresAnExplicitParentAndShowsOnlyReadOnlyRecipientProjection() {
        fun eligible(binding: String) = AdminEditorModel(device = "device-a", privateDraftRevision = 1, localRevision = 2,
            desiredHeadRevision = 4, phase = AdminEditorPhase.EDITING, documentBinding = binding, pages = listOf("{}"),
            parents = listOf(AdminEditorParent("template", "template-a", 2), AdminEditorParent("user", "account", 1)),
            canPreparePromotion = true)
        val editor = mutableStateOf(eligible("source-a"))
        val output = mutableStateOf<AdminPromotionView?>(null)
        val reads = mutableListOf<Pair<AdminPromotionTargetKind, String>>()
        var writes = 0
        compose.setContent { MaterialTheme {
            AdminEditorScreen(editor.value, AdminEditorActions(
                saveDraft = { writes++ }, publish = { _, _ -> writes++ },
                preparePromotion = { kind, target -> reads += kind to target },
                clearPromotion = { output.value = null }
            ), elapsed = { 1000 }, promotion = output.value)
        } }
        scroll("editor-promotion")
        compose.onNodeWithTag("editor-promotion").performClick()
        compose.onNodeWithTag("editor-promotion-prepare").assertIsNotEnabled()
        compose.onNodeWithTag("editor-promotion-target-1").assertDoesNotExist()
        compose.onNodeWithTag("editor-promotion-target-0").performClick()
        compose.onNodeWithTag("editor-promotion-prepare").performClick()
        compose.runOnIdle {
            assertEquals(listOf(AdminPromotionTargetKind.TEMPLATE to "template-a"), reads)
            output.value = AdminPromotionView.Prepared(AdminPromotionTargetKind.TEMPLATE, "template-a",
                AdminDnsStrategy.IPV6_ONLY, 120_000, listOf(
                    AdminPromotionView.Recipient("device-a", AdminDnsStrategy.PREFER_IPV4, AdminDnsStrategy.IPV6_ONLY),
                    AdminPromotionView.Recipient("device-b", AdminDnsStrategy.PREFER_IPV4, AdminDnsStrategy.PREFER_IPV4)
                ))
        }
        val recipients = compose.onNodeWithTag("editor-promotion-recipients").assertExists()
        recipients.performScrollToKey("device-a")
        compose.onNodeWithText("Предпочитать IPv4 → Только IPv6").assertIsDisplayed()
        recipients.performScrollToKey("device-b")
        compose.onNodeWithText("Предпочитать IPv4 · без изменений").assertIsDisplayed()
        compose.onNodeWithTag("editor-promotion-prepare").assertDoesNotExist()
        compose.onNodeWithTag("editor-promotion-draft-save").assertDoesNotExist()
        compose.onNodeWithTag("editor-published").assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(0, writes)
            editor.value = eligible("source-b")
        }
        compose.onNodeWithTag("editor-promotion-recipients").assertDoesNotExist()
    }

    @Test fun expiredOrUnsupportedPromotionShowsNoRecipientProjectionOrDestinationAction() {
        val editor = AdminEditorModel(device = "device-a", privateDraftRevision = 1, localRevision = 2,
            phase = AdminEditorPhase.EDITING, documentBinding = "source-a", pages = listOf("{}"),
            parents = listOf(AdminEditorParent("group", "group-a", 3)), canPreparePromotion = true)
        val output = mutableStateOf<AdminPromotionView?>(null)
        compose.setContent { MaterialTheme {
            AdminEditorScreen(editor, AdminEditorActions(clearPromotion = { output.value = null }),
                elapsed = { 1000 }, promotion = output.value)
        } }
        scroll("editor-promotion")
        compose.onNodeWithTag("editor-promotion").performClick()
        compose.runOnIdle {
            output.value = AdminPromotionView.Prepared(AdminPromotionTargetKind.GROUP, "group-a", AdminDnsStrategy.IPV4_ONLY,
                1000, listOf(AdminPromotionView.Recipient("device-a", AdminDnsStrategy.IPV6_ONLY, AdminDnsStrategy.IPV4_ONLY)))
        }
        compose.onNodeWithTag("editor-promotion-expired").assertExists()
        compose.onNodeWithTag("editor-promotion-recipients").assertDoesNotExist()
        compose.onNodeWithTag("editor-promotion-draft-save").assertDoesNotExist()
        compose.runOnIdle { output.value = AdminPromotionView.Unsupported }
        compose.onNodeWithTag("editor-promotion-unsupported").assertExists()
        compose.onNodeWithTag("editor-promotion-prepare").assertDoesNotExist()
    }

    @Test fun reviewedPromotionShowsExplicitDestinationSaveAndReportsItsIndependentOutcome() {
        fun source(device:String,canCheck:Boolean=false)=AdminEditorModel(device=device,privateDraftRevision=1,localRevision=2,
            phase=AdminEditorPhase.EDITING,documentBinding="source-a",pages=listOf("{}"),
            parents=listOf(AdminEditorParent("group","group-a",3)),canPreparePromotion=true,canCheckPromotionDraft=canCheck)
        val editor=mutableStateOf(source("device-a",canCheck=true))
        val output=mutableStateOf<AdminPromotionView?>(null)
        val status=mutableStateOf<AdminPromotionDraftStatus?>(null)
        val opaque=io.syn443.identity.Identity.hash("synthetic-review".toByteArray())
        val first=io.syn443.identity.Identity.hash("first-review".toByteArray())
        val second=io.syn443.identity.Identity.hash("second-review".toByteArray())
        var previews=0
        val saves=mutableListOf<Pair<String,Long>>()
        var sourceWrites=0
        var checks=0
        compose.setContent {MaterialTheme {
            AdminEditorScreen(editor.value,AdminEditorActions(saveDraft={sourceWrites++},publish={_,_->sourceWrites++},
                preparePromotion={kind,target->
                    status.value=null
                    output.value=AdminPromotionView.Prepared(kind,target,AdminDnsStrategy.IPV4_ONLY,100_000,
                        listOf(AdminPromotionView.Recipient(editor.value.device,AdminDnsStrategy.IPV6_ONLY,AdminDnsStrategy.IPV4_ONLY)),
                        if(++previews==1)first else second)
                },
                clearPromotion={output.value=null},savePromotionDraft={binding,deadline->
                    saves+=binding to deadline
                    status.value=if(binding==second)AdminPromotionDraftStatus.OTHER_PENDING else AdminPromotionDraftStatus.UNKNOWN
                },checkPromotionDraft={checks++;status.value=AdminPromotionDraftStatus.SAVED}),
                elapsed={1000},promotion=output.value,promotionDraftStatus=status.value)
        }}
        scroll("editor-promotion")
        compose.onNodeWithTag("editor-promotion").performClick()
        compose.onNodeWithTag("editor-promotion-draft-save").assertDoesNotExist()
        compose.runOnIdle {output.value=AdminPromotionView.Prepared(AdminPromotionTargetKind.GROUP,"group-a",
            AdminDnsStrategy.IPV4_ONLY,100_000,listOf(AdminPromotionView.Recipient("device-a",
                AdminDnsStrategy.IPV6_ONLY,AdminDnsStrategy.IPV4_ONLY)),opaque)}
        compose.onNodeWithTag("editor-promotion-draft-save").performClick()
        compose.onNodeWithTag("editor-promotion-draft-status").assertExists()
        compose.onNodeWithTag("editor-promotion-close").performClick()
        scroll("editor-promotion-draft-check")
        compose.onNodeWithTag("editor-promotion-draft-check").performClick()
        scroll("editor-promotion-draft-status")
        compose.onNodeWithText("Черновик назначения сохранён.").assertExists()
        compose.onNodeWithTag("editor-published").assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(listOf(opaque to 100_000L),saves)
            assertEquals(1,checks)
            assertEquals(0,sourceWrites)
        }

        // A lost response creates a pending request after this editor was opened.
        compose.runOnIdle { editor.value=source("device-b");status.value=null }
        fun prepareAndSave() {
            scroll("editor-promotion")
            compose.onNodeWithTag("editor-promotion").performClick()
            compose.onNodeWithTag("editor-promotion-target-0").performClick()
            compose.onNodeWithTag("editor-promotion-prepare").performClick()
            compose.onNodeWithTag("editor-promotion-draft-status").assertDoesNotExist()
            compose.onNodeWithTag("editor-promotion-draft-save").performClick()
            compose.onNodeWithTag("editor-promotion-close").performClick()
        }
        prepareAndSave()
        scroll("editor-promotion-draft-check")
        prepareAndSave()
        scroll("editor-promotion-draft-status")
        compose.onNodeWithTag("editor-promotion-draft-status").assertTextContains("Сначала проверьте",substring=true)
        compose.onNodeWithTag("editor-promotion-draft-seal").assertDoesNotExist()
        compose.runOnIdle { assertEquals(1,checks) }
        scroll("editor-promotion-draft-check")
        compose.onNodeWithTag("editor-promotion-draft-check").performClick()
        scroll("editor-promotion-draft-status")
        compose.onNodeWithText("Черновик назначения сохранён.").assertExists()
        compose.onNodeWithTag("editor-promotion-draft-check").assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(listOf(opaque to 100_000L,first to 100_000L,second to 100_000L),saves)
            assertEquals(2,checks)
            assertEquals(0,sourceWrites)
        }

        // OTHER_PENDING does not establish ownership, even with the same document and revision.
        compose.runOnIdle { status.value=AdminPromotionDraftStatus.UNKNOWN }
        scroll("editor-promotion-draft-check")
        compose.runOnIdle { editor.value=source("device-c");status.value=AdminPromotionDraftStatus.OTHER_PENDING }
        scroll("editor-promotion-draft-status")
        compose.onNodeWithTag("editor-promotion-draft-check").assertDoesNotExist()
        compose.onNodeWithTag("editor-promotion-draft-seal").assertDoesNotExist()
    }

    @Test fun unknownDestinationDraftRequiresExplicitSealConfirmation() {
        val editor = AdminEditorModel(device = "device-a", localRevision = 2, documentBinding = "source-a",
            phase = AdminEditorPhase.EDITING, pages = listOf("{}"))
        val checked = io.syn443.identity.Identity.hash("checked-destination".toByteArray())
        val binding = mutableStateOf("")
        val sealedBindings = mutableListOf<String>()
        var otherWrites = 0
        compose.setContent { MaterialTheme {
            AdminEditorScreen(editor, AdminEditorActions(
                checkPromotionDraft = { binding.value = checked },
                sealPromotionDraft = { sealedBindings.add(it) },
                savePromotionDraft = { _, _ -> otherWrites++ }, sealPending = { otherWrites++ },
                saveDraft = { otherWrites++ }, publish = { _, _ -> otherWrites++ }
            ), promotionDraftStatus = AdminPromotionDraftStatus.UNKNOWN, promotionSealBinding = binding.value)
        } }
        scroll("editor-promotion-draft-status")
        compose.onNodeWithTag("editor-promotion-draft-seal").assertDoesNotExist()
        scroll("editor-promotion-draft-check")
        compose.onNodeWithTag("editor-promotion-draft-check").performClick()
        scroll("editor-promotion-draft-seal")
        compose.onNodeWithTag("editor-promotion-draft-seal").performClick()
        compose.onNodeWithTag("editor-promotion-seal-dialog").assertExists()
        compose.onNodeWithText("Ничего не будет опубликовано или удалено.", substring = true).assertExists()
        compose.onNodeWithTag("editor-promotion-seal-cancel").performClick()
        compose.onNodeWithTag("editor-promotion-seal-dialog").assertDoesNotExist()
        compose.runOnIdle { assertTrue(sealedBindings.isEmpty()) }
        compose.onNodeWithTag("editor-promotion-draft-seal").performClick()
        compose.onNodeWithTag("editor-promotion-seal-confirm").performSemanticsAction(SemanticsActions.OnClick) {
            click -> click(); click()
        }
        compose.onNodeWithTag("editor-promotion-seal-dialog").assertDoesNotExist()
        compose.onNodeWithTag("editor-promotion-draft-seal").assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(listOf(checked), sealedBindings)
            assertEquals(0, otherWrites)
        }
    }

    @Test fun destinationDraftSealRejectsUnavailableOrStaleConfirmation() {
        fun source(document: String = "source-a", revision: Long = 2) = AdminEditorModel(
            device = "device-a", localRevision = revision, documentBinding = document,
            phase = AdminEditorPhase.EDITING, pages = listOf("{}"), canCheckPromotionDraft = true)
        val original = source()
        val editor = mutableStateOf(original)
        val checked = io.syn443.identity.Identity.hash("checked-destination".toByteArray())
        val next = io.syn443.identity.Identity.hash("new-destination".toByteArray())
        val binding = mutableStateOf("invalid")
        val status = mutableStateOf(AdminPromotionDraftStatus.UNKNOWN)
        var writes = 0
        lateinit var confirm: () -> Unit
        compose.setContent { MaterialTheme {
            // Hold the production confirmation callback, never an accessibility
            // action owned by a detached Android dialog.
            val handler = rememberDraftConfirmation(Triple(editor.value, binding.value, status.value)) { writes++ }
            SideEffect { confirm = handler }
            AdminEditorScreen(editor.value, AdminEditorActions(sealPromotionDraft = { writes++ }),
                promotionDraftStatus = status.value, promotionSealBinding = binding.value)
        } }
        scroll("editor-promotion-draft-status")
        compose.onNodeWithTag("editor-promotion-draft-seal").assertDoesNotExist()
        for (outcome in AdminPromotionDraftStatus.entries.filter { it != AdminPromotionDraftStatus.UNKNOWN }) {
            compose.runOnIdle { binding.value = checked; status.value = outcome }
            scroll("editor-promotion-draft-status")
            compose.onNodeWithTag("editor-promotion-draft-seal").assertDoesNotExist()
        }
        fun staleAfter(change: () -> Unit) {
            compose.runOnIdle {
                editor.value = original
                binding.value = checked
                status.value = AdminPromotionDraftStatus.UNKNOWN
            }
            scroll("editor-promotion-draft-seal")
            compose.onNodeWithTag("editor-promotion-draft-seal").performClick()
            compose.onNodeWithTag("editor-promotion-seal-confirm").assertIsEnabled()
            val oldClick = compose.runOnIdle { confirm }
            compose.runOnIdle { change() }
            compose.onNodeWithTag("editor-promotion-seal-dialog").assertDoesNotExist()
            // Restoring the old values must not reactivate the captured callback.
            compose.runOnIdle {
                editor.value = original
                binding.value = checked
                status.value = AdminPromotionDraftStatus.UNKNOWN
            }
            compose.onNodeWithTag("editor-promotion-seal-dialog").assertDoesNotExist()
            compose.runOnIdle { oldClick(); assertEquals(0, writes) }
        }
        staleAfter { binding.value = next }
        staleAfter { editor.value = source(document = "source-b") }
        staleAfter { editor.value = source(revision = 3) }
        staleAfter { editor.value = original.withBusy(true) }
        staleAfter { status.value = AdminPromotionDraftStatus.SAVED }
        compose.runOnIdle { confirm(); confirm(); assertEquals(1, writes) }
    }

    @Test fun smallEditorSeparatesLocalSaveServerDraftAndPreviewAndShowsParentProvenance() {
        val commands=mutableListOf<String>();val snapshots=mutableListOf<List<String>>()
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {AdminEditorScreen(model(),AdminEditorActions(
            edited={commands.add("edited")},saveLocal={snapshots.add(it);commands.add("local")},
            saveDraft={commands.add("draft")},preview={commands.add("preview")}),elapsed={1000})}}
        compose.onNodeWithTag("editor-title").assertTextEquals("Редактор конфигурации")
        compose.onNodeWithTag("editor-revisions").assertTextContains("черновика: 3",substring=true)
        scroll("editor-parent-0");compose.onNodeWithTag("editor-parent-0").assertTextContains("только чтение",substring=true)
        scroll("editor-save-draft");compose.onNodeWithTag("editor-save-draft").performClick()
        scroll("editor-preview");compose.onNodeWithTag("editor-preview").performClick()
        scroll("editor-page-input");compose.onNodeWithTag("editor-page-input").performTextReplacement("{invalid local input")
        input("{invalid local input")
        scroll("editor-save-draft");compose.onNodeWithTag("editor-save-draft").assertIsNotEnabled()
        scroll("editor-preview");compose.onNodeWithTag("editor-preview").assertIsNotEnabled()
        scroll("editor-save-local");compose.onNodeWithTag("editor-save-local").assertIsEnabled().performClick()
        compose.runOnIdle {
            assertEquals(listOf("draft","preview","edited","local"),commands)
            assertEquals(listOf("{invalid local input"),snapshots.single())
            assertThrows(UnsupportedOperationException::class.java){(snapshots.single() as MutableList<*>).clear()}
        }
        scroll("editor-page-input");input("{invalid local input")
        compose.onNodeWithTag("vpn-connect").assertDoesNotExist();compose.onNodeWithTag("vpn-disconnect").assertDoesNotExist()
    }

    @Test fun offlineDraftNeedsExplicitSavedRecheckAndOffersNoServerMutation() {
        fun offline(binding:String,proposal:String)=AdminEditorModel(device="device-a",localRevision=1,
            phase=AdminEditorPhase.LOCAL_OFFLINE,documentBinding=binding,pages=listOf(proposal))
        val state=mutableStateOf(offline("document-a","saved local draft"))
        val actions=mutableListOf<String>()
        compose.setContent {MaterialTheme {AdminEditorScreen(state.value,AdminEditorActions(
            saveLocal={pages->actions+="save";state.value=offline("document-b",pages.single())},
            revalidate={actions+="recheck"},saveDraft={actions+="server-draft"},preview={actions+="preview"},
            publish={_,_->actions+="publish"},retryExact={actions+="retry"}),elapsed={1000})}}
        compose.onNodeWithTag("editor-phase").assertTextContains("Сервер недоступен",substring=true)
        compose.onNodeWithTag("editor-revisions").assertTextEquals("Локальная ревизия: 1")
        scroll("editor-page-input")
        compose.onNodeWithTag("editor-page-input").performTextReplacement("changed local draft")
        scroll("editor-revalidate");compose.onNodeWithTag("editor-revalidate").assertIsNotEnabled()
        compose.onNodeWithTag("editor-save-draft").assertDoesNotExist()
        compose.onNodeWithTag("editor-preview").assertDoesNotExist()
        compose.onNodeWithTag("editor-publish").assertDoesNotExist()
        compose.onNodeWithTag("editor-retry-exact").assertDoesNotExist()
        compose.runOnIdle {assertTrue(actions.isEmpty())}
        scroll("editor-save-local");compose.onNodeWithTag("editor-save-local").assertIsEnabled().performClick()
        scroll("editor-revalidate");compose.onNodeWithTag("editor-revalidate").assertIsEnabled().performClick()
        compose.runOnIdle {assertEquals(listOf("save","recheck"),actions)}
    }

    @Test fun sixtyFourPagesExposeFullRangeWithoutTruncatingOrJoiningProposalOnMain() {
        val pages=List(64){index->("page-%02d:".format(index)+"x".repeat(8184)).take(8192)}
        val saved=mutableListOf<List<String>>()
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {AdminEditorScreen(model(pages=pages),AdminEditorActions(saveLocal={saved.add(it)}),elapsed={1000})}}
        scroll("editor-page-next")
        repeat(64) {index->
            compose.onNodeWithTag("editor-page-number").assertTextEquals("${index+1} / 64")
            input(pages[index])
            if(index<63)compose.onNodeWithTag("editor-page-next").assertIsEnabled().performClick()
        }
        compose.onNodeWithTag("editor-page-next").assertIsNotEnabled()
        scroll("editor-page-input");compose.onNodeWithTag("editor-page-input").performTextReplacement("last page changed")
        scroll("editor-page-previous");compose.onNodeWithTag("editor-page-previous").performClick();input(pages[62])
        compose.onNodeWithTag("editor-page-next").performClick();input("last page changed")
        scroll("editor-save-local");compose.onNodeWithTag("editor-save-local").performClick()
        compose.runOnIdle {assertEquals(64,saved.single().size);assertEquals(pages.take(63),saved.single().take(63));assertEquals("last page changed",saved.single().last())}
    }

    @Test fun splittingFullPagePreservesUnicodeAndReviewUntilContentChanges() {
        val left = "a".repeat(4095)
        val right = "\uD83D\uDE80" + "b".repeat(4095)
        val saved = mutableListOf<List<String>>()
        var edits = 0
        compose.setContent {
            MaterialTheme { AdminEditorScreen(model(phase=AdminEditorPhase.REVIEW,pages=listOf(left + right,"end")),
                AdminEditorActions(edited={ edits++ },saveLocal={ saved.add(it) }),elapsed={1000}) }
        }
        scroll("editor-page-input")
        compose.onNodeWithTag("editor-page-input").performTextReplacement(left + "x" + right)
        val error = compose.onNodeWithTag("editor-page-error")
        error.assertExists()
        error.assertIsDisplayed().assertTextEquals("Текст не поместился на странице. Вставьте его частями.")
        compose.onNodeWithTag("editor-error-dismiss").assertIsDisplayed().performClick()
        error.assertDoesNotExist()
        scroll("editor-page-input"); input(left + right)
        compose.onNodeWithTag("editor-page-input").performTextReplacement(left + right)
        scroll("editor-publish"); compose.onNodeWithTag("editor-publish").assertIsEnabled()
        scroll("editor-page-input")
        compose.onNodeWithTag("editor-page-input").performTextReplacement(left + "x" + right)
        error.assertExists()
        error.assertIsDisplayed()
        compose.onNodeWithTag("editor-error-split").assertIsDisplayed().performClick()
        scroll("editor-page-input"); input(left)
        compose.onNodeWithTag("editor-page-error").assertDoesNotExist()
        scroll("editor-page-next"); compose.onNodeWithTag("editor-page-next").performClick()
        scroll("editor-page-input"); input(right)
        scroll("editor-publish"); compose.onNodeWithTag("editor-publish").assertIsEnabled()
        compose.runOnIdle { assertEquals(0,edits); assertTrue(saved.isEmpty()) }
        scroll("editor-page-input")
        compose.onNodeWithTag("editor-page-input").performTextReplacement("x" + right)
        scroll("editor-publish"); compose.onNodeWithTag("editor-publish").assertIsNotEnabled()
        scroll("editor-save-local"); compose.onNodeWithTag("editor-save-local").performClick()
        compose.runOnIdle {
            assertEquals(1,edits)
            assertEquals(listOf(left,"x" + right,"end"),saved.single())
        }
    }

    @Test fun fullPageOffersNoLayoutMutationAtCapacityOrWithReadOnlyAccess() {
        val full = "z".repeat(8192)
        val state = mutableStateOf(model(pages=listOf(full) + List(63) { "part" }))
        compose.setContent { MaterialTheme { AdminEditorScreen(state.value,AdminEditorActions(),elapsed={1000}) } }
        scroll("editor-page-limit")
        compose.onNodeWithTag("editor-page-limit").assertExists()
        compose.onNodeWithTag("editor-split-page").assertDoesNotExist()
        compose.runOnIdle { state.value = model(readOnly=true,pages=listOf(full),binding="read-only") }
        scroll("editor-page-input"); input(full)
        compose.onNodeWithTag("editor-split-page").assertDoesNotExist()
        compose.runOnIdle {
            assertNull(editorPageSplitPoint("\uD83D\uDE80"))
            assertEquals(2,editorPageSplitPoint("\uD83D\uDE80x"))
        }
    }

    @Test fun localEditPermanentlyInvalidatesSameReviewAcrossAcknowledgementAndBusyPhaseUpdates() {
        val state=mutableStateOf(model(phase=AdminEditorPhase.REVIEW));val commands=mutableListOf<String>()
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {AdminEditorScreen(state.value,
            AdminEditorActions(edited={commands.add("edited")},publish={_,_->commands.add("publish")}),elapsed={1000})}}
        scroll("editor-publish");compose.onNodeWithTag("editor-publish").assertIsEnabled()
        scroll("editor-page-input");compose.onNodeWithTag("editor-page-input").performTextReplacement("changed")
        scroll("editor-publish");compose.onNodeWithTag("editor-publish").assertIsNotEnabled()
        compose.runOnIdle {state.value=model(phase=AdminEditorPhase.SAVING,busy=true)}
        scroll("editor-page-input");input("changed")
        compose.runOnIdle {state.value=model(phase=AdminEditorPhase.REVIEW,pages=listOf("changed"),binding="document-b")}
        scroll("editor-publish");compose.onNodeWithTag("editor-publish").assertIsNotEnabled()
        compose.runOnIdle {assertEquals(listOf("edited"),commands);state.value=model(phase=AdminEditorPhase.REVIEW,pages=listOf("changed"),binding="document-b",review="review-b")}
        scroll("editor-publish");compose.onNodeWithTag("editor-publish").assertIsEnabled()
    }

    @Test fun publicationNeedsExplicitRecipientConfirmationAndSendsOriginalBindingOnlyOnce() {
        val published=mutableListOf<Pair<String,Long>>()
        val state = mutableStateOf(model(phase = AdminEditorPhase.REVIEW))
        var comparisons = 0
        var now = 1000L
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {AdminEditorScreen(state.value,
            AdminEditorActions(viewComparison = { comparisons++ }, publish={binding,deadline->published.add(binding to deadline)}),elapsed={now})}}
        compose.runOnIdle {assertTrue(published.isEmpty())}
        scroll("editor-publish");compose.onNodeWithTag("editor-publish").performClick()
        compose.onNodeWithTag("editor-confirm-dialog").assertIsDisplayed()
        compose.onNodeWithTag("editor-confirm-recipient-0").assertTextEquals("device-a")
        compose.onNodeWithTag("editor-confirm-recipient-1").assertTextEquals("device-b")
        compose.onNodeWithText("Будет изменена желаемая конфигурация получателей. Это не подтверждение применения и не включение VPN.").assertExists()
        compose.onNodeWithTag("editor-confirm-cancel").performClick()
        compose.runOnIdle {assertTrue(published.isEmpty())}
        compose.onNodeWithTag("editor-publish").performClick()
        compose.onNodeWithTag("editor-confirm-publish").performClick()
        compose.onNodeWithTag("editor-confirm-dialog").assertDoesNotExist()
        compose.onNodeWithTag("editor-publish").assertIsNotEnabled()
        compose.runOnIdle {assertEquals(listOf("review-a" to 60_000L),published)}
        compose.onNodeWithText("Подключено").assertDoesNotExist()

        for (recipients in listOf(listOf("device-b"), listOf("device-a", "device-b"))) {
            compose.runOnIdle { state.value = firstAssignment(AdminEditorPhase.REVIEW, recipients) }
            scroll("editor-publish")
            compose.onNodeWithTag("editor-publish").assertIsNotEnabled()
            compose.onNodeWithTag("editor-full-comparison").assertDoesNotExist()
            scroll("editor-recipient-mismatch")
        }
        compose.runOnIdle { state.value = firstAssignment(AdminEditorPhase.REVIEW, review = "first-ready") }
        scroll("editor-full-comparison")
        compose.onNodeWithTag("editor-full-comparison").assertIsEnabled().performClick()
        scroll("editor-publish")
        compose.onNodeWithTag("editor-publish").assertIsEnabled().performClick()
        compose.onNodeWithTag("editor-confirm-recipient-0").assertTextEquals("device-a")
        compose.onNodeWithTag("editor-confirm-recipient-1").assertDoesNotExist()
        compose.onNodeWithTag("editor-confirm-diff-0").assertTextEquals("Первое назначение")
        compose.runOnIdle {
            assertEquals(1, comparisons)
            assertEquals(1, published.size)
            state.value = firstAssignment(AdminEditorPhase.REVIEW, listOf("device-b"), review = "first-ready")
        }
        compose.onNodeWithTag("editor-confirm-publish").assertIsNotEnabled()
        compose.onNodeWithTag("editor-confirm-cancel").performClick()
        compose.runOnIdle { state.value = firstAssignment(AdminEditorPhase.REVIEW, review = "first-expiring") }
        scroll("editor-publish")
        compose.onNodeWithTag("editor-publish").performClick()
        compose.runOnIdle { now = 60_000L }
        compose.onNodeWithTag("editor-confirm-publish").performClick()
        compose.runOnIdle {
            assertEquals(1, published.size)
            state.value = firstAssignment(AdminEditorPhase.REVIEW, review = "first-fresh", deadline = 80_000L)
        }
        scroll("editor-publish")
        compose.onNodeWithTag("editor-publish").performClick()
        compose.onNodeWithTag("editor-confirm-publish").performSemanticsAction(SemanticsActions.OnClick) { click ->
            click(); click()
        }
        compose.runOnIdle { assertEquals(listOf("review-a" to 60_000L, "first-fresh" to 80_000L), published) }
        scroll("editor-publish")
        compose.onNodeWithTag("editor-publish").assertIsNotEnabled()
        scroll("editor-phase")
        compose.onNodeWithTag("editor-error").assertDoesNotExist()
    }

    @Test fun lateConfirmationExpiryAndSameBindingDeadlineExtensionNeverPublish() {
        var now=1000L;val state=mutableStateOf(model(phase=AdminEditorPhase.REVIEW));var published=0
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {AdminEditorScreen(state.value,AdminEditorActions(publish={_,_->published++}),elapsed={now})}}
        scroll("editor-publish");compose.onNodeWithTag("editor-publish").performClick()
        // Deliberately no model/recomposition before the click: the handler
        // must obtain time again instead of trusting dialog receipt time.
        compose.runOnIdle {now=60_001}
        compose.onNodeWithTag("editor-confirm-publish").performClick()
        compose.onNodeWithTag("editor-confirm-dialog").assertDoesNotExist()
        compose.runOnIdle {assertEquals(0,published);state.value=model(phase=AdminEditorPhase.REVIEW,deadline=120_000)}
        scroll("editor-publish");compose.onNodeWithTag("editor-publish").assertIsNotEnabled()
        compose.runOnIdle {state.value=model(phase=AdminEditorPhase.REVIEW,review="review-b",deadline=120_000)}
        scroll("editor-publish");compose.onNodeWithTag("editor-publish").assertIsEnabled().performClick()
        compose.runOnIdle {state.value=model(phase=AdminEditorPhase.REVIEW,review="review-c",deadline=120_000)}
        compose.onNodeWithTag("editor-confirm-publish").assertIsNotEnabled()
        compose.runOnIdle {assertEquals(0,published)}
    }

    @Test fun busyAndReadOnlyStatesBlockMutationWhilePhaseAndClockCannotBypassReview() {
        val state=mutableStateOf(model(busy=true));val commands=mutableListOf<String>();var now=1000L
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {AdminEditorScreen(state.value,AdminEditorActions(
            saveDraft={commands.add("draft")},preview={commands.add("preview")},publish={_,_->commands.add("publish")}),elapsed={now})}}
        scroll("editor-save-draft");compose.onNodeWithTag("editor-save-draft").assertIsNotEnabled()
        scroll("editor-preview");compose.onNodeWithTag("editor-preview").assertIsNotEnabled()
        scroll("editor-page-input");compose.onNodeWithTag("editor-page-input").assert(hasSetTextAction().not())
        compose.runOnIdle {state.value=model(readOnly=true)}
        scroll("editor-read-only");compose.onNodeWithTag("editor-read-only").assertExists()
        scroll("editor-preview");compose.onNodeWithTag("editor-preview").assertIsNotEnabled()
        compose.runOnIdle {state.value=model(phase=AdminEditorPhase.REVIEW,review="review-b")}
        scroll("editor-publish");compose.onNodeWithTag("editor-publish").performClick()
        compose.runOnIdle {now=999}
        compose.onNodeWithTag("editor-confirm-publish").performClick()
        compose.runOnIdle {assertTrue(commands.isEmpty())}
        compose.runOnIdle {state.value=model(phase=AdminEditorPhase.PUBLISHING)}
        compose.onNodeWithTag("editor-publish").assertDoesNotExist()
    }

    @Test fun reauthenticationRetainsUnacknowledgedDraftAndUnknownErrorsStayFinite() {
        val raw="synthetic-private-error";val state=mutableStateOf(model());var login=0
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {AdminEditorScreen(state.value,AdminEditorActions(login={login++}),elapsed={1000})}}
        scroll("editor-page-input");compose.onNodeWithTag("editor-page-input").performTextReplacement("unsaved local buffer")
        compose.runOnIdle {state.value=model(phase=AdminEditorPhase.NEEDS_REAUTH,error=raw)}
        scroll("editor-page-input");input("unsaved local buffer")
        scroll("editor-login");compose.onNodeWithTag("editor-login").assertIsEnabled().performClick()
        compose.onNodeWithText("Оставить несохранённый ввод?").assertIsDisplayed()
        compose.runOnIdle {assertEquals(0,login)}
        compose.onNodeWithText("Продолжить редактирование").performClick()
        scroll("editor-page-input");input("unsaved local buffer")
        compose.runOnIdle {assertEquals(0,login)}
        scroll("editor-login");compose.onNodeWithTag("editor-login").performClick()
        compose.onNodeWithTag("editor-leave-confirm").assertIsEnabled().performClick()
        compose.onNodeWithText(raw).assertDoesNotExist()
        compose.runOnIdle {assertEquals(1,login);assertEquals(adminEditorErrorText("unknown"),adminEditorErrorText(raw))}
        scroll("editor-error");compose.onNodeWithTag("editor-error").assertTextEquals("Данные временно недоступны. Проверьте состояние и повторите действие.")
        compose.onNodeWithTag("editor-save-draft").assertDoesNotExist();compose.onNodeWithTag("editor-publish").assertDoesNotExist()
    }

    @Test fun uncertainAndConflictRequireExplicitReconciliationAndNeverAutomaticallySend() {
        val state=mutableStateOf(model(phase=AdminEditorPhase.UNCERTAIN));val commands=mutableListOf<String>()
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {AdminEditorScreen(state.value,AdminEditorActions(
            poll={commands.add("poll")},retryExact={commands.add("retry")},comparison={commands.add("comparison")},rebase={commands.add("rebase")},
            checkOutcome={commands.add("outcome")}, close={commands.add("close")},
            preview={commands.add("preview")},publish={_,_->commands.add("publish")}),elapsed={1000})}}
        compose.runOnIdle {assertTrue(commands.isEmpty())}
        scroll("editor-poll");compose.onNodeWithTag("editor-poll").performClick()
        scroll("editor-retry-exact");compose.onNodeWithTag("editor-retry-exact").performClick()
        compose.onNodeWithTag("editor-preview").assertDoesNotExist();compose.onNodeWithTag("editor-publish").assertDoesNotExist()
        compose.runOnIdle {assertEquals(listOf("poll","retry"),commands);state.value=model(phase=AdminEditorPhase.CONFLICT,localRevision=1)}
        scroll("editor-conflict");compose.onNodeWithTag("editor-conflict").assertTextContains("не устранён",substring=true)
        scroll("editor-comparison");compose.onNodeWithTag("editor-comparison").performClick()
        scroll("editor-rebase");compose.onNodeWithTag("editor-rebase").performClick()
        compose.runOnIdle {assertEquals(listOf("poll","retry","comparison","rebase"),commands)}
        compose.onNodeWithTag("editor-published").assertDoesNotExist()

        compose.runOnIdle { commands.clear(); state.value = firstAssignment(AdminEditorPhase.UNCERTAIN) }
        scroll("editor-check-outcome")
        compose.onNodeWithTag("editor-check-outcome").performClick()
        scroll("editor-poll")
        compose.onNodeWithTag("editor-poll").performClick()
        scroll("editor-full-web")
        compose.onNodeWithTag("editor-close").assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(listOf("outcome", "poll"), commands)
            state.value = firstAssignment(AdminEditorPhase.CONFLICT)
        }
        scroll("editor-close")
        compose.onNodeWithTag("editor-rebase").assertDoesNotExist()
        compose.onNodeWithTag("editor-close").performClick()
        compose.onNodeWithText("Серверный черновик сохранится.", substring = true).assertExists()
        compose.onNodeWithTag("editor-close-confirm").performClick()
        compose.runOnIdle {
            assertEquals(listOf("outcome", "poll", "close"), commands)
            state.value = firstAssignment(AdminEditorPhase.PUBLISHED, readOnly = true)
        }
        scroll("editor-published")
        compose.onNodeWithTag("editor-published").assertTextContains("Закройте локальную копию и обновите карточку", substring = true)
        scroll("editor-close")
        compose.onNodeWithTag("editor-close").assertIsEnabled()

        // No local copy exists when the selected server draft changed before it opened.
        compose.runOnIdle {
            state.value = AdminEditorModel(device = "device-a", phase = AdminEditorPhase.CONFLICT,
                unassigned = true, error = "INITIAL_DRAFT_CHANGED")
        }
        scroll("editor-phase")
        compose.onNodeWithTag("editor-phase").assertTextEquals("Открыть черновик не удалось.")
        scroll("editor-error")
        compose.onNodeWithTag("editor-error").assertTextContains("выберите черновик заново", substring = true)
        compose.onNodeWithTag("editor-unassigned").assertDoesNotExist()
        compose.onNodeWithTag("editor-revisions").assertDoesNotExist()
        scroll("editor-full-web")
        compose.onNodeWithTag("editor-full-web").assertIsEnabled()
        listOf("comparison", "rebase", "preview", "close", "publish", "poll", "retry-exact").forEach {
            compose.onNodeWithTag("editor-$it").assertDoesNotExist()
        }
        scroll("editor-back")
        compose.onNodeWithTag("editor-back").assertIsEnabled()
        compose.runOnIdle { assertEquals(listOf("outcome", "poll", "close"), commands) }
    }

    @Test fun unassignedAndLimitedModesOfferFullPanelWithoutFirstConfigurationOrVpnClaims() {
        val state=mutableStateOf(model(unassigned=true));var web=0
        val opened = mutableListOf<AdminInitialDraft>()
        val commands = mutableListOf<String>()
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {AdminEditorScreen(state.value,AdminEditorActions(
            web={web++}, openInitial = { opened.add(it) }, preview = { commands.add("preview") },
            edited = { commands.add("edit") }, saveLocal = { commands.add("local") }, saveDraft = { commands.add("save") },
            publish = { _, _ -> commands.add("publish") }),elapsed={1000})}}
        scroll("editor-unassigned");compose.onNodeWithTag("editor-unassigned").assertTextContains("пока",substring=true)
        compose.onNodeWithTag("editor-page-input").assertDoesNotExist();compose.onNodeWithTag("editor-save-draft").assertDoesNotExist()
        scroll("editor-full-web");compose.onNodeWithTag("editor-full-web").performClick()
        compose.runOnIdle {state.value=model(phase=AdminEditorPhase.LIMITED,readOnly=true)}
        scroll("editor-page-input");compose.onNodeWithTag("editor-page-input").assert(hasSetTextAction().not())
        compose.onNodeWithTag("editor-preview").assertDoesNotExist()
        scroll("editor-full-web");compose.onNodeWithTag("editor-full-web").performClick()
        compose.runOnIdle {assertEquals(2,web);state.value=model(phase=AdminEditorPhase.PUBLISHED)}
        scroll("editor-published");compose.onNodeWithTag("editor-published").assertTextContains("проверяются отдельно",substring=true)
        compose.onNodeWithTag("vpn-connect").assertDoesNotExist();compose.onNodeWithText("Подключено").assertDoesNotExist()

        compose.runOnIdle { state.value = model(phase = AdminEditorPhase.REVIEW, unassigned = true) }
        scroll("editor-unassigned")
        compose.onNodeWithTag("editor-publish").assertDoesNotExist()
        val latest = AdminInitialDraft("draft-alpha", 8, 1_800_000_000_000L)
        val chosen = AdminInitialDraft("draft-beta", 7, latest.savedAtMs - 1000)
        fun inventory(vararg drafts: AdminInitialDraft) = AdminEditorModel(device = "device-a", unassigned = true,
            phase = AdminEditorPhase.INVENTORY, initialDrafts = drafts.toList())
        compose.runOnIdle { state.value = inventory() }
        scroll("editor-unassigned")
        compose.onNodeWithTag("editor-unassigned").assertTextContains("в полной веб-панели", substring = true)
        compose.onNodeWithTag("editor-initial-open-0").assertDoesNotExist()
        val choices = inventory(latest, chosen)
        compose.runOnIdle { state.value = choices.withBusy(true) }
        scroll("editor-initial-open-0")
        compose.onNodeWithTag("editor-initial-open-0").assertIsNotEnabled()
        compose.runOnIdle { state.value = choices }
        scroll("editor-initial-id-0")
        compose.onNodeWithTag("editor-initial-id-0").assertTextEquals(latest.id)
        scroll("editor-initial-id-1")
        compose.onNodeWithTag("editor-initial-id-1").assertTextEquals(chosen.id)
        compose.onNodeWithTag("editor-initial-revision-1").assertTextEquals("Версия 7")
        val date = java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.MEDIUM)
        compose.onNodeWithTag("editor-initial-date-1").assertTextEquals("Сохранён " + date.format(java.util.Date(chosen.savedAtMs)))
        scroll("editor-initial-open-1")
        compose.runOnIdle { assertTrue(opened.isEmpty()) }
        compose.onNodeWithTag("editor-initial-open-1").assertIsEnabled()
            .assertContentDescriptionEquals("Открыть черновик draft-beta, версия 7")
            .performSemanticsAction(SemanticsActions.OnClick) { click -> click(); click() }
        scroll("editor-initial-open-0")
        compose.onNodeWithTag("editor-initial-open-0").assertIsNotEnabled()
        compose.runOnIdle {
            assertSame(chosen, opened.single())
            assertTrue(commands.isEmpty())
            state.value = firstAssignment(AdminEditorPhase.EDITING)
        }
        scroll("editor-initial-assignment")
        compose.onNodeWithTag("editor-initial-assignment").assertTextEquals("Первая конфигурация устройства")
        scroll("editor-page-input")
        input("{\"proposal\":\"first\"}")
        compose.onNodeWithTag("editor-page-input").assert(hasSetTextAction().not())
        scroll("editor-preview")
        compose.onNodeWithTag("editor-save-local").assertDoesNotExist()
        compose.onNodeWithTag("editor-save-draft").assertDoesNotExist()
        compose.onNodeWithTag("editor-promotion").assertDoesNotExist()
        compose.onNodeWithTag("editor-preview").assertIsEnabled().performClick()
        compose.onNodeWithTag("editor-preview").assertIsNotEnabled()
        compose.runOnIdle { state.value = firstAssignment(AdminEditorPhase.LOCAL_DIRTY, readOnly = true) }
        scroll("editor-preview")
        compose.onNodeWithTag("editor-preview").assertIsNotEnabled()
        compose.runOnIdle { state.value = firstAssignment(AdminEditorPhase.LOCAL_DIRTY) }
        scroll("editor-preview")
        compose.onNodeWithTag("editor-preview").assertIsEnabled().performClick()
        compose.runOnIdle { assertEquals(listOf("preview", "preview"), commands) }
    }

    @Test fun presentationModelOwnsBoundedPagesAndRejectsInvalidUtf16BeforeRendering() {
        val pages=mutableListOf("source");val recipients=mutableListOf("device-a")
        val value=AdminEditorModel(device="device-a",documentBinding="owned",pages=pages,recipients=recipients)
        pages[0]="changed";recipients.clear();assertEquals(listOf("source"),value.pages);assertEquals(listOf("device-a"),value.recipients)
        assertFalse(value.toString().contains("source"));assertFalse(AdminEditorParent("template","private-id",1).toString().contains("private-id"))
        assertThrows(UnsupportedOperationException::class.java){(value.pages as MutableList<*>).clear()}
        assertThrows(IllegalArgumentException::class.java){model(pages=List(65){"x"})}
        assertThrows(IllegalArgumentException::class.java){model(pages=listOf("x".repeat(8193)))}
        assertThrows(IllegalArgumentException::class.java){model(pages=listOf(0xd800.toChar().toString()))}
        assertThrows(IllegalArgumentException::class.java){model(pages=listOf(0xdc00.toChar().toString()))}
        assertNotNull(model(pages=listOf("x".repeat(8190)+"\uD83D\uDE00")))
        assertNotNull(AdminEditorModel(recipients=List(64){"device-$it"}))
        assertThrows(IllegalArgumentException::class.java){AdminEditorModel(recipients=List(65){"device-$it"})}
        assertThrows(IllegalArgumentException::class.java){AdminEditorModel(recipients=listOf("same","same"))}
        assertThrows(IllegalArgumentException::class.java){AdminEditorModel(parents=List(21){AdminEditorParent("template","p$it",1)})}
        assertThrows(IllegalArgumentException::class.java){AdminEditorModel(diffSummaries=List(65){"changed"})}
        assertThrows(IllegalArgumentException::class.java){AdminEditorModel(diffSummaries=listOf("x".repeat(513)))}
        assertThrows(IllegalArgumentException::class.java){AdminEditorModel(device="invalid/device")}
        assertThrows(IllegalArgumentException::class.java){AdminEditorModel(documentBinding="",pages=listOf("x"))}
        assertEquals(adminEditorErrorText("unknown"),adminEditorErrorText("private".repeat(1000)))
    }
}
