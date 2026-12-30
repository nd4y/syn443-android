package io.syn443.android

import android.os.SystemClock
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.*
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.text.AnnotatedString
import androidx.lifecycle.Lifecycle
import io.syn443.android.admin.*
import io.syn443.android.vpn.AdminEditorCoordinator.Command
import io.syn443.android.vpn.AdminEditorCoordinator.Kind
import io.syn443.identity.Identity
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.text.DateFormat
import java.util.Date
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** Actual AdminRoute and lifecycle in the disposable Compose host. Only an
 * immutable fake bridge is used: no Provider, account, keys, server or VPN work. */
class AdminEditorRouteTest {
    @get:Rule val compose=createAndroidComposeRule<ComponentActivity>()

    private class Bridge(private val emptyDevice:Boolean=false, private val withNeighbour:Boolean=false):AdminUiBridge {
        val device="synthetic-device"
        val commands=CopyOnWriteArrayList<Command>()
        val reads=CopyOnWriteArrayList<String>()
        val logins=AtomicInteger();val logouts=AtomicInteger();val cancelled=AtomicInteger();val webCalls=AtomicInteger()
        @Volatile var status=AdminUiStatus(8,AdminUiPhase.AUTHENTICATED)
        @Volatile var intercept:(suspend (Command)->AdminEditorModel)?=null
        @Volatile var cardDocument: AdminDocument? = null
        @Volatile private var saved=prepared()
        private fun prepared(phase:AdminEditorPhase=AdminEditorPhase.EDITING,pages:List<String> = listOf("{\"synthetic\":1}"),
            revision:Long=1,binding:String="document-1",review:String="",deadline:Long=0)=AdminEditorModel(
            device=device,privateDraftRevision=1,desiredHeadRevision=4,localRevision=revision,phase=phase,
            documentBinding=binding,pages=pages,parents=listOf(AdminEditorParent("template","synthetic-template",1)),
            reviewBinding=review,reviewDeadlineElapsed=deadline,
            recipients=if(review.isEmpty())emptyList() else listOf(device),
            diffSummaries=if(review.isEmpty())emptyList() else listOf("device: /synthetic (set)"))
        override suspend fun status():AdminUiStatus {reads+="status";return status}
        override suspend fun devices(generation:Long,after:String,prefix:String):AdminDevicesPage {
            check(generation==status.generation && after.isEmpty());reads+="devices"
            if(emptyDevice)return AdminDevicesPage(listOf(AdminDeviceRow(device,0,0,"Политика ещё не выдана")),"",1000)
            val revision = cardDocument?.publicationRef?.revision
                ?: if (withNeighbour && commands.any { it.kind == Kind.PUBLISH }) 5L else 4L
            val rows = listOf(AdminDeviceRow(device,4,revision,"Последний отчёт; соединение неизвестно"))
            return AdminDevicesPage(if (withNeighbour && prefix.isEmpty())
                rows + AdminDeviceRow("synthetic-second",3,3,"Отчёт второго устройства") else rows,"",1000)
        }
        override suspend fun document(generation:Long,action:AdminReadAction,target:String):AdminDocument {
            check(generation==status.generation && target==device);reads+=action.name
            if (action == AdminReadAction.CONFIGURATION) cardDocument?.let { return it }
            if(withNeighbour && action==AdminReadAction.CONFIGURATION && commands.any { it.kind==Kind.PUBLISH })
                return AdminDocument(listOf("synthetic revision 5"),"Желаемая ревизия 5")
            if(emptyDevice && action==AdminReadAction.CONFIGURATION)
                return AdminDocument(listOf("""{"state":"unassigned","revision":0}"""),"Конфигурация ещё не назначена.")
            return AdminDocument(listOf("synthetic read-only ${action.name}"),"Последний отчёт; текущее соединение неизвестно")
        }
        override suspend fun editor(generation:Long,command:Command):AdminEditorModel=withContext(Dispatchers.Default) {
            check(generation==status.generation);commands+=command
            intercept?.invoke(command)?:normal(command)
        }
        fun normal(command:Command):AdminEditorModel {
            check(command.device==device)
            if(command.kind!=Kind.OPEN)check(command.binding==saved.documentBinding && command.localRevision==saved.localRevision)
            saved=when(command.kind) {
                Kind.OPEN->if(saved.localRevision==0L)prepared() else prepared(pages=saved.pages,revision=saved.localRevision,binding=saved.documentBinding)
                Kind.SAVE_LOCAL->prepared(AdminEditorPhase.LOCAL_DIRTY,command.pages,saved.localRevision+1,"document-${saved.localRevision+1}")
                Kind.SAVE_DRAFT->prepared(pages=saved.pages,revision=saved.localRevision+1,binding="document-${saved.localRevision+1}")
                Kind.PREVIEW->prepared(AdminEditorPhase.REVIEW,saved.pages,saved.localRevision,saved.documentBinding,
                    "review-${saved.localRevision}",SystemClock.elapsedRealtime()+90_000)
                Kind.PUBLISH->{
                    check(command.reviewBinding==saved.reviewBinding && command.reviewDeadline==saved.reviewDeadlineElapsed)
                    prepared(AdminEditorPhase.PUBLISHED,saved.pages,saved.localRevision+1,"document-${saved.localRevision+1}")
                }
                Kind.CLOSE->AdminEditorModel()
                else->error("unexpected_editor_command")
            }
            return saved
        }
        override suspend fun login(generation:Long):Boolean {logins.incrementAndGet();return false}
        override suspend fun logout(generation:Long):Boolean {logouts.incrementAndGet();return false}
        override suspend fun browser(generation:Long):AdminBrowserLaunch=error("unexpected_browser")
        override suspend fun callback(raw:String) {error("unexpected_callback")}
        override suspend fun webPanel():String {
            webCalls.incrementAndGet()
            // Admit only the route intention; this fixture never opens CCT or a real URL.
            throw AdminUiFailure("UNAVAILABLE")
        }
    }
    private fun waitNode(tag:String) {
        compose.waitUntil(5000) {compose.onAllNodesWithTag(tag).fetchSemanticsNodes(atLeastOneRootRequired=false).isNotEmpty()}
    }
    private fun adminScroll(tag:String) {compose.onNodeWithTag("admin-content").performScrollToNode(hasTestTag(tag))}
    private fun editorScroll(tag:String) {compose.onNodeWithTag("editor-content").performScrollToNode(hasTestTag(tag))}
    private fun phase(text:String) {
        editorScroll("editor-phase")
        compose.waitUntil(5000) {
            val node=compose.onAllNodesWithTag("editor-phase").fetchSemanticsNodes(atLeastOneRootRequired=false).singleOrNull()
            node!=null && node.config.contains(SemanticsProperties.Text) && node.config[SemanticsProperties.Text].map {it.text}==listOf(text)
        }
    }
    private fun content(bridge:Bridge,mounted:State<Boolean>) {
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {if(mounted.value)AdminRoute(bridge)}}
    }
    private fun openCard(bridge: Bridge) {
        val tag="admin-device-${bridge.device}"
        // A title can precede the foreground status/page response. Wait for
        // the actual authorized row; scrolling never dispatches a command.
        compose.waitUntil(5000) {
            val containers=compose.onAllNodesWithTag("admin-content").fetchSemanticsNodes(atLeastOneRootRequired=false)
            if(containers.size!=1)false else {
                try {
                    adminScroll(tag)
                    val row=compose.onAllNodesWithTag(tag).fetchSemanticsNodes(atLeastOneRootRequired=false).singleOrNull()
                    row!=null && !row.config.contains(SemanticsProperties.Disabled)
                }catch(_:AssertionError) {false}
            }
        }
        compose.onNodeWithTag("admin-device-${bridge.device}").assertIsEnabled().performClick()
    }
    private fun open(bridge:Bridge,expectedPhase:String="Локальная копия готова к редактированию") {
        openCard(bridge)
        adminScroll("admin-edit-configuration");compose.onNodeWithTag("admin-edit-configuration").assertIsEnabled().performClick()
        waitNode("editor-title");phase(expectedPhase)
    }
    private fun assertInput(value:String) {
        editorScroll("editor-page-input")
        compose.onNodeWithTag("editor-page-input").assert(SemanticsMatcher.expectValue(SemanticsProperties.EditableText,AnnotatedString(value)))
    }
    private fun change(value:String) {
        editorScroll("editor-page-input");compose.onNodeWithTag("editor-page-input").performTextReplacement(value)
        assertInput(value)
        editorScroll("editor-dirty");compose.onNodeWithTag("editor-dirty").assertIsDisplayed()
    }
    private fun requestWebWithUnsavedInput() {
        editorScroll("editor-full-web")
        val button=compose.onNodeWithTag("editor-full-web").assertIsDisplayed().assertIsEnabled()
        val bounds=button.fetchSemanticsNode().boundsInRoot
        val viewport=compose.onNodeWithTag("editor-content").fetchSemanticsNode().boundsInRoot
        assertTrue("Web-panel action is outside the editor viewport",
            bounds.top>=viewport.top && bounds.bottom<=viewport.bottom)
        button.performClick()
        waitNode("editor-leave-confirm")
        compose.onNodeWithText("Оставить несохранённый ввод?").assertIsDisplayed()
        compose.onNodeWithTag("editor-leave-confirm").assertIsDisplayed().assertIsEnabled()
    }

    @Test fun explicitDeviceRestoreRequiresConfirmationAgainstTheDisplayedCard() {
        val bridge = Bridge()
        val owner = Identity.hash("synthetic-owner".toByteArray())
        val initial = AdminPublicationRef(bridge.device, 4L, "a".repeat(64))
        val current = AdminPublicationRef(bridge.device, 5L, "b".repeat(64))
        val proposal = """{"targetKind":"device","targetId":"synthetic-device","synthetic":"previous"}"""
        val document = AdminDocument(listOf("synthetic snapshot"), "Версия 4", initial, owner = owner)
        val restore = "admin-restore-device"
        val confirm = "admin-restore-confirm"
        val cancel = "admin-restore-cancel"
        bridge.intercept = { command ->
            check(command.kind == Kind.OPEN_RESTORE)
            AdminEditorModel(device = bridge.device, phase = AdminEditorPhase.EDITING, localRevision = 1,
                desiredHeadRevision = current.revision, documentBinding = Identity.hash(proposal.toByteArray()),
                pages = listOf(proposal))
        }

        val earliest = initial.copy(revision = 2L)
        val eligible = AdminUiModel(status = bridge.status, selected = bridge.device,
            configuration = document.copy(publicationRef = earliest), runtime = AdminDocument(listOf("runtime"), "VPN"))
        assertEquals(earliest, eligible.restoreReference())
        assertNull(eligible.copy(runtime = null).restoreReference())
        assertNull(eligible.copy(working = true).restoreReference())
        assertNull(eligible.copy(userFilter = AdminUserFilter(owner = Identity.hash("another-owner".toByteArray())))
            .restoreReference())

        // A visible, editable card is insufficient without matching publication and owner evidence.
        val ineligible = listOf(
            document.copy(publicationRef = null),
            document.copy(publicationRef = initial.copy(revision = 1), summary = "Версия 1"),
            document.copy(publicationRef = initial.copy(device = "synthetic-other")),
            document.copy(owner = ""),
            document.copy(owner = owner.dropLast(1) + "B"),
        )
        bridge.cardDocument = ineligible.first()
        content(bridge, mutableStateOf(true))
        openCard(bridge)
        for ((index, card) in ineligible.withIndex()) {
            if (index > 0) {
                bridge.cardDocument = card
                adminScroll("admin-card-refresh")
                compose.onNodeWithTag("admin-card-refresh").performClick()
            }
            adminScroll("admin-edit-configuration")
            compose.onNodeWithTag("admin-edit-configuration").assertIsEnabled()
            assertEquals(index + 1, bridge.reads.count { it == "CONFIGURATION" })
            assertEquals(index + 1, bridge.reads.count { it == "RUNTIME" })
            val matcher = hasTestTag(restore)
            val failure = assertThrows(AssertionError::class.java) {
                compose.onNodeWithTag("admin-content").performScrollToNode(matcher)
            }
            assertTrue(failure.message?.contains("No node found that matches ${matcher.description} in scrollable container") == true)
        }

        fun review(card: AdminDocument, revision: Long) {
            bridge.cardDocument = card
            adminScroll("admin-card-refresh")
            compose.onNodeWithTag("admin-card-refresh").performClick()
            adminScroll(restore)
            compose.onNodeWithTag(restore).assertIsEnabled().performClick()
            // The confirmation belongs to a separate dialog root, outside the inventory LazyColumn.
            waitNode(confirm)
            compose.onNode(isDialog()).assertExists()
            val dialog = hasAnyAncestor(isDialog())
            compose.onNode(hasTestTag(confirm) and dialog).assertIsEnabled().assertTextEquals("Создать локальный черновик")
            compose.onNode(hasTestTag(cancel) and dialog).assertIsEnabled().assertTextEquals("Отмена")
            for (line in listOf(
                "Устройство: " + bridge.device,
                "Текущая версия: " + revision,
                "Вернуть настройки из версии " + (revision - 1),
                "Переносятся только индивидуальные настройки. Общие правила, права и срок действия сохранятся.",
                "Будет создан локальный черновик. На устройстве ничего не изменится до отдельной публикации.",
            )) compose.onNode(hasText(line) and dialog).assertExists()
            compose.runOnIdle { assertTrue(bridge.commands.isEmpty()) }
        }

        review(document, initial.revision)
        compose.onNodeWithTag(cancel).performClick()
        compose.onNodeWithTag(confirm).assertDoesNotExist()
        compose.onNodeWithTag("editor-content").assertDoesNotExist()
        compose.runOnIdle { assertTrue(bridge.commands.isEmpty()) }

        review(document.copy(publicationRef = current, summary = "Версия 5"), current.revision)
        val before = bridge.reads.filterNot { it == "status" }
        assertEquals(ineligible.size + 2, before.count { it == "CONFIGURATION" })
        assertEquals(ineligible.size + 2, before.count { it == "RUNTIME" })
        compose.onNodeWithTag(confirm).performSemanticsAction(SemanticsActions.OnClick) { click ->
            click()
            click()
        }
        waitNode("editor-title")
        phase("Локальная копия готова к редактированию")
        compose.onNodeWithTag(confirm).assertDoesNotExist()
        editorScroll("editor-device")
        compose.onNodeWithTag("editor-device").assertTextEquals("Устройство: " + bridge.device)
        assertInput(proposal)
        compose.onNodeWithTag("editor-page-input").assert(hasSetTextAction())
        editorScroll("editor-close")
        compose.onNodeWithTag("editor-close").assertIsEnabled()
        compose.runOnIdle {
            assertEquals(listOf(Kind.OPEN_RESTORE), bridge.commands.map { it.kind })
            val sent = bridge.commands.single()
            assertEquals(bridge.device, sent.device)
            assertEquals(0L, sent.localRevision)
            assertEquals(AdminRestoreBinding.of(owner, current), sent.binding)
            assertNotEquals(AdminRestoreBinding.of(owner, initial), sent.binding)
            assertTrue(sent.pages.isEmpty() && sent.reviewBinding.isEmpty() && sent.reviewDeadline == 0L)
            assertTrue(sent.operationBinding.isEmpty() && sent.comparisonBinding.isEmpty())
            assertNull(sent.initialDraft)
            assertEquals(before, bridge.reads.filterNot { it == "status" })
            assertEquals(0, bridge.logins.get())
            assertEquals(0, bridge.logouts.get())
            assertEquals(0, bridge.webCalls.get())
        }
    }

    @Test fun routeReadsDeviceAndExplicitlySavesPreviewsAndConfirmsOneBoundPublication() {
        val bridge=Bridge(withNeighbour=true);content(bridge,mutableStateOf(true));open(bridge)
        compose.runOnIdle {
            assertEquals(listOf("CONFIGURATION","RUNTIME"),bridge.reads.filter {it in setOf("CONFIGURATION","RUNTIME")})
            assertEquals(listOf(Kind.OPEN),bridge.commands.map {it.kind})
        }
        change("{\"synthetic\":2}")
        editorScroll("editor-save-local");compose.onNodeWithTag("editor-save-local").assertIsEnabled().performClick()
        phase("Локальные изменения ещё не опубликованы")
        assertInput("{\"synthetic\":2}")
        editorScroll("editor-preview");compose.onNodeWithTag("editor-preview").assertIsEnabled().performClick()
        phase("Проверка готова; требуется подтверждение")
        editorScroll("editor-publish");compose.onNodeWithTag("editor-publish").assertIsEnabled().performClick()
        compose.onNodeWithTag("editor-confirm-dialog").assertIsDisplayed()
        compose.onNodeWithTag("editor-confirm-recipient-0").assertTextEquals(bridge.device)
        compose.runOnIdle {assertEquals(listOf(Kind.OPEN,Kind.SAVE_LOCAL,Kind.PREVIEW),bridge.commands.map {it.kind})}
        compose.onNodeWithTag("editor-confirm-publish").assertIsEnabled().performClick()
        phase("Получена квитанция публикации желаемой конфигурации")
        editorScroll("editor-published");compose.onNodeWithTag("editor-published").assertIsDisplayed()
        compose.runOnIdle {
            assertEquals(listOf(Kind.OPEN,Kind.SAVE_LOCAL,Kind.PREVIEW,Kind.PUBLISH),bridge.commands.map {it.kind})
            val local=bridge.commands[1];assertEquals("document-1",local.binding);assertEquals(1L,local.localRevision)
            assertEquals(listOf("{\"synthetic\":2}"),local.pages)
            val publish=bridge.commands.last();assertEquals("document-2",publish.binding);assertEquals(2L,publish.localRevision)
            assertEquals("review-2",publish.reviewBinding);assertTrue(publish.reviewDeadline>0)
            assertEquals(0,bridge.logins.get());assertEquals(0,bridge.logouts.get())
        }
        compose.onNodeWithTag("editor-confirm-dialog").assertDoesNotExist()
        editorScroll("editor-close");compose.onNodeWithTag("editor-close").performClick()
        compose.onNodeWithText("Закрыть локальную копию?").assertIsDisplayed()
        compose.runOnIdle {assertEquals(0,bridge.commands.count {it.kind==Kind.CLOSE})}
        compose.onNodeWithText("Продолжить работу").performClick()
        compose.runOnIdle {assertEquals(0,bridge.commands.count {it.kind==Kind.CLOSE})}
        editorScroll("editor-close");compose.onNodeWithTag("editor-close").performClick()
        compose.onNodeWithTag("editor-close-confirm").performClick()
        waitNode("admin-title")
        compose.onNodeWithTag("editor-content").assertDoesNotExist()
        compose.onNodeWithTag("editor-page-input").assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(listOf(Kind.OPEN,Kind.SAVE_LOCAL,Kind.PREVIEW,Kind.PUBLISH,Kind.CLOSE),bridge.commands.map {it.kind})
            assertEquals("document-3",bridge.commands.last().binding);assertEquals(3L,bridge.commands.last().localRevision)
            assertEquals(listOf("devices","CONFIGURATION","RUNTIME"),bridge.reads.filterNot {it=="status"})
        }
        adminScroll("admin-selected")
        compose.onNodeWithTag("admin-selected").assertTextEquals("Устройство: "+bridge.device)
        adminScroll("admin-config-unknown")
        compose.onNodeWithTag("admin-config-unknown").assertTextContains("Обновите карточку",substring=true)
        compose.onNodeWithTag("admin-edit-configuration").assertDoesNotExist()
        compose.onNodeWithTag("admin-config-summary").assertDoesNotExist()
        adminScroll("admin-runtime-unknown")
        compose.onNodeWithTag("admin-runtime-unknown").assertTextContains("Обновите карточку",substring=true)
        compose.onNodeWithTag("admin-runtime-summary").assertDoesNotExist()
        adminScroll("admin-device-${bridge.device}")
        compose.onNodeWithTag("admin-device-${bridge.device}").assert(hasText("Статус неизвестен. Обновите карточку."))
        adminScroll("admin-device-synthetic-second")
        compose.onNodeWithTag("admin-device-synthetic-second").assert(hasText("Отчёт второго устройства"))
        adminScroll("admin-card-refresh")
        compose.onNodeWithTag("admin-card-refresh").assertIsEnabled().performClick()
        adminScroll("admin-config-summary")
        compose.onNodeWithTag("admin-config-summary").assertTextEquals("Желаемая ревизия 5")
        adminScroll("admin-edit-configuration")
        compose.onNodeWithTag("admin-edit-configuration").assertIsEnabled()
        compose.runOnIdle {
            assertEquals(listOf("devices","CONFIGURATION","RUNTIME","devices","CONFIGURATION","RUNTIME"),
                bridge.reads.filterNot {it=="status"})
            assertEquals(listOf(Kind.OPEN,Kind.SAVE_LOCAL,Kind.PREVIEW,Kind.PUBLISH,Kind.CLOSE),bridge.commands.map {it.kind})
        }
        compose.onNodeWithTag("vpn-connect").assertDoesNotExist();compose.onNodeWithTag("vpn-disconnect").assertDoesNotExist()
    }

    @Test fun explicitFirstAssignmentOpensOnlyTheSelectedServerDraftWithoutPublishing() {
        val bridge=Bridge(emptyDevice=true)
        val drafts=listOf(AdminInitialDraft("draft-a",4,1_800_000_000_000L),AdminInitialDraft("draft-b",7,1_799_999_900_000L))
        val catalogBinding=Identity.hash("inventory".toByteArray())
        val proposal="""{"draftId":"draft-b","draftRevision":7}"""
        val proposalBinding=Identity.hash(proposal.toByteArray())
        bridge.intercept={command->
            check(command.device==bridge.device)
            when(command.kind) {
                Kind.OPEN->AdminEditorModel(device=bridge.device,unassigned=true,phase=AdminEditorPhase.INVENTORY,
                    documentBinding=catalogBinding,initialDrafts=drafts)
                Kind.OPEN_INITIAL->AdminEditorModel(device=bridge.device,unassigned=true,initialAssignment=true,
                    phase=AdminEditorPhase.EDITING,privateDraftRevision=checkNotNull(command.initialDraft).revision,
                    desiredHeadRevision=0,localRevision=1,documentBinding=proposalBinding,pages=listOf(proposal))
                Kind.CLOSE->AdminEditorModel()
                else->error("unexpected_editor_command")
            }
        }
        content(bridge,mutableStateOf(true));open(bridge,"Первое назначение")
        val date=DateFormat.getDateTimeInstance(DateFormat.SHORT,DateFormat.MEDIUM)
        drafts.forEachIndexed {index,draft->
            editorScroll("editor-initial-id-$index")
            compose.onNodeWithTag("editor-initial-id-$index").assertTextEquals(draft.id)
            editorScroll("editor-initial-revision-$index")
            compose.onNodeWithTag("editor-initial-revision-$index").assertTextEquals("Версия ${draft.revision}")
            editorScroll("editor-initial-date-$index")
            compose.onNodeWithTag("editor-initial-date-$index").assertTextEquals("Сохранён "+date.format(Date(draft.savedAtMs)))
            editorScroll("editor-initial-open-$index")
            compose.onNodeWithTag("editor-initial-open-$index").assertIsEnabled()
        }
        compose.runOnIdle {assertEquals(listOf(Kind.OPEN),bridge.commands.map {it.kind})}
        compose.onNodeWithTag("editor-initial-open-1").performClick()
        phase("Перед публикацией проверьте предложение на сервере.")
        editorScroll("editor-initial-assignment")
        compose.onNodeWithTag("editor-initial-assignment").assertTextContains("Первая конфигурация устройства",substring=true)
        editorScroll("editor-revisions");compose.onNodeWithTag("editor-revisions").assertTextEquals("Версия личного черновика 7")
        assertInput(proposal);compose.onNodeWithTag("editor-page-input").assert(hasSetTextAction().not())
        editorScroll("editor-preview");compose.onNodeWithTag("editor-preview").assertIsEnabled()
        compose.runOnIdle {
            assertEquals(listOf(Kind.OPEN,Kind.OPEN_INITIAL),bridge.commands.map {it.kind})
            val selected=bridge.commands.last()
            assertEquals(bridge.device,selected.device);assertEquals(catalogBinding,selected.binding)
            assertEquals(0L,selected.localRevision);assertTrue(selected.pages.isEmpty())
            val draft=checkNotNull(selected.initialDraft)
            assertEquals("draft-b",draft.id);assertEquals(7L,draft.revision);assertEquals(drafts[1].savedAtMs,draft.savedAtMs)
        }
        editorScroll("editor-close");compose.onNodeWithTag("editor-close").assertIsEnabled().performClick()
        waitNode("editor-close-confirm")
        compose.runOnIdle {assertEquals(listOf(Kind.OPEN,Kind.OPEN_INITIAL),bridge.commands.map {it.kind})}
        compose.onNodeWithTag("editor-close-confirm").performClick()
        waitNode("admin-title");adminScroll("admin-selected")
        compose.onNodeWithTag("admin-selected").assertTextEquals("Устройство: "+bridge.device)
        compose.onNodeWithTag("editor-content").assertDoesNotExist()
        adminScroll("admin-edit-configuration");compose.onNodeWithTag("admin-edit-configuration").assertIsEnabled()
        adminScroll("admin-config-summary");compose.onNodeWithTag("admin-config-summary").assertTextEquals("Конфигурация ещё не назначена.")
        compose.runOnIdle {
            assertEquals(listOf(Kind.OPEN,Kind.OPEN_INITIAL,Kind.CLOSE),bridge.commands.map {it.kind})
            val close=bridge.commands.last()
            assertEquals(proposalBinding,close.binding);assertEquals(1L,close.localRevision);assertNull(close.initialDraft)
            assertEquals(listOf("CONFIGURATION","RUNTIME"),bridge.reads.filter {it in setOf("CONFIGURATION","RUNTIME")})
            assertEquals(0,bridge.webCalls.get())
        }

        // A pending operation on a different device never belongs to this card.
        bridge.intercept = { command ->
            check(command.kind == Kind.OPEN && command.device == bridge.device)
            AdminEditorModel(device = bridge.device, phase = AdminEditorPhase.CONFLICT,
                readOnly = true, error = "OTHER_DRAFT_OPEN")
        }
        adminScroll("admin-edit-configuration")
        compose.onNodeWithTag("admin-edit-configuration").performClick()
        waitNode("editor-title")
        phase("Открыть черновик не удалось.")
        editorScroll("editor-device")
        compose.onNodeWithTag("editor-device").assertTextEquals("Устройство: "+bridge.device)
        compose.onNodeWithTag("editor-revisions").assertDoesNotExist()
        editorScroll("editor-error")
        compose.onNodeWithTag("editor-error").assertTextContains("для другого устройства", substring = true)
            .assertTextContains("в списке устройств", substring = true)
        editorScroll("editor-full-web")
        compose.onNodeWithTag("editor-full-web").assertIsEnabled()
        listOf("poll","check-outcome","retry-exact","close","comparison","rebase","page-input","no-document").forEach {
            compose.onNodeWithTag("editor-$it").assertDoesNotExist()
        }
        editorScroll("editor-back")
        compose.onNodeWithTag("editor-back").performClick()
        waitNode("admin-title")
        adminScroll("admin-selected")
        compose.onNodeWithTag("admin-selected").assertTextEquals("Устройство: "+bridge.device)

        // Reject even a misrouted worker reply before composing its body or actions.
        bridge.intercept = { command ->
            check(command.kind == Kind.OPEN && command.device == bridge.device)
            AdminEditorModel(device = "synthetic-other", phase = AdminEditorPhase.UNCERTAIN, localRevision = 1,
                documentBinding = "other-document", pages = listOf("other synthetic copy"))
        }
        adminScroll("admin-edit-configuration")
        compose.onNodeWithTag("admin-edit-configuration").performClick()
        waitNode("admin-error")
        compose.onNodeWithTag("admin-error").assertTextEquals(adminErrorText("INVALID_REPLY"))
        compose.onNodeWithTag("editor-content").assertDoesNotExist()
        adminScroll("admin-selected")
        compose.onNodeWithTag("admin-selected").assertTextEquals("Устройство: "+bridge.device)
        compose.runOnIdle {
            assertEquals(listOf(Kind.OPEN,Kind.OPEN_INITIAL,Kind.CLOSE,Kind.OPEN,Kind.OPEN), bridge.commands.map { it.kind })
            assertTrue(bridge.commands.all { it.device == bridge.device })
            assertEquals(0,bridge.webCalls.get())
        }
    }

    @Test fun stopRemovalAndHostRecreationClearUnsavedRamWithoutAutomaticEditorCommands() {
        val bridge=Bridge();val mounted=mutableStateOf(true);content(bridge,mounted);open(bridge)
        change("private unsaved input before back")
        editorScroll("editor-back");compose.onNodeWithTag("editor-back").performClick()
        compose.onNodeWithText("Оставить несохранённый ввод?").assertIsDisplayed()
        compose.onNodeWithText("Продолжить редактирование").performClick()
        assertInput("private unsaved input before back")
        editorScroll("editor-back");compose.onNodeWithTag("editor-back").performClick()
        compose.onNodeWithTag("editor-leave-confirm").performClick();waitNode("admin-title")
        compose.runOnIdle {assertEquals(listOf(Kind.OPEN),bridge.commands.map {it.kind})}
        open(bridge);assertInput("{\"synthetic\":1}")
        change("private unsaved input before stop")
        requestWebWithUnsavedInput()
        compose.runOnIdle {
            assertEquals(0,bridge.webCalls.get());assertEquals(listOf(Kind.OPEN,Kind.OPEN),bridge.commands.map {it.kind})
        }
        compose.onNodeWithText("Продолжить редактирование").performClick()
        assertInput("private unsaved input before stop")
        compose.runOnIdle {assertEquals(0,bridge.webCalls.get())}
        requestWebWithUnsavedInput()
        compose.runOnIdle {assertEquals(0,bridge.webCalls.get())}
        compose.onNodeWithTag("editor-leave-confirm").performClick()
        phase("Редактор временно недоступен")
        assertInput("private unsaved input before stop")
        compose.runOnIdle {
            assertEquals(1,bridge.webCalls.get());assertEquals(listOf(Kind.OPEN,Kind.OPEN),bridge.commands.map {it.kind})
        }
        val pagesBeforeStop=bridge.reads.count {it=="devices"}
        compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        compose.waitUntil(5000) {bridge.reads.count {it=="devices"}==pagesBeforeStop+1}
        waitNode("admin-title");compose.onNodeWithTag("editor-title").assertDoesNotExist()
        compose.runOnIdle {assertEquals(listOf(Kind.OPEN,Kind.OPEN),bridge.commands.map {it.kind})}
        open(bridge);assertInput("{\"synthetic\":1}");change("private unsaved input before removal")
        compose.runOnIdle {mounted.value=false}
        assertTrue(compose.onAllNodesWithTag("editor-title").fetchSemanticsNodes(atLeastOneRootRequired=false).isEmpty())
        compose.runOnIdle {mounted.value=true}
        waitNode("admin-title");open(bridge);assertInput("{\"synthetic\":1}")
        change("private unsaved input before recreation")
        compose.activityRule.scenario.recreate()
        // A new disposable host explicitly installs the fake route. No production
        // activity, saved-state payload or controller/provider is involved.
        compose.activityRule.scenario.onActivity {activity->activity.setContent {
            MaterialTheme(colorScheme=darkColorScheme()) {AdminRoute(bridge)}
        }}
        waitNode("admin-title");compose.onNodeWithTag("editor-title").assertDoesNotExist()
        compose.runOnIdle {assertEquals(listOf(Kind.OPEN,Kind.OPEN,Kind.OPEN,Kind.OPEN),bridge.commands.map {it.kind})}
        open(bridge);assertInput("{\"synthetic\":1}")
        compose.runOnIdle {
            assertEquals(5,bridge.commands.size);assertTrue(bridge.commands.all {it.kind==Kind.OPEN})
            assertEquals(1,bridge.webCalls.get())
            assertEquals(0,bridge.logins.get());assertEquals(0,bridge.logouts.get())
        }
    }

    @Test fun busyPreviewBlocksDuplicatesAndStopCancelsItBeforeLateResultCanReopenEditor() {
        val bridge=Bridge();val held=CompletableDeferred<AdminEditorModel>()
        bridge.intercept={command->if(command.kind==Kind.PREVIEW)try {held.await()}catch(error:CancellationException) {
            bridge.cancelled.incrementAndGet();throw error
        } else bridge.normal(command)}
        content(bridge,mutableStateOf(true));open(bridge)
        editorScroll("editor-preview");compose.onNodeWithTag("editor-preview").performClick()
        compose.waitUntil(5000) {bridge.commands.count {it.kind==Kind.PREVIEW}==1}
        editorScroll("editor-preview");compose.onNodeWithTag("editor-preview").assertIsNotEnabled()
        editorScroll("editor-save-draft");compose.onNodeWithTag("editor-save-draft").assertIsNotEnabled()
        editorScroll("editor-back");compose.onNodeWithTag("editor-back").assertIsNotEnabled()
        compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        compose.waitUntil(5000) {bridge.cancelled.get()==1}
        held.complete(AdminEditorModel(device=bridge.device,phase=AdminEditorPhase.REVIEW,documentBinding="late-document",
            pages=listOf("late private body"),reviewBinding="late-review",reviewDeadlineElapsed=SystemClock.elapsedRealtime()+90_000,
            recipients=listOf(bridge.device)))
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        waitNode("admin-title");compose.onNodeWithTag("editor-title").assertDoesNotExist()
        compose.onNodeWithText("late private body").assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(listOf(Kind.OPEN,Kind.PREVIEW),bridge.commands.map {it.kind})
            assertEquals(0,bridge.logins.get());assertEquals(0,bridge.logouts.get())
        }
    }

    @Test fun finiteEditorErrorPreservesDisplayAndReauthenticationClearsPrivilegedRamWithoutAutoLogin() {
        val bridge=Bridge();val reauthenticate=AtomicBoolean(false)
        bridge.intercept={command->if(command.kind==Kind.PREVIEW)
            throw AdminUiFailure(if(reauthenticate.get())"REAUTHENTICATE" else "synthetic-private-error-value")
            else bridge.normal(command)}
        content(bridge,mutableStateOf(true));open(bridge)
        editorScroll("editor-preview");compose.onNodeWithTag("editor-preview").performClick()
        phase("Редактор временно недоступен")
        editorScroll("editor-error");compose.onNodeWithTag("editor-error").assertTextEquals(adminEditorErrorText("synthetic-private-error-value"))
        compose.onNodeWithText("synthetic-private-error-value").assertDoesNotExist()
        assertInput("{\"synthetic\":1}")
        editorScroll("editor-back");compose.onNodeWithTag("editor-back").performClick();waitNode("admin-title")
        compose.runOnIdle {reauthenticate.set(true)}
        open(bridge)
        editorScroll("editor-preview");compose.onNodeWithTag("editor-preview").performClick()
        waitNode("admin-title");compose.onNodeWithTag("admin-status").assertTextEquals("Административная сессия истекла. Войдите снова.")
        adminScroll("admin-login");compose.onNodeWithTag("admin-login").assertIsEnabled()
        compose.onNodeWithTag("editor-page-input").assertDoesNotExist();compose.onNodeWithTag("editor-title").assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(listOf(Kind.OPEN,Kind.PREVIEW,Kind.OPEN,Kind.PREVIEW),bridge.commands.map {it.kind})
            assertEquals(0,bridge.logins.get());assertEquals(0,bridge.logouts.get())
        }
    }
}
