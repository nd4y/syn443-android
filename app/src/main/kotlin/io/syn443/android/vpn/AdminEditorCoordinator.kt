package io.syn443.android.vpn

import android.os.Looper
import io.syn443.android.admin.*
import io.syn443.identity.*
import io.syn443.policy.Policy
import org.json.JSONObject
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** Sole controller worker's private editor state. No executor, credentials,
 * network implementation or authority survives here. Durable pending bytes are
 * conservative: cancellation/unknown replies never make them safe to replace. */
internal class AdminEditorCoordinator(private val storeFactory:()->AdminEditorStore,
    private val boot:()->Int,private val elapsed:()->Long,private val promotionStoreFactory:(()->AdminEditorStore)?=null) {
    enum class Kind { OPEN, OPEN_INITIAL, OPEN_RESTORE, SAVE_LOCAL, SAVE_DRAFT, PREVIEW, PUBLISH, POLL, RETRY_EXACT, CHECK_OUTCOME, SEAL_PENDING, COMPARE, REBASE, CLOSE }
    class Command(val kind:Kind,val device:String="",val binding:String="",val localRevision:Long=0,
        pages:List<String> = emptyList(),val reviewBinding:String="",val reviewDeadline:Long=0,val comparisonBinding:String="",val operationBinding:String="",
        val initialDraft: AdminInitialDraft? = null) {
        init {
            require((kind == Kind.OPEN_INITIAL) == (initialDraft != null))
            if (initialDraft != null || kind == Kind.OPEN_RESTORE) {
                require(AdminWire.id.matches(device) && editorDigest(binding) && localRevision == 0L)
                require(pages.isEmpty() && reviewBinding.isEmpty() && reviewDeadline == 0L &&
                    comparisonBinding.isEmpty() && operationBinding.isEmpty())
            }
        }
        val pages:List<String> = Collections.unmodifiableList(ArrayList(pages))
        override fun toString()="AdminEditorCommand([redacted])"
    }
    enum class ComparisonKind { LOAD, PAGE, DETAIL, RESOLVE }
    class ComparisonCommand(val kind:ComparisonKind,val device:String,val documentBinding:String,val localRevision:Long,
        val comparisonBinding:String="",val section:AdminComparisonSection=AdminComparisonSection.CONFLICTS,val offset:Int=0,
        val rowId:String="",val side:AdminComparisonSide=AdminComparisonSide.BASE,val page:Int=0,val choice:String="") {
        override fun toString()="AdminComparisonCommand([redacted])"
    }
    class PromotionCommand(val device: String, val documentBinding: String, val localRevision: Long,
                           val kind: AdminPromotionTargetKind, val target: String) {
        override fun toString() = "AdminPromotionCommand([redacted])"
    }
    class PromotionDraftCommand(val device:String,val documentBinding:String,val localRevision:Long,
                                val reviewBinding:String="",val reviewDeadline:Long=0,val sealBinding:String="") {
        val save get()=reviewBinding.isNotEmpty()
        override fun toString()="AdminPromotionDraftCommand([redacted])"
    }
    interface Access {
        fun ownership():AdminLayerOwnership
        fun action(request:AdminLayerRequest):AdminLayerReply
        fun configurationRequestVersion():Int=1
        fun promotionPrepareSupported(): Boolean = false
        fun promotionDraftCreateVersion():Int? = null
        fun preparePromotion(request: AdminLayerRequest): AdminPromotionPrepared = throw AdminException(AdminFailure.ACCESS_DENIED)
        fun promotionDraftAction(request:AdminLayerRequest):AdminLayerReply = throw AdminException(AdminFailure.ACCESS_DENIED)
        fun promotionDraftLookup(request:AdminOperationRequest):AdminOperationReceipt = throw AdminException(AdminFailure.ACCESS_DENIED)
        fun reconcile(request:AdminOperationRequest):AdminOperationReceipt=throw AdminException(AdminFailure.TRANSPORT)
        /** Immutable screen epoch, permanently false after dismissal. Its
         * callback may run on transport workers and must only read memory. */
        fun trialForeground(): (() -> Boolean)? = null
        fun localTrialSupported(device: String): Boolean = false
        fun reviewDeadline(preview:AdminLayerPreview):Long
        fun check()
    }
    private class Failure(val code:String):Exception(code)
    private val store by lazy(storeFactory)
    private val promotionStore by lazy {promotionStoreFactory?.invoke()}
    private class PromotionReview(val identity:AdminLayerOwnership,val source:AdminEditorRecord,val document:String,
                                  val binding:String,val until:Long,val operation:AdminLayerRequest,val proposal:AdminLayerProposal)
    private var promotionReview:PromotionReview?=null
    private class PromotionSeal(val identity:AdminLayerOwnership,val document:String,val destination:AdminEditorRecord,
                                val binding:String,val issued:Long,val until:Long)
    private var promotionSeal:PromotionSeal?=null
    private class LocalDraftValidation(val owner:AdminEditorOwner,val session:AdminLayerOwnership)
    private var record:AdminEditorRecord?=null
    private var localValidation:LocalDraftValidation?=null
    private var base:AdminLayerInventory?=null
    private var head:AdminLayerInventory?=null
    private var savedRevision:Long?=null
    private var dirty=true
    private var publishedRevision=0L
    private var phase=AdminEditorPhase.INVENTORY
    private var error=""
    private var ownedService=""
    private var ownedActor=""
    private var ownedOrigin=""
    private var ownedBoot=-1
    private var ownedSessionUntil=-1L
    private var lastElapsed=-1L
    private var activeOperation:AdminLayerRequest?=null
    private var preview:AdminLayerPreview?=null
    private var trialOwner: AdminLayerOwnership? = null
    private var trialObserved: AtomicLong? = null
    private var trialSpent = AtomicBoolean(true)
    private var trialOffered = false
    private var reviewBinding=""
    private var reviewDeadline=0L
    private var reviewBoot=-1
    private var reviewDocument=""
    private var recipients=emptyList<String>()
    private var diffs=emptyList<String>()
    private var operationOutcome=""
    private var sealBinding=""
    private class ComparisonCache(val comparison:AdminLayerComparison?,val diff:AdminLayerDiff?,val current:AdminLayerInventory,val currentFacts:String,val baseRevision:Long,
        val saved:Long,val localRevision:Long,val document:String,val proposalHash:String,val service:String,val actor:String,val origin:String,
        val boot:Int,val sessionUntil:Long,val binding:String,val readOnly:Boolean,val review:String="",val reviewDeadline:Long=0)
    private class PreparedDiff(val diff:AdminLayerDiff,val proposalHash:String,val current:AdminLayerInventory,val saved:Long)
    private var comparisonCache:ComparisonCache?=null
    private var preparedDiff:PreparedDiff?=null
    // A list is valid for one foreground selection. Its binding is independent
    // of draft IDs, which may be reused by an administrator on another screen.
    private class InitialChoices(val inventory: AdminLayerInventory, val session: AdminLayerOwnership,
        val drafts: List<AdminInitialDraft>, val binding: String = Identity.random())
    private var initialChoices: InitialChoices? = null
    private var initialAssignment = false
    private var otherDraftTarget = ""

    // The device ID and exact proposal are already in the encrypted record.
    // Bind the owner and the save instant across process death as well.
    private fun initialBinding(current: AdminLayerInventory, savedAtMs: Long): String =
        Identity.hash(("syn443.admin-editor.initial.v1\u0000" + current.device + "\u0000" +
            ownerOf(current) + "\u0000" + savedAtMs).toByteArray(Charsets.UTF_8))

    private fun otherDraft(device: String) {
        clearRam()
        otherDraftTarget = device
        phase = AdminEditorPhase.CONFLICT
        error = "OTHER_DRAFT_OPEN"
    }

    private fun ownerOf(inventory: AdminLayerInventory) = JSONObject(inventory.wireJson()).getString("owner")

    private fun listInitial(inventory: AdminLayerInventory, access: Access) {
        val list = remote(AdminLayerControl.listDrafts("device", inventory.device, Identity.random()), access)
            as? AdminLayerDraftList ?: fail("INVALID_REPLY")
        if (list.targetKind != "device" || list.targetId != inventory.device) fail("INVALID_REPLY")
        val rows = list.drafts.map { AdminInitialDraft(it.id, it.revision, it.savedAtMs) }
        initialChoices = if (rows.isEmpty()) null else InitialChoices(inventory, admitted(access), rows)
        phase = AdminEditorPhase.INVENTORY
    }

    private fun initialDiff(inventory: AdminLayerInventory, draft: AdminLayerDraft,
        expectedId: String, revision: Long, access: Access): AdminLayerDiff {
        if (inventory.revision != 0L || inventory.currentRevision != 0L || draft.id != expectedId ||
            draft.revision != revision || draft.proposal.approvalUntilMs <= admitted(access).time.upperMs)
            fail("INITIAL_DRAFT_CHANGED")
        return try {
            AdminLayerInitial.diff(inventory, draft.proposal, expectedId, revision)
        } catch (_: AdminException) {
            fail("INITIAL_DRAFT_UNSUPPORTED")
        }
    }

    private fun getInitial(id: String, device: String, access: Access): AdminLayerDraft =
        remote(AdminLayerControl.getDraft(id, "device", device, Identity.random()), access)
            as? AdminLayerDraft ?: fail("INVALID_REPLY")

    private fun openInitial(command: Command, access: Access) {
        val listing = initialChoices ?: fail("INITIAL_DRAFT_CHANGED")
        initialChoices = null
        val row = checkNotNull(command.initialDraft)
        if (phase != AdminEditorPhase.INVENTORY || record != null || head !== listing.inventory ||
            command.device != listing.inventory.device || command.binding != listing.binding ||
            listing.drafts.none { it.id == row.id && it.revision == row.revision && it.savedAtMs == row.savedAtMs })
            fail("INITIAL_DRAFT_CHANGED")
        if (!listing.session.sameLocalSession(admitted(access))) fail("REAUTHENTICATE")
        val draft = getInitial(row.id, command.device, access)
        if (draft.savedAtMs != row.savedAtMs) fail("INITIAL_DRAFT_CHANGED")
        val current = currentInventory(command.device, access)
        if (ownerOf(current) != ownerOf(listing.inventory)) fail("INITIAL_DRAFT_CHANGED")
        initialDiff(current, draft, row.id, row.revision, access)
        val owned = admitted(access)
        if (!listing.session.sameLocalSession(owned)) fail("REAUTHENTICATE")
        val owner = AdminEditorOwner(owned.serviceHash, owned.actor, current.device, row.id)
        val bytes = draft.proposal.wireJson().toByteArray(Charsets.UTF_8)
        try {
            // create checks the encrypted slot under lock. Never displace a
            // different draft or a pending operation, even after a late read.
            record = store.create(owner, bytes, initialBinding(current, draft.savedAtMs))
        } finally {
            bytes.fill(0)
        }
        initialAssignment = true
        head = current
        base = current
        savedRevision = row.revision
        dirty = false
        localValidation = null
        phase = AdminEditorPhase.EDITING
    }

    // Re-read both objects before preview and again at confirmation. A changed
    // head has no revision-zero history to fetch or rebase onto.
    private fun checkInitialCopy(current: AdminLayerInventory, draft: AdminLayerDraft,
        candidate: AdminLayerProposal, access: Access): PreparedDiff {
        val r = checkNotNull(record)
        if (current.device != r.owner.deviceId || current.revision != 0L ||
            r.initialBinding != initialBinding(current, draft.savedAtMs) ||
            draft.proposal.wireJson() != text() || candidate.wireJson() != text()) fail("INITIAL_DRAFT_CHANGED")
        val diff = initialDiff(current, draft, r.owner.draftId, candidate.draftRevision, access)
        sameStoredRecord(r, access)
        base = current
        savedRevision = draft.revision
        dirty = false
        return PreparedDiff(diff, proposalHash(), current, draft.revision)
    }

    private fun verifyInitial(access: Access, candidate: AdminLayerProposal): PreparedDiff {
        val r = checkNotNull(record)
        val owned = admitted(access)
        sameStoredRecord(r, access)
        val current = currentInventory(r.owner.deviceId, access)
        head = current
        if (current.revision != 0L) fail("INITIAL_DRAFT_CHANGED")
        val draft = getInitial(r.owner.draftId, current.device, access)
        val result = checkInitialCopy(current, draft, candidate, access)
        if (!owned.sameLocalSession(admitted(access))) fail("REAUTHENTICATE")
        return result
    }

    private fun verifyDeviceRecipient(checked: AdminLayerPreview, current: AdminLayerInventory) {
        val recipients = JSONObject(checked.wireJson()).getJSONObject("preview").getJSONArray("recipients")
        if (recipients.length() != 1) fail("INVALID_REPLY")
        val row = recipients.getJSONObject(0)
        if (row.getString("device") != current.device || row.getString("owner") != ownerOf(current) ||
            row.getLong("baseRevision") != current.revision || row.getString("baseHash") != current.hash) fail("INVALID_REPLY")
    }

    private fun recoverInitial(current: AdminLayerInventory, saved: AdminLayerDraft?, candidate: AdminLayerProposal, access: Access) {
        localValidation = null
        if (current.revision != 0L || saved == null || dirty || savedRevision != candidate.draftRevision)
            fail("INITIAL_DRAFT_CHANGED")
        checkInitialCopy(current, saved, candidate, access)
        phase = AdminEditorPhase.EDITING
    }
    private fun worker() {
        if(Looper.myLooper()==Looper.getMainLooper() || Thread.currentThread().name.startsWith("Binder:"))
            throw AdminEditorStorageException(AdminEditorStorageFailure.WRONG_THREAD)
    }
    private fun fail(code:String):Nothing=throw Failure(code)
    // A queued preview must still belong to the session that requested it.
    // These markers are independent of publication and are never journaled.
    private fun revokeTrialPreview() {
        trialOffered = false
        trialSpent.set(true)
        trialObserved?.set(-1)
        trialObserved = null
        trialOwner = null
    }

    /** Read the exact reviewed copy without refreshing a token, extending its
     * deadline, changing the editor or issuing any configuration request. */
    fun captureTrialPreview(
        documentBinding: String, localRevision: Long, reviewBinding: String, reviewDeadline: Long, access: Access,
    ): AdminTrialPreview? {
        worker()
        val checked = preview ?: return null
        val owner = trialOwner ?: return null
        val observed = trialObserved ?: return null
        val selected = record ?: return null
        val compared = comparisonCache ?: return null
        if (phase != AdminEditorPhase.REVIEW || initialAssignment || checked.replayOnly || selected.pending != null ||
            selected.closed || selected.initialBinding.isNotEmpty() || this.reviewBinding != reviewBinding || this.reviewDeadline != reviewDeadline ||
            reviewDocument != documentBinding || localRevision != selected.revision || !compared.readOnly ||
            compared.review != reviewBinding || compared.reviewDeadline != reviewDeadline ||
            compared.document != documentBinding || compared.localRevision != localRevision ||
            recipients != listOf(selected.owner.deviceId)) return null
        return try {
            val foreground = access.trialForeground() ?: return null
            val result = AdminTrialPreview(checked, owner, reviewDeadline, observed, trialSpent, elapsed, foreground)
            if (!result.current()) return null
            fun checkOwner() {
                access.check()
                val current = access.ownership()
                access.check()
                val now = elapsed()
                require(owner.sameLocalSession(current) && owner.legacyServiceHash == current.legacyServiceHash &&
                    current.bootCount == reviewBoot && boot() == reviewBoot && now >= lastElapsed &&
                    current.observedElapsedMs in owner.observedElapsedMs..now &&
                    current.time.lowerMs >= owner.time.lowerMs && current.time.upperMs >= owner.time.upperMs &&
                    current.time.upperMs < minOf(checked.expiresAtMs, Math.addExact(checked.issuedAtMs, 90_000L)))
            }
            checkOwner()
            require(this.documentBinding() == documentBinding && proposalHash() == compared.proposalHash &&
                compared.current.device == selected.owner.deviceId && compared.current.revision > 0)
            val target = JSONObject(checked.wireJson()).getJSONObject("preview")
            require(target.getString("targetKind") == "device" && target.getString("targetId") == selected.owner.deviceId &&
                target.getString("actor") == owner.actor && target.getString("origin") == owner.apiOrigin)
            verifyDeviceRecipient(checked, compared.current)
            require(store.load(selected.owner) == selected)
            checkOwner()
            result.takeIf { trialObserved === observed && it.current() }
        } catch (_: Exception) {
            if (trialObserved === observed) revokeTrialPreview()
            null
        }
    }

    /** Only the reviewed document may spend a positive service capability.
     * Capture alone conveys no authority to start a check. */
    fun trialAvailable(review: AdminTrialPreview): Boolean {
        worker()
        return trialOffered && !trialSpent.get() && preview === review.preview &&
            trialOwner === review.owner && review.current()
    }

    private fun clearReview() {revokeTrialPreview();preview=null;reviewBinding="";reviewDeadline=0;reviewBoot=-1;reviewDocument="";recipients=emptyList();diffs=emptyList()}
    private fun clearComparison() {revokeTrialPreview();comparisonCache=null;preparedDiff=null}
    private fun clearOutcome() {operationOutcome="";sealBinding=""}
    private fun clearRam() {initialChoices=null;initialAssignment=false;otherDraftTarget="";record=null;base=null;head=null;savedRevision=null;dirty=true;publishedRevision=0;activeOperation=null;localValidation=null;promotionReview=null;promotionSeal=null;clearReview();clearComparison();clearOutcome();ownedService="";ownedActor="";ownedOrigin="";ownedBoot=-1;ownedSessionUntil=-1;lastElapsed=-1}
    private fun admitted(access:Access):AdminLayerOwnership {
        val owned = try {
            access.check()
            access.ownership().also { access.check() }
        } catch (failure: Exception) {
            revokeTrialPreview()
            throw failure
        }
        val now=elapsed()
        if(owned.bootCount!=boot() || now<owned.observedElapsedMs || now>=owned.sessionUntilElapsedMs || now<0 || now<lastElapsed) {
            revokeTrialPreview()
            fail("REAUTHENTICATE")
        }
        trialOwner?.let {
            if (!it.sameLocalSession(owned) || it.legacyServiceHash != owned.legacyServiceHash ||
                reviewDeadline > 0 && now >= reviewDeadline) revokeTrialPreview()
        }
        if(ownedService.isNotEmpty() && (owned.serviceHash!=ownedService || owned.actor!=ownedActor || owned.apiOrigin!=ownedOrigin || owned.bootCount!=ownedBoot)) {
            clearRam();fail("REAUTHENTICATE")
        }
        if(localValidation?.session?.sameLocalSession(owned)==false) {
            localValidation=null
            if(localRecoveryOnly()) {
                clearRam()
                fail("REAUTHENTICATE")
            }
        }
        if(ownedSessionUntil>=0 && ownedSessionUntil!=owned.sessionUntilElapsedMs){initialChoices=null;clearReview();clearComparison();clearOutcome();activeOperation=null}
        ownedSessionUntil=owned.sessionUntilElapsedMs
        ownedService=owned.serviceHash;ownedActor=owned.actor;ownedOrigin=owned.apiOrigin;ownedBoot=owned.bootCount;lastElapsed=now
        return owned
    }
    private fun remote(request:AdminLayerRequest,access:Access):AdminLayerReply {
        admitted(access);val reply=access.action(request);admitted(access);return reply
    }
    private fun mutationVersion(access:Access):Int {
        admitted(access);val version=access.configurationRequestVersion();admitted(access)
        if(version !in 1..2)fail("INVALID_REPLY")
        return version
    }
    private fun text():String {
        val bytes=record?.proposal ?:return ""
        return try {Policy.utf8(bytes)}finally {bytes.fill(0)}
    }
    private fun documentBinding():String {
        val r=record ?:return ""
        val bytes=r.proposal
        return try {Identity.hash(("syn443.admin-editor.document.v1\u0000"+r.owner.serviceHash+"\u0000"+r.owner.actor+"\u0000"+
            r.owner.deviceId+"\u0000"+r.owner.draftId+"\u0000"+r.revision+"\u0000"+Identity.hash(bytes)).toByteArray(Charsets.UTF_8))}
        finally {bytes.fill(0)}
    }
    private fun selected(command:Command):AdminEditorRecord {
        val r=record ?:fail("UNAVAILABLE")
        if(command.binding!=documentBinding() || command.localRevision!=r.revision || command.device!=r.owner.deviceId)fail("CONFLICT")
        return r
    }
    private fun proposal():AdminLayerProposal=try {AdminLayerControl.proposal(text())}catch(_:Exception){fail("INVALID_PROPOSAL")}
    private fun currentInventory(device:String,access:Access)=remote(AdminLayerControl.inventory(device,Identity.random()),access) as? AdminLayerInventory ?:fail("INVALID_REPLY")
    private fun scope(proposal:AdminLayerProposal,r:AdminEditorRecord):JSONObject {
        if(proposal.draftId!=r.owner.draftId || proposal.targetKind!="device" || proposal.targetId!=r.owner.deviceId)fail("INVALID_PROPOSAL")
        val bundles=JSONObject(proposal.wireJson()).getJSONArray("bundles")
        if(bundles.length()!=1)fail("INVALID_PROPOSAL")
        return bundles.getJSONObject(0).also {if(it.getString("device")!=r.owner.deviceId)fail("INVALID_PROPOSAL")}
    }

    fun promotion(command: PromotionCommand, access: Access): AdminPromotionView {
        worker()
        promotionSeal=null
        promotionReview=null
        access.check()
        val captured = record ?: throw AdminException(AdminFailure.CONFLICT)
        val currentProposal = proposal()
        val source = AdminLayerControl.promotionSource(currentProposal) ?: throw AdminException(AdminFailure.INVALID_CONFIGURATION)
        val inventory = base ?: throw AdminException(AdminFailure.CONFLICT)
        val currentHead = head ?: throw AdminException(AdminFailure.CONFLICT)
        if (!canPreparePromotion(currentProposal) || command.device != source.device || command.device != captured.owner.deviceId ||
            command.localRevision != captured.revision || command.documentBinding != documentBinding() ||
            source.draftId != captured.owner.draftId || inventory.revision != source.baseRevision ||
            currentHead.revision != source.baseRevision || inventory.hash != source.baseHash || currentHead.hash != source.baseHash)
            throw AdminException(AdminFailure.CONFLICT)
        scope(currentProposal, captured)
        val layers = JSONObject(inventory.wireJson()).getJSONArray("layers")
        if ((0 until layers.length()).none {
            val row = layers.getJSONObject(it)
            row.getString("kind") == command.kind.wire && row.getString("id") == command.target
        }) throw AdminException(AdminFailure.ACCESS_DENIED)
        fun currentOwner()=promotionOwner(captured,command.device,command.documentBinding,command.localRevision,access)
        val owner = currentOwner()
        val supported = access.promotionPrepareSupported()
        if (!owner.sameLocalSession(currentOwner())) throw AdminException(AdminFailure.REAUTHENTICATE)
        if (!supported) return AdminPromotionView.Unsupported
        val request = AdminLayerControl.preparePromotion(source, command.kind, command.target,
            Identity.random(), owner.actor, owner.apiOrigin, Identity.random())
        val prepared = access.preparePromotion(request)
        val version = if(promotionStore!=null)access.promotionDraftCreateVersion() else null
        val latest = currentOwner()
        if (!owner.sameLocalSession(latest)) throw AdminException(AdminFailure.REAUTHENTICATE)
        if (latest.time.upperMs >= prepared.expiresAtMs || prepared.proposal.mode != inventory.mode ||
            prepared.proposal.approvalUntilMs != inventory.approvalUntilMs)
            throw AdminException(AdminFailure.INVALID_REPLY)
        val remaining = prepared.expiresAtMs - latest.time.upperMs
        val deadline = minOf(Math.addExact(latest.observedElapsedMs, remaining), latest.sessionUntilElapsedMs)
        if (remaining > 180_000 || deadline <= elapsed()) throw AdminException(AdminFailure.INVALID_REPLY)
        val operation=version?.let {AdminLayerControl.savePromotionDraft(prepared,owner.actor,owner.apiOrigin,Identity.random(),it)}
        val binding=if(operation==null)"" else {
            Identity.random().also {
                promotionReview=PromotionReview(latest,captured,command.documentBinding,it,deadline,operation,prepared.proposal)
            }
        }
        return AdminPromotionView.Prepared(command.kind, command.target, source.strategy, deadline,
            prepared.recipients.map { AdminPromotionView.Recipient(it.device, it.before, it.after) },binding)
    }

    private fun promotionOwner(selected:AdminEditorRecord,device:String,binding:String,revision:Long,access:Access):AdminLayerOwnership {
        access.check()
        val owner=access.ownership()
        val now=elapsed()
        if(owner.serviceHash!=selected.owner.serviceHash || owner.actor!=selected.owner.actor ||
            owner.apiOrigin!=ownedOrigin || owner.bootCount!=boot() ||
            now<owner.observedElapsedMs || now>=owner.sessionUntilElapsedMs)
            throw AdminException(AdminFailure.REAUTHENTICATE)
        if(record!=selected || device!=selected.owner.deviceId || binding!=documentBinding() ||
            revision!=selected.revision || store.load(selected.owner)!=selected)
            throw AdminException(AdminFailure.CONFLICT)
        access.check()
        return owner
    }

    fun promotionDraft(command:PromotionDraftCommand,access:Access):AdminPromotionDraftResult {
        worker()
        // A failed or cancelled confirmation also consumes the one-shot lookup.
        val prior=promotionSeal
        promotionSeal=null
        val seal=if(command.sealBinding.isEmpty())null else {
            if(command.save || command.reviewDeadline!=0L || prior==null || prior.binding!=command.sealBinding ||
                prior.document!=command.documentBinding)throw AdminException(AdminFailure.CONFLICT)
            promotionReview=null
            prior
        }
        val destination=promotionStore ?: throw AdminException(AdminFailure.ACCESS_DENIED)
        val source=record ?: throw AdminException(AdminFailure.CONFLICT)
        fun currentOwner()=promotionOwner(source,command.device,command.documentBinding,command.localRevision,access)
        val identity=currentOwner()
        val existing=destination.recoverOwned(identity.serviceHash,identity.actor)
        if(!command.save)return lookupPromotionDraft(command,identity,existing,destination,access,seal,::currentOwner)

        val review=promotionReview ?: throw AdminException(AdminFailure.CONFLICT)
        fun current() {
            if(record!=review.source || command.documentBinding!=review.document || review.binding!=command.reviewBinding ||
                command.reviewDeadline!=review.until || elapsed()>=review.until ||
                !review.identity.sameLocalSession(currentOwner()) || !canPreparePromotion(proposal()))
                throw AdminException(AdminFailure.CONFLICT)
        }
        current()
        val owned=review.source.owner.copy(draftId=review.proposal.draftId)
        val operation=review.operation
        val body=operation.bodyBytes()
        val replay=AdminLayerControl.replayContext(operation,identity.actor,identity.apiOrigin)
        val proposal=review.proposal.wireJson().toByteArray(Charsets.UTF_8)
        try {
            val saved=if(existing?.pending!=null) {
                val pending=existing.pending
                val original=pending.body
                val originalContext=pending.replayContext
                try {
                    if(existing.owner!=owned || pending.requestId!=operation.requestId || !original.contentEquals(body) ||
                        !originalContext.contentEquals(replay))return AdminPromotionDraftResult(AdminPromotionDraftStatus.OTHER_PENDING)
                } finally {original.fill(0);originalContext.fill(0)}
                existing
            } else {
                if(existing?.owner==owned)throw AdminException(AdminFailure.CONFLICT)
                current()
                destination.createPromotionPending(owned,proposal,operation.requestId,body,replay)
            }
            current()
            val reply=access.promotionDraftAction(operation) as? AdminLayerDraft ?: throw AdminException(AdminFailure.INVALID_REPLY)
            current()
            if(!AdminLayerControl.matchesPromotionDraft(operation,reply))throw AdminException(AdminFailure.INVALID_REPLY)
            resolvePromotionDraft(destination,saved,reply)
            promotionReview=null
            return AdminPromotionDraftResult(AdminPromotionDraftStatus.SAVED)
        } finally {body.fill(0);replay.fill(0);proposal.fill(0)}
    }

    private fun lookupPromotionDraft(command:PromotionDraftCommand,identity:AdminLayerOwnership,existing:AdminEditorRecord?,
                                     destination:AdminEditorStore,access:Access,seal:PromotionSeal?,
                                     currentOwner:()->AdminLayerOwnership):AdminPromotionDraftResult {
        val device=command.device
        if(seal!=null && (existing!=seal.destination || !seal.identity.sameLocalSession(identity)))
            throw AdminException(AdminFailure.CONFLICT)
        // An older completed draft on this device says nothing about a subsequent attempt.
        if(existing==null || existing.owner.deviceId!=device || existing.pending==null)
            return AdminPromotionDraftResult(AdminPromotionDraftStatus.ABSENT)
        val pending=existing.pending
        val body=pending.body
        val replay=pending.replayContext
        val owned=existing.proposal
        val proposal:AdminLayerProposal
        val original=try {
            proposal=AdminLayerControl.proposal(Policy.utf8(owned))
            AdminLayerControl.restoreRequest(body,replay,proposal.wireJson(),identity.actor,identity.apiOrigin)
        } finally {body.fill(0);replay.fill(0);owned.fill(0)}
        if(proposal.draftId!=existing.owner.draftId || original.requestId!=pending.requestId ||
            AdminLayerControl.promotionDraftSource(original)?.device!=device)
            throw AdminException(AdminFailure.INVALID_REPLY)
        fun current() {
            if(!identity.sameLocalSession(currentOwner()))throw AdminException(AdminFailure.REAUTHENTICATE)
            if(destination.load(existing.owner)!=existing)throw AdminException(AdminFailure.CONFLICT)
        }
        val request=AdminOperationReconcile.request(original,identity.actor,identity.apiOrigin,Identity.random(),
            if(seal==null)AdminOperationIntent.LOOKUP else AdminOperationIntent.SEAL_IF_ABSENT)
        current()
        val result=if(seal==null)access.promotionDraftLookup(request) else {
            if(request.originalVersion!=2 || elapsed() !in seal.issued until seal.until)
                throw AdminException(AdminFailure.CONFLICT)
            access.reconcile(request)
        }
        current()
        if(result.requestId!=pending.requestId || result.bodyHash!=pending.bodySha256)
            throw AdminException(AdminFailure.INVALID_REPLY)
        val status=when(result.outcome) {
            AdminOperationOutcome.UNKNOWN->{
                if(seal==null && request.originalVersion==2) {
                    val now=elapsed()
                    val until=minOf(Math.addExact(now,60_000L),identity.sessionUntilElapsedMs)
                    if(now>=identity.observedElapsedMs && now<until)
                        promotionSeal=PromotionSeal(identity,command.documentBinding,existing,Identity.random(),now,until)
                }
                AdminPromotionDraftStatus.UNKNOWN
            }
            AdminOperationOutcome.RECORDED_RESULT_UNAVAILABLE->AdminPromotionDraftStatus.RESULT_UNAVAILABLE
            AdminOperationOutcome.NO_EFFECT->{
                destination.closePromotionWithoutEffect(existing,pending.requestId,pending.bodySha256)
                promotionReview=null
                AdminPromotionDraftStatus.NO_EFFECT
            }
            AdminOperationOutcome.RECORDED->{
                val get=AdminLayerControl.getDraft(proposal.draftId,proposal.targetKind,proposal.targetId,Identity.random())
                val reply=access.promotionDraftAction(get) as? AdminLayerDraft ?: throw AdminException(AdminFailure.INVALID_REPLY)
                current()
                if(!AdminLayerControl.matchesPromotionDraft(original,reply))return AdminPromotionDraftResult(AdminPromotionDraftStatus.RESULT_UNAVAILABLE)
                resolvePromotionDraft(destination,existing,reply)
                promotionReview=null
                AdminPromotionDraftStatus.SAVED
            }
        }
        return AdminPromotionDraftResult(status,promotionSeal?.binding.orEmpty())
    }

    private fun resolvePromotionDraft(destination:AdminEditorStore,record:AdminEditorRecord,reply:AdminLayerDraft) {
        val pending=checkNotNull(record.pending)
        val verified=reply.proposal.wireJson().toByteArray(Charsets.UTF_8)
        try {destination.resolve(record,pending.requestId,pending.bodySha256,verified)} finally {verified.fill(0)}
    }

    private fun canPreparePromotion(proposal: AdminLayerProposal?): Boolean =
        !initialAssignment && proposal != null && phase == AdminEditorPhase.EDITING && !dirty && record?.pending == null &&
            savedRevision == proposal.draftRevision && AdminLayerControl.promotionSource(proposal) != null
    private fun capturedBase(proposal:AdminLayerProposal,access:Access):AdminLayerInventory {
        val r=checkNotNull(record);val bundle=scope(proposal,r)
        val revision=bundle.getLong("baseRevision");val hash=bundle.getString("baseHash")
        base?.let {if(it.device==r.owner.deviceId && it.revision==revision && it.hash==hash)return it}
        val current=head?.takeIf {it.device==r.owner.deviceId} ?:currentInventory(r.owner.deviceId,access).also {head=it}
        if (revision == 0L && current.revision != 0L) fail("INITIAL_DRAFT_CHANGED")
        val captured=if(current.revision==revision && current.hash==hash)current else
            remote(AdminLayerControl.history(r.owner.deviceId,revision,hash,Identity.random()),access) as? AdminLayerInventory ?:fail("INVALID_REPLY")
        base=captured
        return captured
    }
    private fun loadSavedRevision(access:Access):AdminLayerDraft? {
        val r=checkNotNull(record)
        // The server reads LIMIT65 and rejects >64. A successful complete list
        // establishes absence; ACCESS_DENIED from getDraft alone never does.
        val list=remote(AdminLayerControl.listDrafts("device",r.owner.deviceId,Identity.random()),access) as? AdminLayerDraftList ?:fail("INVALID_REPLY")
        val row=list.drafts.singleOrNull {it.id==r.owner.draftId}
        if(row==null){savedRevision=0;dirty=true;return null}
        val saved=remote(AdminLayerControl.getDraft(row.id,"device",r.owner.deviceId,Identity.random()),access) as? AdminLayerDraft ?:fail("INVALID_REPLY")
        if(saved.revision!=row.revision || initialAssignment && saved.savedAtMs!=row.savedAtMs)fail("CONFLICT")
        savedRevision=saved.revision;dirty=text()!=saved.proposal.wireJson()
        return saved
    }
    // Preparing a restore never displaces a local edit, a pending request, or
    // an uncertain operation. The only write here is an encrypted local create.
    private fun openRestore(command: Command, access: Access) {
        clearRam()
        val starting = admitted(access)
        fun authorize(): AdminLayerOwnership = admitted(access).also {
            if (!starting.sameLocalSession(it)) fail("REAUTHENTICATE")
        }
        try {
            val existing = store.recoverOwned(starting.serviceHash, starting.actor)
            if (existing != null) {
                if (existing.owner.deviceId != command.device) otherDraft(command.device)
                else fail("RESTORE_IN_USE")
                return
            }
        } catch (e: AdminEditorStorageException) {
            // A prior, closed slot may have a different owner. Only create()
            // can distinguish a tombstone without reading that owner's data.
            if (e.reason != AdminEditorStorageFailure.OWNER_MISMATCH) throw e
        }
        fun checkVisible(current: AdminLayerInventory) {
            val owner = ownerOf(current)
            if (!editorDigest(owner) || current.device != command.device || current.historical ||
                current.revision < 2 || current.revision != current.currentRevision ||
                current.approvalUntilMs <= authorize().time.upperMs ||
                AdminRestoreBinding.of(owner, AdminPublicationRef(current.device, current.revision, current.hash)) != command.binding)
                fail("RESTORE_CHANGED")
        }
        authorize()
        val before = currentInventory(command.device, access)
        checkVisible(before)
        val history = remote(AdminLayerControl.restoreHead(before.device, before.revision, before.hash, Identity.random()),
            access) as? AdminLayerInventory ?: fail("INVALID_REPLY")
        authorize()
        if (history.device != before.device || ownerOf(history) != ownerOf(before) ||
            history.revision != before.revision || history.currentRevision != before.revision || history.hash != before.hash)
            fail("RESTORE_CHANGED")
        val previous = history.previous ?: fail("INVALID_REPLY")
        val prior = remote(AdminLayerControl.history(previous.device, previous.revision, previous.hash, Identity.random()),
            access) as? AdminLayerInventory ?: fail("INVALID_REPLY")
        authorize()
        // Reading the immutable pair does not establish that it is still the
        // latest pair. Read current authority again before local projection.
        val current = currentInventory(command.device, access)
        checkVisible(current)
        val draftId = "mobile-" + Identity.random()
        val upper = authorize().time.upperMs
        val proposal = try {
            AdminLayerRestore.device(current, history, prior, draftId, upper)
        } catch (error: AdminException) {
            when (error.reason) {
                AdminFailure.CONFLICT -> fail("RESTORE_CHANGED")
                AdminFailure.INVALID_REPLY -> fail("RESTORE_UNSUPPORTED")
                else -> throw error
            }
        }
        val bytes = proposal.wireJson().toByteArray(Charsets.UTF_8)
        try {
            val owner = AdminEditorOwner(starting.serviceHash, starting.actor, command.device, draftId)
            if (authorize().time.upperMs >= current.approvalUntilMs) fail("RESTORE_CHANGED")
            record = try {
                store.create(owner, bytes)
            } catch (e: AdminEditorStorageException) {
                if (e.reason == AdminEditorStorageFailure.ALREADY_EXISTS) fail("RESTORE_IN_USE")
                throw e
            }
            authorize()
        } finally {
            bytes.fill(0)
        }
        head = current
        base = current
        savedRevision = 0
        dirty = true
        phase = AdminEditorPhase.EDITING
    }

    private fun open(command:Command,access:Access) {
        require(command.device.matches(Regex("[A-Za-z0-9_-]{1,64}")))
        clearReview();clearComparison();activeOperation=null;publishedRevision=0
        val owned=admitted(access)
        if (command.binding.isNotEmpty() && AdminWire.id.matches(command.device) && record?.owner?.let { it.deviceId != command.device } == true) {
            otherDraft(command.device)
            return
        }
        val expected=if(command.binding.isNotEmpty())selected(command) else null
        record=null;base=null;head=null;savedRevision=null;dirty=true
        initialChoices=null;initialAssignment=false;otherDraftTarget=""
        val recovered=try {store.recoverOwned(owned.serviceHash,owned.actor,owned.legacyServiceHash)}catch(e:AdminEditorStorageException) {
            // A foreign owner is opaque. Only explicit create below may ask the
            // Store to consume a closed tombstone; active records remain intact.
            if(e.reason!=AdminEditorStorageFailure.OWNER_MISMATCH)throw e
            null
        }
        admitted(access)
        if(recovered?.owner!=localValidation?.owner)localValidation=null
        if(expected!=null && recovered!=expected)fail("CONFLICT")
        if(recovered!=null) {
            if (recovered.owner.deviceId != command.device) {
                otherDraft(command.device)
                return
            }
            record=recovered;base=null;head=null;savedRevision=null;dirty=true
            initialAssignment=recovered.initialBinding.isNotEmpty()
            if(initialAssignment)localValidation=null
            if(recovered.pending!=null){localValidation=null;phase=AdminEditorPhase.UNCERTAIN;return}
            try {
                head=currentInventory(command.device,access)
                val saved=loadSavedRevision(access)
                val candidate=try {proposal()}catch(_:Failure){phase=AdminEditorPhase.LOCAL_DIRTY;error="INVALID_PROPOSAL";return}
                if(initialAssignment) {
                    recoverInitial(checkNotNull(head),saved,candidate,access)
                    return
                }
                val captured=capturedBase(candidate,access)
                val revalidated=admitted(access)
                localValidation=if(owned.sameLocalSession(revalidated))LocalDraftValidation(recovered.owner,revalidated) else null
                phase=if(captured.revision!=head?.revision || captured.hash!=head?.hash)AdminEditorPhase.CONFLICT else if(dirty)AdminEditorPhase.LOCAL_DIRTY else AdminEditorPhase.EDITING
            } catch(e:AdminException) {
                if(e.reason!=AdminFailure.TRANSPORT || localValidation?.owner!=recovered.owner) {
                    clearRam()
                    throw e
                }
                val current=admitted(access)
                if(localValidation?.session?.sameLocalSession(current)!=true) {
                    clearRam()
                    throw e
                }
                base=null
                head=null
                savedRevision=null
                dirty=true
                phase=AdminEditorPhase.LOCAL_OFFLINE
            }
            return
        }
        record=null;base=null;head=currentInventory(command.device,access);savedRevision=null
        val current=checkNotNull(head)
        if(current.revision==0L){listInitial(current,access);return}
        val draftId="mobile-"+Identity.random()
        val candidate=AdminLayerControl.newDeviceDraft(current,draftId,current.approvalUntilMs)
        val owner=AdminEditorOwner(owned.serviceHash,owned.actor,command.device,draftId)
        val bytes=candidate.wireJson().toByteArray(Charsets.UTF_8)
        try {
            record=try {store.create(owner,bytes)}catch(e:AdminEditorStorageException) {
                if(e.reason==AdminEditorStorageFailure.ALREADY_EXISTS)fail("ACCESS_DENIED")
                throw e
            }
            admitted(access)
        }finally {bytes.fill(0)}
        base=current;savedRevision=0;dirty=true;phase=AdminEditorPhase.EDITING
    }
    private fun persistPrepared(candidate:AdminLayerProposal,access:Access) {
        if(candidate.wireJson()==text())return
        val bytes=candidate.wireJson().toByteArray(Charsets.UTF_8)
        try {access.check();record=store.edit(checkNotNull(record),bytes);admitted(access)}finally {bytes.fill(0)}
    }
    private fun prepared(access:Access,forSave:Boolean):AdminLayerProposal {
        if(record?.pending!=null)fail("PENDING")
        val candidate=proposal();val captured=capturedBase(candidate,access)
        if(head?.let {it.revision!=captured.revision || it.hash!=captured.hash}==true)fail("CONFLICT")
        if(savedRevision==null)loadSavedRevision(access)
        val saved=checkNotNull(savedRevision)
        val expected=if(!forSave && !dirty && saved>0)saved-1 else saved
        val result=AdminLayerControl.prepareDeviceDraft(captured,candidate,checkNotNull(record).owner.draftId,expected)
        persistPrepared(result,access)
        return result
    }
    private fun pending(request:AdminLayerRequest,access:Access) {
        clearOutcome()
        localValidation=null
        comparisonCache=null
        if(request.action!=AdminLayerAction.PREVIEW)preparedDiff=null
        val r=checkNotNull(record);val body=request.bodyBytes();val replay=AdminLayerControl.replayContext(request,ownedActor,ownedOrigin)
        val action=when(request.action) {
            AdminLayerAction.DRAFT_PUT->"layers.draft.put";AdminLayerAction.DRAFT_DISCARD->"layers.draft.discard"
            AdminLayerAction.PREVIEW->"preview.request";AdminLayerAction.PUBLISH->"publish";else->fail("INVALID_REPLY")
        }
        try {admitted(access);record=store.preparePending(r,action,request.requestId,body,replay);admitted(access);activeOperation=request}
        finally {body.fill(0);replay.fill(0)}
    }
    private fun restore(access:Access):AdminLayerRequest {
        admitted(access);val r=checkNotNull(record);val p=r.pending ?:fail("UNAVAILABLE")
        val bytes=p.body;val replay=p.replayContext
        return try {
            val retained=activeOperation
            if(retained!=null && retained.requestId==p.requestId && retained.bodyBytes().contentEquals(bytes) &&
                AdminLayerControl.replayContext(retained,ownedActor,ownedOrigin).contentEquals(replay))return retained
            AdminLayerControl.restoreRequest(bytes,replay,text(),ownedActor,ownedOrigin).also {
            val short=when(it.action){AdminLayerAction.DRAFT_PUT->"layers.draft.put";AdminLayerAction.DRAFT_DISCARD->"layers.draft.discard";AdminLayerAction.PREVIEW->"preview.request";AdminLayerAction.PUBLISH->"publish";else->fail("INVALID_REPLY")}
            if(short!=p.action || it.requestId!=p.requestId)fail("INVALID_REPLY")
        }}finally {bytes.fill(0);replay.fill(0)}
    }
    private fun resolve(proposal:String,access:Access) {
        val r=checkNotNull(record);val p=r.pending ?:fail("UNAVAILABLE");val bytes=proposal.toByteArray(Charsets.UTF_8)
        try {admitted(access);record=store.resolve(r,p.requestId,p.bodySha256,bytes);admitted(access);activeOperation=null}finally {bytes.fill(0)}
    }
    private fun operationBinding():String {
        val r=record ?:return "";val p=r.pending ?:return ""
        return Identity.hash(("syn443.admin-editor.operation.v1\u0000"+documentBinding()+"\u0000"+p.action+"\u0000"+p.requestId+"\u0000"+
            p.bodySha256+"\u0000"+ownedService+"\u0000"+ownedActor+"\u0000"+ownedOrigin+"\u0000"+ownedBoot+"\u0000"+ownedSessionUntil).toByteArray(Charsets.UTF_8))
    }
    private fun readCurrentAfterAcknowledgement(access:Access) {
        clearReview();clearComparison();activeOperation=null;sealBinding="";dirty=true;savedRevision=null;base=null;head=null
        val r=checkNotNull(record)
        head=currentInventory(r.owner.deviceId,access)
        val saved=loadSavedRevision(access)
        val candidate=proposal()
        if(initialAssignment) {
            recoverInitial(checkNotNull(head),saved,candidate,access)
            error="REVIEW_REQUIRED"
            return
        }
        val original=capturedBase(candidate,access)
        phase=if(head?.let {it.revision!=original.revision || it.hash!=original.hash}==true)AdminEditorPhase.CONFLICT else AdminEditorPhase.LOCAL_DIRTY
        error=if(phase==AdminEditorPhase.CONFLICT)"CONFIGURATION_CONFLICT" else "REVIEW_REQUIRED"
    }
    private fun checkOutcome(command:Command,seal:Boolean,access:Access) {
        val captured=checkNotNull(record);val p=captured.pending ?:fail("UNAVAILABLE")
        admitted(access)
        val binding=operationBinding()
        if(command.operationBinding!=binding || binding.isEmpty())fail("CONFLICT")
        if(seal && (sealBinding!=binding || operationOutcome!="UNKNOWN"))fail("OUTCOME_CHECK_REQUIRED")
        sameStoredRecord(captured,access)
        val restored=restore(access)
        val request=AdminOperationReconcile.request(restored,ownedActor,ownedOrigin,Identity.random(),
            if(seal)AdminOperationIntent.SEAL_IF_ABSENT else AdminOperationIntent.LOOKUP)
        if(seal && request.originalVersion!=2)fail("OUTCOME_CHECK_REQUIRED")
        clearReview();clearComparison();sealBinding=""
        val reply=access.reconcile(request);val owned=admitted(access)
        sameStoredRecord(captured,access)
        if(record!=captured || operationBinding()!=binding || reply.requestId!=p.requestId || reply.bodyHash!=p.bodySha256)fail("CONFLICT")
        // Every historical poll from this point keeps the replay-only context,
        // even when this process still remembers the original fresh request.
        activeOperation=request.original
        operationOutcome=reply.outcome.name
        when(reply.outcome) {
            AdminOperationOutcome.UNKNOWN->{
                phase=AdminEditorPhase.UNCERTAIN;error="OUTCOME_UNKNOWN"
                if(request.originalVersion==2)sealBinding=binding
            }
            AdminOperationOutcome.NO_EFFECT->{resolve(text(),access);readCurrentAfterAcknowledgement(access)}
            AdminOperationOutcome.RECORDED_RESULT_UNAVAILABLE->{phase=AdminEditorPhase.UNCERTAIN;error="RESULT_UNAVAILABLE"}
            AdminOperationOutcome.RECORDED->{
                val job=reply.job
                when {
                    job==null->{resolve(text(),access);readCurrentAfterAcknowledgement(access)}
                    job.state==AdminOperationJobState.LEGACY_APPLIED->{phase=AdminEditorPhase.UNCERTAIN;error="RESULT_UNAVAILABLE"}
                    job.state in setOf(AdminOperationJobState.QUEUED,AdminOperationJobState.RUNNING)->{phase=AdminEditorPhase.UNCERTAIN;error="BUSY"}
                    else->{val historical=AdminOperationReconcile.historicalJob(request,reply,owned.time) ?:fail("INVALID_REPLY")
                        admitted(access);sameStoredRecord(captured,access);result(historical,access)
                        if(!initialAssignment && phase!=AdminEditorPhase.PUBLISHED){dirty=true;savedRevision=null}
                    }
                }
            }
        }
    }
    private fun result(reply:AdminLayerReply,access:Access) {
        when(reply) {
            is AdminLayerDraft->{resolve(reply.proposal.wireJson(),access);savedRevision=reply.revision;dirty=false;phase=AdminEditorPhase.EDITING}
            is AdminLayerDiscarded->{resolve(text(),access);record=store.close(checkNotNull(record));admitted(access);clearRam();phase=AdminEditorPhase.INVENTORY}
            is AdminLayerJob->when(reply.state) {
                "queued","running"->{phase=AdminEditorPhase.UNCERTAIN;error="BUSY"}
                "ready"->{
                    val checked=reply.preview ?:fail("INVALID_REPLY")
                    resolve(text(),access)
                    if (checked.replayOnly && initialAssignment) readCurrentAfterAcknowledgement(access)
                    else if(checked.replayOnly){clearReview();clearComparison();phase=AdminEditorPhase.LOCAL_DIRTY;error="REVIEW_REQUIRED"}
                    else {
                        val prepared = preparedDiff
                        if (prepared == null || prepared.proposalHash != proposalHash()) fail("REVIEW_REQUIRED")
                        verifyDeviceRecipient(checked, prepared.current)
                        val deadline=access.reviewDeadline(checked);val owned=admitted(access)
                        if(deadline<=elapsed() || deadline>owned.sessionUntilElapsedMs)fail("REVIEW_EXPIRED")
                        preview=checked;reviewDeadline=deadline;reviewBoot=boot();reviewDocument=documentBinding()
                        reviewBinding=Identity.hash(("syn443.admin-editor.review.v1\u0000"+checked.previewId+"\u0000"+Identity.hash(checked.ticket.toByteArray(Charsets.UTF_8))+"\u0000"+reviewDocument+"\u0000"+reviewBoot+"\u0000"+deadline).toByteArray(Charsets.UTF_8))
                        val recipientsJson=JSONObject(checked.wireJson()).getJSONObject("preview").getJSONArray("recipients")
                        recipients=(0 until recipientsJson.length()).map {recipientsJson.getJSONObject(it).getString("device")}
                        diffs=if(initialAssignment)listOf("Первое назначение. Проверьте все параметры нового плана.") else overrideSummary()
                        phase=AdminEditorPhase.REVIEW
                        comparisonCache=cache(null,prepared.diff,prepared.current,prepared.saved,owned,true,reviewBinding,deadline)
                        if (!initialAssignment && trialOwner != null) {
                            trialOwner = owned
                            trialObserved = AtomicLong(owned.observedElapsedMs)
                            trialSpent = AtomicBoolean(false)
                            val device = prepared.current.device
                            if (recipients == listOf(device) && prepared.current.revision > 0) {
                                // Failure of this optional read cannot replace the successful
                                // preview, renew a session, or authorize an ordinary write.
                                val offered = try { access.localTrialSupported(device) } catch (_: Exception) { false }
                                val after = admitted(access)
                                trialOffered = offered && trialOwner === owned && owned.sameLocalSession(after) &&
                                    owned.legacyServiceHash == after.legacyServiceHash && elapsed() < deadline
                            }
                        }
                        preparedDiff=null
                    }
                }
                "published"->{
                    val revision=reply.heads.singleOrNull {it.device==record?.owner?.deviceId}?.revision ?:fail("INVALID_REPLY")
                    resolve(text(),access);publishedRevision=revision;clearReview();clearComparison();phase=AdminEditorPhase.PUBLISHED;error=""
                }
                "rejected","expired","cancelled"->{
                    resolve(text(),access);clearReview();clearComparison()
                    phase=if(reply.error=="configuration_conflict")AdminEditorPhase.CONFLICT else AdminEditorPhase.LOCAL_DIRTY
                    if (initialAssignment && head == null && reply.error !in setOf("configuration_conflict","configuration_denied")) {
                        readCurrentAfterAcknowledgement(access)
                    }
                    error=when(reply.error) {
                        "configuration_conflict"->"CONFIGURATION_CONFLICT"
                        "configuration_denied"->"ACCESS_DENIED"
                        "unsupported"->"UNSUPPORTED_CHAIN"
                        "deadline_or_retry_limit"->"REVIEW_EXPIRED"
                        ""->"REVIEW_REQUIRED"
                        else->"INVALID_REPLY"
                    }
                    if (initialAssignment && error == "ACCESS_DENIED") {
                        clearRam()
                        phase=AdminEditorPhase.UNAVAILABLE
                    }
                }
                else->fail("INVALID_REPLY")
            }
            else->fail("INVALID_REPLY")
        }
    }
    private fun overrideSummary():List<String> {
        val rows=JSONObject(proposal().wireJson()).getJSONArray("bundles").getJSONObject(0).getJSONArray("layers")
        val all=ArrayList<String>()
        for(i in 0 until rows.length()) {
            val layer=rows.getJSONObject(i);if(layer.getString("kind") !in setOf("device","local"))continue
            val changes=layer.optJSONArray("changes") ?:continue
            for(j in 0 until changes.length()){val c=changes.getJSONObject(j);all+="${layer.getString("kind")}: ${c.getString("path")} (${c.getString("operation")})"}
        }
        return if(all.size<=64)all else all.take(63)+"Ещё ${all.size-63} переопределений; сверяйте полное предложение."
    }
    private fun proposalHash()=Identity.hash(text().toByteArray(Charsets.UTF_8))
    private fun cache(value:AdminLayerComparison?,diff:AdminLayerDiff?,current:AdminLayerInventory,saved:Long,owned:AdminLayerOwnership,
        readOnly:Boolean,review:String="",deadline:Long=0):ComparisonCache {
        val r=checkNotNull(record);require(r.pending==null)
        val document=documentBinding();val hash=proposalHash()
        val resolutions=value?.conflicts?.sortedBy {it.id}?.joinToString("\u0000"){it.id+"="+(it.resolution?.choice?:"")}?:""
        val bodyHash=value?.proposal?.let {Identity.hash(it.wireJson().toByteArray(Charsets.UTF_8))}?:hash
        val facts=if(readOnly)Identity.hash(current.wireJson().toByteArray(Charsets.UTF_8)) else AdminLayerComparison.configurationBinding(current)
        val source=value?.binding?:Identity.hash(("prepared-diff\u0000"+hash+"\u0000"+facts+"\u0000"+checkNotNull(diff).beforeJson()+"\u0000"+diff.afterJson()).toByteArray(Charsets.UTF_8))
        val binding=Identity.hash(("syn443.admin-editor.comparison.v1\u0000"+source+"\u0000"+resolutions+"\u0000"+bodyHash+"\u0000"+
            document+"\u0000"+r.revision+"\u0000"+owned.serviceHash+"\u0000"+owned.actor+"\u0000"+owned.apiOrigin+"\u0000"+owned.bootCount+"\u0000"+
            owned.sessionUntilElapsedMs+"\u0000"+readOnly+"\u0000"+review+"\u0000"+deadline).toByteArray(Charsets.UTF_8))
        return ComparisonCache(value,diff,current,facts,base?.revision?:current.revision,saved,r.revision,document,hash,owned.serviceHash,owned.actor,owned.apiOrigin,
            owned.bootCount,owned.sessionUntilElapsedMs,binding,readOnly,review,deadline)
    }
    private fun sameStoredRecord(expected:AdminEditorRecord,access:Access) {
        val actual=store.load(expected.owner);admitted(access)
        if(actual!=expected){clearComparison();fail("COMPARISON_STALE")}
    }
    private fun currentComparison(access:Access):ComparisonCache {
        val owned=admitted(access);val c=comparisonCache ?:fail("COMPARISON_STALE")
        val r=record ?:fail("COMPARISON_STALE")
        if(r.pending!=null || r.revision!=c.localRevision || documentBinding()!=c.document || proposalHash()!=c.proposalHash ||
            owned.serviceHash!=c.service || owned.actor!=c.actor || owned.apiOrigin!=c.origin || owned.bootCount!=c.boot || owned.sessionUntilElapsedMs!=c.sessionUntil) {
            clearComparison();fail("COMPARISON_STALE")
        }
        sameStoredRecord(r,access)
        if(comparisonCache!==c)fail("COMPARISON_STALE")
        return c
    }
    private fun comparisonSelected(command:ComparisonCommand):AdminEditorRecord=selected(Command(Kind.COMPARE,command.device,command.documentBinding,command.localRevision))
    private fun freshComparison(command:ComparisonCommand,access:Access):ComparisonCache {
        val r=comparisonSelected(command);if(r.pending!=null)fail("PENDING")
        if(initialAssignment)fail("COMPARISON_READ_ONLY")
        sameStoredRecord(r,access);clearReview();clearComparison()
        val candidate=proposal();val bundle=scope(candidate,r)
        val current=currentInventory(r.owner.deviceId,access)
        val revision=bundle.getLong("baseRevision");val hash=bundle.getString("baseHash")
        if (revision == 0L) fail("INITIAL_DRAFT_CHANGED")
        val captured=if(current.revision==revision && current.hash==hash)current else
            remote(AdminLayerControl.history(r.owner.deviceId,revision,hash,Identity.random()),access) as? AdminLayerInventory ?:fail("INVALID_REPLY")
        loadSavedRevision(access);val saved=checkNotNull(savedRevision)
        val value=AdminLayerComparison.compareDeviceDraft(captured,current,candidate,r.owner.draftId,saved)
        sameStoredRecord(r,access)
        val owned=admitted(access);base=captured;head=current
        return cache(value,value.diff,current,saved,owned,false).also {comparisonCache=it}
    }
    private fun row(c:ComparisonCache,section:AdminComparisonSection,index:Int):AdminComparisonRow {
        val sides=ArrayList<AdminComparisonSide>()
        return if(section==AdminComparisonSection.CONFLICTS) {
            val item=checkNotNull(c.comparison).conflicts[index]
            if(item.baseJson()!=null)sides+=AdminComparisonSide.BASE
            if(item.localJson()!=null)sides+=AdminComparisonSide.LOCAL_VALUE
            if(item.currentJson()!=null)sides+=AdminComparisonSide.CURRENT
            AdminComparisonRow(item.id,item.kind,item.path,item.code,item.resolvable,item.resolution?.choice?:"",sides)
        } else {
            val item=checkNotNull(c.diff).entries[index]
            if(item.beforeJson()!=null)sides+=AdminComparisonSide.BEFORE
            if(item.afterJson()!=null)sides+=AdminComparisonSide.AFTER
            if(item.beforeOriginJson()!=null)sides+=AdminComparisonSide.BEFORE_ORIGIN
            if(item.afterOriginJson()!=null)sides+=AdminComparisonSide.AFTER_ORIGIN
            val id=Identity.hash((c.binding+"\u0000DIFF\u0000"+index+"\u0000"+item.path+"\u0000"+item.kind).toByteArray(Charsets.UTF_8))
            val code=when {item.beforeJson()==null->"ADDED";item.afterJson()==null->"REMOVED";item.beforeJson()!=item.afterJson()->"VALUE_CHANGED";else->"ORIGIN_CHANGED"}
            AdminComparisonRow(id,item.kind,item.path,code,availableSides=sides)
        }
    }
    private fun comparisonModel(c:ComparisonCache,section:AdminComparisonSection,offset:Int,detail:AdminComparisonDetail?=null):AdminComparisonModel {
        val total=if(section==AdminComparisonSection.CONFLICTS)c.comparison?.conflicts?.size?:0 else c.diff?.entries?.size?:0
        require(offset in 0..total)
        val rows=(offset until minOf(offset+20,total)).map {row(c,section,it)}
        return AdminComparisonModel(device=checkNotNull(record).owner.deviceId,binding=c.binding,localRevision=c.localRevision,section=section,
            total=total,offset=offset,rows=rows,ready=!c.readOnly && c.comparison?.ready==true,detail=detail,readOnly=c.readOnly,
            baseRevision=c.baseRevision,currentRevision=c.current.revision)
    }
    private fun detailText(c:ComparisonCache,section:AdminComparisonSection,index:Int,side:AdminComparisonSide):String? {
        return if(section==AdminComparisonSection.CONFLICTS) {
            val item=checkNotNull(c.comparison).conflicts[index]
            when(side){AdminComparisonSide.BASE->item.baseJson();AdminComparisonSide.LOCAL_VALUE->item.localJson();AdminComparisonSide.CURRENT->item.currentJson();else->null}
        } else {
            val item=checkNotNull(c.diff).entries[index]
            when(side){AdminComparisonSide.BEFORE->item.beforeJson();AdminComparisonSide.AFTER->item.afterJson();AdminComparisonSide.BEFORE_ORIGIN->item.beforeOriginJson();AdminComparisonSide.AFTER_ORIGIN->item.afterOriginJson();else->null}
        }
    }
    fun comparison(command:ComparisonCommand,access:Access):AdminComparisonModel {
        worker()
        promotionSeal=null
        try {
            admitted(access)
            if(localRecoveryOnly())fail("OFFLINE_ONLY")
            require(command.offset>=0 && command.page in 0..255)
            val c=if(command.kind==ComparisonKind.LOAD)freshComparison(command,access) else {
                comparisonSelected(command)
                currentComparison(access).also {if(command.comparisonBinding!=it.binding)fail("COMPARISON_STALE")}
            }
            val result=when(command.kind) {
                ComparisonKind.LOAD,ComparisonKind.PAGE->comparisonModel(c,command.section,command.offset)
                ComparisonKind.DETAIL->{
                    require(command.page in 0..255)
                    val model=comparisonModel(c,command.section,command.offset)
                    val position=model.rows.indexOfFirst {it.id==command.rowId}
                    if(position<0 || command.side !in model.rows[position].availableSides)fail("COMPARISON_STALE")
                    val value=detailText(c,command.section,command.offset+position,command.side) ?:fail("COMPARISON_STALE")
                    val chunks=pages(value);require(command.page<chunks.size)
                    val detail=AdminComparisonDetail(command.rowId,command.side,command.page,chunks.size,chunks[command.page])
                    comparisonModel(c,command.section,command.offset,detail)
                }
                ComparisonKind.RESOLVE->{
                    if(c.readOnly)fail("COMPARISON_READ_ONLY")
                    val before=comparisonModel(c,command.section,command.offset)
                    if(before.rows.none {it.id==command.rowId})fail("COMPARISON_STALE")
                    val value=checkNotNull(c.comparison)
                    val choice=when(command.choice){"LOCAL"->AdminLayerResolution.KEEP_LOCAL;"CURRENT"->AdminLayerResolution.CURRENT;else->fail("INVALID_COMPARISON")}
                    val next=AdminLayerComparison.resolveDeviceDraft(value,mapOf(command.rowId to choice))
                    val owned=admitted(access);sameStoredRecord(checkNotNull(record),access)
                    if(comparisonCache!==c)fail("COMPARISON_STALE")
                    val updated=cache(next,next.diff,c.current,c.saved,owned,false).also {comparisonCache=it}
                    val total=if(command.section==AdminComparisonSection.CONFLICTS)next.conflicts.size else next.diff?.entries?.size?:0
                    comparisonModel(updated,command.section,minOf(command.offset,total))
                }
            }
            currentComparison(access)
            return result
        }catch(e:Exception) {
            val code=when(e){is Failure->e.code;is AdminException->e.reason.name;is AdminEditorStorageException->"STORAGE_"+e.reason.name;else->"INVALID_COMPARISON"}
            if(code in setOf("REAUTHENTICATE","SESSION_EXPIRED","CANCELLED","ACCESS_DENIED")) {
                localValidation=null
                clearComparison()
            }
            return AdminComparisonModel(error=code)
        }
    }
    fun comparisonSnapshot(access:Access):AdminComparisonModel? {
        worker();admitted(access)
        if(comparisonCache==null)return null
        val c=currentComparison(access)
        return comparisonModel(c,if(c.readOnly)AdminComparisonSection.DIFF else AdminComparisonSection.CONFLICTS,0)
    }
    private fun rebase(command:Command,access:Access) {
        val c=currentComparison(access)
        if(command.comparisonBinding!=c.binding)fail("COMPARISON_STALE")
        if(c.readOnly)fail("COMPARISON_READ_ONLY")
        val candidate=c.comparison?.takeIf {it.ready}?.proposal ?:fail("COMPARISON_REQUIRED")
        val r=checkNotNull(record)
        val current=currentInventory(r.owner.deviceId,access)
        if(AdminLayerComparison.configurationBinding(current)!=c.currentFacts) {
            head=current;clearComparison();fail("COMPARISON_STALE")
        }
        loadSavedRevision(access)
        if(savedRevision!=c.saved){clearComparison();fail("COMPARISON_STALE")}
        currentComparison(access)
        if(comparisonCache!==c)fail("COMPARISON_STALE")
        // Only the exact explicitly confirmed candidate is written. No remote
        // mutation, new preview or automatic choice follows this local CAS.
        clearReview();clearComparison();persistPrepared(candidate,access)
        base=current;head=current;savedRevision=c.saved;dirty=true;phase=AdminEditorPhase.LOCAL_DIRTY
    }
    fun execute(command:Command,access:Access):AdminEditorModel {
        worker();promotionSeal=null;error=""
        val wasOffline=localRecoveryOnly()
        try {
            val entered = admitted(access)
            if (AdminWire.id.matches(command.device) && record?.owner?.let { it.deviceId != command.device } == true &&
                command.kind != Kind.OPEN) {
                otherDraft(command.device)
                return model()
            }
            if (command.kind == Kind.OPEN_RESTORE) openRestore(command, access)
            else if (command.kind == Kind.OPEN_INITIAL) openInitial(command, access)
            else if(command.kind==Kind.OPEN)open(command,access) else {
                val r=selected(command)
                if(initialAssignment && command.kind in setOf(Kind.SAVE_LOCAL,Kind.SAVE_DRAFT,Kind.REBASE,Kind.COMPARE)) fail("LIMITED")
                if(wasOffline && command.kind!=Kind.SAVE_LOCAL) {
                    error="OFFLINE_ONLY"
                    admitted(access)
                    return model()
                }
                if(command.kind !in setOf(Kind.POLL,Kind.RETRY_EXACT,Kind.CHECK_OUTCOME,Kind.SEAL_PENDING) && r.pending!=null)fail("PENDING")
                if(command.kind !in setOf(Kind.CHECK_OUTCOME,Kind.SEAL_PENDING))clearOutcome()
                when(command.kind) {
                    Kind.OPEN, Kind.OPEN_INITIAL, Kind.OPEN_RESTORE->Unit
                    Kind.SAVE_LOCAL->{
                        require(command.pages.size<=64 && command.pages.all {it.length<=8192 && editorUnicode(it)})
                        val raw=command.pages.joinToString("");val bytes=raw.toByteArray(Charsets.UTF_8)
                        try {require(bytes.size<=AdminEditorStore.MAX_TEXT);clearReview();clearComparison();record=store.edit(r,bytes);admitted(access)}finally {bytes.fill(0)}
                        dirty=true
                        if(!wasOffline)phase=AdminEditorPhase.LOCAL_DIRTY
                    }
                    Kind.SAVE_DRAFT->{clearReview();clearComparison();val candidate=prepared(access,true);val version=mutationVersion(access);val request=AdminLayerControl.saveDraft(checkNotNull(savedRevision),candidate,Identity.random(),version);pending(request,access);result(remote(request,access),access)}
                    Kind.PREVIEW->{
                        clearReview();clearComparison()
                        if (!initialAssignment) trialOwner = entered
                        val candidate=if(initialAssignment)proposal() else prepared(access,false)
                        preparedDiff=if(initialAssignment) {
                            if (phase !in setOf(AdminEditorPhase.EDITING,AdminEditorPhase.LOCAL_DIRTY,AdminEditorPhase.REVIEW) ||
                                publishedRevision != 0L) fail("INITIAL_DRAFT_CHANGED")
                            verifyInitial(access,candidate)
                        } else {
                            val captured=capturedBase(candidate,access)
                            PreparedDiff(AdminLayerComparison.diffPreparedDeviceDraft(captured,candidate),proposalHash(),captured,checkNotNull(savedRevision))
                        }
                        val version=mutationVersion(access)
                        val request=AdminLayerControl.preview(candidate,ownedActor,ownedOrigin,Identity.random(),version);pending(request,access);result(remote(request,access),access)
                    }
                    Kind.PUBLISH->{
                        val checked=preview ?:fail("REVIEW_EXPIRED");admitted(access)
                        if(phase!=AdminEditorPhase.REVIEW || command.reviewBinding!=reviewBinding || command.reviewDeadline!=reviewDeadline || reviewDocument!=documentBinding() ||
                            boot()!=reviewBoot || elapsed()>=reviewDeadline || elapsed()<lastElapsed)fail("REVIEW_EXPIRED")
                        val version=mutationVersion(access)
                        val reviewed = currentComparison(access)
                        if (!reviewed.readOnly || reviewed.review != command.reviewBinding ||
                            reviewed.reviewDeadline != command.reviewDeadline || recipients != listOf(r.owner.deviceId))
                            fail("REVIEW_REQUIRED")
                        verifyDeviceRecipient(checked, reviewed.current)
                        if (initialAssignment) verifyDeviceRecipient(checked, verifyInitial(access, proposal()).current)
                        val owned=admitted(access)
                        if(preview!==checked || phase!=AdminEditorPhase.REVIEW || command.reviewBinding!=reviewBinding || command.reviewDeadline!=reviewDeadline ||
                            reviewDocument!=documentBinding() || boot()!=reviewBoot || elapsed()>=reviewDeadline || elapsed()<lastElapsed)fail("REVIEW_EXPIRED")
                        val request=AdminLayerControl.publish(checked,owned.actor,owned.apiOrigin,Identity.random(),owned.time,version)
                        clearReview();pending(request,access);result(remote(request,access),access)
                    }
                    Kind.POLL->{val operation=restore(access);if(operation.action !in setOf(AdminLayerAction.PREVIEW,AdminLayerAction.PUBLISH))fail("NO_JOB");result(remote(AdminLayerControl.poll(operation,Identity.random()),access),access)}
                    Kind.RETRY_EXACT->{
                        val operation=restore(access)
                        clearReview()
                        if (initialAssignment) {
                            if (operation.action !in setOf(AdminLayerAction.PREVIEW,AdminLayerAction.PUBLISH)) fail("INVALID_REPLY")
                            // If publication already changed the head, reconcile the
                            // existing job. Never issue another write to find out.
                            verifyInitial(access,proposal())
                        }
                        result(remote(operation,access),access)
                    }
                    Kind.CHECK_OUTCOME->checkOutcome(command,false,access)
                    Kind.SEAL_PENDING->checkOutcome(command,true,access)
                    Kind.COMPARE->fail("COMPARISON_REQUIRED")
                    Kind.REBASE->rebase(command,access)
                    Kind.CLOSE->{clearReview();record=store.close(r);admitted(access);clearRam();phase=AdminEditorPhase.INVENTORY}
                }
            }
            admitted(access)
            return model()
        }catch(e:Exception) {
            clearReview()
            val code=when(e) {
                is Failure->e.code;is AdminException->e.reason.name
                is AdminEditorStorageException->when(e.reason){AdminEditorStorageFailure.STALE->"CONFLICT";AdminEditorStorageFailure.OWNER_MISMATCH->"ACCESS_DENIED";else->"STORAGE_"+e.reason.name}
                else->"INVALID_PROPOSAL"
            }
            if (command.kind == Kind.OPEN_RESTORE) {
                // A failed attempt cannot expose another draft or offer its commands.
                clearRam()
                val reason = if (code == "CONFLICT") "RESTORE_CHANGED" else code
                phase = when (reason) {
                    "RESTORE_CHANGED", "RESTORE_IN_USE" -> AdminEditorPhase.CONFLICT
                    "REAUTHENTICATE", "SESSION_EXPIRED", "CANCELLED" -> AdminEditorPhase.NEEDS_REAUTH
                    else -> AdminEditorPhase.UNAVAILABLE
                }
                error = reason
                return AdminEditorModel(device = command.device, phase = phase, readOnly = true, error = reason)
            }
            error=code
            if (initialAssignment && record?.pending == null) clearComparison()
            if(code=="ACCESS_DENIED") {
                localValidation=null
                if(initialAssignment || initialChoices!=null)clearRam()
            }
            if(code in setOf("REAUTHENTICATE","SESSION_EXPIRED","CANCELLED")){activeOperation=null;localValidation=null;clearComparison();clearOutcome()}
            if(e is AdminEditorStorageException && e.reason==AdminEditorStorageFailure.OWNER_MISMATCH)clearRam()
            if(command.kind==Kind.OPEN && wasOffline)clearRam()
            phase=when {
                code in setOf("REAUTHENTICATE","SESSION_EXPIRED","CANCELLED")->AdminEditorPhase.NEEDS_REAUTH
                record?.pending!=null->AdminEditorPhase.UNCERTAIN
                wasOffline && command.kind!=Kind.OPEN && record!=null->AdminEditorPhase.LOCAL_OFFLINE
                code in setOf("CONFLICT","CONFIGURATION_CONFLICT","COMPARISON_STALE","INITIAL_DRAFT_CHANGED")->AdminEditorPhase.CONFLICT
                code in setOf("INVALID_PROPOSAL","INVALID_CONFIGURATION","REVIEW_EXPIRED","REVIEW_REQUIRED")->AdminEditorPhase.LOCAL_DIRTY
                code in setOf("LIMITED","NO_JOB","REBASE_REQUIRED","COMPARISON_REQUIRED","COMPARISON_READ_ONLY")->AdminEditorPhase.LIMITED
                else->AdminEditorPhase.UNAVAILABLE
            }
            return model(phase!=AdminEditorPhase.NEEDS_REAUTH)
        }
    }
    fun snapshot(access:Access):AdminEditorModel {
        worker();promotionSeal=null;admitted(access);return model()
    }

    fun localRecoveryOnly():Boolean {
        worker()
        return phase==AdminEditorPhase.LOCAL_OFFLINE
    }
    private fun pages(raw:String):List<String> {
        if(raw.isEmpty())return listOf("")
        val pages=ArrayList<String>();var start=0
        while(start<raw.length){var end=minOf(start+8192,raw.length);if(end<raw.length && raw[end-1].isHighSurrogate())end--;require(end>start);pages+=raw.substring(start,end);start=end}
        require(pages.size<=64);return pages
    }
    private fun model(showBody:Boolean=true):AdminEditorModel {
        if (otherDraftTarget.isNotEmpty() && error == "OTHER_DRAFT_OPEN")
            return AdminEditorModel(device=otherDraftTarget,phase=AdminEditorPhase.CONFLICT,readOnly=true,error=error)
        val current=record
        val choices = initialChoices?.takeIf { showBody && current == null && phase == AdminEditorPhase.INVENTORY &&
            head === it.inventory }
        val body=if(showBody && current!=null)text() else ""
        val currentProposal = if (body.isEmpty()) null else runCatching { AdminLayerControl.proposal(body) }.getOrNull()
        val privateRevision = currentProposal?.draftRevision ?: 0L
        val parents=if(showBody)base?.let {inventory->
            val rows=JSONObject(inventory.wireJson()).getJSONArray("layers")
            (0 until rows.length()).map {i->val row=rows.getJSONObject(i);AdminEditorParent(row.getString("kind"),row.getString("id"),row.getLong("revision"))}
        }.orEmpty() else emptyList()
        return AdminEditorModel(device=current?.owner?.deviceId ?:head?.device ?:"",privateDraftRevision=privateRevision,
            desiredHeadRevision=maxOf(publishedRevision,head?.revision ?:base?.currentRevision ?:0),localRevision=current?.revision ?:0,phase=phase,
            readOnly=phase in setOf(AdminEditorPhase.PUBLISHED,AdminEditorPhase.LIMITED,AdminEditorPhase.UNAVAILABLE),
            unassigned=head?.revision==0L && publishedRevision==0L,documentBinding=choices?.binding ?: documentBinding(),
            pages=if(current!=null && showBody)pages(body) else emptyList(),parents=parents,
            initialDrafts=choices?.drafts.orEmpty(),initialAssignment=initialAssignment && showBody && current!=null,
            reviewBinding=reviewBinding,reviewDeadlineElapsed=reviewDeadline,recipients=recipients,diffSummaries=diffs,error=error,
            comparisonBinding=if(showBody)comparisonCache?.binding?:"" else "",
            operationBinding=if(showBody)operationBinding() else "",operationOutcome=if(showBody)operationOutcome else "",
            canSeal=showBody && sealBinding.isNotEmpty() && sealBinding==operationBinding() && operationOutcome=="UNKNOWN" && phase==AdminEditorPhase.UNCERTAIN,
            canCheckLocalTrial = showBody && trialOffered && !trialSpent.get() && !initialAssignment &&
                phase == AdminEditorPhase.REVIEW && current != null && current.revision > 0 &&
                recipients == listOf(current.owner.deviceId) && head?.revision != 0L && elapsed() < reviewDeadline,
            canPreparePromotion = parents.any { it.kind in setOf("group", "template") } && canPreparePromotion(currentProposal),
            canCheckPromotionDraft=showBody && current!=null && ownedService==current.owner.serviceHash &&
                ownedActor==current.owner.actor && phase!=AdminEditorPhase.LOCAL_OFFLINE &&
                runCatching {promotionStore?.recoverOwned(ownedService,ownedActor)?.let {
                    it.owner.deviceId==current.owner.deviceId && it.pending!=null
                } == true}.getOrDefault(false))
    }
}
