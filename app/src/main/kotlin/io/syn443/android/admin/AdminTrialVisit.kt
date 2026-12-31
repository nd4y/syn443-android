package io.syn443.android.admin

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/** A single foreground visit, bound to the review rather than the busy
 * copies produced by AdminRoute. Never keep a second copy of the pages. */
internal class AdminTrialVisit(
    private val generation: Long,
    private val foreground: Long,
    private val resumed: Long,
    private val started: Long,
    review: AdminEditorModel,
) {
    private val device = review.device
    private val document = review.documentBinding
    private val revision = review.localRevision
    private val binding = review.reviewBinding
    val deadline = review.reviewDeadlineElapsed
    val owner = AdvisoryScreen()
    var status by mutableStateOf(AdminTrialStatus.CHECKING)
        private set

    fun sameReview(editor: AdminEditorModel?) =
        editor != null && editor.canCheckLocalTrial && editor.phase == AdminEditorPhase.REVIEW &&
            editor.device == device && editor.documentBinding == document && editor.localRevision == revision &&
            editor.reviewBinding == binding && editor.reviewDeadlineElapsed == deadline

    fun current(model: AdminUiModel, session: Long, visit: Long, now: Long) =
        generation == model.status.generation && model.status.phase == AdminUiPhase.AUTHENTICATED &&
            foreground == session && resumed == visit && started >= 0 && now in started until deadline &&
            model.selected == device && sameReview(model.editor) && model.editor?.readOnly == false

    var offer by mutableStateOf<io.syn443.android.vpn.AdminTrialReply?>(null)
        private set

    val submitting get() = status == AdminTrialStatus.SUBMITTING
    val inFlight get() = status == AdminTrialStatus.CHECKING || submitting

    fun complete(reply: io.syn443.android.vpn.AdminTrialReply, now: Long) {
        if (!owner.active || status != AdminTrialStatus.CHECKING || now !in started until deadline) return
        if (reply.verified && now < reply.untilElapsedMs && reply.restoreUntilElapsedMs > reply.untilElapsedMs)
            offer = reply
        status = if (reply.verified) AdminTrialStatus.VERIFIED else AdminTrialStatus.FAILED
    }

    fun claim(expected: io.syn443.android.vpn.AdminTrialReply, now: Long): Boolean {
        if (status != AdminTrialStatus.VERIFIED || !owner.active || offer !== expected ||
            now !in started until minOf(deadline, expected.untilElapsedMs)) return false
        status = AdminTrialStatus.SUBMITTING
        return true
    }

    fun submitted(accepted: Boolean) {
        if (!submitting) return
        if (!accepted || !owner.active) {
            owner.close()
            status = AdminTrialStatus.REJECTED
        } else status = AdminTrialStatus.SUBMITTED
    }

    override fun toString() = "AdminTrialVisit([redacted])"
}

/** Return to the same editable document. Keeping its binding preserves the
 * screen's unacknowledged edits while dropping all review and publish handles. */
internal fun AdminEditorModel.withoutTrialReview(): AdminEditorModel =
    if (!canCheckLocalTrial) this else AdminEditorModel(
        device = device, privateDraftRevision = privateDraftRevision, desiredHeadRevision = desiredHeadRevision,
        localRevision = localRevision, phase = AdminEditorPhase.EDITING, busy = busy, readOnly = readOnly,
        documentBinding = documentBinding, pages = pages, parents = parents, error = "REVIEW_EXPIRED",
        canCheckPromotionDraft = canCheckPromotionDraft,
    )
