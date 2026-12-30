package io.syn443.android.vpn

import io.syn443.identity.AdminException
import io.syn443.identity.AdminFailure
import io.syn443.identity.AdminLayerOwnership
import io.syn443.identity.AdminProtocol
import io.syn443.identity.AdminSession
import io.syn443.identity.Identity
import io.syn443.identity.IdentityScope
import io.syn443.identity.LocalTrialAdmission
import io.syn443.identity.LocalTrialIntent
import io.syn443.identity.LocalTrialReceipt
import io.syn443.identity.TimeWindow
import java.util.concurrent.atomic.AtomicReference

/** The mailbox can be retired independently of the transport, including
 * between a successful worker return and delivery of its presentation model. */
internal class AdminTrialScreen(attached: () -> Boolean) {
    private val source = AtomicReference<(() -> Boolean)?>(attached)

    fun current(): Boolean {
        val check = source.get() ?: return false
        val open = try { check() } catch (_: Exception) { false }
        if (!open) close()
        return source.get() === check
    }

    fun close() {
        source.set(null)
    }
}

/** Bound to one controller mailbox and one transport. Admission is single-use,
 * but read checks must continue until the device work has returned. */
internal class AdminTrialScope(
    val transport: IdentityScope,
    private val from: Long,
    private val until: Long,
    private val elapsed: () -> Long,
    private val reviewed: () -> Boolean,
) {
    private enum class State { NEW, RUNNING, CLAIMED, CLOSED }
    private val state = AtomicReference(State.NEW)

    fun current(): Boolean {
        if (state.get() == State.NEW || state.get() == State.CLOSED) return false
        val live = try {
            !transport.isCancelled && reviewed() && elapsed() in from..until && !transport.isCancelled
        } catch (_: Exception) {
            false
        }
        if (!live) revoke()
        return state.get() != State.CLOSED
    }

    fun revoke() {
        state.set(State.CLOSED)
    }

    fun claim(): Boolean = current() && state.compareAndSet(State.RUNNING, State.CLAIMED) && current()

    fun run(work: () -> ByteArray): ByteArray {
        if (!state.compareAndSet(State.NEW, State.RUNNING)) throw AdminException(AdminFailure.CANCELLED)
        try {
            if (!current()) throw AdminException(AdminFailure.CANCELLED)
            val result = work()
            if (!current()) {
                result.fill(0)
                throw AdminException(AdminFailure.CANCELLED)
            }
            return result
        } finally {
            revoke()
            transport.cancel()
        }
    }
}

/** One editor operation. The login worker can call this directly while the
 * admin worker waits. No credential, ticket or receipt is a mailbox result. */
internal class AdminTrialAccess(
    val preview: AdminTrialPreview,
    protocol: AdminProtocol,
    session: AdminSession,
    private val operation: AdminTrialScope,
) {
    private class Binding(val protocol: AdminProtocol, val session: AdminSession)
    private val binding = AtomicReference<Binding?>(Binding(protocol, session))

    /** Dispatch guard only. No queue, discovery, storage or Binder calls. */
    fun current(): Boolean = binding.get() != null && operation.current() && binding.get() != null

    private fun live(): Binding {
        val held = binding.get()
        if (held == null || !current()) throw AdminException(AdminFailure.CANCELLED)
        return held
    }

    private fun matches(owner: AdminLayerOwnership): Boolean =
        preview.owner.sameLocalSession(owner) && preview.owner.legacyServiceHash == owner.legacyServiceHash &&
            owner.observedElapsedMs >= preview.owner.observedElapsedMs &&
            owner.time.lowerMs >= preview.owner.time.lowerMs && owner.time.upperMs >= preview.owner.time.upperMs &&
            owner.time.upperMs < minOf(preview.preview.expiresAtMs, Math.addExact(preview.preview.issuedAtMs, 90_000L))

    /** Worker-only. Revalidate the original session without rotating it. */
    fun ownership(): AdminLayerOwnership {
        val held = live()
        return try {
            held.protocol.layerOwnership(held.session).also {
                if (!matches(it) || !current()) throw AdminException(AdminFailure.CANCELLED)
            }
        } catch (failure: Exception) {
            operation.revoke()
            throw failure
        }
    }

    fun admit(
        intent: LocalTrialIntent,
        receipt: LocalTrialReceipt,
        andDeviceCurrent: (AdminLayerOwnership, TimeWindow) -> Boolean,
    ): LocalTrialAdmission {
        val held = live()
        if (!operation.claim() || intent.previewId != preview.preview.previewId ||
            intent.previewHash != Identity.hash(preview.preview.ticket.toByteArray(Charsets.UTF_8)))
            throw AdminException(AdminFailure.CANCELLED)
        return held.protocol.admitLocalTrial(intent, receipt, held.session, operation.transport) { owner, time ->
            val live = current() && matches(owner) && andDeviceCurrent(owner, time) && current()
            if (!live) operation.revoke()
            live
        }.also { live() }
    }

    internal fun run(work: (AdminTrialAccess) -> ByteArray): ByteArray = operation.run {
        try {
            work(this@AdminTrialAccess)
        } finally {
            binding.set(null)
        }
    }

    override fun toString() = "AdminTrialAccess([redacted])"
}
