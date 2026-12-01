package io.syn443.android.vpn

import android.os.IBinder
import android.os.ParcelFileDescriptor
import io.syn443.android.support.DiagnosticWindowSendFence
import io.syn443.android.support.SupportArchiveForeground
import io.syn443.identity.Identity
import org.json.JSONObject
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Executor
import java.util.concurrent.FutureTask
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Same-UID provider adapter. Binder never reads the journal or executes owner
 * checks. One bounded worker serializes exact UI choices; it performs no capture
 * or network work itself and never initializes or recovers an enrolled session. */
internal class SupportArchiveAccess private constructor(
    private val executor: Executor,
    private val start: (String, IBinder, ParcelFileDescriptor, (SupportArchiveRequest) -> Unit,
                        (SupportArchiveRequest?) -> Unit) -> Boolean,
) {
    private class Window(val id: String, val owner: IBinder, val input: ParcelFileDescriptor) {
        val closed = AtomicBoolean()
        val request = AtomicReference<SupportArchiveRequest?>()
        val fence = DiagnosticWindowSendFence(input)
        var preview: SupportArchiveForeground.Preview? = null // Adapter worker only.
        var token: String? = null
        var sendQueued = false
        fun matches(id: String, owner: IBinder) = this.id == id && this.owner === owner
        fun open() = !closed.get() && owner.isBinderAlive && fence.open()
        fun close() {
            closed.set(true)
            request.getAndSet(null)?.close()
            runCatching { input.close() }
        }
    }
    private val active = AtomicReference<Window?>()
    private fun unavailable() = JSONObject().put("schemaVersion", 1).put("state", "unavailable")
    private fun close(value: Window) { active.compareAndSet(value, null); value.close() }

    fun call(method: String, id: String, owner: IBinder, input: ParcelFileDescriptor? = null,
             previewToken: String? = null): JSONObject {
        val opening = method == "support-archive-start"
        var window: Window? = null
        try {
            require(id.matches(Regex("[0-9a-f]{32}")) && method in methods)
            require((input != null) == opening)
            require((previewToken != null) == (method in setOf("support-archive-confirm", "support-archive-send")))
            previewToken?.let { require(it.matches(Regex("[A-Za-z0-9_-]{43}"))) }
            if (opening) {
                window = Window(id, owner, checkNotNull(input))
                require(window.open())
                active.getAndSet(window)?.close()
            } else window = active.get()?.takeIf { it.matches(id, owner) } ?: return unavailable()
            val exact = checkNotNull(window)
            if (method == "support-archive-cancel") { close(exact); return unavailable() }
            require(exact.open() && active.get() === exact)
            val task = FutureTask {
                try {
                    require(exact.open() && active.get() === exact)
                    if (opening) {
                        val accepted = start(id, owner, checkNotNull(input), { owned ->
                            exact.request.set(owned)
                            if (!exact.open() || active.get() !== exact) { owned.close(); close(exact) }
                        }, { result ->
                            if (result == null || !exact.open() || active.get() !== exact) {
                                result?.close(); close(exact)
                            }
                        })
                        require(accepted)
                    } else if (method != "support-archive-status") {
                        val request = checkNotNull(exact.request.get())
                        when (method) {
                            "support-archive-prepare" -> require(request.prepare())
                            "support-archive-confirm" -> {
                                require(exact.token == previewToken)
                                if (request.view().optString("state") != "confirmed")
                                    require(request.confirm(checkNotNull(exact.preview)))
                            }
                            "support-archive-send" -> {
                                require(exact.token == previewToken)
                                if (!exact.sendQueued) {
                                    require(request.send(checkNotNull(exact.preview)))
                                    exact.sendQueued = true
                                }
                            }
                        }
                    }
                    val request = exact.request.get()
                    val result = request?.uiView() ?: JSONObject().put("schemaVersion", 1).put("state", "pending")
                    if (exact.sendQueued && result.optString("state") == "confirmed")
                        return@FutureTask JSONObject().put("schemaVersion", 1).put("state", "sending").also {
                            require(exact.open() && active.get() === exact)
                        }
                    if (result.optString("state") in setOf("preview", "confirmed")) {
                        val preview = checkNotNull(request?.preview())
                        if (exact.preview == null) { exact.preview = preview; exact.token = Identity.random() }
                        require(exact.preview === preview)
                        result.put("previewToken", checkNotNull(exact.token))
                    }
                    require(exact.open() && active.get() === exact)
                    result
                } catch (_: Exception) { close(exact); unavailable() }
            }
            executor.execute(task)
            return task.get(2, TimeUnit.SECONDS)
        } catch (_: Exception) {
            window?.let(::close) ?: runCatching { input?.close() }
            return unavailable()
        }
    }

    companion object {
        val methods = setOf("support-archive-start", "support-archive-status", "support-archive-prepare",
            "support-archive-confirm", "support-archive-send", "support-archive-cancel")
        val live: SupportArchiveAccess by lazy {
            val worker = ThreadPoolExecutor(1, 1, 30, TimeUnit.SECONDS, ArrayBlockingQueue(1),
                { job -> Thread(job, "support-archive-ui").apply { isDaemon = true } }, ThreadPoolExecutor.AbortPolicy())
                .apply { allowCoreThreadTimeOut(true) }
            SupportArchiveAccess(worker) { id, owner, input, owned, ready ->
                val login = LoginController.existingForSupportArchive()
                if (login == null) { input.close(); false } else login.startSupportArchive(id, owner, input, owned, ready)
            }
        }
        internal fun testing(executor: Executor,
            start: (String, IBinder, ParcelFileDescriptor, (SupportArchiveRequest) -> Unit,
                    (SupportArchiveRequest?) -> Unit) -> Boolean) = SupportArchiveAccess(executor, start)
    }
}
