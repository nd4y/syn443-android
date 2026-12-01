package io.syn443.android.chat

import android.os.Handler
import android.os.Looper
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/** Main-confined admission on the composition scope. The slot stays occupied
 * until the owned job and its children complete. */
internal class ChatOperationOwner(private val scope: CoroutineScope) {
    private val main = Handler(Looper.getMainLooper())
    private var current by mutableStateOf<Job?>(null)
    private var closed = false

    val busy: Boolean get() = current != null

    fun launch(block: suspend CoroutineScope.() -> Unit): Boolean {
        requireMain()
        if (closed || current != null || !scope.isActive) return false
        val owned = scope.launch(start = CoroutineStart.LAZY, block = block)
        current = owned
        owned.invokeOnCompletion {
            // The last child may finish on an I/O/codec thread. No detached
            // completion scope: only one bounded callback on the main queue.
            if (Looper.myLooper() == main.looper) release(owned)
            else main.post { release(owned) }
        }
        owned.start()
        return true
    }

    fun cancel() { requireMain(); current?.cancel() }

    fun close() { requireMain(); closed = true; current?.cancel() }

    private fun release(owned: Job) {
        requireMain()
        if (current === owned) current = null
    }

    private fun requireMain() { check(Looper.myLooper() == main.looper) }
}
