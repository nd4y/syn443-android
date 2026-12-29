package io.syn443.android

import org.junit.AssumptionViolatedException
import org.junit.rules.TestRule
import org.junit.runner.Description
import org.junit.runners.model.Statement

/** The outer rule includes activity setup and disposal. Only these fixed labels
 * may cross the host report boundary. Keep the original error as the cause. */
internal class UiOwnerEvidence(private val method: String) : TestRule {
    class LayoutOutsideMainLooper : AssertionError("Account layout outside the main looper")

    enum class Stage {
        START, FIRST_GRANT, REVOKED, HELD_READ, RECREATE, REPLACEMENT, LATE_READ, NEW_GRANT,
        FIRST_RECIPIENT, FIRST_PICK, PICK_CANCELLED, REPLACE_RECIPIENT, SECOND_PICK,
        LATE_PICK, CURRENT_PICK, CLOSE_RECIPIENT, DISPOSE,
        PAGES_OPEN, PAGES_REQUEST, PEERS_ACK, RESULTS_ACK, START_PROBE, REFRESH_PROBE,
        CANCEL_REOPEN, CANCEL_WAIT, CANCEL_REPLACE, CANCEL_REJECT, CANCEL_QUEUE, CANCEL_CLOSED,
    }

    @Volatile var stage = Stage.START

    override fun apply(base: Statement, description: Description): Statement {
        if (description.methodName != method) return base
        return object : Statement() {
            override fun evaluate() {
                try {
                    base.evaluate()
                } catch (error: Throwable) {
                    if (error is AssumptionViolatedException || error is VirtualMachineError ||
                        error is ThreadDeath || error is LinkageError) throw error
                    val kind = when (error.javaClass.name) {
                        LayoutOutsideMainLooper::class.java.name -> "layout_thread"
                        "androidx.compose.ui.test.ComposeTimeoutException" -> "compose_timeout"
                        "androidx.compose.ui.test.junit4.android.ComposeNotIdleException",
                        "androidx.compose.ui.test.ComposeNotIdleException" -> "compose_busy"
                        "androidx.test.espresso.AppNotIdleException",
                        "androidx.test.espresso.IdlingResourceTimeoutException" -> "app_busy"
                        "kotlinx.coroutines.test.UncompletedCoroutinesError" -> "coroutine_busy"
                        "kotlinx.coroutines.TimeoutCancellationException" -> "read_timeout"
                        "java.util.NoSuchElementException" -> "missing"
                        "java.lang.IllegalArgumentException" -> "argument"
                        "java.lang.IllegalStateException" -> "state"
                        "java.lang.ArrayIndexOutOfBoundsException", "java.lang.IndexOutOfBoundsException" -> "index"
                        "org.junit.runners.model.MultipleFailureException",
                        "org.junit.internal.runners.model.MultipleFailureException" -> "multiple"
                        else -> if (error is AssertionError) "assertion" else "other"
                    }
                    val frames = error.stackTrace
                    val first = frames.firstOrNull()
                    // Accept the pinned UI argument helper only directly above
                    // a known measure call. Never walk into a nested failure.
                    val next = frames.getOrNull(1)
                    val top = if (error is IllegalArgumentException &&
                        first?.className == "androidx.compose.ui.internal.InlineClassHelperKt" &&
                        first.methodName == "throwIllegalArgumentException" &&
                        next?.methodName == "measureAndLayout" && (next.className == "androidx.compose.ui.node.MeasureAndLayoutDelegate" ||
                            next.className == "androidx.compose.ui.platform.AndroidComposeView")) next else first
                    val frame = top?.className.orEmpty()
                    val site = when {
                        top?.methodName == "measureAndLayout" && (frame == "androidx.compose.ui.node.MeasureAndLayoutDelegate" ||
                            frame == "androidx.compose.ui.platform.AndroidComposeView") -> "measure"
                        frame.startsWith("androidx.compose.runtime.composer.gapbuffer.Slot") ||
                            frame.startsWith("androidx.compose.runtime.Slot") -> "slots"
                        frame.startsWith("androidx.compose.runtime.") -> "runtime"
                        frame.startsWith("androidx.compose.ui.test.") -> "semantics"
                        frame.startsWith("androidx.test.espresso.") -> "espresso"
                        frame.startsWith("androidx.lifecycle.") || frame.startsWith("androidx.activity.") ||
                            frame.startsWith("androidx.test.core.app.ActivityScenario") -> "lifecycle"
                        frame.startsWith("kotlinx.coroutines.") -> "coroutine"
                        frame.startsWith("io.syn443.android.") -> "app"
                        else -> "other"
                    }
                    throw AssertionError("SYN443_OWNER_STAGE $stage $kind $site", error)
                }
            }
        }
    }
}
