package io.syn443.android

import org.junit.AssumptionViolatedException
import org.junit.rules.TestRule
import org.junit.runner.Description
import org.junit.runners.model.Statement

/** The outer rule includes activity setup and disposal. Only these fixed labels
 * may cross the host report boundary. Keep the original error as the cause. */
internal class UiOwnerEvidence(private val method: String) : TestRule {
    enum class Stage {
        START, FIRST_GRANT, REVOKED, HELD_READ, RECREATE, REPLACEMENT, LATE_READ, NEW_GRANT,
        FIRST_RECIPIENT, FIRST_PICK, PICK_CANCELLED, REPLACE_RECIPIENT, SECOND_PICK,
        LATE_PICK, CURRENT_PICK, CLOSE_RECIPIENT, DISPOSE,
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
                    val frame = error.stackTrace.firstOrNull()?.className.orEmpty()
                    val site = when {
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
