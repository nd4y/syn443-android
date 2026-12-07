package io.syn443.android

import android.view.View
import androidx.compose.ui.test.junit4.ComposeContentTestRule
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.matcher.RootMatchers.isDialog
import androidx.test.espresso.matcher.ViewMatchers.isRoot
import androidx.test.platform.app.InstrumentationRegistry
import java.util.concurrent.atomic.AtomicBoolean

/** Semantics existence alone does not establish the native Back event's target. */
internal fun ComposeContentTestRule.awaitFocusedSupportDialog() {
    lateinit var dialog: View
    onView(isRoot()).inRoot(isDialog()).check { view, missing ->
        if (missing != null) throw missing
        dialog = checkNotNull(view)
    }
    val focused = AtomicBoolean()
    waitUntil(5_000) {
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            focused.set(dialog.isAttachedToWindow && dialog.hasWindowFocus())
        }
        focused.get()
    }
}
