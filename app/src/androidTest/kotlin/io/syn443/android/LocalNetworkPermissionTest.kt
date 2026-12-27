package io.syn443.android

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.LocalNetworkPermissionPrompt
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

/** Exercise explicit actions and lifecycle readback without changing OS permissions. */
class LocalNetworkPermissionTest {
    @get:Rule val ui = createComposeRule()
    private val owner = object : LifecycleOwner {
        override val lifecycle = LifecycleRegistry(this)
    }
    private val sdk = mutableIntStateOf(37)
    private val responses = mutableIntStateOf(0)
    private var allowed = false
    private var reads = 0
    private var requests = 0
    private var settings = 0
    private var unavailable = false

    private fun show() {
        ui.setContent {
            Syn443Theme {
                Column(Modifier.width(280.dp).verticalScroll(rememberScrollState())) {
                    LocalNetworkPermissionPrompt(sdk.intValue, owner.lifecycle, true, responses.intValue,
                        granted = { reads++; allowed },
                        request = {
                            requests++
                            if (unavailable) error("request unavailable")
                            responses.intValue++
                        },
                        settings = {
                            settings++
                            if (unavailable) error("settings unavailable")
                        })
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    @Test fun declaresPermissionOnAndroid17() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val info = context.packageManager.getPackageInfo(context.packageName, PackageManager.GET_PERMISSIONS)
        assertTrue(context.applicationInfo.targetSdkVersion >= 37)
        if (Build.VERSION.SDK_INT >= 37) {
            assertTrue(Manifest.permission.ACCESS_LOCAL_NETWORK in info.requestedPermissions.orEmpty())
        }
    }

    @Test fun hidesUnsupportedAndGrantedActions() {
        sdk.intValue = 36
        show()
        ui.onNodeWithText("Локальная сеть").assertDoesNotExist()
        ui.onNodeWithTag("local-network-request").assertDoesNotExist()
        ui.runOnIdle {
            assertEquals(0, reads)
            allowed = true
            sdk.intValue = 37
        }
        ui.onNodeWithTag("local-network-granted").assertExists()
        ui.onNodeWithTag("local-network-request").assertDoesNotExist()
        ui.onNodeWithTag("local-network-settings").assertDoesNotExist()
        ui.runOnIdle { assertEquals(0, requests) }
    }

    @Test fun requestsOnlyOnTapAndExplainsDenial() {
        show()
        ui.onNodeWithText("VPN можно включить и без разрешения", substring = true).assertExists()
        ui.onNodeWithTag("local-network-settings").assertDoesNotExist()
        ui.runOnIdle { assertEquals(0, requests) }
        ui.onNodeWithTag("local-network-request").performScrollTo().performClick()
        ui.onNodeWithTag("local-network-denied").assertTextContains("Доступ не предоставлен", substring = true)
        ui.runOnIdle {
            assertEquals(1, requests)
            assertEquals(0, settings)
        }
        ui.onNodeWithTag("local-network-settings").performScrollTo().performClick()
        ui.runOnIdle {
            assertEquals(1, settings)
            assertEquals(1, requests)
            unavailable = true
        }
        ui.onNodeWithTag("local-network-request").performScrollTo().performClick()
        ui.onNodeWithTag("local-network-request").assertDoesNotExist()
        ui.onNodeWithTag("local-network-settings").performScrollTo().performClick()
        ui.onNodeWithTag("local-network-denied").assertTextContains("Откройте настройки Android", substring = true)
    }

    @Test fun refreshesOnResumeWithoutRequesting() {
        show()
        ui.onNodeWithTag("local-network-request").assertExists()
        ui.runOnIdle {
            allowed = true
            owner.lifecycle.currentState = Lifecycle.State.RESUMED
        }
        ui.onNodeWithTag("local-network-granted").assertExists()
        ui.runOnIdle {
            owner.lifecycle.currentState = Lifecycle.State.STARTED
            allowed = false
            owner.lifecycle.currentState = Lifecycle.State.RESUMED
        }
        ui.onNodeWithTag("local-network-granted").assertDoesNotExist()
        ui.onNodeWithTag("local-network-request").performScrollTo().assertIsEnabled()
        // A permission change between rendering and tapping cannot cause a second prompt.
        ui.runOnIdle { allowed = true }
        ui.onNodeWithTag("local-network-request").performClick()
        ui.onNodeWithTag("local-network-granted").assertExists()
        ui.runOnIdle {
            assertEquals(0, requests)
            assertEquals(0, settings)
        }
    }
}
