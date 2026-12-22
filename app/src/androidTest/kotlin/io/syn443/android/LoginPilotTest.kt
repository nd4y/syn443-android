package io.syn443.android

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Process
import android.os.SystemClock
import androidx.core.net.toUri
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleCallback
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import io.syn443.android.vpn.DeviceKey
import io.syn443.identity.Bootstrap
import io.syn443.identity.Identity
import io.syn443.identity.LoginRecovery
import io.syn443.policy.Canonical
import kotlinx.serialization.encodeToString
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Disposable emulator only. These tests never authenticate with or enroll into an external service. */
@RunWith(AndroidJUnit4::class)
class LoginPilotTest {
    private val context=ApplicationProvider.getApplicationContext<Context>()
    private val uri="content://io.syn443.control".toUri()
    private fun call(method:String,arg:String?=null)=checkNotNull(context.contentResolver.call(uri,method,arg,null))
    private fun auth()=JSONObject(checkNotNull(call("auth-status").getString("json")))
    private fun vpn()=JSONObject(checkNotNull(call("status").getString("json")))
    private fun loginIntent()=LoginRecovery.decode(File(context.noBackupFilesDir,"login/device-login-v1/intent.json").readText())
    private fun controllerPids()=checkNotNull(context.getSystemService(ActivityManager::class.java).runningAppProcesses)
        .filter {it.uid==Process.myUid() && it.processName=="${context.packageName}:controller" && it.pid>0}
        .map {it.pid}
    private fun shell(command:String) {
        val fd=InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(command)
        android.os.ParcelFileDescriptor.AutoCloseInputStream(fd).use {it.readBytes()}
    }
    private fun until(predicate:()->Boolean) {
        val end=SystemClock.elapsedRealtime()+20_000
        while(!runCatching(predicate).getOrDefault(false)) {check(SystemClock.elapsedRealtime()<end) {"login pilot timed out"};Thread.sleep(100)}
    }
    private fun awaitStoppedVpn():JSONObject {
        lateinit var status:JSONObject
        until {
            status=vpn()
            status.getBoolean("engineStateKnown") && !status.getBoolean("desiredOn") && !status.getBoolean("engineActive")
        }
        return status
    }
    private fun deliverErrorCallback(valid:String) {
        // The provider can commit NEEDS_REAUTH before the callback returns from IO
        // and opens MainActivity. Track both instances across that handoff.
        val instrumentation=InstrumentationRegistry.getInstrumentation()
        val monitor=ActivityLifecycleMonitorRegistry.getInstance()
        val resumed=CountDownLatch(1)
        val callbackDestroyed=CountDownLatch(1)
        val mainDestroyed=CountDownLatch(1)
        var callback:LoginCallbackActivity?=null
        var callbackTask:Int?=null
        var main:MainActivity?=null
        val listener=ActivityLifecycleCallback { activity,stage ->
            when {
                activity is LoginCallbackActivity && stage==Stage.PRE_ON_CREATE && activity.intent.dataString==valid -> {
                    callback=activity
                    callbackTask=activity.taskId
                }
                activity===callback && stage==Stage.DESTROYED -> callbackDestroyed.countDown()
                activity is MainActivity && stage==Stage.RESUMED && activity.taskId==callbackTask -> {
                    main=activity
                    resumed.countDown()
                }
                activity===main && stage==Stage.DESTROYED -> mainDestroyed.countDown()
            }
        }
        instrumentation.runOnMainSync {monitor.addLifecycleCallback(listener)}
        try {
            context.startActivity(Intent(context,LoginCallbackActivity::class.java).setAction(Intent.ACTION_VIEW)
                .setData(valid.toUri()).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            assertTrue("MainActivity never resumed",resumed.await(20,TimeUnit.SECONDS))
            assertTrue("LoginCallbackActivity still alive",callbackDestroyed.await(20,TimeUnit.SECONDS))
        } finally {
            try {
                instrumentation.runOnMainSync {
                    callback?.takeUnless {it.isFinishing || it.isDestroyed}?.finish()
                    main?.takeUnless {it.isFinishing || it.isDestroyed}?.finish()
                }
                if (resumed.count==0L) assertTrue("MainActivity still alive",mainDestroyed.await(20,TimeUnit.SECONDS))
            } finally {
                instrumentation.runOnMainSync {monitor.removeLifecycleCallback(listener)}
            }
        }
    }
    private fun fixture(block:(Long,String,String)->Unit) {
        check(Build.HARDWARE in setOf("ranchu","goldfish"))
        assertTrue(call("disconnect").getBoolean("ok"))
        val config=awaitStoppedVpn().optString("configRevision")
        val setup=File(context.noBackupFilesDir,"identity-bootstrap.json")
        val operator=File(context.noBackupFilesDir,"operator-identity.json")
        check(!setup.exists() && !operator.exists())
        val pair=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
        val b=Bootstrap("synthetic","https://identity.example.invalid/realms/test","test","https://api.example.invalid",
            mapOf("root" to Base64.getEncoder().encodeToString(pair.public.encoded)))
        try {
            operator.writeText(Canonical.json.encodeToString(b))
            shell("content call --uri content://io.syn443.control --method auth-bootstrap-file")
            until {auth().let {it.getBoolean("configured") && !it.getBoolean("busy")}}
            val generation=auth().getLong("generation")
            assertTrue(call("auth-start",generation.toString()).getBoolean("ok"))
            until {auth().let {it.getBoolean("browserReady") && !it.getBoolean("busy")}}
            val next=auth().getLong("generation");assertEquals(generation+1,next)
            val url=checkNotNull(call("auth-browser",next.toString()).getString("url"))
            val intent=loginIntent()
            assertFalse(call("connect").getBoolean("ok"))
            assertFalse(vpn().getBoolean("desiredOn"))
            block(next,url,intent.keyAlias)
        } finally {
            assertTrue(call("auth-cancel").getBoolean("ok"))
            until {auth().let {it.getString("phase")=="SIGNED_OUT" && !it.getBoolean("busy")}}
            assertTrue(config==awaitStoppedVpn().optString("configRevision"))
            assertTrue(!setup.exists() || setup.delete())
            assertTrue(!operator.exists() || operator.delete())
            assertTrue(call("pilot-refresh-login").getBoolean("ok"))
            until {auth().let {it.getString("phase")=="SIGNED_OUT" && !it.getBoolean("configured") && !it.getBoolean("busy")}}
        }
    }
    @Test fun browserReservationAndCancellationPreserveVpnAndDeleteTheKey() = fixture {generation,url,alias->
        assertTrue(url.startsWith("https://identity.example.invalid/realms/test/protocol/openid-connect/auth?"))
        assertNotNull(DeviceKey.open(alias).publicKey)
        val revision=auth().getLong("intentRevision")
        val vpnGeneration=vpn().getLong("generation")
        assertFalse(call("auth-reviewed-cancel","$generation:${revision-1}").getBoolean("ok"))
        assertEquals(vpnGeneration,vpn().getLong("generation"))
        assertEquals(url,call("auth-browser",generation.toString()).getString("url"))
        assertTrue(call("auth-reviewed-cancel","$generation:$revision").getBoolean("ok"))
        until {auth().optString("phase")=="SIGNED_OUT"}
        assertTrue(auth().getLong("generation")>generation)
        assertThrows(IllegalStateException::class.java) {DeviceKey.open(alias)}
        assertFalse(File(context.noBackupFilesDir,"login/device-login-v1/protected.bin").exists())
        val retiredGeneration=auth().getLong("generation")
        assertFalse(call("auth-start",generation.toString()).getBoolean("ok"))
        until {!auth().optBoolean("busy")}
        assertEquals("SIGNED_OUT",auth().getString("phase"));assertEquals(retiredGeneration,auth().getLong("generation"))
        assertFalse(call("auth-browser",generation.toString()).getBoolean("ok"))
    }
    @Test fun controllerRestartResumesSameBrowserGenerationWithoutANewKey() = fixture {generation,url,alias->
        val thumb=Identity.thumbprint(DeviceKey.open(alias).publicKey)
        val oldPid=controllerPids().single()
        shell("content call --uri content://io.syn443.control --method fault-controller")
        until {oldPid !in controllerPids()}
        until {auth().let {it.getBoolean("browserReady") && !it.getBoolean("busy")}}
        assertNotEquals(oldPid,controllerPids().single())
        assertEquals(generation,auth().getLong("generation"))
        assertTrue(url==call("auth-browser",generation.toString()).getString("url"))
        assertTrue(alias==loginIntent().keyAlias)
        assertTrue(thumb==Identity.thumbprint(DeviceKey.open(alias).publicKey))
    }
    @Test fun exactErrorCallbackIsSingleUseAndNeverConnectsVpn() = fixture {generation,url,_->
        val state=checkNotNull(url.toUri().getQueryParameter("state"))
        val invalid=Identity.callback+"?"+Identity.form(mapOf("state" to "invalid","iss" to "https://identity.example.invalid/realms/test","error" to "access_denied"))
        assertTrue(call("auth-callback",invalid).getBoolean("ok"))
        until {!auth().optBoolean("busy")}
        assertEquals("BROWSER",auth().getString("phase"))
        val valid=Identity.callback+"?"+Identity.form(mapOf("state" to state,"iss" to "https://identity.example.invalid/realms/test","error" to "access_denied"))
        deliverErrorCallback(valid)
        until {auth().let {it.getString("phase")=="NEEDS_REAUTH" && !it.getBoolean("busy")}}
        assertEquals(generation,auth().getLong("generation"))
        assertFalse(call("auth-callback",valid).getBoolean("ok"));assertFalse(vpn().getBoolean("desiredOn"))
    }
}
