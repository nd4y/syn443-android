package io.syn443.android

import androidx.test.runner.AndroidJUnitRunner
import android.net.Uri
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import org.json.JSONObject
import java.net.URL
import java.security.KeyStore
import java.security.cert.CertificateFactory
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

/** Test APK only. Ordinary runs retain AndroidJUnitRunner; explicit fixture runs enroll by own UID. */
class EnrollmentDriver:AndroidJUnitRunner() {
    private var fixtureArguments:Bundle?=null
    private var ac26Arguments: Bundle? = null
    private var observeCameraPermission = false
    private var observeWifi = false
    private var rootRotationPhase: String? = null
    override fun onCreate(args:Bundle?) {
        rootRotationPhase = args?.getString("rootRotationPhase")
        observeWifi = args?.getString("observeFixtureWifi") == "true"
        observeCameraPermission = args?.getString("observeCameraPermission") == "true"
        fixtureArguments=args?.takeIf {it.containsKey("fixturePort")}
        ac26Arguments = args?.takeIf { it.containsKey("ac26Port") }
        super.onCreate(args)
    }
    private fun fixtureWifi(): String {
        val capture = runCatching {
            io.syn443.android.vpn.PhysicalIdentityRoute.capture(targetContext, wifiOnly = true, unmeteredOnly = true).check()
        }
        if (capture.isSuccess) return "eligible"
        val manager = checkNotNull(targetContext.getSystemService(ConnectivityManager::class.java))
        val networks = manager.allNetworks.mapNotNull { network ->
            manager.getNetworkCapabilities(network)?.takeIf {
                it.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && !it.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            }?.let { network to it }
        }
        if (networks.isEmpty()) return "missing"
        val usable = networks.filter { (network, caps) ->
            manager.getLinkProperties(network)?.interfaceName != null &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED) &&
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
        }
        if (usable.isEmpty()) return "unavailable"
        val validated = usable.filter { (_, caps) -> caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) }
        if (validated.isEmpty()) return "unvalidated"
        if (validated.none { (_, caps) -> caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) }) return "metered"
        return "unstable"
    }

    override fun onStart() {
        ac26Arguments?.let { arguments ->
            val ok = runCatching {
                require(BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
                AdminEditorCoordinatorTest.verifyAc26Witness(Ac26WitnessFixture(arguments))
            }.isSuccess
            finish(if (ok) android.app.Activity.RESULT_OK else 0, Bundle().apply {
                putString("ac26WitnessWire", if (ok) "verified" else "failed")
            })
            return
        }
        rootRotationPhase?.let { phase ->
            val ok = runCatching { RootRotationFixture.run(targetContext, phase) }.isSuccess
            finish(if (ok) -1 else 0, Bundle().apply {
                putString("rootRotation", if (ok) "verified" else "failed")
            })
            return
        }
        if (observeWifi) {
            require(BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
            finish(android.app.Activity.RESULT_OK, Bundle().apply { putString("wifiEligibility", fixtureWifi()) })
            return
        }
        if (observeCameraPermission) {
            val granted = targetContext.checkSelfPermission(android.Manifest.permission.CAMERA) ==
                android.content.pm.PackageManager.PERMISSION_GRANTED
            finish(android.app.Activity.RESULT_OK, Bundle().apply {
                putString("cameraPermission", if (granted) "granted" else "denied")
            })
            return
        }
        if(fixtureArguments==null) {super.onStart();return}
        val arguments=checkNotNull(fixtureArguments)
        var stage="preflight"
        var scheduled:Bundle?=null
        var telemetryWifiEligible:Boolean?=null
        val ok=runCatching {
            require(BuildConfig.DEBUG)
            if(android.os.Build.HARDWARE !in setOf("ranchu","goldfish")) {
                // The test APK may exercise real hardware with an explicit opt-in,
                // loopback TLS and a validated Wi-Fi-only environment.
                require(arguments.getString("physicalWifiFixture")=="true")
                require(Settings.Global.getInt(targetContext.contentResolver,Settings.Global.AIRPLANE_MODE_ON,0)==1)
                val manager=checkNotNull(targetContext.getSystemService(ConnectivityManager::class.java))
                val network=checkNotNull(manager.getNetworkCapabilities(checkNotNull(manager.activeNetwork)))
                require(network.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                    network.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
                    network.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))
            }
            val port=arguments.getString("fixturePort")!!.toInt();require(port in 1024..65535)
            val origin="https://127.0.0.1:$port"
            val cert=CertificateFactory.getInstance("X.509").generateCertificate(java.util.Base64.getDecoder().decode(arguments.getString("fixtureCa")).inputStream())
            val trust=KeyStore.getInstance(KeyStore.getDefaultType()).apply {load(null);setCertificateEntry("synthetic",cert)}
            val managers=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {init(trust)}
            val factory=SSLContext.getInstance("TLS").apply {init(null,managers.trustManagers,null)}.socketFactory
            val uri=Uri.parse("content://io.syn443.control")
            fun call(method:String,arg:String?=null):Bundle = checkNotNull(targetContext.contentResolver.call(uri,method,arg,null)).also {check(it.getBoolean("ok"))}
            fun status()=JSONObject(checkNotNull(call("auth-status").getString("json")))
            fun await(predicate:(JSONObject)->Boolean):JSONObject {
                val end=SystemClock.elapsedRealtime()+30_000
                while(true) {val value=status();if(predicate(value))return value;check(SystemClock.elapsedRealtime()<end);Thread.sleep(50)}
            }
            stage="signed_out"
            val before=await {it.getString("phase")=="SIGNED_OUT" && !it.getBoolean("busy")}
            stage="authorization_start"
            call("auth-start",before.getLong("generation").toString())
            val pending=await {it.getString("phase")=="BROWSER" && it.getBoolean("browserReady") && !it.getBoolean("busy")}
            stage="authorization_url"
            val url=checkNotNull(call("auth-browser",pending.getLong("generation").toString()).getString("url"))
            require(java.net.URI(url).rawAuthority==java.net.URI(origin).rawAuthority && url.startsWith(origin+"/realms/test/"))
            stage="browser_tls"
            val connection=URL(url).openConnection() as HttpsURLConnection
            val callback=try {
                connection.sslSocketFactory=factory;connection.instanceFollowRedirects=false
                connection.connectTimeout=5000;connection.readTimeout=5000
                check(connection.responseCode==302);checkNotNull(connection.getHeaderField("Location"))
            } finally {connection.disconnect()}
            stage="callback"
            require(callback.startsWith("syn443://oauth/callback?"));call("auth-callback",callback)
            targetContext.startActivity(android.content.Intent(targetContext,MainActivity::class.java).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK))
            stage="assignment"
            val registered=await {it.getString("phase")=="POLICY_CACHED" && !it.getBoolean("busy")}
            stage="candidate_validated"
            check(registered.getJSONObject("assignedPolicy").getBoolean("candidateValidated"))
            val telemetryMode = arguments.getString("fixtureTelemetry")
            if (telemetryMode in setOf("stopped", "true")) {
                require(BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
                stage = "telemetry_wifi"
                val deadline = SystemClock.elapsedRealtime() + 60_000
                while (true) {
                    val observation = fixtureWifi()
                    if (observation == "eligible") break
                    stage = "telemetry_wifi_$observation"
                    check(SystemClock.elapsedRealtime() < deadline)
                    SystemClock.sleep(500)
                }
                telemetryWifiEligible = true
            }
            if (telemetryMode == "stopped") {
                require(BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
                stage="telemetry_connect"
                call("connect")
                val until=SystemClock.elapsedRealtime()+45_000
                while(true) {
                    val vpn=JSONObject(checkNotNull(call("status").getString("json")))
                    if(vpn.optString("phase")=="Online" && vpn.optJSONObject("policy")?.optString("phase")=="committed") break
                    check(SystemClock.elapsedRealtime()<until)
                    SystemClock.sleep(150)
                }
                scheduled=StoppedTelemetryFixture.optInStopAndLocateJob(targetContext) {stage=it}
            } else if (telemetryMode == "true") {
                require(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
                stage="telemetry_consent"
                check(registered.getBoolean("telemetryAvailable") && !registered.getBoolean("telemetryEnabled"))
                call("auth-telemetry", registered.getLong("generation").toString() + ":true")
                check(status().getBoolean("telemetryEnabled"))
            }
            check(!JSONObject(checkNotNull(call("status").getString("json"))).getBoolean("desiredOn"))
        }.isSuccess
        finish(if(ok)-1 else 0,Bundle().apply {
            if(ok) scheduled?.let { putAll(it) }
            telemetryWifiEligible?.let { putBoolean("telemetry_wifi_eligible",it) }
            putString("result",if(ok)"synthetic_enrollment_verified" else "synthetic_enrollment_failed")
            putString("stage",stage)
        })
    }
}
