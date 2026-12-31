package io.syn443.android

import androidx.test.runner.AndroidJUnitRunner
import android.net.Uri
import io.syn443.android.chat.ChatLimits
import io.syn443.android.chat.ChatOutbox
import io.syn443.android.vpn.TelemetryCapture
import io.syn443.android.vpn.TechnicalTelemetryDisk
import io.syn443.identity.Identity
import io.syn443.identity.TechnicalTelemetry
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
    private var ac27Arguments:Bundle?=null
    private var observeCameraPermission = false
    private var observeWifi = false
    private var selectWifiArguments: Bundle? = null
    private var verifyOutageQueue = false
    private var rootRotationPhase: String? = null
    private var localRoutePhase: String? = null
    private var localFeedArguments: Bundle? = null
    private var packagedSshArguments: Bundle? = null
    override fun onCreate(args:Bundle?) {
        packagedSshArguments = args?.takeIf { it.keySet().any { key -> key.startsWith("packagedSsh") } }
            ?.let { Bundle(it) }
        localFeedArguments = args?.takeIf { it.containsKey("localFeedPort") || it.containsKey("localFeedCa") }
        if (args?.containsKey("localRoutePhase") == true) {
            localRoutePhase = args.getString("localRoutePhase").orEmpty()
        }
        ac27Arguments=args?.takeIf {it.containsKey("ac27Port")}
        rootRotationPhase = args?.getString("rootRotationPhase")
        verifyOutageQueue = args?.getString("verifyOutageQueue") == "true"
        observeWifi = args?.getString("observeFixtureWifi") == "true"
        selectWifiArguments = args?.takeIf { it.containsKey("selectFixtureWifi") }
        observeCameraPermission = args?.getString("observeCameraPermission") == "true"
        fixtureArguments=args?.takeIf {it.containsKey("fixturePort")}
        super.onCreate(args)
    }
    // Seed only the test APK on a disposable AVD. The normal app queue, network
    // client and chat UI must recover the upload after instrumentation exits.
    private fun seedChat(generation: Long) {
        require(BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
        require(Settings.Global.getInt(targetContext.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 0) == 1)
        val source = java.io.File.createTempFile("recovery", ".bin", targetContext.cacheDir)
        try {
            source.writeBytes(ByteArray(ChatLimits.chunk + 73) { (it % 251).toByte() })
            ChatOutbox(targetContext, generation).use { queue ->
                check(queue.drafts().isEmpty())
                val file = queue.importFile(source, "fixture.bin", "application/octet-stream", "file")
                val message = JSONObject().put("text", "synthetic").put("conversation", "a".repeat(32))
                    .put("files", org.json.JSONArray().put(file))
                queue.saveDraft(ChatLimits.id(), message)
                check(queue.drafts().single().second.getString("conversation") == "a".repeat(32))
            }
        } finally {
            check(source.delete())
        }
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

    // Instrument only the disposable host fixture. Never expose an app command for
    // seeding a queue or return an event, session identifier or device binding.
    private fun outageQueue(seed: Boolean) {
        require(BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
        val consent = checkNotNull(TelemetryCapture(targetContext).activeConsent())
        val scope = Identity.hash(("syn443/telemetry-queue/" + consent.scope + "/" + consent.session)
            .toByteArray(Charsets.US_ASCII))
        val disk = TechnicalTelemetryDisk(targetContext)
        val current = disk.read(scope)
        if (seed) {
            check(current.entries.isEmpty() && current.losses == TechnicalTelemetry.Losses())
            val key = TechnicalTelemetry.Key(consent.session, BuildConfig.VERSION_CODE, 1L, 1)
            val now = System.currentTimeMillis()
            val fixture = List(TechnicalTelemetry.MAX_QUEUE) {
                TechnicalTelemetry.Queued(key, TechnicalTelemetry.Event(Identity.random(), now,
                    SystemClock.elapsedRealtime(), 0L, "probe", "dns_timeout", "wifi"))
            }
            val filled = current.copy(entries = fixture, capturedThrough = consent.through)
            disk.write(scope, filled)
            check(disk.read(scope) == filled)
        } else {
            // Only the production capture worker writes between the two observations.
            check(current.entries.size == TechnicalTelemetry.MAX_QUEUE)
            check(current.losses.overflow > 0 && current.losses.expired == 0L && current.losses.future == 0L)
            check(current.entries.all { it.key.session == consent.session })
            check(current.entries.any { it.event.kind != "probe" || it.event.code != "dns_timeout" })
        }
    }

    override fun onStart() {
        packagedSshArguments?.let { args ->
            val fixture = PackagedSshFixture()
            val port = runCatching { fixture.run(args) }.getOrNull()
            finish(if (port == null) 0 else android.app.Activity.RESULT_OK, Bundle().apply {
                putString("packagedSsh", if (port == null) "failed-${fixture.stage}" else "passed-$port")
            })
            return
        }
        localFeedArguments?.let { args ->
            val outcome = LocalFeedHttpsFixture(targetContext).run(args)
            finish(if (outcome == "ok") android.app.Activity.RESULT_OK else 0,
                Bundle().apply { putString("localFeed", outcome) })
            return
        }
        localRoutePhase?.let { phase ->
            val driver = LocalRouteImportFixture(targetContext, context.packageName)
            val traffic = phase == "traffic" || phase == "datagram"
            val result = if (traffic) {
                fun port(key: String) = fixtureArguments?.getString(key)?.toIntOrNull() ?: 0
                val fallback = if (phase == "datagram") port("fixtureFallbackPort") else null
                driver.traffic(port("fixturePort"), fallback) { step ->
                    sendStatus(2, Bundle().apply { putString("localRoutePhase", step) })
                }
            } else driver.run(phase)
            val ok = if (traffic) result == "traffic_ok"
                else if (phase == "schedule") result == "schedule_modes_ok"
                else phase in setOf("import", "restore", "seed") && result == "${phase}_ok"
            finish(if (ok) android.app.Activity.RESULT_OK else 0,
                Bundle().apply { putString("localRoutePhase", result) })
            return
        }
        if (verifyOutageQueue) {
            val ok = runCatching { outageQueue(false) }.isSuccess
            finish(if (ok) android.app.Activity.RESULT_OK else 0, Bundle().apply {
                putString("outageQueue", if (ok) "bounded_with_loss" else "failed")
            })
            return
        }
        ac27Arguments?.let { arguments ->
            val ok = runCatching { Ac27ConflictFixture(arguments).use { AdminEditorCoordinatorTest.verifyHostedConflict(it) } }.isSuccess
            finish(if (ok) android.app.Activity.RESULT_OK else 0,
                Bundle().apply { putString("ac27ConflictWire", if (ok) "verified" else "failed") })
            return
        }
        rootRotationPhase?.let { phase ->
            val ok = runCatching { RootRotationFixture.run(targetContext, phase) }.isSuccess
            finish(if (ok) -1 else 0, Bundle().apply {
                putString("rootRotation", if (ok) "verified" else "failed")
            })
            return
        }
        selectWifiArguments?.let { args ->
            // This invocation can only request association. A fresh instrumentation
            // invocation must still observe usability with the app's own identity.
            val result = runCatching {
                require(args.getString("selectFixtureWifi") == "true" && !args.containsKey("observeFixtureWifi"))
                selectApi29FixtureWiFi(this, args.getString("syn443CiFixtureWifi"))
            }.getOrNull()
            finish(if (result == null) 0 else android.app.Activity.RESULT_OK,
                Bundle().apply { putString("wifiSelection", result ?: "failed") })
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
            if (arguments.getString("fixtureChat") == "recovery") {
                stage = "chat_queue"
                seedChat(registered.getLong("generation"))
            }
            val telemetryMode = arguments.getString("fixtureTelemetry")
            if (telemetryMode in setOf("stopped", "true", "pressure")) {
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
            } else if (telemetryMode == "true" || telemetryMode == "pressure") {
                require(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
                stage="telemetry_consent"
                check(registered.getBoolean("telemetryAvailable") && !registered.getBoolean("telemetryEnabled"))
                call("auth-telemetry", registered.getLong("generation").toString() + ":true")
                check(status().getBoolean("telemetryEnabled"))
                if (telemetryMode == "pressure") {
                    stage = "outage_queue"
                    outageQueue(true)
                }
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
