package io.syn443.android

import android.os.Binder
import android.os.IBinder
import android.os.ParcelFileDescriptor
import io.syn443.android.vpn.*
import io.syn443.identity.*
import io.syn443.policy.Canonical
import io.syn443.policy.Gate
import io.syn443.policy.Check
import io.syn443.policy.Payload
import io.syn443.policy.Policy
import io.syn443.recovery.RouteScope
import kotlinx.serialization.encodeToString
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.Locale

/** Real signed portable inputs and AuthProtocol, fake existing engine only. */
internal class AssignedRouteRequestFixture : AutoCloseable {
    class Screen : IBinder by Binder() {
        @Volatile var alive = true
        private val deaths = mutableListOf<IBinder.DeathRecipient>()
        override fun isBinderAlive() = alive
        @Synchronized override fun linkToDeath(recipient: IBinder.DeathRecipient, flags: Int) { check(alive); deaths += recipient }
        @Synchronized override fun unlinkToDeath(recipient: IBinder.DeathRecipient, flags: Int) = deaths.remove(recipient)
        fun die() { alive = false; synchronized(this) { deaths.toList() }.forEach { it.binderDied() } }
    }
    class Storage : AssignedRouteAttemptJournal.Storage {
        var record = AssignedRouteAttemptJournal.Record()
        var beforeWrite: () -> Unit = {}
        var afterWrite: () -> Unit = {}
        var writes = 0
        override fun read() = record.copy(entries = record.entries.toList())
        override fun write(record: AssignedRouteAttemptJournal.Record) { beforeWrite(); this.record = record; writes++; afterWrite() }
    }
    inner class Native : IAssignedRouteCheck.Stub() {
        var starts = 0
        var cancels = 0
        var state = "ready"
        var leafIDs = listOf("a", "b")
        var partial = false
        var outcome = "TRUE"
        var observations = listOf("TRUE" to "ok", "TRUE" to "ok")
        override fun start(): String { starts++; state = "running"; return status() }
        override fun cancel() { cancels++; state = "cancelled" }
        override fun status(): String = JSONObject().put("request", "a".repeat(32)).put("state", state).also { root ->
            if (state == "completed" || partial) root.put("sampledElapsedMs", now).put("checkPlan",
                JSONObject().put("id", "connectivity").put("revision", 7).put("outcome", outcome)
                    .put("leaves", JSONArray(leafIDs.mapIndexed { index, id -> JSONObject().put("id", id)
                        .put("outcome", observations.getOrElse(index) { "TRUE" to "ok" }.first)
                        .put("code", observations.getOrElse(index) { "TRUE" to "ok" }.second) })))
        }.toString()
    }
    val utc = 1_800_000_000_000L
    @Volatile var now = 1000L
    @Volatile var boot = 1
    @Volatile var identityCurrent = true
    @Volatile var runtimeCurrent = true
    var creates = 0
    var fetches = 0
    var sends = 0
    var beforeCreate: () -> Unit = {}
    var beforeSend: () -> Unit = {}
    val bodies = mutableListOf<ByteArray>()
    val storage = Storage()
    val journal = AssignedRouteAttemptJournal(storage)
    val slot = AssignedRouteDiagnosticSlot()
    val native = Native()
    val screen = Screen()
    private val owned = mutableListOf<AutoCloseable>()
    private val keyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    val key = object : ProofKey {
        override val publicKey = keyPair.public as ECPublicKey
        override fun sign(input: ByteArray) = Signature.getInstance("SHA256withECDSA").run {
            initSign(keyPair.private); update(input); sign()
        }
    }
    val bootstrap = Bootstrap("synthetic-assigned", "https://issuer.example.invalid", "syn443-android", "https://api.example.invalid",
        mapOf("test-root" to Base64.getEncoder().encodeToString(keyPair.public.encoded)))
    val time = TrustedTime(1, 1000, utc, utc + 1000)
    val session = SessionReply(DeviceSession("syntheticDevice01", Identity.random(), Identity.random(), utc + 590_000,
        utc + 900_000, 2, "synthetic-nonce"), time, Identity.bootstrapAuthority(bootstrap), Identity.thumbprint(key.publicKey))
    val raw = """{"outbounds":[{"type":"http","tag":"entry","server":"192.0.2.1","server_port":443}],"route":{"final":"entry"},"route_checks":[{"outbound":"entry","required":true,"profile":{"schemaVersion":2,"id":"connectivity","revision":7,"deadlineMs":12000,"leaves":[{"id":"a","check":{"method":"tcp","target":"probe.example.invalid:443"}},{"id":"b","check":{"method":"tcp","target":"probe.example.invalid:444"}}],"gates":[],"stages":[{"leaf":"a"},{"leaf":"b"}]}}]}"""
    private val policy = Payload(2, 8, 2, 1, session.session.deviceId, "syn443-device", utc, utc, utc + 300_000, utc + 900_000,
        IdentityOperation.requiredCapabilities + listOf("route.health.v1", Policy.ROUTE_CHECK_PLAN), Policy.BASELINE_ALGORITHM,
        Identity.encode(raw.toByteArray()), Policy.hash(raw), Gate(30, false, listOf(Check("internet", "https_204",
            "https://health.example.invalid/generate_204"))), keyThumbprint = session.keyThumbprint)
    val active = Policy.verify(sign(Policy.json.encodeToString(policy), "syn443-policy+jws"), bootstrap.roots, session.session.deviceId, utc)
    val scope = RouteScope(4, 5, 6, "synthetic-engine", Policy.hash(raw))
    val engine = AssignedRouteDiagnosticEngine(scope, { runtimeCurrent }) { _, _ ->
        check(storage.record.entries.isNotEmpty()); creates++; beforeCreate(); native
    }
    val capture = checkNotNull(AssignedRouteDiagnosticCapture.capture(session, active, engine, 1, 500_000, { identityCurrent }) {
        AssignedRouteDiagnosticCapture.Clock(boot, now)
    })
    val commandID = Identity.hash("synthetic-command".toByteArray())
    private val command = JSONObject().put("schemaVersion", 1).put("action", SupportRouteDiagnosticDelivery.ACTION)
        .put("commandId", commandID).put("targetDevice", session.session.deviceId).put("keyThumbprint", session.keyThumbprint)
        .put("authorizationBinding", Identity.hash("synthetic-authority".toByteArray())).put("securityEpoch", 2).put("revocationFloor", 1)
        .put("requestedAtMs", utc).put("expiresAtMs", utc + 60_000).put("routeRef", JSONObject().put("policyRevision", 8)
            .put("contentHash", Policy.hash(raw)).put("outboundTag", "entry").put("profileId", "connectivity").put("profileRevision", 7))
    fun document(expiry: Long = utc + 60_000): String {
        val canonical = Canonical.encode(Canonical.parse(command.toString()))
        val claims = JSONObject(command.toString()).apply {
            remove("action"); remove("routeRef")
            put("audience", "syn443-support-route-diagnostic"); put("scope", SupportRouteDiagnosticDelivery.ACTION)
            put("requestHash", Identity.hash(canonical.toByteArray())); put("issuedAtMs", utc); put("expiresAtMs", expiry)
        }
        return JSONObject().put("command", command).put("permit", sign(claims.toString(), "syn443-support-route-diagnostic+jws")).toString()
    }
    private fun sign(raw: String, type: String): String {
        val header = """{"alg":"ES256","kid":"test-root","typ":"$type"}"""
        val input = Identity.encode(header.toByteArray()) + "." + Identity.encode(Canonical.encode(Canonical.parse(raw)).toByteArray())
        return input + "." + Identity.encode(Identity.derToRaw(key.sign(input.toByteArray())))
    }
    private fun reply(raw: String) = Reply(200, mapOf("content-type" to listOf("application/json"), "date" to listOf(
        DateTimeFormatter.ofPattern("EEE, dd MMM uuuu HH:mm:ss 'GMT'", Locale.US).withZone(ZoneOffset.UTC)
            .format(Instant.ofEpochMilli(utc + now - 1000)))), raw.toByteArray())
    val protocol = AuthProtocol(bootstrap, key, IdentityExchange { _, url, _, body, _, _ ->
        if (url.endsWith("/offer")) { fetches++; reply(document()) }
        else {
            sends++; val bytes = checkNotNull(body); bodies += bytes.copyOf(); beforeSend()
            val result = JSONObject(bytes.toString(Charsets.UTF_8))
            reply(JSONObject().put("schemaVersion", 1).put("action", SupportRouteDiagnosticDelivery.ACTION)
                .put("commandId", result.getString("commandId")).put("requestHash", result.getString("requestHash"))
                .put("resultHash", Identity.hash(bytes)).put("acceptedAtMs", utc + now - 1000).toString())
        }
    }, { boot }, { now })
    fun verifiedOffer(expiry: Long = utc + 60_000) = checkNotNull(AuthProtocol(bootstrap, key,
        IdentityExchange { _, _, _, _, _, _ -> reply(document(expiry)) }, { boot }, { now })
        .supportRouteDiagnosticOffer(session, IdentityScope()) { _, _ -> })
    init { RouteSnapshot.owner(null); RouteSnapshot.configure(raw, scope.config); RouteSnapshot.owner(scope) }
    fun request(journal: AssignedRouteAttemptJournal = this.journal): Pair<AssignedRouteDiagnosticRequest, ParcelFileDescriptor> {
        val pipe = ParcelFileDescriptor.createPipe(); owned += pipe
        val request = AssignedRouteDiagnosticRequest(capture, AssignedRouteDiagnosticTransport(protocol, session), journal, screen, pipe[0], slot)
        owned += request
        return request to pipe[1]
    }
    fun completed(request: AssignedRouteDiagnosticRequest): AssignedRouteDiagnosticRequest.Preview {
        check(request.check()); check(request.run(checkNotNull(request.choice())))
        now = 1200; native.state = "completed"; check(request.poll())
        return checkNotNull(request.preview())
    }
    override fun close() {
        owned.asReversed().forEach { runCatching { it.close() } }
        bodies.forEach { it.fill(0) }; RouteSnapshot.owner(null)
    }
}
