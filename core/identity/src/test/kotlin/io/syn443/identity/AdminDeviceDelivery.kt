package io.syn443.identity

import io.syn443.policy.Check
import io.syn443.policy.Gate
import io.syn443.policy.Policy
import kotlinx.serialization.encodeToString
import java.security.KeyFactory
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.net.ssl.SSLSocketFactory

/** A separate, pre-enrolled synthetic device in the disposable Actions fixture. */
internal class AdminDeviceDelivery(
    issuer: String, origin: String, factory: SSLSocketFactory, private val elapsed: () -> Long,
    fields: List<String>, private val mark: (String) -> Unit
) {
    private val client: AuthProtocol
    private var login: LoginIntent
    private var payload: LoginPayload
    private var state = AssignmentState()
    private var firstSnapshot = ""
    private var calls = 0

    init {
        mark("device_setup")
        check(System.getenv("GITHUB_ACTIONS") == "true" && System.getenv("SYN443_RUNNER") == "github-hosted")
        require(issuer.endsWith(REALM) && port(issuer.removeSuffix(REALM)) != port(origin))
        require(fields.size == 7 && (2..4).all { AdminIdentity.digest(fields[it]) })
        val key = proofKey(fields[0], fields[1])
        val signer = publicKey(fields[6])
        require(signer.w != key.publicKey.w)
        val bootstrap = Bootstrap(
            "fixture-service", issuer, "syn443-android", origin, mapOf("mobile-test-publisher" to fields[6])
        )
        val issued = requireNotNull(fields[5].toLongOrNull())
        // Both fixture processes share a host. Only the first proof needs a seed clock.
        // Subsequent policy and activation checks use the authenticated HTTPS Date.
        val now = System.currentTimeMillis() / 1000
        require(issued.toString() == fields[5] && issued in (now - 599)..now)
        val time = TrustedTime(BOOT, elapsed(), now * 1000, (now + 1) * 1000)
        val device = DeviceSession(
            Identity.hash("fixture-visible".toByteArray()), fields[2], fields[3],
            (issued + 600) * 1000, (issued + 1800) * 1000, 0, fields[4]
        )
        client = AuthProtocol(bootstrap, key, transport(origin, factory, device.accessToken), { BOOT }, elapsed)
        val session = SessionReply(device, time, client.authority, client.thumbprint)
        payload = LoginPayload(bootstrap, session = session)
        login = LoginIntent(
            generation = 1, revision = 5, phase = LoginPhase.PROVISIONING, authority = client.authority,
            serviceId = bootstrap.serviceId, keyAlias = "syn443-dpop-" + Identity.random(),
            thumbprint = client.thumbprint, ownerTag = LoginRecovery.ownerTag(bootstrap, "synthetic-device-owner"),
            protectedHash = Identity.hash(payload.encode().toByteArray()), maybeRegistered = true,
            deviceId = device.deviceId, sessionGeneration = device.generation
        )
        payload.requireBound(login)
    }

    private fun transport(origin: String, factory: SSLSocketFactory, access: String) =
        IdentityExchange { method, url, headers, body, scope, limit ->
            check(calls in 0 until 6 && headers["Authorization"] == "DPoP $access" && !headers["DPoP"].isNullOrEmpty())
            if (calls % 2 == 0) {
                check(method == "GET" && url == "$origin/v1/device/policy" && body == null && limit == 524_288)
                check(headers["X-SYN443-Accept-Adaptive-XMux"] == "1" && headers["X-SYN443-Accept-HTTPS-Body"] == "1")
            } else {
                check(method == "POST" && url == "$origin/v1/device/policy/status" && limit == 8192)
                check(body != null && body.isNotEmpty() && headers["Content-Type"] == "application/json")
            }
            calls++
            BoundedHttp().use { http ->
                http.exchange(method, url, headers, body, scope, maxBody = limit, factory = factory)
            }
        }

    fun apply(revision: Long) {
        mark("device_fetch")
        check(revision in 1L..3L && state.journal.maxRevision + 1 == revision && calls == (revision.toInt() - 1) * 2)
        val session = checkNotNull(payload.session)
        val reply = client.policy(session, IdentityScope())

        mark("device_receive")
        val prepared = reload(Assignments.receive(state, login, payload, reply, BOOT, elapsed()))
        check(prepared.journal.phase == "prepared" && prepared.journal.activationGeneration == revision)
        val receipt = Assignments.receipt(prepared, login, payload, BOOT, elapsed())
        check(receipt == Identity.hash(reply.envelope.toByteArray()))
        val stored = payload.copy(session = session.copy(time = reply.time)).encode()
        val cached = LoginRecovery.policyCached(login, login.generation, receipt, Identity.hash(stored.toByteArray()))
        login = LoginRecovery.decode(LoginRecovery.encode(cached))
        payload = LoginPayload.decode(stored, login)
        val candidate = Assignments.authorized(prepared, login, payload, BOOT, elapsed(), candidate = true)
        check(candidate.envelope == reply.envelope && candidate.payload.revision == revision)
        val timeout = if (revision == 2L) 31 else 30
        val probe = Check("internet", "https_204", "https://health.example.invalid/generate_204")
        check(candidate.payload.activation == Gate(timeout, false, listOf(probe)))
        val snapshot = Policy.snapshot(candidate.payload)
        when (revision) {
            1L -> firstSnapshot = snapshot
            2L -> check(snapshot != firstSnapshot)
            3L -> check(snapshot == firstSnapshot)
        }

        mark("device_activate")
        // The JVM has no TUN. Only the engine start and the single probe result are synthetic.
        val baseline = if (revision == 1L) emptyList() else listOf(true)
        val applying = reload(Assignments.begin(prepared, login, payload, baseline, BOOT, elapsed()))
        check(applying.journal.baseline == baseline && applying.activationReport == null)
        val permit = Assignments.permit(applying, login, payload, BOOT, elapsed())
        check(permit.authorized(login, applying, BOOT, elapsed()).envelope == reply.envelope)
        if (revision == 2L) checkRollback(reload(applying), receipt)

        state = reload(Assignments.finish(applying, login, payload, listOf(true), true, BOOT, elapsed()))
        val active = Assignments.authorized(state, login, payload, BOOT, elapsed())
        check(active.envelope == reply.envelope && state.journal.lastGood == active.envelope)
        val report = checkNotNull(Assignments.report(state, login, payload, BOOT, elapsed()))
        check(report == DeviceActivationReport(1, revision, receipt, revision, "committed", revision))

        mark("device_report")
        check(client.reportActivation(report, checkNotNull(payload.session), IdentityScope()))
        check(calls == revision.toInt() * 2)
    }

    /** Exercise a failed gate on a detached journal without reporting this alternate outcome. */
    private fun checkRollback(applying: AssignmentState, receipt: String) {
        val failed = reload(Assignments.finish(applying, login, payload, listOf(false), true, BOOT, elapsed()))
        val prior = Assignments.authorized(failed, login, payload, BOOT, elapsed())
        check(prior.envelope == state.journal.active && prior.payload.revision == 1L)
        check(Policy.snapshot(prior.payload) == firstSnapshot)
        check(Assignments.report(failed, login, payload, BOOT, elapsed()) ==
            DeviceActivationReport(1, 2, receipt, 2, "rolled_back", 1))
    }

    fun verifyComplete() {
        mark("device_final")
        check(calls == 6)
        val restored = reload(state)
        val permit = Assignments.permit(restored, login, payload, BOOT, elapsed())
        val active = permit.authorized(login, restored, BOOT, elapsed())
        check(active.payload.revision == 3L && Policy.snapshot(active.payload) == firstSnapshot)
        check(Assignments.report(restored, login, payload, BOOT, elapsed()) ==
            DeviceActivationReport(1, 3, login.policyHash, 3, "committed", 3))
    }

    private companion object {
        const val BOOT = 1
        const val REALM = "/realms/syn443-test"

        fun port(origin: String): Int {
            val match = requireNotNull(Regex("""https://127[.]0[.]0[.]1:([1-9][0-9]{3,4})""").matchEntire(origin))
            return match.groupValues[1].toInt().also { require(it in 1024..65535) }
        }

        fun reload(value: AssignmentState): AssignmentState =
            Policy.json.decodeFromString<AssignmentState>(Policy.json.encodeToString(value)).also { check(it == value) }

        fun publicKey(raw: String): ECPublicKey {
            require(raw.length in 1..512)
            val der = Base64.getDecoder().decode(raw)
            val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(der)) as ECPublicKey
            require(key.params.order == Identity.ecParameters.order && key.params.cofactor == 1)
            require(Base64.getEncoder().encodeToString(key.encoded) == raw)
            return key
        }

        fun proofKey(raw: String, spki: String): ProofKey {
            require(raw.length in 1..1024)
            val der = Base64.getDecoder().decode(raw)
            val key = try {
                require(Base64.getEncoder().encodeToString(der) == raw)
                KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(der)) as ECPrivateKey
            } finally {
                der.fill(0)
            }
            require(key.params.order == Identity.ecParameters.order && key.params.cofactor == 1)
            val device = publicKey(spki)
            return object : ProofKey {
                override val publicKey = device
                override fun sign(input: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
                    initSign(key)
                    update(input)
                    sign()
                }
            }
        }
    }
}
