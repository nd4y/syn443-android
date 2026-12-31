package io.syn443.android.vpn

import android.app.Application
import android.content.Context
import io.syn443.decision.NetworkMode
import io.syn443.policy.Policy
import io.syn443.decision.FailoverAlgorithm
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import io.syn443.recovery.Checkpoint
import io.syn443.recovery.Recovery
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** All entry points execute in :controller. AtomicFile is never written by the UI/native host. */
internal data class RouteDecisionStamp(val policyRevision: Long, val algorithm: FailoverAlgorithm)

/** Elapsed time of one completed required check batch, never the network outage time. */
internal data class ProbeMeasurement(val durationMs: Long, val mode: NetworkMode) {
    companion object {
        private fun supports(phase: String, code: String): Boolean = when (code) {
            "required_https_ok" -> phase == "Online"
            "dns_resolution_failed", "dns_timeout", "tcp_timeout", "tls_timeout", "tls_failed",
            "transport_eof", "request_timeout", "response_timeout", "network_timeout",
            "required_https_failed", "transport_failed" -> phase == "Recovering" || phase == "Degraded"
            else -> false
        }

        private val modes = NetworkMode.policyModes.associateBy { it.name.lowercase(java.util.Locale.ROOT) }

        private fun integer(raw: Any?): Long? = when (raw) {
            is Long -> raw
            is Int -> raw.toLong()
            else -> null
        }

        fun fromEvent(row: JSONObject): ProbeMeasurement? {
            val ms = integer(row.opt("probeDurationMs")) ?: return null
            if ((integer(row.opt("intentGeneration")) ?: 0L) <= 0 ||
                (integer(row.opt("networkEpoch")) ?: 0L) <= 0) return null
            if (ms !in 0L..600_000L || !supports(row.optString("phase"), row.optString("code"))) return null
            val mode = modes[row.opt("networkMode") as? String ?: return null] ?: return null
            return ProbeMeasurement(ms, mode)
        }
    }

    fun attach(row: JSONObject, generation: Long?, epoch: Long) {
        if (generation == null || generation <= 0 || epoch <= 0 || durationMs !in 0L..600_000L ||
            mode !in NetworkMode.policyModes || row.optLong("intentGeneration") != generation ||
            row.optLong("networkEpoch") != epoch || !supports(row.optString("phase"), row.optString("code"))) return
        row.put("probeDurationMs", durationMs.toInt()).put("networkMode", mode.name.lowercase(java.util.Locale.ROOT))
    }
}

class StateStore private constructor(private val application: Application) {
    companion object {
        private fun appendEvent(value: JSONObject, phase: String, code: String, epoch: Long): JSONObject {
            val events = value.optJSONArray("events") ?: JSONArray()
            val sequence=(value.optLong("eventSequence").coerceIn(0,9_007_199_254_740_990L)+1)
            value.put("eventSequence",sequence)
            val event = JSONObject().put("at", System.currentTimeMillis()).put("phase", phase).put("code", code)
                .put("sequence",sequence).put("elapsed",android.os.SystemClock.elapsedRealtime())
                .put("intentGeneration", value.optLong("generation")).put("networkEpoch", epoch)
            events.put(event)
            while (events.length() > 64) events.remove(0)
            value.put("events", events)
            return event
        }

        internal fun acceptsLifecycleEvent(value: JSONObject, phase: String, code: String, generation: Long): Boolean {
            if (value.optLong("generation", -1) != generation || value.opt("desiredOn") != (phase != "Off")) return false
            // Completing the drain after onRevoke is not a second user action.
            // No late status or cleanup may replace the cause on that Off intent.
            val revoked = io.syn443.observability.EventCode.VPN_PERMISSION_REVOKED.wire
            return phase != "Off" || value.opt("phase") != "Off" || value.opt("reason") != revoked || code == revoked
        }

        // An OS marker lookup can span Stop and a replacement Connect on Binder.
        // A denial belongs only to the intent that started the lookup.
        internal fun markResumeRequired(value: JSONObject, generation: Long): Boolean {
            if (!value.optBoolean("desiredOn") || value.optLong("generation") != generation) return false
            value.put("resumeRequired", true)
            return true
        }

        internal fun appendLoginDenial(value: JSONObject): JSONObject? {
            val phase = value.optString("phase", if (value.optBoolean("desiredOn")) "" else "Off")
            if (io.syn443.observability.EventPhase.fromWire(phase) == null) return null
            return appendEvent(value, phase, io.syn443.observability.EventCode.AUTH_ACCESS_DENIED.wire, value.optLong("networkEpoch"))
        }

        internal fun recordAdaptiveReselection(value: JSONObject, generation: Long, epoch: Long, revision: Long, mode: NetworkMode): Boolean {
            if (!value.optBoolean("desiredOn") || value.optLong("generation") != generation || value.optLong("networkEpoch") != epoch) return false
            if (revision !in 1..9_007_199_254_740_991L) return false
            appendEvent(value, value.optString("phase"), "adaptive_route_reselected", epoch)
                .put("policyRevision", revision).put("algorithmRevision", Policy.ADAPTIVE_ALGORITHM)
                .put("networkMode", mode.name.lowercase(java.util.Locale.ROOT))
            return true
        }

        @Volatile private var instance: StateStore? = null
        @Synchronized fun get(context: Context): StateStore {
            check(LifecycleAccess.unlocked(context)) {"credential_storage_locked"}
            return instance ?: StateStore(context.applicationContext as Application).also { instance = it }
        }
    }
    // Process memory only. Neither boot nor service recreation grants a new attempt.
    internal val wifiStarts = FirstWifiConfirmation.Commands()
    private val directory = application.noBackupFilesDir
    private val policyStore = RuntimePolicies(application)
    private val state = AtomicFile(File(directory, "vpn-intent.json"))
    private val config = AtomicFile(File(directory, "vpn-config.enc"))
    private val localAddresses = LocalSubscriptionJournal(directory, boot = {
        android.provider.Settings.Global.getInt(application.contentResolver, android.provider.Settings.Global.BOOT_COUNT, -1)
    }, notifications = application.contentResolver, key = ::key)
    private val subscriptionReads = LocalSubscriptionReads()
    private val localSelectorState = LocalSelectorState(directory, ::key)
    @Synchronized fun read(): JSONObject = state.openRouteRecord()?.bufferedReader()?.use { JSONObject(it.readText()) }
        ?: JSONObject().put("desiredOn", false).put("generation", 0)
    @Synchronized fun update(block: (JSONObject) -> Unit): JSONObject {
        val value = read(); block(value)
        write(value)
        return value
    }
    private fun write(value: JSONObject) {
        val output = state.startWrite()
        try { output.write(value.toString().toByteArray()); state.finishWrite(output) }
        catch (e: Exception) { state.failWrite(output); throw e }
    }
    @Synchronized fun adjustCheckpoint(block: (Checkpoint) -> Checkpoint): Checkpoint {
        val before = checkpoint()
        val after = block(before)
        if (after != before) update { put(it, after) }
        return after
    }
    @Synchronized fun requireResumeIfCurrent(generation: Long): Boolean {
        val value = read()
        if (!markResumeRequired(value, generation)) return false
        write(value)
        return true
    }
    @Synchronized fun updateCurrent(generation: Long, block: (JSONObject) -> Unit): Boolean {
        if (!io.syn443.recovery.Recovery.current(checkpoint(), generation)) return false
        update(block)
        return true
    }
    @Synchronized fun effectCurrent(generation: Long, block: () -> Unit): Boolean {
        if (!io.syn443.recovery.Recovery.current(checkpoint(), generation)) return false
        block()
        return true
    }
    @Synchronized fun <T> serialized(block: () -> T): T = block()
    fun checkpoint(value: JSONObject = read()) = Checkpoint(
        value.optBoolean("desiredOn"), value.optLong("generation"), value.optInt("attempt"),
        value.optLong("nextWallMs"), value.optLong("lastEarlyWallMs"),
        value.optJSONArray("heavyWallMs")?.let { a -> (0 until a.length()).map { a.getLong(it) } } ?: emptyList(),
    )
    fun put(value: JSONObject, cp: Checkpoint) {
        // A revocation explains one durable Off intent only. Even a Stop
        // followed by a crash before service dispatch must supersede it.
        if (value.optLong("generation") != cp.generation &&
            value.opt("reason") == io.syn443.observability.EventCode.VPN_PERMISSION_REVOKED.wire) {
            value.remove("reason")
        }
        value.put("desiredOn", cp.desiredOn).put("generation", cp.generation).put("attempt", cp.attempt)
            .put("nextWallMs", cp.nextWallMs).put("lastEarlyWallMs", cp.lastEarlyWallMs).put("heavyWallMs", JSONArray(cp.heavyWallMs))
    }
    @Synchronized internal fun adaptiveReselected(generation: Long, epoch: Long, revision: Long, mode: NetworkMode) {
        val value = read()
        if (recordAdaptiveReselection(value, generation, epoch, revision, mode)) write(value)
    }

    @Synchronized internal fun event(
        phase: String, code: String, epoch: Long, generation: Long, decision: RouteDecisionStamp? = null,
        requireExplicitResume: Boolean = false, measurement: ProbeMeasurement? = null,
    ): Boolean {
        if (!acceptsLifecycleEvent(read(), phase, code, generation)) return false
        var recorded: JSONObject? = null
        update { value ->
            if (requireExplicitResume) value.put("resumeRequired", true)
            val currentEpoch = value.optLong("networkEpoch")
            value.put("phase", phase).put("reason", code).put("networkEpoch", epoch)
            val event = appendEvent(value, phase, code, epoch)
            if (currentEpoch == epoch && value.optBoolean("desiredOn")) measurement?.attach(event, generation, epoch)
            if (decision != null && code == "managed_route_recheck") {
                event.put("policyRevision", decision.policyRevision).put("algorithmRevision", decision.algorithm.revision)
            }
            recorded = event
        }
        // The existing intent write must succeed first. Journal admission is
        // bounded memory work only and its failure cannot alter VPN control.
        try {
            val row = checkNotNull(recorded)
            val stamp = decision?.takeIf { code == "managed_route_recheck" }?.let {
                io.syn443.observability.DecisionStamp(it.policyRevision, if (it.algorithm == FailoverAlgorithm.CONFIRMED) 2 else 1)
            }
            io.syn443.android.observability.LocalDiagnosticJournal.lifecycle(application, directory, phase, code, epoch,
                row.getLong("intentGeneration"), row.getLong("at"), row.getLong("elapsed"), stamp)
        } catch (_: Exception) { /* Diagnostics never changes a committed lifecycle decision. */ }
        return true
    }
    @Synchronized internal fun observedLoginDenial() {
        val state = read()
        val row = appendLoginDenial(state) ?: return
        write(state)
        io.syn443.android.observability.LocalDiagnosticJournal.lifecycle(
            application, directory, row.getString("phase"), row.getString("code"), row.getLong("networkEpoch"),
            row.getLong("intentGeneration"), row.getLong("at"), row.getLong("elapsed"),
        )
    }

    internal fun observedEngine(signal: io.syn443.observability.EngineSignal, epoch: Long, generation: Long) {
        try {
            io.syn443.android.observability.LocalDiagnosticJournal.engine(application, directory, signal, epoch, generation,
                System.currentTimeMillis(), android.os.SystemClock.elapsedRealtime())
        } catch (_: Exception) { /* The caller already fenced the actual engine session. */ }
    }
    private fun storedKey(): SecretKey? {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return store.getKey("syn443-config-v1", null) as? SecretKey
    }
    private fun key(): SecretKey {
        storedKey()?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder("syn443-config-v1", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
        }.generateKey()
    }
    class ManagedPolicyLocked : IllegalStateException()

    // This branch can only reject. A binding alone (or a broken/expired journal)
    // must not be presented to the debug shell as a confirmed active policy.
    private fun rejectManagedWrite(raw: String, expected: String? = null, candidate: String? = null): Nothing {
        require(!checkpoint().desiredOn && !read().optBoolean("engineActive"))
        require(raw.toByteArray().size <= 262_144)
        if (expected != null) {
            require((originalConfig()?.let(::revision) ?: "none") == expected && revision(raw) == candidate)
        }
        EngineConfig.validate(raw)
        val snapshot = policyStore.read()
        require(snapshot.managed && snapshot.journal.phase == "committed")
        require(policyStore.allowed(snapshot.journal.active, snapshot)?.payload?.operation == "configure")
        throw ManagedPolicyLocked()
    }
    @Synchronized fun importConfig(raw: String, debugShell: Boolean = false) {
        if (io.syn443.android.BuildConfig.DEBUG && debugShell && policyStore.managed()) rejectManagedWrite(raw)
        require(!policyStore.managed()) { "managed_policy_locked" }
        require(!checkpoint().desiredOn) { "stop before importing" }
        require(raw.toByteArray().size <= 262_144) { "configuration too large" }
        require(!LocalRoutePlan.isLocal(raw) && !LocalRoutePlan.isLocal(originalConfig()))
        EngineConfig.validate(raw)
        writeLocalConfig(raw)
    }

    @Synchronized internal fun localRoutesWritable(): Boolean {
        val state = read()
        return !checkpoint(state).desiredOn && !policyStore.managed() &&
            LifecycleAccess.engineStatus(application, state).opt("engineActive") == false
    }

    @Synchronized internal fun localRoutePlan(raw: String): LocalRoutePlan {
        require(!policyStore.managed())
        val record = checkNotNull(localMaterial())
        return record.effective(LocalRoutePlan.parse(raw), localSelectorState::apply)
    }

    @Synchronized internal fun localEnginePlan(raw: String): LocalRoutePlan {
        val plan = localRoutePlan(raw)
        if (plan.subscriptions.isEmpty()) return plan
        LocalSubscriptionWork.reconcile(application)
        // The authorized document is still usable if the optional local cache
        // is missing or damaged. Never pass an unverified patch to the engine.
        return try { localAddresses.project(plan) } catch (_: Exception) { plan }
    }

    @Synchronized internal fun subscriptionStatus(plan: LocalRoutePlan, running: Boolean, active: LocalRoutePlan? = null) =
        localAddresses.describe(plan, running = running, activePlan = active)

    @Synchronized internal fun hasStoredConfig(): Boolean = config.hasRouteRecord()

    @Synchronized internal fun subscriptionTarget(slot: Int? = null): LocalSubscriptionTarget? {
        if (policyStore.managed()) return null
        val raw = originalConfig() ?: return null
        if (!LocalRoutePlan.isLocal(raw)) return null
        val plan = LocalRoutePlan.parse(raw)
        if (plan.subscriptions.isEmpty()) return null
        return subscriptionReads.capture(plan, checkpoint().generation, slot)
    }

    @Synchronized internal fun subscriptionSchedule(target: LocalSubscriptionTarget, now: Long): List<LocalSubscriptionTiming> {
        require(target.request == null && ownsSubscription(target))
        return localAddresses.schedule(target.plan, now)
    }

    @Synchronized internal fun subscriptionPoll(target: LocalSubscriptionTarget, source: LocalSubscription): LocalSubscriptionPoll? {
        require(ownsSubscription(target) && source === target.plan.subscriptions[source.index])
        require(target.request == null || target.request.slot == source.index)
        return localAddresses.poll(source, System.currentTimeMillis())
    }

    @Synchronized internal fun admitSubscription(target: LocalSubscriptionTarget, index: Int): Boolean {
        if (target.request?.slot != index || !ownsSubscription(target)) return false
        val stored = localMaterial() ?: return false
        val plan = subscriptionReads.forRecord(target, index, checkpoint().generation, stored.document)
        return localAddresses.admit(plan, index, System.currentTimeMillis(),
            dispatchElapsedMs = android.os.SystemClock.elapsedRealtime())
    }

    @Synchronized internal fun finishSubscription(target: LocalSubscriptionTarget) =
        subscriptionReads.finish(target)

    @Synchronized internal fun ownsSubscription(target: LocalSubscriptionTarget): Boolean {
        val state = read()
        return !policyStore.managed() && subscriptionReads.owns(
            target, checkpoint(state).generation, state.optString("configRevision"),
        )
    }

    @Synchronized internal fun storeSubscription(
        target: LocalSubscriptionTarget, index: Int, update: LocalSubscriptionRefresh.Observation,
    ) {
        require(ownsSubscription(target))
        val stored = checkNotNull(localMaterial())
        val current = subscriptionReads.forRecord(target, index, checkpoint().generation, stored.document)
        // The saved selector may use a longer name than the approved default.
        // Restrictions remain authoritative even if that choice is unreadable.
        val selected = if (update.patch == null) current else try {
            stored.effective(current, localSelectorState::apply)
        } catch (_: LocalMeshMaterial.SelectionUnavailable) { null }
        // Another slot may have committed between response capture and this lock.
        // Its clock must not be checked against this slot's earlier reply.
        localAddresses.record(current, index, update, selected, maintenanceAtMs = System.currentTimeMillis())
    }

    // Import must not repair configRevision while previewing or rejecting a stale review.
    @Synchronized internal fun localRouteImportBase(): String? = localMaterial()?.document

    private fun currentRouteBase(previous: String, generation: Long): LocalMeshMaterial? {
        if (!localRoutesWritable() || checkpoint().generation != generation) throw LocalMeshMaterial.StaleReview()
        val old = localMaterial()
        if ((old?.document?.let(::revision) ?: "none") != previous) throw LocalMeshMaterial.StaleReview()
        return old
    }

    @Synchronized internal fun previewLocalRegistration(
        plan: LocalRoutePlan, previous: String, generation: Long,
    ): LocalMeshMaterial.Review =
        LocalMeshMaterial.prepareImport(plan, currentRouteBase(previous, generation)) {
            namespace, registered -> LocalMeshAttempt.recovery(directory, namespace, registered)
        }.review()

    @Synchronized internal fun saveLocalRoutes(
        plan: LocalRoutePlan, previous: String, generation: Long, changedSlot: Int? = null,
        reviewed: LocalMeshMaterial.Review? = null,
    ): LocalRoutePlan {
        val old = currentRouteBase(previous, generation)
        if (changedSlot != null) {
            // Derive the only admissible delta under the same lock as the file
            // write. A saved selector may already override the base defaults.
            requireNotNull(old)
            val current = old.effective(LocalRoutePlan.parse(old.document), localSelectorState::apply)
            val mode = plan.subscriptions[changedSlot].mode
            require(current.subscriptions[changedSlot].mode != mode &&
                current.subscription(changedSlot, mode).raw == plan.raw)
        }
        val next = if (reviewed == null) LocalMeshMaterial.prepare(plan, old)
        else LocalMeshMaterial.prepareImport(plan, old, reviewed) {
            namespace, registered -> LocalMeshAttempt.recovery(directory, namespace, registered)
        }
        val base = if (next.document == plan.raw) plan else LocalRoutePlan.parse(next.document)
        require(changedSlot == null || base.raw == plan.raw)
        if (old?.encoded() != next.encoded()) {
            // Bind legacy timer rows before losing the only document that
            // identifies them. An interrupted import leaves the old plan valid.
            if (changedSlot == null && old != null && old.document != next.document &&
                LocalRoutePlan.isLocal(old.document))
                localAddresses.prepareReplacement(LocalRoutePlan.parse(old.document), base)
            writeLocalConfig(next.document, next)
        }
        require(localMaterial()?.encoded() == next.encoded())
        subscriptionReads.saved(previous, base, changedSlot)
        return base
    }

    @Synchronized internal fun attachLocalMesh(raw: String, projected: JSONObject) {
        require(!policyStore.managed())
        val material = checkNotNull(localMaterial())
        require(material.document == raw)
        material.attach(projected)
    }

    @Synchronized internal fun confirmLocalMesh(generation: Long, digest: String, proof: String): Boolean {
        require(!policyStore.managed() && Recovery.current(checkpoint(), generation))
        val current = checkNotNull(localMaterial())
        require(current.hasMesh && revision(current.document) == digest)
        val next = current.confirmed(proof)
        if (next !== current) writeLocalConfig(next.document, next)
        return localMaterial()?.encoded() == next.encoded()
    }

    @Synchronized internal fun localMeshEnrolled() = !policyStore.managed() && localMaterial()?.enrolled == true

    @Synchronized internal fun chooseLocalGroup(previous: String, generation: Long, index: Int, member: Int,
                                                owner: TunnelService?, currentSession: () -> Boolean = { true }): LocalRoutePlan {
        val cp = checkpoint()
        require(!policyStore.managed() && cp.generation == generation)
        if (owner == null) require(localRoutesWritable())
        else require(cp.desiredOn && LifecycleAccess.localRouteOwner(generation) === owner)
        val record = checkNotNull(localMaterial())
        val base = LocalRoutePlan.parse(record.document)
        val current = record.effective(base, localSelectorState::apply)
        require(current.digest == previous)
        val next = current.select(index, member)
        // The guard reads local session fields only. Never call Binder under this lock.
        require(currentSession())
        val replacement = record.withSelections(base, next.positions())
        if (replacement.encoded() != record.encoded()) {
            require(currentSession())
            writeLocalConfig(base.raw, replacement)
        }
        val committed = checkNotNull(localMaterial())
        require(committed.encoded() == replacement.encoded())
        return committed.effective(base, localSelectorState::apply)
    }

    private fun writeLocalConfig(raw: String, material: LocalMeshMaterial? = null) {
        require(material == null || raw == material.document)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key()) }
        val digest = revision(raw)
        val publishRevision = read().optString("configRevision") != digest
        val cleartext = (material?.encoded() ?: raw).toByteArray()
        val ciphertext = try { cipher.doFinal(cleartext) } finally { cleartext.fill(0) }
        val output = config.startWrite()
        try { output.write(cipher.iv.size); output.write(cipher.iv); output.write(ciphertext); config.finishWrite(output) }
        catch (e: Exception) { config.failWrite(output); throw e }
        if (publishRevision) update { it.put("configRevision", digest) }
    }
    @Synchronized fun localConfig(raw:String,expected:String,candidate:String,apply:Boolean,debugShell:Boolean=false):JSONObject {
        if (io.syn443.android.BuildConfig.DEBUG && debugShell && apply && policyStore.managed()) {
            rejectManagedWrite(raw, expected, candidate)
        }
        require(!policyStore.managed() && !checkpoint().desiredOn && !read().optBoolean("engineActive"))
        val previous=originalConfig()?.let(::revision) ?: "none"
        require(previous==expected && revision(raw)==candidate)
        require(!LocalRoutePlan.isLocal(raw) && !LocalRoutePlan.isLocal(originalConfig()))
        EngineConfig.validate(raw)
        val changed=previous!=candidate
        if(apply && changed) {
            importConfig(raw)
            require(originalConfig()?.let(::revision)==candidate)
        }
        val parsed=JSONObject(raw)
        return JSONObject().put("schemaVersion",1).put("baseRevision",previous).put("candidateRevision",candidate)
            .put("generation",checkpoint().generation).put("different",changed).put("written",apply && changed)
            .put("currentRevision",if(apply)candidate else previous)
            .put("outboundCount",parsed.getJSONArray("outbounds").length())
            .put("configuredCheckCount",parsed.optJSONArray("route_checks")?.length() ?: 0)
    }
    private fun localMaterial(): LocalMeshMaterial? {
        val bytes = config.openRouteRecord()?.use { it.readBytes() } ?: return null
        require(bytes.size >= 30) { "stored configuration is truncated" }
        val size = bytes[0].toInt() and 255
        require(size == 12 && bytes.size > size + 17)
        val plaintext = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, checkNotNull(storedKey()), GCMParameterSpec(128, bytes.copyOfRange(1, size + 1)))
        }.doFinal(bytes, size + 1, bytes.size - size - 1)
        return try { LocalMeshMaterial.fromStorage(plaintext.decodeToString(throwOnInvalidSequence = true)) }
        finally { plaintext.fill(0) }
    }
    @Synchronized fun originalConfig(): String? {
        val raw = localMaterial()?.document ?: return null
        val digest = revision(raw)
        if (!policyStore.managed() && read().optString("configRevision") != digest) update { it.put("configRevision", digest) }
        return raw
    }
    @Synchronized fun config(): String? = policyStore.config(::originalConfig).also { raw ->
        if (raw != null && read().optString("configRevision") != revision(raw)) update { it.put("configRevision", revision(raw)) }
    }
    private fun revision(raw: String) = java.security.MessageDigest.getInstance("SHA-256")
        .digest(raw.toByteArray()).joinToString("") { "%02x".format(it) }
}
