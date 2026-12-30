package io.syn443.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import io.syn443.android.vpn.LocalTrialDeviceIntent
import io.syn443.identity.Identity
import io.syn443.policy.Policy
import io.syn443.recovery.Checkpoint
import io.syn443.recovery.Recovery
import org.json.JSONObject
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class LocalTrialDeviceIntentTest {
    private val contextBinding = Identity.hash("fixture-owner".toByteArray())
    private val envelope = Identity.hash("fixture-policy".toByteArray())
    private val original = Checkpoint(true, 7)

    private fun hash(
        checkpoint: Checkpoint = original, binding: String = contextBinding,
        activation: Long = 3, boot: Int = 2, policy: String = envelope,
    ) = LocalTrialDeviceIntent.hash(binding, activation, boot, checkpoint, policy)

    @Test fun originalVpnIntentSurvivesProcessAndRecoveryBookkeeping() {
        val fields = """{"activationGeneration":3,"adminContextBinding":"$contextBinding","baselineEnvelopeHash":"$envelope","desiredOn":true,"domain":"syn443.local-trial-vpn-intent.v1","generation":7,"intentBoot":2}"""
        val expected = Identity.hash(fields.toByteArray(Charsets.UTF_8))
        check(hash() == expected && Policy.decode64(expected).size == 32)
        val admitted = Recovery.heavyAdmission(original, 1_000)
        check(admitted.second)
        val failed = Recovery.failed(admitted.first, 2_000, 0.5)
        val retry = Recovery.networkOpportunity(failed, 10_000)
        check(retry != original && hash(retry) == expected)
        check(hash(Recovery.stable(retry, 30_000, 3)) == expected)
        check(hash(Checkpoint(desiredOn = true, generation = retry.generation)) == expected)
        val highest = original.copy(generation = Long.MAX_VALUE)
        check(hash(highest) != hash(highest.copy(generation = Long.MAX_VALUE - 1)))
    }

    @Test fun reconnectRebootReassignmentAndIdentityChangeCannotReuseIntent() {
        val expected = hash()
        val stopped = Recovery.command(original, false)
        check(runCatching { hash(stopped) }.isFailure)
        check(hash(Recovery.command(stopped, true)) != expected)
        check(hash(Recovery.command(original, true)) != expected)
        check(hash(activation = 4) != expected && hash(boot = 3) != expected)
        check(hash(binding = Identity.hash("other-owner".toByteArray())) != expected)
        check(hash(policy = Identity.hash("renewed".toByteArray())) != expected)
        check(runCatching { hash(activation = 0) }.isFailure)
        check(runCatching { hash(boot = -1) }.isFailure)
        check(runCatching { hash(policy = "") }.isFailure)
        check(runCatching { hash(binding = "A".repeat(42) + "B") }.isFailure)
    }

    private fun state() = JSONObject().put("desiredOn", true).put("generation", 7)
        .put("intentBoot", 2).put("resumeRequired", false)

    private fun observe(
        value: JSONObject, live: () -> Boolean = { true }, allowed: () -> Boolean = { true },
        read: () -> JSONObject = { value },
    ) = LocalTrialDeviceIntent.observe(2, 7, live, allowed, read) {
        Checkpoint(it.optBoolean("desiredOn"), it.optLong("generation"), it.optInt("attempt"))
    }

    @Test fun markerAndCheckpointAreRecheckedAcrossStopOrReconnection() {
        val order = mutableListOf<String>()
        val value = state()
        val latest = observe(value, allowed = {
            order.add("gate")
            if (order.size == 3) value.put("attempt", 2).put("networkEpoch", 22)
            true
        }, read = { order.add("read"); value })
        check(order == listOf("gate", "read", "gate", "read"))
        check(latest == original.copy(attempt = 2))
        check(hash(checkNotNull(latest)) == hash())
        for (replacement in listOf(false, true)) {
            var gates = 0
            val change = state()
            check(observe(change, allowed = {
                if (++gates == 2) change.put("desiredOn", replacement).put("generation", if (replacement) 9 else 8)
                true
            }) == null && gates == 2)
        }
        var marker = true
        check(observe(state(), allowed = { marker }, read = { marker = false; state() }) == null)
    }

    @Test fun malformedStateMissingMarkerAndRetiredLoginAreRejected() {
        check(observe(state()) == original)
        for (value in listOf(state().put("resumeRequired", true), state().put("resumeRequired", "false"),
                state().put("intentBoot", 1), state().put("intentBoot", "2"), state().put("generation", "7"),
                state().put("generation", 7.0), state().put("desiredOn", "true"), state().put("desiredOn", false),
                state().put("attempt", -1), state().apply { remove("generation") }, state().apply { remove("intentBoot") }))
            check(observe(value) == null)
        var reads = 0
        check(observe(state(), allowed = { false }, read = { reads++; state() }) == null && reads == 0)
        check(observe(state(), allowed = { error("gate") }) == null)
        check(observe(state(), read = { error("state") }) == null)
        var live = true
        check(observe(state(), live = { live }, read = { live = false; state() }) == null)
        check(observe(state(), live = { false }, allowed = { reads++; true }) == null && reads == 0)
    }
}
