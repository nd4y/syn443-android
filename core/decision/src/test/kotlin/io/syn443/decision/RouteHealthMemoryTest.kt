package io.syn443.decision

import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RouteHealthMemoryTest {
    private val context = Context(1, 2, "cfg", "alg", 3, "a".repeat(64))
    private val path = PathHealthKey("path-a", ExitClass.NON_RU, "https")

    private fun runtime(credentialVersion: Int = 1, port: Int = 443): AdaptiveRuntime {
        fun encode(value: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(value.toByteArray())
        val graph = """{
            "schemaVersion":1,
            "hops":[{"id":"proxy","entryModes":["CELLULAR_RESTRICTED","WIFI"],"exitClass":"NON_RU","features":["TCP","IPV4"]}],
            "edges":[],
            "templates":[{"id":"one","slots":[["proxy"]]}],
            "groups":[{"id":"https","intent":"NON_RU","features":["TCP","IPV4"],"templates":["one"]}]
        }"""
        val catalogue = """{"proxy":{"password":"v$credentialVersion","server":"192.0.2.1","server_port":$port,"tag":"proxy","type":"http","username":"synthetic"}}"""
        val wire = """{"schemaVersion":1,"graphB64":"${encode(graph)}","catalogueB64":"${encode(catalogue)}","groups":{"https":"managed-https"}}"""
        return AdaptiveRuntime.decode(wire.toByteArray())
    }

    private fun AdaptiveRuntime.key(current: Context, mode: NetworkMode): PathHealthKey {
        val group = graph.groupIDs().single()
        val frontier = graph.frontier(group, current, mode, emptyList(), 0, 10_000)
        val route = frontier.next(current, 1, 1, 1).paths.single()
        return PathHealthKey(route.id, checkNotNull(graph.groupInfo(group)).intent, group)
    }

    private fun RouteHealthMemory.select(current: Context, key: PathHealthKey, now: Long): String? {
        val verified = view(current, key, now).readiness == PathReadiness.VERIFIED
        val samples = if (verified) 1L else 0L
        val candidate = Candidate(
            key.pathId, current, allowed = true, exitClass = key.intent.name, requiredHealthy = verified,
            optionalDegraded = false, hardFailure = false, observedAtMs = now, samples = samples, failures = 0,
            trailingSuccesses = samples, bytesPerMinute = null, handshakesPerMinute = null, activeBackups = null,
            latencyMs = null, metricGroup = key.metricGroup,
        )
        return Decision.select(Request(1, current, now, 15_000, key.intent.name, key.metricGroup, listOf(candidate))).selectedPathId
    }

    @Test fun pathFailuresQuarantineThenDemandFreshEvidence() {
        val memory = RouteHealthMemory(context)
        assertTrue(memory.record(context, path, 1, 10, ProbeVerdict.CONFIRMED_PATH_FAILURE))
        assertEquals(PathReadiness.SUSPECT, memory.view(context, path, 10).readiness)
        assertFalse(memory.record(context, path, 1, 11, ProbeVerdict.CONFIRMED_PATH_FAILURE))
        assertTrue(memory.record(context, path, 2, 12, ProbeVerdict.CONFIRMED_PATH_FAILURE))
        val quarantined = memory.view(context, path, 100)
        assertEquals(PathReadiness.QUARANTINED, quarantined.readiness)
        val retry = checkNotNull(quarantined.retryAtMs)
        assertTrue(retry - 12 in 30_000..36_000)
        assertFalse(memory.record(context, path, 3, 101, ProbeVerdict.VERIFIED))
        assertEquals(PathReadiness.REVALIDATE, memory.view(context, path, retry).readiness)
        assertFalse(memory.record(context, path, 4, retry, ProbeVerdict.VERIFIED))
        assertTrue(memory.beginRetry(context, path, 4, retry))
        assertFalse(memory.beginRetry(context, path, 5, retry))
        assertEquals(PathReadiness.HALF_OPEN, memory.view(context, path, retry).readiness)
        assertTrue(memory.record(context, path, 4, retry + 1, ProbeVerdict.CONFIRMED_PATH_FAILURE))
        val second = memory.view(context, path, retry + 1)
        assertEquals(PathReadiness.QUARANTINED, second.readiness)
        val retryAgain = checkNotNull(second.retryAtMs)
        assertTrue(retryAgain - retry - 1 in 48_000..72_000)
        assertTrue(memory.beginRetry(context, path, 5, retryAgain))
        assertFalse(memory.record(context, path, 5, retryAgain + 15_000, ProbeVerdict.VERIFIED))
        assertTrue(memory.beginRetry(context, path, 6, retryAgain + 15_000))
        assertTrue(memory.record(context, path, 6, retryAgain + 15_001, ProbeVerdict.VERIFIED))
        assertEquals(PathReadiness.VERIFIED, memory.view(context, path, retryAgain + 15_001).readiness)
        assertEquals(PathReadiness.REVALIDATE, memory.view(context, path, retryAgain + 135_001).readiness)

        val profile = runtime()
        val owner = Coordinator(context.copy(dependencyHash = profile.hash))
        val lte = owner.start()
        val cellularKey = profile.key(lte, NetworkMode.CELLULAR_RESTRICTED)
        val health = RouteHealthMemory(lte)
        assertTrue(health.record(lte, cellularKey, 1, 10, ProbeVerdict.VERIFIED))
        assertTrue(owner.tryApply(lte, checkNotNull(health.select(lte, cellularKey, 10))))
        assertTrue(health.record(lte, cellularKey, 2, 20, ProbeVerdict.CONFIRMED_PATH_FAILURE))
        assertTrue(health.record(lte, cellularKey, 3, 30, ProbeVerdict.CONFIRMED_PATH_FAILURE))
        assertEquals(PathReadiness.QUARANTINED, health.view(lte, cellularKey, 31).readiness)
        assertNull(health.select(lte, cellularKey, 31))

        // Same ordered path, different network, still inside the cellular cooldown.
        val wifi = owner.networkChanged()
        val wifiKey = profile.key(wifi, NetworkMode.WIFI)
        assertEquals(cellularKey, wifiKey)
        health.reset(wifi)
        assertNull(owner.snapshot().activePathId)
        assertEquals(PathReadiness.NO_EVIDENCE, health.view(wifi, wifiKey, 32).readiness)
        assertFalse(health.record(lte, cellularKey, 4, 33, ProbeVerdict.VERIFIED))
        assertFalse(owner.tryApply(lte, cellularKey.pathId))
        assertNull(health.select(wifi, wifiKey, 33))
        assertTrue(health.record(wifi, wifiKey, 1, 34, ProbeVerdict.VERIFIED))
        assertFalse(health.record(lte, cellularKey, 5, 35, ProbeVerdict.CONFIRMED_PATH_FAILURE))
        assertTrue(owner.tryApply(wifi, checkNotNull(health.select(wifi, wifiKey, 35))))
        assertEquals(cellularKey.pathId, owner.snapshot().activePathId)
    }

    @Test fun commonFailuresAndAnotherTrafficClassCannotPoisonPath() {
        val memory = RouteHealthMemory(context)
        for ((index, verdict) in listOf(ProbeVerdict.TARGET_FAILURE, ProbeVerdict.COMMON_NETWORK_FAILURE,
            ProbeVerdict.BUDGET_EXHAUSTED, ProbeVerdict.CANCELLED, ProbeVerdict.UNKNOWN).withIndex()) {
            assertFalse(memory.record(context, path, index + 1L, index + 1L, verdict))
        }
        assertEquals(PathReadiness.NO_EVIDENCE, memory.view(context, path, 5).readiness)
        assertTrue(memory.record(context, path, 6, 6, ProbeVerdict.VERIFIED))
        assertEquals(PathReadiness.NO_EVIDENCE, memory.view(context, path.copy(intent = ExitClass.RU), 7).readiness)
        assertEquals(PathReadiness.NO_EVIDENCE, memory.view(context, path.copy(metricGroup = "other"), 7).readiness)
        assertFalse(memory.record(context, path, 5, 8, ProbeVerdict.CONFIRMED_PATH_FAILURE))
        assertEquals(PathReadiness.VERIFIED, memory.view(context, path, 8).readiness)
    }

    @Test fun authorizationFailureWaitsForContextAndRejectsLateCompletion() {
        val memory = RouteHealthMemory(context)
        assertTrue(memory.record(context, path, 1, 1, ProbeVerdict.PATH_AUTH_OR_CONFIGURATION))
        assertFalse(memory.record(context, path, 2, 100, ProbeVerdict.VERIFIED))
        assertEquals(PathReadiness.CONFIG_CHANGE_REQUIRED, memory.view(context, path, 1_000_000).readiness)
        val next = context.copy(configRevision = "replacement")
        memory.reset(next)
        assertFalse(memory.record(context, path, 3, 1_000_001, ProbeVerdict.VERIFIED))
        assertEquals(PathReadiness.NO_EVIDENCE, memory.view(next, path, 1_000_001).readiness)
        assertFalse(memory.record(next, path, 1, 1_000_000, ProbeVerdict.VERIFIED))
        assertTrue(memory.record(next, path, 1, 1_000_002, ProbeVerdict.VERIFIED))

        val original = runtime()
        val before = context.copy(dependencyHash = original.hash)
        val originalKey = original.key(before, NetworkMode.WIFI)
        for (changed in listOf(runtime(credentialVersion = 2), runtime(port = 8443))) {
            val health = RouteHealthMemory(before)
            assertTrue(health.record(before, originalKey, 1, 10, ProbeVerdict.PATH_AUTH_OR_CONFIGURATION))
            health.reset(before.copy())
            assertEquals(PathReadiness.CONFIG_CHANGE_REQUIRED, health.view(before, originalKey, 11).readiness)
            assertFalse(health.record(before, originalKey, 2, 12, ProbeVerdict.VERIFIED))

            // Isolate the profile dependency from network, engine and config revision changes.
            val after = before.copy(dependencyHash = changed.hash)
            assertFalse(before.dependencyHash == after.dependencyHash)
            val changedKey = changed.key(after, NetworkMode.WIFI)
            assertEquals(originalKey, changedKey)
            health.reset(after)
            assertEquals(PathReadiness.NO_EVIDENCE, health.view(after, changedKey, 13).readiness)
            assertFalse(health.record(before, originalKey, 3, 14, ProbeVerdict.VERIFIED))
            assertNull(health.select(after, changedKey, 14))
            assertTrue(health.record(after, changedKey, 1, 15, ProbeVerdict.VERIFIED))
            assertFalse(health.record(before, originalKey, 4, 16, ProbeVerdict.PATH_AUTH_OR_CONFIGURATION))
            assertEquals(originalKey.pathId, health.select(after, changedKey, 16))
        }
    }

    @Test fun capacityCannotEvictAnActiveQuarantineOrConfigurationFence() {
        val memory = RouteHealthMemory(context)
        repeat(63) { i ->
            assertTrue(memory.record(context, path.copy(pathId = "fence-$i"), 1, 10, ProbeVerdict.PATH_AUTH_OR_CONFIGURATION))
        }
        assertTrue(memory.record(context, path, 1, 10, ProbeVerdict.CONFIRMED_PATH_FAILURE))
        assertTrue(memory.record(context, path, 2, 11, ProbeVerdict.CONFIRMED_PATH_FAILURE))
        val new = path.copy(pathId = "new")
        assertFalse(memory.record(context, new, 1, 12, ProbeVerdict.VERIFIED))
        val fenced = memory.view(context, path, 12)
        assertEquals(PathReadiness.QUARANTINED, fenced.readiness)
        val retry = checkNotNull(fenced.retryAtMs)
        assertTrue(memory.record(context, new, 2, retry, ProbeVerdict.VERIFIED))
        assertEquals(PathReadiness.VERIFIED, memory.view(context, new, retry).readiness)
    }
}
