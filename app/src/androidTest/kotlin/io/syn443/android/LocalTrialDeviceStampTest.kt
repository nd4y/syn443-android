package io.syn443.android

import android.os.ParcelFileDescriptor
import android.os.SystemClock
import io.syn443.android.vpn.AssignedPolicyRuntime
import io.syn443.android.vpn.BootstrapTrustStore.TrialBootstrap
import io.syn443.android.vpn.LocalTrialDeviceStamp
import io.syn443.android.vpn.LocalTrialLaunchSignal
import io.syn443.android.vpn.LocalTrialServiceGrant
import io.syn443.identity.BootstrapTrust
import io.syn443.identity.DeviceSession
import io.syn443.identity.Identity
import io.syn443.identity.ServiceFloor
import io.syn443.identity.SessionReply
import io.syn443.identity.TrustAnchor
import io.syn443.identity.TrustedTime
import io.syn443.policy.Canonical
import io.syn443.recovery.LocalTrialLifecycle.VerifiedWindow
import kotlinx.serialization.encodeToString
import org.junit.Assert.*
import org.junit.Test
import java.lang.reflect.Modifier

class LocalTrialDeviceStampTest {
    private companion object {
        const val CREATED = 1_700_000_000_000L

        private inline fun <reified T> fingerprint(value: T) = Identity.hash(
            Canonical.encode(Canonical.parse(Canonical.json.encodeToString(value))).toByteArray(),
        )
    }

    private class Device(
        val service: TrialService = TrialService(CREATED, TrialService.API, TrialService.API),
        time: TrustedTime = TrustedTime(3, 10_000L, CREATED + 1_500L, CREATED + 2_500L),
    ) {
        val source = service.snapshot()
        val reply = SessionReply(
            DeviceSession("fixture-device", Identity.random(), Identity.random(), CREATED + 90_000L,
                CREATED + 180_000L, 4L, Identity.random()),
            time, Identity.bootstrapAuthority(source.bootstrap), service.thumbprint,
        )

        fun installed(
            anchor: TrustAnchor = source.anchor, floor: ServiceFloor = source.floor,
            descriptor: String = source.descriptor, anchorHash: String = fingerprint(anchor),
            authority: String = reply.authority,
        ) = TrialBootstrap(anchor, floor, descriptor, anchorHash, authority)

        val stamp = LocalTrialDeviceStamp.capture(reply, installed())
    }

    @Test fun deviceStampRequiresTheEntireOriginalSession() {
        val device = Device()
        val reply = device.reply
        val session = reply.session
        val installed = device.installed()
        assertTrue(device.stamp.matches(reply.copy(session = session.copy(), time = reply.time.copy()), installed))
        for (replacement in listOf(
            session.copy(deviceId = "other-device"), session.copy(generation = session.generation + 1),
            session.copy(accessToken = Identity.random()), session.copy(refreshToken = Identity.random()),
            session.copy(nonce = Identity.random()), session.copy(accessUntilMs = session.accessUntilMs - 1),
            session.copy(refreshUntilMs = session.refreshUntilMs - 1),
        )) assertFalse(device.stamp.matches(reply.copy(session = replacement), installed))
        assertFalse(device.stamp.matches(reply.copy(keyThumbprint = Identity.random()), installed))
        assertFalse(device.stamp.matches(reply.copy(time = reply.time.copy(boot = reply.time.boot + 1)), installed))
    }

    @Test fun deviceStampBindsAnchorDescriptorFloorAndAuthority() {
        val device = Device()
        val original = device.installed()
        val stamp = device.stamp
        val reply = device.reply
        val next = device.service.otherRevision().body.toString(Charsets.UTF_8)
        val floor = BootstrapTrust.descriptor(next, original.anchor, original.floor, CREATED / 1000).second
        assertFalse(stamp.matches(reply, device.installed(descriptor = next)))
        assertFalse(stamp.matches(reply, device.installed(floor = floor)))
        assertFalse(stamp.matches(reply, device.installed(descriptor = next, floor = floor)))
        val rotated = original.anchor.copy(lastTransition = Identity.random())
        assertFalse(stamp.matches(reply, device.installed(anchor = rotated)))
        val other = device.installed(authority = Identity.random())
        assertFalse(stamp.matches(reply.copy(authority = other.serviceAuthority), other))
        for (invalid in listOf(other, device.installed(anchor = rotated, anchorHash = original.anchorHash),
            device.installed(anchorHash = "unverified-anchor"))) {
            assertFalse(stamp.matches(reply, invalid))
            assertThrows(IllegalArgumentException::class.java) { LocalTrialDeviceStamp.capture(reply, invalid) }
        }
        assertTrue(stamp.matches(reply, original))
    }

    @Test fun deviceStampRetainsOnlyExpectedDigests() {
        val device = Device()
        val stamp = device.stamp
        val raw = Canonical.json.encodeToString(device.reply).toByteArray()
        val sessionHash = try { Identity.hash(raw) } finally { raw.fill(0) }
        val expected = setOf(sessionHash, Identity.hash(device.source.descriptor.toByteArray()),
            fingerprint(device.source.anchor), fingerprint(device.source.floor))
        val fields = stamp.javaClass.declaredFields.filterNot { Modifier.isStatic(it.modifiers) }
        assertEquals(4, fields.size)
        assertTrue(fields.all { it.type == String::class.java && Modifier.isFinal(it.modifiers) })
        // Avoid including any unexpected retained value in the failure report.
        val retained = fields.map {
            it.isAccessible = true
            it.get(stamp)
        }.toSet()
        assertTrue(retained == expected)
        assertEquals("LocalTrialDeviceStamp([redacted])", stamp.toString())
    }

    @Test fun serviceGrantUsesOriginalDeadlineAndClosesForeground() {
        LocalTrialSessionTest.Fixture().use { f ->
            val reviewed = checkNotNull(f.review())
            val original = reviewed.journalBinding
            assertTrue(reviewed.stop())
            val frame = f.fresh()
            val observed = TrustedTime(frame.boot, frame.elapsedMs, frame.lowerMs, frame.upperMs)
            val device = Device(f.service, observed)
            val ticket = AssignedPolicyRuntime.Ticket(1L, Identity.hash(f.service.envelope.toByteArray()),
                device.source.assignment.activationGeneration, 0L)
            val (reader, writer) = ParcelFileDescriptor.createPipe()
            reader.use {
                writer.use {
                    val signal = checkNotNull(LocalTrialLaunchSignal.capture(reader, SystemClock.elapsedRealtime() + 120_000L))
                    signal.use {
                        fun grant(owner: AssignedPolicyRuntime.Ticket) = LocalTrialServiceGrant(
                            original, f.permit, f.evidence, observed, device.stamp, owner, 1L, Any(), signal,
                        )
                        assertThrows(IllegalArgumentException::class.java) { grant(ticket.copy(receipt = Identity.random())) }
                        grant(ticket).use { issued ->
                            val first = original.verifiedWindow
                            fun updated(
                                at: Long = first.observedElapsedMs + 50L,
                                trial: Long = first.trialDeadlineMs - 1L, restore: Long = first.restoreDeadlineMs - 1L,
                                epoch: Long = first.networkEpoch,
                            ) = original.copy(verifiedWindow = VerifiedWindow(first.boot, epoch, at, trial, restore,
                                first.baselineRequiredCount))
                            assertTrue(issued.covers(original))
                            assertTrue(issued.covers(updated()))
                            assertTrue(issued.covers(updated(at = first.observedElapsedMs + 100L)))
                            assertFalse(issued.covers(updated(epoch = first.networkEpoch + 1L)))
                            assertFalse(issued.covers(updated(restore = first.restoreDeadlineMs)))
                            assertFalse(issued.covers(updated(trial = first.trialDeadlineMs + 1L,
                                restore = first.restoreDeadlineMs + 1L)))
                            assertFalse(issued.covers(updated().copy(intentHash = Identity.random())))
                            val deadline = original.verifiedWindow.trialDeadlineMs
                            assertEquals("LocalTrialServiceGrant([redacted])", issued.toString())
                            assertFalse(issued.current(observed.elapsedMs - 1))
                            assertTrue(issued.current(observed.elapsedMs))
                            assertTrue(issued.current(deadline - 1))
                            assertFalse(issued.current(deadline))
                            assertFalse(issued.current(original.verifiedWindow.restoreDeadlineMs - 1))
                            issued.close()
                            assertFalse(signal.current())
                            assertFalse(issued.current(deadline - 1))
                        }
                    }
                }
            }
        }
    }
}
