package io.syn443.android

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.DeviceKey
import io.syn443.android.vpn.LoginJournal
import io.syn443.android.vpn.LoginStorageException
import io.syn443.android.vpn.LoginStorageFailure
import io.syn443.android.vpn.AssignmentJsonBuffer
import io.syn443.android.vpn.AssignmentJsonEncoder
import io.syn443.identity.*
import io.syn443.policy.Journal
import io.syn443.policy.Policy
import kotlinx.serialization.encodeToString
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

@RunWith(AndroidJUnit4::class)
class LoginJournalTest {
    private val context=ApplicationProvider.getApplicationContext<Context>()
    private val bootstrap by lazy {
        val key=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
        Bootstrap("test","https://identity.example.com/realms/test","test","https://api.example.com",
            mapOf("test" to Base64.getEncoder().encodeToString(key.public.encoded)))
    }
    private class Fixture(val journal:LoginJournal,val directory:File,val name:String)
    private fun fixture():Fixture {
        val name="test-"+UUID.randomUUID().toString()
        return Fixture(LoginJournal(context,name),File(context.noBackupFilesDir,"login/$name"),name)
    }
    private fun withFixture(block:(Fixture)->Unit) {
        val f=fixture()
        try {block(f)} finally {assertTrue(!f.directory.exists() || f.directory.deleteRecursively())}
    }
    private fun reserve(f:Fixture):LoginIntent {
        val s=f.journal.snapshot();return f.journal.commit(s,LoginRecovery.reserve(s,s.generation,bootstrap,DeviceKey.newAlias()))
    }
    private fun browser(f:Fixture):LoginIntent {
        val s=reserve(f)
        return f.journal.prepare(s,"{\"verifier\":\"synthetic-private-value\"}").use {p->
            f.journal.commit(s,LoginRecovery.prepared(s,s.generation,Identity.random(),p.hash),p)
        }
    }
    private fun reason(expected:LoginStorageFailure,block:()->Unit) {
        val e=assertThrows(LoginStorageException::class.java,block)
        assertEquals(expected,e.reason);assertNull(e.cause);assertEquals(expected.name,e.message)
    }
    private fun registered(f:Fixture):LoginIntent {
        val previous=browser(f)
        return f.journal.commit(previous,previous.copy(revision=previous.revision+1,phase=LoginPhase.PROVISIONING,
            ownerTag=Identity.random(),maybeRegistered=true,deviceId=Identity.random(),sessionGeneration=0))
    }
    private fun assignment(s:LoginIntent)=AssignmentState(AssignmentIdentity(s.authority,s.generation,s.deviceId,s.thumbprint),
        Journal(desired="synthetic-private-assignment-"+"x".repeat(70_000)),TrustedTime(1,1000,1_800_000_000_000,1_800_000_001_000))

    @Test fun adaptiveApprovalMatchesOnlyTheCurrentProtectedDeviceSession()=withFixture {f->
        val login=registered(f)
        val store=f.journal
        val credentials=store.readProtected(login)
        val receipt=File(f.directory,"adaptive-xmux.bin")
        assertFalse(store.hasAdaptiveXMux(login))
        assertTrue(store.retainAdaptiveXMux(login))
        assertTrue(LoginJournal(context,f.name).hasAdaptiveXMux(login))
        assertEquals(credentials,store.readProtected(login))

        val wire=receipt.readBytes()
        withFixture {other->
            registered(other)
            File(other.directory,"intent.json").writeText(LoginRecovery.encode(login))
            File(other.directory,"adaptive-xmux.bin").writeBytes(wire)
            assertFalse(other.journal.hasAdaptiveXMux(login))
        }
        for(changed in listOf(login.copy(generation=2),login.copy(authority=Identity.random()),
            login.copy(deviceId=Identity.random()),login.copy(thumbprint=Identity.random()),
            login.copy(sessionGeneration=1),login.copy(protectedHash=Identity.random()))) {
            File(f.directory,"intent.json").writeText(LoginRecovery.encode(changed))
            assertFalse(store.hasAdaptiveXMux(changed))
        }
        File(f.directory,"intent.json").writeText(LoginRecovery.encode(login))
        val reauth=store.commit(login,LoginRecovery.needsReauthentication(login,login.generation))
        reason(LoginStorageFailure.STALE) {store.hasAdaptiveXMux(login)}
        assertFalse(store.hasAdaptiveXMux(reauth))
        assertEquals(credentials,store.readProtected(reauth))

        val retired=store.commit(reauth,LoginRecovery.cancel(reauth,reauth.generation))
        reason(LoginStorageFailure.STALE) {store.retainAdaptiveXMux(login)}
        assertFalse(store.hasAdaptiveXMux(retired))
        assertFalse(receipt.exists())
    }

    @Test fun adaptiveApprovalWriteFailureLeavesProtectedCredentialsUsable()=withFixture {f->
        val login=registered(f)
        val wire=f.journal.readProtected(login)
        val destination=File(f.directory,"adaptive-xmux.bin")
        assertTrue(destination.mkdir())
        File(destination,"blocked").writeText("synthetic")
        assertFalse(f.journal.retainAdaptiveXMux(login))
        assertFalse(f.journal.hasAdaptiveXMux(login))
        assertEquals(login,f.journal.snapshot())
        assertEquals(wire,f.journal.readProtected(login))
    }

    @Test fun detectorReceiptIsIndependentOfVersionOneAndFailsClosedAfterCredentialCommit()=withFixture {f->
        val login=registered(f)
        val store=f.journal
        val credentials=store.readProtected(login)
        val xmux=File(f.directory,"adaptive-xmux.bin")
        val detector=File(f.directory,"cellular-detection.bin")
        assertTrue(store.retainAdaptiveXMux(login))
        val original=xmux.readBytes()
        assertEquals(1.toByte(),original.first())

        assertTrue(detector.mkdir())
        File(detector,"blocked").writeText("synthetic")
        assertFalse(store.retainCellularDetection(login))
        assertTrue(store.hasAdaptiveXMux(login))
        assertFalse(store.hasCellularDetection(login))
        assertArrayEquals(original,xmux.readBytes())
        assertEquals(credentials,store.readProtected(login))
        assertTrue(detector.deleteRecursively())

        assertTrue(store.retainCellularDetection(login))
        assertEquals(2.toByte(),detector.readBytes().first())
        assertTrue(store.hasCellularDetection(login))
        assertArrayEquals(original,xmux.readBytes())
        // Neither a different receipt type nor a crash before refreshing the
        // supplements may authorize access under the next credential hash.
        val foreignProof=detector.readBytes().apply {this[0]=1}
        xmux.writeBytes(foreignProof)
        assertFalse(store.hasAdaptiveXMux(login))
        xmux.writeBytes(original)
        val updated=store.prepare(login,credentials).use {prepared->
            store.commit(login,LoginRecovery.capabilitiesRecorded(login,login.generation,prepared.hash),prepared)
        }
        assertNotEquals(login.protectedHash,updated.protectedHash)
        assertEquals(credentials,store.readProtected(updated))
        assertFalse(store.hasAdaptiveXMux(updated))
        assertFalse(store.hasCellularDetection(updated))
    }

    @Test fun restrictedApprovalRequiresEveryIndependentReceiptAndKeepsTheCredentialBlob() = withFixture { f ->
        val login = registered(f)
        val journal = f.journal
        val originalBlob = journal.readProtected(login)
        val path = File(f.directory, "netbird-restricted.bin")
        assertFalse(journal.retainRestrictedNetBird(login))
        assertTrue(journal.retainAdaptiveXMux(login))
        assertTrue(journal.retainHTTPSBody(login))
        assertFalse(journal.retainRestrictedNetBird(login))
        assertTrue(journal.retainCellularDetection(login))
        assertFalse(journal.hasRestrictedNetBird(login))
        assertTrue(journal.retainRestrictedNetBird(login))
        assertTrue(LoginJournal(context, f.name).hasRestrictedNetBird(login))
        for (file in listOf("adaptive-xmux.bin", "https-body.bin", "cellular-detection.bin", path.name)) {
            val receipt = File(f.directory, file)
            val saved = receipt.readBytes()
            receipt.writeBytes(saved.copyOf(saved.size - 1))
            assertFalse(journal.hasRestrictedNetBird(login))
            receipt.writeBytes(saved)
            assertTrue(journal.hasRestrictedNetBird(login))
        }
        path.writeBytes(File(f.directory, "cellular-detection.bin").readBytes())
        assertFalse(journal.hasRestrictedNetBird(login))
        assertTrue(journal.hasCellularDetection(login))
        assertEquals(originalBlob, journal.readProtected(login))
    }

    @Test fun restrictedReceiptCannotCrossInstallationSessionKeyOrRetirement() = withFixture { f ->
        val login = registered(f)
        val store = f.journal
        assertTrue(store.retainAdaptiveXMux(login))
        assertTrue(store.retainHTTPSBody(login))
        assertTrue(store.retainCellularDetection(login))
        assertTrue(store.retainRestrictedNetBird(login))
        val path = File(f.directory, "netbird-restricted.bin")
        val first = path.readBytes()
        val intent = File(f.directory, "intent.json")
        for (changed in listOf(login.copy(generation=2), login.copy(authority=Identity.random()),
            login.copy(deviceId=Identity.random()), login.copy(thumbprint=Identity.random()),
            login.copy(sessionGeneration=1), login.copy(protectedHash=Identity.random()))) {
            intent.writeText(LoginRecovery.encode(changed))
            assertTrue(store.retainAdaptiveXMux(changed))
            assertTrue(store.retainHTTPSBody(changed))
            assertTrue(store.retainCellularDetection(changed))
            assertFalse(store.hasRestrictedNetBird(changed))
            assertArrayEquals(first, path.readBytes())
        }
        intent.writeText(LoginRecovery.encode(login))
        assertTrue(store.retainAdaptiveXMux(login))
        assertTrue(store.retainHTTPSBody(login))
        assertTrue(store.retainCellularDetection(login))
        assertTrue(store.hasRestrictedNetBird(login))
        withFixture { other ->
            registered(other)
            File(other.directory,"intent.json").writeText(LoginRecovery.encode(login))
            assertTrue(other.journal.retainAdaptiveXMux(login))
            assertTrue(other.journal.retainHTTPSBody(login))
            assertTrue(other.journal.retainCellularDetection(login))
            File(other.directory,path.name).writeBytes(first)
            assertFalse(other.journal.hasRestrictedNetBird(login))
        }
        val reauth=store.commit(login, LoginRecovery.needsReauthentication(login,login.generation))
        reason(LoginStorageFailure.STALE) { store.hasRestrictedNetBird(login) }
        assertFalse(store.hasRestrictedNetBird(reauth))
        store.commit(reauth, LoginRecovery.cancel(reauth,reauth.generation))
        assertFalse(path.exists())
    }

    @Test fun diagnosticCounterFenceStopsAtAssignmentRewriteAndAccountRetirement() = withFixture { fixture ->
        val login = registered(fixture)
        val store = fixture.journal
        val accepted = store.captureDiagnosticFence(login)
        assertTrue(store.ownsDiagnosticFence(accepted))
        assertSame(accepted, store.captureDiagnosticFence(login))
        store.prepareAssignment(login, assignment(login)).use { candidate ->
            assertTrue(store.ownsDiagnosticFence(accepted))
            store.commitAssignment(login, candidate)
        }
        assertFalse(store.ownsDiagnosticFence(accepted))
        val current = store.captureDiagnosticFence(login)
        assertNotSame(accepted, current)
        assertFalse(LoginJournal(context, fixture.name).ownsDiagnosticFence(current))
        val retired = store.commit(login, LoginRecovery.cancel(login, login.generation))
        assertFalse(store.ownsDiagnosticFence(current))
        reason(LoginStorageFailure.STALE) { store.captureDiagnosticFence(login) }
        val retiring = store.captureDiagnosticFence(retired)
        assertTrue(store.eraseRetired(retired))
        assertFalse(store.ownsDiagnosticFence(retiring))
    }

    @Test fun assignmentJournalIsSeparateEncryptedAndCancellationFencesLateStorage() = withFixture {f->
        val s=registered(f);val value=assignment(s)
        assertNull(f.journal.readAssignment(s))
        val credentials=File(f.directory,"protected.bin").readBytes()
        f.journal.prepareAssignment(s,value).use {p->
            assertEquals("PreparedAssignment([redacted])",p.toString());f.journal.commitAssignment(s,p)
        }
        assertArrayEquals(credentials,File(f.directory,"protected.bin").readBytes())
        assertEquals(value,LoginJournal(context,f.name).readAssignment(s))
        assertFalse(File(f.directory,"assignment.bin").readBytes().toString(Charsets.UTF_8).contains("synthetic-private-assignment"))
        f.journal.prepareAssignment(s,value).use {late->
            val retired=f.journal.commit(s,LoginRecovery.cancel(s,s.generation))
            assertFalse(File(f.directory,"assignment.bin").exists());assertFalse(File(f.directory,"protected.bin").exists())
            reason(LoginStorageFailure.STALE) {f.journal.commitAssignment(s,late)}
            assertTrue(f.journal.eraseRetired(retired))
            val signedOut=f.journal.commit(retired,LoginRecovery.retired(retired,retired.generation,s.keyAlias,true,true))
            assertEquals(LoginPhase.SIGNED_OUT,signedOut.phase)
        }
    }
    private val providerDeadline=1_800_000_060_000L
    private fun stageSubscriptionExpiry(f:Fixture):Pair<LoginIntent,AssignmentState> {
        val initial=registered(f)
        val envelope="synthetic-subscription-policy"
        val target=LoginRecovery.policyCached(initial,initial.generation,Identity.hash(envelope.toByteArray()),initial.protectedHash)
        val staged=assignment(initial).copy(journal=Journal(phase="prepared",desired=envelope,candidate=envelope,
            maxRevision=7,activationGeneration=2))
        f.journal.prepareAssignment(initial,staged,target,subscriptionUntilMs=providerDeadline).use {
            assertEquals(providerDeadline,it.subscriptionUntilMs)
            f.journal.commitAssignment(initial,it)
        }
        // A crash before intent acknowledgement must not identify the new policy as the old one.
        assertNull(checkNotNull(f.journal.readAssignmentWithExpiry(initial)).subscriptionUntilMs)
        return f.journal.commit(initial,target) to staged
    }

    @Test fun subscriptionExpiryFollowsOnlyExplicitTransitionsOfTheSelectedEnvelope() = withFixture {f->
        val (login,staged)=stageSubscriptionExpiry(f)
        val store=f.journal
        val assignmentFile=File(f.directory,"assignment.bin")
        val firstSlot=assignmentFile.readBytes()
        fun cold(s:LoginIntent=login)=checkNotNull(LoginJournal(context,f.name).readAssignmentWithExpiry(s))
        assertEquals(providerDeadline,cold().subscriptionUntilMs)
        assertEquals("AssignmentSnapshot([redacted])",cold().toString())
        val applying=staged.copy(journal=staged.journal.copy(phase="applying"),applyBoot=1,applyDeadlineElapsed=10_000)
        val active=staged.copy(journal=staged.journal.copy(phase="committed",active=staged.journal.desired,candidate=null))
        val observed=active.copy(time=TrustedTime(1,2_000,1_800_000_001_000,1_800_000_002_000))
        for(state in listOf(applying,active,observed)) {
            store.prepareAssignment(login,state,login,carrySubscriptionExpiry=true).use {
                assertEquals(providerDeadline,it.subscriptionUntilMs)
                store.commitAssignment(login,it)
            }
            val restored=cold()
            assertEquals(state,restored.state)
            assertEquals(providerDeadline,restored.subscriptionUntilMs)
        }
        for(changed in listOf(observed.journal.copy(activationGeneration=3),
            observed.journal.copy(active="different",desired="different"),
            observed.journal.copy(phase="rolled_back",active="previous"))) {
            store.prepareAssignment(login,observed.copy(journal=changed),login,carrySubscriptionExpiry=true).use {
                assertNull(it.subscriptionUntilMs)
            }
        }

        // A v2 realm transition wraps two independent v1 records. Only the selected
        // slot identifies the receipt, never the outer file or its first record.
        val selected=assignmentFile.readBytes()
        val selector=Identity.hash(("SYN443-ASSIGNMENT-1\n${f.name}\n${login.generation}\n${login.authority}\n"+
            "${login.deviceId}\n${login.thumbprint}").toByteArray(Charsets.US_ASCII)).toByteArray(Charsets.US_ASCII)
        val other=Identity.random().toByteArray(Charsets.US_ASCII)
        assignmentFile.writeBytes(ByteBuffer.allocate(5+other.size+selector.size+firstSlot.size+selected.size)
            .put(2.toByte()).putInt(firstSlot.size).put(other).put(selector).put(firstSlot).put(selected).array())
        assertEquals(observed,cold().state)
        assertEquals(providerDeadline,cold().subscriptionUntilMs)
        val intent=File(f.directory,"intent.json")
        for(changed in listOf(login.copy(ownerTag=Identity.random()),login.copy(reauthRevision=1),
            login.copy(policyHash=Identity.random()))) {
            intent.writeText(LoginRecovery.encode(changed))
            val restored=cold(changed)
            assertEquals(observed,restored.state)
            assertNull(restored.subscriptionUntilMs)
        }
        intent.writeText(LoginRecovery.encode(login))
        assertEquals(providerDeadline,cold().subscriptionUntilMs)
        store.commit(login,LoginRecovery.cancel(login,login.generation))
        assertFalse(File(f.directory,"subscription-expiry.bin").exists())
        reason(LoginStorageFailure.STALE) {store.readAssignmentWithExpiry(login)}
    }

    @Test fun emptyDeliveryInvalidatesSubscriptionExpiryBeforeCleanupAndFencesLateCarry() = withFixture {f->
        val (login,state)=stageSubscriptionExpiry(f)
        val marker=File(f.directory,"subscription-expiry.bin")
        val prior=marker.readBytes()
        val store=f.journal
        store.prepareAssignment(login,state,login,carrySubscriptionExpiry=true).use {late->
            assertEquals(providerDeadline,late.subscriptionUntilMs)
            val other=LoginJournal(context,f.name)
            val token=store.captureDiagnosticFence(login)
            assertFalse(other.ownsDiagnosticFence(token))
            other.prepareAssignment(login,state,login,subscriptionUntilMs=null).use {
                assertNull(it.subscriptionUntilMs)
                assertTrue(store.ownsDiagnosticFence(token))
                other.commitAssignment(login,it)
            }
            assertFalse(store.ownsDiagnosticFence(token))
            assertFalse(marker.exists())
            // Simulate process death after the same envelope was sealed again
            // but before removal of the optional receipt.
            marker.writeBytes(prior)
            val restored=checkNotNull(LoginJournal(context,f.name).readAssignmentWithExpiry(login))
            assertEquals(state,restored.state)
            assertNull(restored.subscriptionUntilMs)
            reason(LoginStorageFailure.STALE) {store.commitAssignment(login,late)}
            assertNull(checkNotNull(other.readAssignmentWithExpiry(login)).subscriptionUntilMs)
        }
        store.prepareAssignment(login,state,login,carrySubscriptionExpiry=true).use {assertNull(it.subscriptionUntilMs)}
        store.prepareAssignment(login,state,login,subscriptionUntilMs=providerDeadline).use {
            store.commitAssignment(login,it)
        }
        val oldApkMarker=marker.readBytes()
        store.prepareAssignment(login,state).use {store.commitAssignment(login,it)}
        marker.writeBytes(oldApkMarker)
        assertNull(checkNotNull(store.readAssignmentWithExpiry(login)).subscriptionUntilMs)
        assertEquals(state,store.readAssignment(login))
    }

    @Test fun unreadableSubscriptionExpiryLeavesTheLegacyAssignmentUsable() = withFixture {f->
        val (login,state)=stageSubscriptionExpiry(f)
        val store=f.journal
        val credentials=store.readProtected(login)
        val marker=File(f.directory,"subscription-expiry.bin")
        val wire=marker.readBytes()
        assertEquals(37,wire.size)
        val corrupt=wire.copyOf().apply {this[lastIndex]=(last().toInt() xor 1).toByte()}
        for(bytes in listOf(corrupt,wire.copyOf(36),wire.copyOf(38),wire.copyOf().apply {this[0]=2})) {
            marker.writeBytes(bytes)
            val restored=checkNotNull(LoginJournal(context,f.name).readAssignmentWithExpiry(login))
            assertNull(restored.subscriptionUntilMs)
            assertEquals(state,restored.state)
        }
        assertTrue(marker.delete())
        assertNull(checkNotNull(store.readAssignmentWithExpiry(login)).subscriptionUntilMs)
        assertTrue(marker.mkdir())
        File(marker,"blocked").writeText("synthetic")
        store.prepareAssignment(login,state,login,subscriptionUntilMs=providerDeadline).use {
            store.commitAssignment(login,it)
        }
        assertEquals(login,store.snapshot())
        assertEquals(credentials,store.readProtected(login))
        assertEquals(state,store.readAssignment(login))
        assertNull(checkNotNull(store.readAssignmentWithExpiry(login)).subscriptionUntilMs)
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            reason(LoginStorageFailure.WRONG_THREAD) {store.readAssignmentWithExpiry(login)}
        }
    }

    @Test fun assignmentCiphertextCannotCrossNamespaceGenerationDeviceKeyOrTrustScope() = withFixture {f->
        val s=registered(f);val value=assignment(s)
        f.journal.prepareAssignment(s,value).use {f.journal.commitAssignment(s,it)}
        val ciphertext=File(f.directory,"assignment.bin").readBytes()
        withFixture {other->
            registered(other);File(other.directory,"intent.json").writeText(LoginRecovery.encode(s))
            File(other.directory,"assignment.bin").writeBytes(ciphertext)
            reason(LoginStorageFailure.CORRUPT) {other.journal.readAssignment(s)}
            f.journal.prepareAssignment(s,value).use {p->reason(LoginStorageFailure.UNAVAILABLE) {other.journal.commitAssignment(s,p)}}
        }
        for(changed in listOf(s.copy(generation=2),s.copy(authority=Identity.random()),s.copy(deviceId=Identity.random()),s.copy(thumbprint=Identity.random()))) {
            File(f.directory,"intent.json").writeText(LoginRecovery.encode(changed))
            reason(LoginStorageFailure.CORRUPT) {f.journal.readAssignment(changed)}
        }
        File(f.directory,"intent.json").writeText(LoginRecovery.encode(s))
        ciphertext[ciphertext.lastIndex]=(ciphertext.last().toInt() xor 1).toByte()
        File(f.directory,"assignment.bin").writeBytes(ciphertext)
        reason(LoginStorageFailure.CORRUPT) {f.journal.readAssignment(s)}
    }
    @Test fun assignmentBoundsOrphansMissingReceiptsAndWrongThreadFailClosed() = withFixture {f->
        val s=registered(f);val value=assignment(s)
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            reason(LoginStorageFailure.WRONG_THREAD) {f.journal.prepareAssignment(s,value)}
            reason(LoginStorageFailure.WRONG_THREAD) {f.journal.readAssignment(s)}
        }
        reason(LoginStorageFailure.UNAVAILABLE) {f.journal.prepareAssignment(s,value.copy(journal=Journal(desired="x".repeat(2_097_152))))}
        reason(LoginStorageFailure.UNAVAILABLE) {f.journal.prepareAssignment(s,AssignmentState())}
        f.journal.prepareAssignment(s,value).use {p->
            p.close();reason(LoginStorageFailure.UNAVAILABLE) {f.journal.commitAssignment(s,p)}
        }
        val cached=f.journal.commit(s,LoginRecovery.policyCached(s,s.generation,Identity.random(),s.protectedHash))
        reason(LoginStorageFailure.CORRUPT) {f.journal.readAssignment(cached)}
        for(bytes in listOf(byteArrayOf(1),ByteArray(2_097_182))) {
            File(f.directory,"assignment.bin").writeBytes(bytes)
            reason(LoginStorageFailure.CORRUPT) {f.journal.readAssignment(cached)}
        }
        File(f.directory,"protected.bin").delete();File(f.directory,"intent.json").delete()
        reason(LoginStorageFailure.CORRUPT) {f.journal.snapshot()}
        File(f.directory,"intent.json").writeText(LoginRecovery.encode(LoginIntent()))
        reason(LoginStorageFailure.CORRUPT) {f.journal.snapshot()}
    }
    @Test fun assignmentEscapedByteOverflowLeavesItsPreviousCiphertextAndReceiptIntact() = withFixture {f->
        val s=registered(f);val value=assignment(s)
        f.journal.prepareAssignment(s,value).use {f.journal.commitAssignment(s,it)}
        val before=File(f.directory,"assignment.bin").readBytes()
        // Character count fits, while JSON escaping exceeds the local byte cap.
        reason(LoginStorageFailure.UNAVAILABLE) {
            f.journal.prepareAssignment(s,value.copy(journal=Journal(desired="\u0001".repeat(400_000))))
        }
        assertArrayEquals(before,File(f.directory,"assignment.bin").readBytes())
        assertEquals(value,f.journal.readAssignment(s));assertEquals(s,f.journal.snapshot())
    }
    @Test fun assignmentLargeCanonicalSnapshotsRoundTripWithoutFullStringBuffers() = withFixture {f->
        val s=registered(f);val envelope="x".repeat(470_000)
        val value=assignment(s).copy(journal=Journal(desired=envelope,active=envelope,lastGood=envelope))
        f.journal.prepareAssignment(s,value).use {f.journal.commitAssignment(s,it)}
        val stored=File(f.directory,"assignment.bin")
        assertTrue(stored.length() in 1_410_000L..2_097_181L)
        assertEquals(value,f.journal.readAssignment(s));assertEquals(s,f.journal.snapshot())
    }
    @Test fun assignmentStreamingCiphertextKeepsItsLegacyV1EncodingAndCanonicalUnicode() = withFixture {f->
        val value=assignment(registered(f)).copy(journal=Journal(reason="Synthetic Unicode: Ω, ё, \u0001, \"quote\" and \\slash"))
        val raw=Policy.json.encodeToString(value).toByteArray(Charsets.UTF_8)
        val key=SecretKeySpec(ByteArray(32) {it.toByte()},"AES")
        val iv=ByteArray(12) {it.toByte()};val aad="synthetic-journal-scope".toByteArray()
        fun cipher()=Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE,key,GCMParameterSpec(128,iv));updateAAD(aad)
        }
        val streamed=AssignmentJsonBuffer(65_536).use {
            AssignmentJsonEncoder.encode(value,it);it.encrypt(cipher())
        }
        assertArrayEquals(byteArrayOf(1)+iv+cipher().doFinal(raw),streamed)
        AssignmentJsonBuffer.requireCanonical(value,raw)
        assertThrows(IllegalArgumentException::class.java) {AssignmentJsonBuffer.requireCanonical(value,raw+byteArrayOf(32))}
    }
    @Test fun assignmentQuotedStringStreamingMatchesReferenceDefaultsEscapesAndUnicode() = withFixture {f->
        val base=assignment(registered(f))
        val text=(0..127).map(Int::toChar).joinToString("")+"Ω ё 漢 \uD83D\uDE80 \u2028 \u2029"
        val values=listOf(AssignmentState(),base,base.copy(
            journal=Journal(phase="rolling_back",desired=text,active=text,lastGood=text,candidate=text,
                maxRevision=17,epoch=3,floor=2,activationGeneration=9,failedRevisions=listOf(1,2,16),
                failedSnapshots=listOf("one",text),baseline=listOf(true,false),reason=text),
            applyDeadlineElapsed=12345,applyBoot=3,
            activationReport=DeviceActivationReport(1,2,Identity.random(),3,"rolled_back",1)))
        for(value in values) {
            val expected=Policy.json.encodeToString(value).toByteArray(Charsets.UTF_8)
            val out=ByteArrayOutputStream()
            AssignmentJsonEncoder.encode(value,out)
            assertArrayEquals(expected,out.toByteArray());AssignmentJsonBuffer.requireCanonical(value,expected)
        }
        for(text in listOf("\uD800","\uDC00","x\uD800y")) {
            assertThrows(IllegalArgumentException::class.java) {
                AssignmentJsonEncoder.encode(base.copy(journal=Journal(reason=text)),ByteArrayOutputStream())
            }
        }
    }
    @Test fun protectedStatePersistsWithoutPlaintextAndCallbackIsConsumedOnce() = withFixture {f->
        val s=browser(f);val reopened=LoginJournal(context,f.name)
        assertEquals(s,reopened.snapshot())
        assertTrue(reopened.readProtected(s).contains("synthetic-private-value"))
        for(file in f.directory.listFiles().orEmpty())assertFalse(file.readBytes().toString(Charsets.UTF_8).contains("synthetic-private-value"))
        val bytes=File(f.directory,"protected.bin").readBytes()
        val consumed=reopened.commit(s,LoginRecovery.consumeCallback(s,s.generation))
        assertArrayEquals(bytes,File(f.directory,"protected.bin").readBytes())
        reason(LoginStorageFailure.STALE) {f.journal.readProtected(s)}
        reason(LoginStorageFailure.STALE) {f.journal.commit(s,LoginRecovery.consumeCallback(s,s.generation))}
        assertTrue(f.journal.readProtected(consumed).contains("synthetic-private-value"))
    }
    @Test fun cancelErasesSecretsAndLateEncryptionCannotResurrectThem() = withFixture {f->
        val s=browser(f)
        f.journal.prepare(s,"{\"token\":\"synthetic-late-token\"}").use {late->
            val retiring=f.journal.commit(s,LoginRecovery.cancel(s,s.generation))
            assertFalse(File(f.directory,"protected.bin").exists())
            assertTrue(f.journal.eraseRetired(retiring));DeviceKey.deleteOwned(s.keyAlias)
            val out=f.journal.commit(retiring,LoginRecovery.retired(retiring,retiring.generation,s.keyAlias,true,true))
            reason(LoginStorageFailure.STALE) {f.journal.commit(s,LoginRecovery.consumeCallback(s,s.generation).copy(protectedHash=late.hash),late)}
            assertEquals(LoginPhase.SIGNED_OUT,LoginJournal(context,f.name).snapshot().phase)
            assertFalse(f.journal.isCurrent(s));assertTrue(f.journal.isCurrent(out))
            reason(LoginStorageFailure.CORRUPT) {f.journal.readProtected(out)}
            assertNull(DeviceKey.createIfCurrent(s.keyAlias) {f.journal.isCurrent(s)})
            assertFalse(File(f.directory,"protected.bin").exists())
        }
    }
    @Test fun interruptedIntentCiphertextPairFailsClosedAndCanStillBeCancelled() = withFixture {f->
        val s=browser(f)
        f.journal.prepare(s,"{\"token\":\"synthetic-replacement\"}").use {p->
            val interrupted=LoginRecovery.consumeCallback(s,s.generation).copy(protectedHash=p.hash)
            File(f.directory,"intent.json").writeText(LoginRecovery.encode(interrupted))
            assertEquals(interrupted,f.journal.snapshot())
            reason(LoginStorageFailure.CORRUPT) {f.journal.readProtected(interrupted)}
            val retiring=f.journal.commit(interrupted,LoginRecovery.cancel(interrupted,interrupted.generation))
            assertTrue(f.journal.eraseRetired(retiring));assertFalse(File(f.directory,"protected.bin").exists())
        }
    }
    @Test fun authenticatedCiphertextCannotBeMovedAcrossNamespaceGenerationOrAuthority() = withFixture {a->
        withFixture {b->
            val s=browser(a);val bytes=File(a.directory,"protected.bin").readBytes()
            assertTrue(b.directory.mkdirs());File(b.directory,"intent.json").writeText(LoginRecovery.encode(s))
            File(b.directory,"protected.bin").writeBytes(bytes)
            reason(LoginStorageFailure.CORRUPT) {b.journal.readProtected(s)}
            for(changed in listOf(s.copy(generation=s.generation+1),s.copy(authority=Identity.random()))) {
                File(a.directory,"intent.json").writeText(LoginRecovery.encode(changed))
                reason(LoginStorageFailure.CORRUPT) {a.journal.readProtected(changed)}
            }
            File(a.directory,"intent.json").writeText(LoginRecovery.encode(s))
            bytes[bytes.lastIndex]=(bytes.last().toInt() xor 1).toByte()
            File(a.directory,"protected.bin").writeBytes(bytes)
            // Even a matching attacker-controlled public hash does not bypass authenticated encryption.
            val tampered=s.copy(protectedHash=Identity.hash(bytes));File(a.directory,"intent.json").writeText(LoginRecovery.encode(tampered))
            reason(LoginStorageFailure.CORRUPT) {a.journal.readProtected(tampered)}
        }
    }
    @Test fun malformedOversizedOrMissingPublicIntentNeverBecomesSignedOut() = withFixture {f->
        browser(f)
        val file=File(f.directory,"intent.json")
        for(raw in listOf("{\"generation\":1,\"generation\":2}","x".repeat(65_537),"[]")) {
            file.writeText(raw);reason(LoginStorageFailure.CORRUPT) {f.journal.snapshot()}
        }
        assertTrue(file.delete());reason(LoginStorageFailure.CORRUPT) {f.journal.snapshot()}
        file.writeText(LoginRecovery.encode(LoginIntent()))
        reason(LoginStorageFailure.CORRUPT) {f.journal.snapshot()}
        assertTrue(file.delete())
        File(f.directory,"protected.bin").delete()
        File(f.directory,"intent.json.new").writeText("interrupted first intent")
        reason(LoginStorageFailure.CORRUPT) {f.journal.snapshot()}
    }
    @Test fun atomicBackupRecoveryAndBoundedCiphertextRejectTruncation() = withFixture {f->
        val s=browser(f);val original=File(f.directory,"intent.json").readBytes()
        File(f.directory,"intent.json.bak").writeBytes(original)
        File(f.directory,"intent.json").writeText("interrupted")
        assertEquals(s,f.journal.snapshot())
        assertFalse(File(f.directory,"intent.json.bak").exists())
        for(bytes in listOf(byteArrayOf(1),ByteArray(65_566))) {
            File(f.directory,"protected.bin").writeBytes(bytes)
            reason(LoginStorageFailure.CORRUPT) {f.journal.readProtected(s)}
        }
    }
    @Test fun cryptoIsWorkerOnlyAndPreparedPayloadsCannotCrossJournalsOrBeReusedAfterClose() = withFixture {a->
        withFixture {b->
            val s=reserve(a);reserve(b)
            InstrumentationRegistry.getInstrumentation().runOnMainSync {
                reason(LoginStorageFailure.WRONG_THREAD) {a.journal.prepare(s,"{}")}
                reason(LoginStorageFailure.WRONG_THREAD) {a.journal.readProtected(s)}
            }
            reason(LoginStorageFailure.UNAVAILABLE) {a.journal.prepare(s,"{\"large\":\""+"x".repeat(65_536)+"\"}")}
            a.journal.prepare(s,"{}").use {p->
                val other=b.journal.snapshot()
                reason(LoginStorageFailure.UNAVAILABLE) {b.journal.commit(other,LoginRecovery.prepared(other,other.generation,Identity.random(),p.hash),p)}
                p.close()
                reason(LoginStorageFailure.UNAVAILABLE) {a.journal.commit(s,LoginRecovery.prepared(s,s.generation,Identity.random(),p.hash),p)}
            }
            assertEquals(s,a.journal.snapshot());assertFalse(File(a.directory,"protected.bin").exists())
            assertThrows(IllegalArgumentException::class.java) {LoginJournal(context,"../escape")}
        }
    }
}
