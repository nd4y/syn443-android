package io.syn443.android

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.syn443.android.vpn.DeviceKey
import io.syn443.android.vpn.LoginJournal
import io.syn443.android.vpn.LoginStorageException
import io.syn443.android.vpn.LoginStorageFailure
import io.syn443.identity.*
import io.syn443.policy.Journal
import io.syn443.policy.Policy
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.UUID

/** Storage tests only. Opaque policy strings stand in for the caller's verified envelopes. */
@RunWith(AndroidJUnit4::class)
class RealmLoginJournalTest {
    private val context=ApplicationProvider.getApplicationContext<Context>()
    private val time=TrustedTime(1,1000,1_800_000_000_000,1_800_000_001_000)
    private fun receipt(raw:String)=Identity.hash(raw.toByteArray(Charsets.UTF_8))
    private fun bootstrap():Bootstrap {
        val key=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
        return Bootstrap("example","https://id.example.invalid/realms/original","mobile","https://api.example.invalid",
            mapOf("test" to Base64.getEncoder().encodeToString(key.public.encoded)))
    }
    private fun identity(s:LoginIntent)=AssignmentIdentity(s.authority,s.generation,s.deviceId,s.thumbprint)
    private fun session(s:LoginIntent)=SessionReply(DeviceSession(s.deviceId,Identity.random(),Identity.random(),
        time.upperMs+60_000,time.upperMs+120_000,s.sessionGeneration,Identity.random()),time,s.authority,s.thumbprint)

    private inner class Fixture(val namespace:String) {
        val directory=File(context.noBackupFilesDir,"login/$namespace")
        val assignment=File(directory,"assignment.bin")
        val old=bootstrap()
        val updated=old.copy(issuer="https://id.example.invalid/realms/member")
        val store=LoginJournal(context,namespace)
        val expected:LoginIntent
        val target:LoginIntent
        val before:AssignmentState
        val after:AssignmentState
        val pending:LoginPayload
        val payload:LoginPayload
        init {
            val empty=store.snapshot()
            val initial=store.commit(empty,LoginRecovery.reserve(empty,empty.generation,old,DeviceKey.newAlias()))
            val login=initial.copy(phase=LoginPhase.POLICY_CACHED,revision=initial.revision+1,
                thumbprint=Identity.random(),ownerTag=LoginRecovery.ownerTag(old,"old-subject"),
                maybeRegistered=true,deviceId=Identity.random(),sessionGeneration=4,policyHash=receipt("old-policy"))
            val active=LoginPayload(old,session=session(login))
            val registered=store.prepare(initial,active.encode()).use {
                store.commit(initial,login.copy(protectedHash=it.hash),it)
            }
            before=AssignmentState(identity(registered),Journal(phase="committed",desired="old-policy",
                active="old-policy",lastGood="old-policy",floor=4,epoch=3,maxRevision=8),time)
            store.prepareAssignment(registered,before).use {store.commitAssignment(registered,it)}
            check(store.retainCellularDetection(registered))
            val required=store.commit(registered,LoginRecovery.needsReauthentication(registered,registered.generation))
            val started=LoginRecovery.beginReauthentication(required,required.generation)
            pending=LoginPayload(old,pending=Identity.newPending(started.generation,started.thumbprint,1,1000),
                registration=RegisteredLogin.from(started))
            val browser=store.prepare(required,pending.encode()).use {
                store.commit(required,started.copy(protectedHash=it.hash),it)
            }
            expected=store.commit(browser,LoginRecovery.consumeCallback(browser,browser.generation))
            target=expected.copy(phase=LoginPhase.POLICY_CACHED,revision=expected.revision+1,
                authority=Identity.bootstrapAuthority(updated),ownerTag=LoginRecovery.ownerTag(updated,"new-subject"),
                sessionGeneration=0,policyHash=receipt("next-policy"),protectedHash="")
            val approved=CapabilityNegotiation.canonical(IdentityOperation.supportedCapabilities+CapabilityNegotiation.CELLULAR_DETECTION)
            payload=LoginPayload(updated,session=session(target),advertisedCapabilities=approved,
                registration=RegisteredLogin.from(target))
            after=AssignmentState(identity(target),before.journal.copy(phase="prepared",desired="next-policy",
                candidate="next-policy",maxRevision=9),time)
        }
        fun checkOld() {
            val reopened=LoginJournal(context,namespace)
            assertEquals(expected,reopened.snapshot())
            assertEquals(before,reopened.readRealmAssignment(expected))
            assertEquals(pending,LoginPayload.decode(reopened.readProtected(expected),expected))
        }
        fun transfer()=store.commitRealm(expected,target,payload,after)
    }
    private fun fixture(block:(Fixture)->Unit) {
        val ns="test-"+UUID.randomUUID().toString()
        try {block(Fixture(ns))} finally {
            val dir=File(context.noBackupFilesDir,"login/$ns")
            check(!dir.exists() || dir.deleteRecursively())
        }
    }

    @Test fun realmReceiptSwitchesBothSlotsAndRecreatesOnlyApprovedCapabilities()=fixture {f->
        f.checkOld()
        val next=f.transfer()
        assertTrue(next.protectedHash.isNotEmpty())
        assertNotEquals(f.expected.protectedHash,next.protectedHash)
        assertEquals(f.target.copy(protectedHash=next.protectedHash),next)
        val reopened=LoginJournal(context,f.namespace)
        assertEquals(next,reopened.snapshot())
        assertEquals(f.after,reopened.readAssignment(next))
        val value=LoginPayload.decode(reopened.readProtected(next),next)
        assertEquals(f.payload.session,value.session)
        assertEquals(RegisteredLogin.from(next),value.registration)
        val stored=checkNotNull(value.advertisedCapabilities)
        assertFalse(CapabilityNegotiation.CELLULAR_DETECTION in stored)
        assertFalse(Policy.ROUTE_XHTTP_XMUX in stored)
        assertFalse(Policy.ROUTE_HTTPS_BODY in stored)
        assertTrue(reopened.hasAdaptiveXMux(next))
        assertTrue(reopened.hasCellularDetection(next))
        assertTrue(reopened.hasHTTPSBody(next))
        assertFalse(reopened.hasRestrictedNetBird(next))
        assertEquals(LoginStorageFailure.STALE,assertThrows(LoginStorageException::class.java){f.transfer()}.reason)
        assertThrows(LoginStorageException::class.java){reopened.readRealmAssignment(f.expected)}
        assertEquals(2,f.assignment.inputStream().use {it.read()})
        reopened.prepareAssignment(next,f.after).use {reopened.commitAssignment(next,it)}
        assertEquals(1,f.assignment.inputStream().use {it.read()})
        assertEquals(f.after,reopened.readAssignment(next))
    }

    @Test fun interruptedRealmSwitchKeepsOldOwnerAndBothOldFilesAcrossRestartAndRetry()=fixture {f->
        val interrupted=LoginJournal.isolatedWithRealmWriteFault(context,f.namespace){error("before intent")}
        repeat(2) {
            assertThrows(LoginStorageException::class.java){interrupted.commitRealm(f.expected,f.target,f.payload,f.after)}
            assertEquals(2,f.assignment.inputStream().use {it.read()})
            f.checkOld()
        }
        val next=f.transfer()
        assertEquals(f.after,LoginJournal(context,f.namespace).readAssignment(next))
        assertEquals(f.updated,LoginPayload.decode(f.store.readProtected(next),next).bootstrap)
    }

    @Test fun realmTransferRejectsWrongIdentityBindingRootsFloorAndReplayBeforeWrites()=fixture {f->
        val target=f.target
        val original=f.assignment.readBytes()
        for(bad in listOf(target.copy(generation=target.generation+1),target.copy(deviceId=Identity.random()),
            target.copy(keyAlias=DeviceKey.newAlias()),target.copy(thumbprint=Identity.random()),target.copy(serviceId="other"),
            target.copy(ownerTag=f.expected.ownerTag),target.copy(authority=f.expected.authority),
            target.copy(reauthRevision=0),target.copy(revision=target.revision+1),target.copy(sessionGeneration=1),
            target.copy(phase=LoginPhase.PROVISIONING),target.copy(policyHash=Identity.random()))) {
            assertThrows(LoginStorageException::class.java){f.store.commitRealm(f.expected,bad,f.payload,f.after)}
        }
        for(bad in listOf(f.after.copy(identity=f.before.identity),f.after.copy(time=null),
            f.after.copy(journal=f.after.journal.copy(floor=3)),f.after.copy(journal=f.after.journal.copy(epoch=2)),
            f.after.copy(journal=f.after.journal.copy(maxRevision=7)),
            f.after.copy(journal=f.after.journal.copy(desired="other-policy")))) {
            assertThrows(LoginStorageException::class.java){f.store.commitRealm(f.expected,target,f.payload,bad)}
        }
        for(bad in listOf(f.payload.copy(bootstrap=f.updated.copy(roots=bootstrap().roots)),
            f.payload.copy(bootstrap=f.updated.copy(issuer="https://other.example.invalid/realms/member")),
            f.payload.copy(registration=RegisteredLogin.from(f.expected)),
            f.payload.copy(advertisedCapabilities=CapabilityNegotiation.restrictedInventory))) {
            assertThrows(LoginStorageException::class.java){f.store.commitRealm(f.expected,target,bad,f.after)}
        }
        assertArrayEquals(original,f.assignment.readBytes())
        f.checkOld()
    }

    @Test fun corruptNewSlotNeverFallsBackToTheOldOwnerOrAnotherNamespace()=fixture {f->
        val next=f.transfer()
        val bytes=f.assignment.readBytes()
        bytes[bytes.lastIndex]=(bytes.last().toInt() xor 1).toByte()
        f.assignment.writeBytes(bytes)
        assertEquals(LoginStorageFailure.CORRUPT,assertThrows(LoginStorageException::class.java){
            f.store.readAssignment(next)
        }.reason)
        fixture {other->
            assertThrows(LoginStorageException::class.java){
                other.store.commitRealm(f.expected,f.target,f.payload,f.after)
            }
            other.checkOld()
        }
    }

    @Test fun oldApprovalCannotAuthorizeTheNewRealmWhenReceiptStorageFails()=fixture {f->
        val sidecar=File(f.directory,"cellular-detection.bin")
        val stale=sidecar.readBytes()
        check(sidecar.delete() && sidecar.mkdir())
        File(sidecar,"non-empty").writeText("fixture")
        val next=f.transfer()
        assertFalse(f.store.hasCellularDetection(next))
        assertTrue(f.store.hasAdaptiveXMux(next))
        assertTrue(sidecar.deleteRecursively())
        sidecar.writeBytes(stale)
        assertFalse(f.store.hasCellularDetection(next))
        assertEquals(f.after,f.store.readAssignment(next))
        assertEquals(f.updated,LoginPayload.decode(f.store.readProtected(next),next).bootstrap)
    }
}
