package io.syn443.android

import android.content.Intent
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performTextClearance
import androidx.core.net.toUri
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.identity.Identity
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

/** Fake ticket reads and starts only. The Activity fixture never submits an invitation. */
class EnrollmentPreviewTest {
    @get:Rule val compose=createEmptyComposeRule()

    private fun verified(revision:Long=1L)=JSONObject().put("state","verified")
        .put("serviceId","test").put("origin","https://api.example.invalid")
        .put("issuer","https://login.example.invalid").put("revision",revision)

    private suspend fun prepare(review:EnrollmentReview):EnrollmentReview.Verified {
        review.request {_,_->true}
        val ticket=checkNotNull(review.ticket)
        review.verify(ticket) {id->assertEquals(ticket.id,id);verified()}
        return checkNotNull(review.preview)
    }

    @Test fun expiredOrReplacedTicketsBlockBothStartActions():Unit=runBlocking {
        for(manual in listOf(true,false)) {
            var clock=500L
            val review=EnrollmentReview("example") {clock}
            val old=prepare(review)
            val noStart:suspend (String,Boolean)->Boolean={_,_->throw AssertionError("unexpected_start")}
            clock+=120_000
            review.confirm(old,manual,{throw AssertionError("expired_ticket_lookup")},noStart)
            assertNull(review.preview)
            assertNull(review.ticket)
            assertFalse(review.busy)
            assertTrue(review.message.contains("истекло"))
            assertEquals("example",review.link)
            val removed=prepare(review)
            review.confirm(removed,manual,{JSONObject().put("state","gone")},noStart)
            assertNull(review.preview)
            assertTrue(review.message.contains("истекло"))
            val changed=prepare(review)
            review.confirm(changed,manual,{verified(revision=2L)},noStart)
            assertNull(review.preview)
            assertNull(review.handoff)
            val resumed=prepare(review)
            review.verify(resumed.ticket) {JSONObject().put("state","gone")}
            assertNull(review.preview)
            val idle=prepare(review)
            clock+=120_001
            review.expireWhenDue(idle.ticket)
            assertNull(review.preview)
            assertFalse(review.busy)
        }
    }

    @Test fun oneConfirmationOwnsTheTicketAndStopsAfterRetirement():Unit=runBlocking {
        for(manual in listOf(false,true)) {
            val review=EnrollmentReview("example")
            val proof=prepare(review)
            val starts=mutableListOf<Pair<String,Boolean>>()
            val release=CompletableDeferred<JSONObject>()
            val start:suspend (String,Boolean)->Boolean={id,kind->starts+=id to kind;true}
            val job=launch(start=CoroutineStart.UNDISPATCHED) {
                review.confirm(proof,manual,{id->assertEquals(proof.ticket.id,id);release.await()},start)
            }
            assertTrue(review.busy)
            review.confirm(proof,!manual,{verified()},start)
            assertTrue(starts.isEmpty())
            release.complete(verified());job.join()
            assertEquals(listOf(proof.ticket.id to manual),starts)
            val result=checkNotNull(review.handoff)
            assertEquals(manual,result.manual)
            assertTrue(review.finish(result))
            assertFalse(review.finish(result))

            val old=EnrollmentReview("old")
            val stale=prepare(old)
            val late=CompletableDeferred<JSONObject>()
            val pending=launch(start=CoroutineStart.UNDISPATCHED) {
                old.confirm(stale,manual,{late.await()},start)
            }
            old.retire()
            late.complete(verified());pending.join()
            assertNull(old.handoff)
            assertEquals(1,starts.size)
        }
        val closing=EnrollmentReview("closed")
        closing.request {_,_->true}
        val reply=CompletableDeferred<JSONObject>()
        var reads=0
        val waiting=launch(start=CoroutineStart.UNDISPATCHED) {
            closing.verify(checkNotNull(closing.ticket)) {reads++;reply.await()}
        }
        closing.retire()
        reply.complete(JSONObject().put("state","pending"));waiting.join()
        assertEquals(1,reads)
        assertNull(closing.preview)
    }

    @Test fun rotationRetainsInMemoryReviewAndNewIntentRetiresTheOldOne() {
        val instrumentation=InstrumentationRegistry.getInstrumentation()
        val context=instrumentation.targetContext
        fun invitation()="syn443://enroll/v1?service=service-a&origin=https%3A%2F%2Fapi.example.invalid&code="+
            Identity.random()+"&bootstrap=x.y.z"
        fun view(raw:String)=Intent(Intent.ACTION_VIEW,raw.toUri()).setClass(context,EnrollmentActivity::class.java)
        val initial=invitation()
        ActivityScenario.launch<EnrollmentActivity>(Intent(context,EnrollmentActivity::class.java)).use {scenario->
            lateinit var retained:EnrollmentReview
            scenario.onActivity {
                instrumentation.callActivityOnNewIntent(it,view(initial))
                retained=checkNotNull(ViewModelProvider(it)[EnrollmentModel::class.java].review)
                assertNull(it.intent.data)
            }
            compose.onNodeWithTag("invite-preview").assertIsEnabled()
            compose.onNodeWithTag("invite-link").performTextClearance()
            compose.onNodeWithTag("invite-preview").assertIsNotEnabled()
            scenario.recreate()
            scenario.onActivity {
                val model=ViewModelProvider(it)[EnrollmentModel::class.java]
                assertSame(retained,model.review)
                assertTrue(retained.link.isEmpty())
                assertNull(it.intent.data)
                instrumentation.callActivityOnNewIntent(it,view(initial))
                assertSame(retained,model.review)
                instrumentation.callActivityOnNewIntent(it,view(invitation()))
                assertTrue(retained.retired)
                assertNotSame(retained,model.review)
                assertNull(it.intent.data)
            }
            compose.onNodeWithTag("invite-preview").assertIsEnabled()
            compose.onNodeWithTag("invite-confirm").assertDoesNotExist()
        }
    }
}
