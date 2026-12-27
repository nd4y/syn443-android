package io.syn443.android

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.core.net.toUri
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.identity.BootstrapTrust
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.nio.charset.CharacterCodingException

/** The fake controller below returns a local review, never a credential or grant. */
class ServiceEnrollmentTest {
    @get:Rule val compose=createComposeRule()
    private val link=BootstrapTrust.SERVICE_PREFIX+"a.b.c"
    private val panel="https://panel.example.invalid"
    private fun proof()=JSONObject().put("state","verified").put("profile",true)
        .put("serviceId","example").put("origin","https://api.example.invalid")
        .put("issuer","https://login.example.invalid/realms/example")
        .put("panelOrigin",panel).put("revision",7)

    @Test fun serviceFileAcceptsOneBoundedUtf8LinkAndNeverAReplacementRootOrInvitation() {
        val context=InstrumentationRegistry.getInstrumentation().targetContext
        assertThrows(IllegalArgumentException::class.java) {ServiceLinkFile.decode(context,"file:///other.syn443".toUri())}
        val maximum=BootstrapTrust.SERVICE_PREFIX+"a.b."+"c".repeat(BootstrapTrust.MAX_MANIFEST-4)
        for(valid in listOf(link,maximum))assertEquals(valid,ServiceLinkFile.read(valid.byteInputStream()))
        for(bad in listOf("", "$maximum!", maximum+"c", "$link\n", "$link#key", "$link?anchor=foreign",
            "syn443://enroll/v1?service=example", "https://panel.example.invalid")) {
            assertThrows(IllegalArgumentException::class.java) {ServiceLinkFile.read(bad.byteInputStream())}
        }
        assertThrows(CharacterCodingException::class.java) {
            ServiceLinkFile.read((link.toByteArray()+0xff.toByte()).inputStream())
        }
    }

    private suspend fun reviewed(review:EnrollmentReview,response:JSONObject=proof()):EnrollmentReview.Verified {
        review.requestInitial {_,raw->assertEquals(link,raw);true}
        val ticket=checkNotNull(review.ticket)
        review.verify(ticket) {response}
        review.requestInitial {_,_->throw AssertionError("duplicate preview")}
        assertNull(review.handoff)
        return checkNotNull(review.preview)
    }

    @Test fun signedProfileHasSeparateLoginAndSaveWithNoManualRegistration() {
        val verified=runBlocking {reviewed(EnrollmentReview(link))}
        var saved=0
        var logins=0
        compose.setContent {
            Syn443Theme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    EnrollmentVerifiedActions(verified,false,false,login={logins++},save={saved++},
                        manual={throw AssertionError("manual registration")})
                }
            }
        }
        compose.onNodeWithTag("service-panel-origin").assertTextContains(panel,substring=true)
        compose.onNodeWithTag("invite-confirm").assertDoesNotExist()
        compose.onNodeWithTag("service-change-realm").assertDoesNotExist()
        compose.onNodeWithTag("service-previous-issuer").assertDoesNotExist()
        compose.onNodeWithTag("service-save").performScrollTo().performClick()
        compose.runOnIdle {assertEquals(1,saved);assertEquals(0,logins)}
        compose.onNodeWithTag("service-keycloak").performScrollTo().performClick()
        compose.runOnIdle {assertEquals(1,saved);assertEquals(1,logins)}
    }

    private fun realmProof()=proof().put("previousIssuer","https://login.example.invalid/realms/original")
        .put("realmConfirmation","a".repeat(43))

    @Test fun changedRealmShowsBothIssuersAndOnlyExplicitConfirmation() {
        val verified=runBlocking {reviewed(EnrollmentReview(link),realmProof())}
        var approvals=0
        compose.setContent {
            Syn443Theme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    EnrollmentVerifiedActions(verified,false,true,login={error("login")},save={error("normal save")},
                        manual={error("enrollment")},changeRealm={approvals++})
                }
            }
        }
        compose.onNodeWithTag("service-previous-issuer").assertTextContains(verified.previousIssuer,substring=true)
        compose.onNodeWithTag("invite-issuer").assertTextContains(verified.issuer,substring=true)
        for(tag in listOf("service-save","service-keycloak","invite-confirm"))compose.onNodeWithTag(tag).assertDoesNotExist()
        compose.runOnIdle {assertEquals(0,approvals)}
        compose.onNodeWithTag("service-change-realm").performScrollTo().performClick()
        compose.runOnIdle {assertEquals(1,approvals)}
    }

    @Test fun realmConfirmationCannotUseAnOrdinaryOrStaleReview():Unit=runBlocking {
        val review=EnrollmentReview(link)
        val expected=reviewed(review,realmProof())
        review.save(expected,{realmProof()}) {error("ordinary save")}
        review.confirm(expected,false,{realmProof()}) {_,_->error("login")}
        var approvals=0
        repeat(2){review.changeRealm(expected,{realmProof()}) {id,proof->
            assertEquals(expected.ticket.id,id)
            assertEquals(expected.realmConfirmation,proof)
            approvals++
            true
        }}
        assertEquals(1,approvals)
        assertEquals(expected.ticket.id,checkNotNull(review.handoff).profileTicket)
        for(response in listOf(proof(),realmProof().put("realmConfirmation","b".repeat(43)),
            realmProof().put("previousIssuer","https://login.example.invalid/realms/other"),
            realmProof().put("previousIssuer","https://foreign.example.invalid/realms/original"),
            realmProof().apply {remove("realmConfirmation")},realmProof().apply {remove("previousIssuer")})) {
            val changed=EnrollmentReview(link)
            val previous=reviewed(changed,realmProof())
            changed.changeRealm(previous,{response}) {_,_->error("stale confirmation")}
            assertNull(changed.preview)
            assertNull(changed.handoff)
        }
    }

    @Test fun saveRequiresTheSameReviewAndExactCompletedSignedOutReceipt():Unit=runBlocking {
        val review=EnrollmentReview(link)
        val verified=reviewed(review)
        review.confirm(verified,true,{proof()}) {_,_->throw AssertionError("manual registration")}
        val starts=mutableListOf<String>()
        repeat(2){review.save(verified,{proof()}) {starts+=it;true}}
        assertEquals(listOf(verified.ticket.id),starts)
        val result=checkNotNull(review.handoff)
        fun status()=JSONObject().put("phase","SIGNED_OUT").put("busy",false)
            .put("profileReady",true).put("profileTicket",verified.ticket.id)
        assertFalse(result.saved(status().put("busy",true)))
        for(bad in listOf(status().put("phase","POLICY_CACHED"),status().put("profileTicket","older"),
            status().put("profileReady",false),status().put("busy","false"),JSONObject())) {
            assertThrows(IllegalStateException::class.java) {result.saved(bad)}
        }
        assertTrue(result.saved(status()))
        assertTrue(review.finish(result))
        assertFalse(review.finish(result))
    }

    @Test fun changedPanelOrProfileKindCannotStartAndMissingPanelStillAllowsLogin():Unit=runBlocking {
        for(response in listOf(proof().put("panelOrigin","https://another.example.invalid"),
            proof().put("panelOrigin","http://panel.example.invalid"),proof().put("profile",false),
            proof().apply {remove("panelOrigin")},proof().apply {remove("profile")})) {
            val review=EnrollmentReview(link)
            val expected=reviewed(review)
            review.save(expected,{response}) {throw AssertionError("changed review saved")}
            assertNull(review.handoff)
            assertNull(review.preview)
        }
        val review=EnrollmentReview(link)
        val response=proof().put("panelOrigin","")
        val expected=reviewed(review,response)
        review.confirm(expected,false,{response}) {id,manual->assertEquals(expected.ticket.id,id);assertFalse(manual);true}
        val login=checkNotNull(review.handoff)
        assertFalse(login.manual)
        assertNull(login.profileTicket)
    }
}
