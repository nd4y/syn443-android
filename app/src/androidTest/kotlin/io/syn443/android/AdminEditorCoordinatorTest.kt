package io.syn443.android

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.admin.*
import io.syn443.android.vpn.*
import io.syn443.identity.*
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.Closeable
import java.io.File
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.Locale
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** Real isolated AES/AtomicFile plus signed synthetic OIDC/DPoP/core protocol.
 * Synthetic server receipts prove coordinator handling, not live ACL/MFA,
 * actual server publication, browser authentication or VPN activation. */
class AdminEditorCoordinatorTest {
    private class Fixture(sharedStorage:Fixture?=null, private val hosted:Ac27ConflictFixture?=null,
                          private val guardedPromotion:Boolean=false):Closeable {
        val context=ApplicationProvider.getApplicationContext<Context>()
        val namespace:String=sharedStorage?.namespace ?:"admin-editor-test-"+UUID.randomUUID().toString().replace("-","")
        val alias:String=sharedStorage?.alias ?:"syn443-admin-editor-test-"+Identity.random()
        private val ownsStorage=sharedStorage==null
        val directory=File(context.noBackupFilesDir,namespace)
        private val promotionNamespace="admin-editor-test-"+UUID.randomUUID().toString().replace("-","")
        private val promotionAlias="syn443-admin-editor-test-"+Identity.random()
        val executor=Executors.newSingleThreadExecutor()
        val busy=AtomicBoolean()
        var now=1000L
        var boot=4
        var enabled=true
        var queuePreview=false
        var queuePublish=false
        var desiredRevision=2L
        var loseNext=false
        var revokeNext=false
        var failList=false
        var unavailableRead:AdminLayerAction?=null
        var rejectPreview=""
        var trialCapability: (String) -> Boolean = { false }
        var promotionSupported = false
        var promotionProbes = 0
        var remoteOwnValue:Int?=null
        var afterInventory:(()->Unit)?=null
        private val inventories=mutableMapOf<Long,String>()
        var device=hosted?.device ?: "device-a"
        var owner=Identity.hash("synthetic-device-owner".toByteArray())
        val baseHash="a".repeat(64)
        val calls=mutableListOf<AdminLayerAction>()
        val requestedDevices=mutableListOf<String>()
        val sent=mutableListOf<Pair<String,ByteArray>>()
        val originals=mutableMapOf<String,Pair<String,String>>()
        val terminals=mutableMapOf<String,String>()
        var saved:JSONObject?=null
        private var savedDestination:JSONObject?=null
        var promotionLookups=0
        var promotionVersion=1
        var promotionSeals=0
        private val sealedPromotions=mutableSetOf<String>()
        private val offline=ec()
        private val online=ec()
        private val proof=ec()
        private val wallStart=if(hosted==null) WALL else System.currentTimeMillis()
        private val elapsed:()->Long=hosted?.elapsed ?: {now}
        private val metadata=hosted?.metadata ?: AdminBootstrap("https://coordinator-id.example.invalid/realms/control",AdminBootstrap.CLIENT_ID,AdminBootstrap.AUDIENCE,
            "https://coordinator-api.example.invalid",AdminBootstrap.ASSURANCE_ACR)
        private val anchor=TrustAnchor("coordinator-root",Base64.getEncoder().encodeToString(offline.public.encoded),1)
        private val descriptor=ServiceDescriptor(1,"syn443-client-bootstrap",1,1,"coordinator-service",
            "https://device-id.example.invalid/realms/device","syn443-android","https://device-api.example.invalid",
            mapOf("online" to Base64.getEncoder().encodeToString(online.public.encoded)),wallStart/1000,wallStart/1000,wallStart/1000+86_400,adminBootstrap=metadata)
        private val manifest=signManifest(descriptor,anchor,offline)
        private val floor=BootstrapTrust.descriptor(manifest,anchor,ServiceFloor(),wallStart/1000).second
        private val projected=Bootstrap(descriptor.serviceId,descriptor.issuer,descriptor.clientId,descriptor.apiOrigin,descriptor.roots)
        private lateinit var protocol:AdminProtocol
        private lateinit var session:AdminSession
        private lateinit var pending:AdminPending
        private var subject="synthetic-admin"
        private var loginGeneration=0L
        var coordinator:AdminEditorCoordinator
        val wall get()=if(hosted==null) WALL+now-1000 else System.currentTimeMillis()
        fun originalSessionDeadline():Long=worker {session.sessionUntilElapsedMs}
        fun trial(
            model: AdminEditorModel, screen: AtomicBoolean, document: String = model.documentBinding,
            revision: Long = model.localRevision, review: String = model.reviewBinding,
            deadline: Long = model.reviewDeadlineElapsed, readingOwner: (() -> Unit)? = null,
        ) = worker {
            val upstream = access
            val focused = object : AdminEditorCoordinator.Access by upstream {
                override fun trialForeground(): () -> Boolean = screen::get
                override fun ownership() = upstream.ownership().also { readingOwner?.invoke() }
            }
            coordinator.captureTrialPreview(document, revision, review, deadline, focused)
        }

        val key=object:ProofKey {
            override val publicKey=proof.public as ECPublicKey
            override fun sign(input:ByteArray)=Signature.getInstance("SHA256withECDSA").run {initSign(proof.private);update(input);sign()}
        }
        val access=object:AdminEditorCoordinator.Access {
            override fun check(){if(!enabled)throw AdminException(AdminFailure.REAUTHENTICATE)}
            override fun ownership()=protocol.layerOwnership(session)
            override fun reviewDeadline(preview:AdminLayerPreview)=protocol.layerReviewDeadline(preview,session)
            override fun localTrialSupported(device: String) = trialCapability(device)
            override fun promotionPrepareSupported() = protocol.promotionPrepareSupported(session, IdentityScope())
            override fun promotionDraftCreateVersion()=protocol.promotionDraftCreateVersion(session,IdentityScope())
            override fun preparePromotion(request: AdminLayerRequest) = action(request) as AdminPromotionPrepared
            override fun promotionDraftAction(request:AdminLayerRequest)=action(request)
            override fun promotionDraftLookup(request:AdminOperationRequest):AdminOperationReceipt {
                assertEquals(AdminOperationIntent.LOOKUP,request.intent)
                return protocol.operationReconcile(request,session,IdentityScope())
            }
            override fun reconcile(request:AdminOperationRequest):AdminOperationReceipt {
                assertEquals(AdminOperationIntent.SEAL_IF_ABSENT,request.intent)
                assertNotNull(AdminLayerControl.promotionDraftSource(request.original))
                return protocol.operationReconcile(request,session,IdentityScope())
            }
            override fun action(request:AdminLayerRequest):AdminLayerReply {
                calls+=request.action
                if(request.action==unavailableRead)throw AdminException(AdminFailure.TRANSPORT)
                return protocol.layerAction(request,session,IdentityScope())
            }
        }
        init {
            assumeTrue(BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
            coordinator=newCoordinator()
            worker {
                val transport=hosted?.exchange {pending.nonce} ?: IdentityExchange {method,url,headers,body,_,_->
                        assertTrue(headers.keys.none {it.equals("Origin",true)})
                        if(url in setOf(metadata.apiOrigin+"/v1/control/action",metadata.apiOrigin+AdminOperationReconcile.PATH)) {
                            assertEquals("POST",method);assertTrue(headers.getValue("Authorization").startsWith("DPoP "))
                            val raw=checkNotNull(body);val claims=Canonical.parse(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1]))).jsonObject
                            assertEquals(Identity.hash(raw),claims.getValue("req_hash").jsonPrimitive.content)
                            val poll=url.endsWith("/v1/control/action") && JSONObject(Policy.utf8(raw)).getString("action")=="configuration.request.get"
                            assertEquals(if(poll)"reasons" else null,headers["X-SYN443-Configuration-Review"])
                            val result=if(url.endsWith(AdminOperationReconcile.PATH))promotionOutcome(Policy.utf8(raw)) else control(Policy.utf8(raw))
                            if(revokeNext){revokeNext=false;enabled=false}
                            if (loseAction != null && url.endsWith("/v1/control/action") &&
                                JSONObject(Policy.utf8(raw)).getString("action") == loseAction) {
                                loseAction = null
                                throw AdminException(AdminFailure.TRANSPORT)
                            }
                            if(loseNext){loseNext=false;throw AdminException(AdminFailure.TRANSPORT)}
                            reply(result)
                        } else when {
                            url.endsWith("/.well-known/openid-configuration")->reply(Canonical.encode(buildJsonObject {
                                val base=metadata.issuer+"/protocol/openid-connect"
                                put("issuer",metadata.issuer);put("authorization_endpoint",base+"/auth");put("token_endpoint",base+"/token");put("jwks_uri",base+"/certs")
                                put("id_token_signing_alg_values_supported",JsonArray(listOf(JsonPrimitive("RS256"))))
                                put("dpop_signing_alg_values_supported",JsonArray(listOf(JsonPrimitive("ES256"))))
                                put("code_challenge_methods_supported",JsonArray(listOf(JsonPrimitive("S256"))))
                            }))
                            url.endsWith("/certs")->reply(Canonical.encode(buildJsonObject {put("keys",JsonArray(listOf(buildJsonObject {
                                put("kty","RSA");put("kid","coordinator-rsa");put("use","sig");put("alg","RS256");put("n",unsigned((rsa.public as RSAPublicKey).modulus));put("e","AQAB")
                            })))}))
                            url.endsWith("/token")->tokens()
                            else->throw AssertionError("unexpected synthetic origin/path")
                        }
                    }
                protocol=AdminProtocol.fromDiscovery({if(enabled)BootstrapTrust.adminDiscovery(manifest,anchor,floor,projected,wall/1000) else null},
                    key,transport,{boot},elapsed)
                authenticate()
            }
        }
        fun newCoordinator()=AdminEditorCoordinator({store()},{boot},elapsed,
            if (guardedPromotion) ({promotionStore()}) else null)
        fun store()=AdminEditorStore.isolatedForTest(context,namespace,alias)
        private fun promotionStore()=AdminEditorStore.isolatedForTest(context,promotionNamespace,promotionAlias,promotion=true)
        fun <T> worker(action:()->T):T {
            check(busy.compareAndSet(false,true))
            return executor.submit<T> {try {action()}finally {busy.set(false)}}.get(30,TimeUnit.SECONDS)
        }
        fun run(kind:AdminEditorCoordinator.Kind,model:AdminEditorModel?=null,pages:List<String> = emptyList(),binding:String?=null,revision:Long?=null,comparisonBinding:String=""):AdminEditorModel=worker {
            coordinator.execute(AdminEditorCoordinator.Command(kind,model?.device?:device,binding?:model?.documentBinding?:"",revision?:model?.localRevision?:0,
                pages,model?.reviewBinding?:"",model?.reviewDeadlineElapsed?:0,comparisonBinding),access)
        }
        fun compare(kind:AdminEditorCoordinator.ComparisonKind,model:AdminEditorModel,current:AdminComparisonModel?=null,
            section:AdminComparisonSection=current?.section?:AdminComparisonSection.CONFLICTS,offset:Int=0,row:String="",
            side:AdminComparisonSide=AdminComparisonSide.BASE,page:Int=0,choice:String="",binding:String?=null)=worker {
            coordinator.comparison(AdminEditorCoordinator.ComparisonCommand(kind,model.device,model.documentBinding,model.localRevision,
                binding?:current?.binding?:"",section,offset,row,side,page,choice),access)
        }
        fun record()=worker {val o=protocol.layerOwnership(session);checkNotNull(store().recoverOwned(o.serviceHash,o.actor))}
        fun promote(model: AdminEditorModel, target: String = "template-a") = worker {
            coordinator.promotion(AdminEditorCoordinator.PromotionCommand(model.device, model.documentBinding,
                model.localRevision, AdminPromotionTargetKind.TEMPLATE, target), access)
        }
        fun promotionDraft(model:AdminEditorModel,review:AdminPromotionView.Prepared?=null,seal:String="")=worker {
            coordinator.promotionDraft(AdminEditorCoordinator.PromotionDraftCommand(model.device,model.documentBinding,model.localRevision,
                review?.saveBinding.orEmpty(),review?.expiresElapsedMs ?: 0,seal),access)
        }
        fun interruptedPromotion(model:AdminEditorModel) {
            val review=promote(model) as AdminPromotionView.Prepared
            unavailableRead=AdminLayerAction.DRAFT_PUT
            try {assertThrows(java.util.concurrent.ExecutionException::class.java) {promotionDraft(model,review)}}
            finally {unavailableRead=null}
            coordinator=newCoordinator()
        }
        fun savedSourceDns():AdminEditorModel {
            val opened=run(AdminEditorCoordinator.Kind.OPEN)
            val edited=opened.pages.joinToString("").replace("\"changes\":[],\"permissions\":[]",
                "\"changes\":[{\"path\":\"/network/dnsStrategy\",\"operation\":\"set\",\"value\":\"ipv6_only\"}],\"permissions\":[]")
            return run(AdminEditorCoordinator.Kind.SAVE_DRAFT,run(AdminEditorCoordinator.Kind.SAVE_LOCAL,opened,listOf(edited)))
        }
        private fun authenticate() {
            val issuer=protocol.discover(IdentityScope());loginGeneration++
            pending=protocol.newPending(loginGeneration);protocol.authorization(pending,loginGeneration)
            session=protocol.exchangeCallback(AdminBootstrap.CALLBACK+"?"+Identity.form(linkedMapOf("code" to (hosted?.code ?: "synthetic-code"),"state" to pending.state,"iss" to metadata.issuer)),
                pending,loginGeneration,issuer,IdentityScope())
        }
        fun loginAs(nextSubject:String,replaceCoordinator:Boolean=true)=worker {
            protocol.logout(session);subject=nextSubject;authenticate()
            if(replaceCoordinator)coordinator=newCoordinator() // Production retirement replaces its RAM coordinator too.
        }
        private fun tokens():Reply {
            fun jwt(id:Boolean):String {
                val payload=buildJsonObject {
                    put("iss",metadata.issuer);put("sub",subject);put("aud",if(id)AdminBootstrap.CLIENT_ID else AdminBootstrap.AUDIENCE);put("azp",AdminBootstrap.CLIENT_ID)
                    put("iat",wall/1000);put("exp",wall/1000+300);put("jti",Identity.random())
                    if(id){put("nonce",pending.nonce);put("auth_time",wall/1000)}else {put("scope",AdminBootstrap.SCOPE);put("cnf",buildJsonObject {put("jkt",Identity.thumbprint(key.publicKey))})}
                }
                val input=Identity.encode("""{"alg":"RS256","kid":"coordinator-rsa","typ":"JWT"}""".toByteArray())+"."+Identity.encode(Canonical.encode(payload).toByteArray())
                return input+"."+Identity.encode(Signature.getInstance("SHA256withRSA").run {initSign(rsa.private);update(input.toByteArray(Charsets.US_ASCII));sign()})
            }
            return reply(Canonical.encode(buildJsonObject {put("token_type","DPoP");put("access_token",jwt(false));put("refresh_token",Identity.random());put("id_token",jwt(true))
                put("expires_in",300);put("refresh_expires_in",86_400);put("scope",AdminBootstrap.SCOPE)}))
        }
        private fun reply(text:String)=Reply(200,mapOf("content-type" to listOf("application/json"),"date" to listOf(date(wall))),text.toByteArray(Charsets.UTF_8))
        var previewOwner: String? = null
        var loseAction: String? = null

        fun firstAssignment() {
            desiredRevision = 0L
            val plan = JSONObject("""{
                "schemaVersion":1,
                "graph":{"profiles":{},"chains":{},"balancers":{},"final":"direct"},
                "network":{"schemaVersion":1,"requiredNetworks":["tcp"],"dnsFinal":"system","dnsStrategy":"prefer_ipv4"},
                "activation":{"timeoutSeconds":60,"allowDegraded":false,"checks":[
                    {"id":"internet","type":"https_204","target":"https://health.example.invalid/generate_204","required":true}]}
            }""")
            val changes = JSONArray()
            for (key in listOf("schemaVersion", "graph", "network", "activation")) {
                changes.put(JSONObject().put("path", "/$key").put("operation", "set").put("value", plan.get(key)))
            }
            val template = JSONObject().put("kind", "template").put("id", "first-template")
                .put("revision", 1).put("priority", 0).put("changes", changes).put("permissions", JSONArray())
            val bundle = JSONObject().put("device", device).put("baseRevision", 0).put("baseHash", "")
                .put("layers", JSONArray().put(template))
            val proposal = JSONObject().put("targetKind", "device").put("targetId", device)
                .put("draftId", "first-draft").put("draftRevision", 2).put("mode", "wifi")
                .put("approvalUntilMs", wall + 3_600_000).put("bundles", JSONArray().put(bundle))
            saved = JSONObject().put("id", "first-draft").put("revision", 2)
                .put("savedAtMs", wall).put("proposal", proposal)
        }

        fun openFirst(model: AdminEditorModel = run(AdminEditorCoordinator.Kind.OPEN),
                      row: AdminInitialDraft = model.initialDrafts.single(), binding: String = model.documentBinding) =
            worker {
                coordinator.execute(AdminEditorCoordinator.Command(AdminEditorCoordinator.Kind.OPEN_INITIAL,
                    model.device, binding, initialDraft = row), access)
            }

        fun roundTrip(model: AdminEditorModel) = worker { AdminEditorWire.decode(AdminEditorWire.encode(model)) }

        private var restoring = false
        private val oldHash = "9".repeat(64)
        var afterPrevious: (() -> Unit)? = null
        fun setupHistory(): String {
            restoring = true
            desiredRevision = 2L
            inventories[1L] = restoreView(1L).toString()
            inventories[2L] = restoreView(2L).toString()
            return AdminRestoreBinding.of(owner, AdminPublicationRef(device, desiredRevision, baseHash))
        }
        fun noLocalCopy() = worker {
            val sessionOwner = protocol.layerOwnership(session)
            store().recoverOwned(sessionOwner.serviceHash, sessionOwner.actor) == null
        }

        private fun history(payload: JSONObject): String {
            val revision = payload.getLong("revision")
            val captured = checkNotNull(inventories[revision])
            if (!restoring) return captured.dropLast(1) + ",\"historical\":true}"
            val row = JSONObject(captured).put("historical", true)
            assertEquals(row.getString("hash"), payload.getString("hash"))
            if (payload.optBoolean("includePrevious")) {
                assertEquals(2L, revision)
                row.put("previous", JSONObject().put("revision", 1).put("hash", oldHash))
                assertEquals(setOf("id", "hash", "revision", "includePrevious"), payload.keys().asSequence().toSet())
            } else {
                assertEquals(setOf("id", "hash", "revision"), payload.keys().asSequence().toSet())
                if (revision == 1L) afterPrevious?.invoke()
            }
            return row.toString()
        }

        // The template supplies a complete network plan. The second publication
        // changes only the device DNS strategy. History has no activation report.
        private fun restoreView(revision: Long): JSONObject {
            val plan = JSONObject("""{
                "activation":{"allowDegraded":false,"checks":[
                    {"id":"internet","required":true,"target":"https://health.example.invalid/generate_204","type":"https_204"}],
                    "timeoutSeconds":60},
                "graph":{"balancers":{},"chains":{},"final":"direct","profiles":{}},
                "network":{"dnsFinal":"system","dnsStrategy":"prefer_ipv4","requiredNetworks":["tcp"],"schemaVersion":1},
                "schemaVersion":1
            }""")
            val changes = JSONArray()
            for (key in listOf("schemaVersion", "graph", "network", "activation")) {
                changes.put(JSONObject().put("path", "/$key").put("operation", "set").put("value", plan.get(key)))
            }
            val path = "/network/dnsStrategy"
            val permission = JSONObject().put("path", path).put("mode", "free")
            val template = JSONObject().put("id", "template-a").put("kind", "template").put("priority", 0)
                .put("revision", 1).put("changes", changes).put("permissions", JSONArray().put(permission))
            val document = JSONObject(plan.toString())
            val overrides = JSONArray()
            if (revision == 2L) {
                overrides.put(JSONObject().put("path", path).put("operation", "set").put("value", "prefer_ipv6"))
                document.getJSONObject("network").put("dnsStrategy", "prefer_ipv6")
            }
            val active = JSONObject().put("id", device).put("kind", "device").put("priority", 0)
                .put("revision", revision).put("changes", overrides).put("permissions", JSONArray())
            val parent = JSONObject().put("layerId", "template-a").put("kind", "template").put("revision", 1)
            val own = JSONObject().put("layerId", device).put("kind", "device").put("revision", revision)
            // Merge treats each array and each empty map as one leaf.
            val fields = JSONObject()
            for (field in listOf(
                "/activation/allowDegraded", "/activation/checks", "/activation/timeoutSeconds",
                "/graph/balancers", "/graph/chains", "/graph/final", "/graph/profiles",
                "/network/dnsFinal", path, "/network/requiredNetworks", "/network/schemaVersion", "/schemaVersion"
            )) {
                fields.put(field, if (field == path && revision == 2L) own else parent)
            }
            val restriction = JSONObject().put("permission", permission).put("origin", parent)
            val effective = JSONObject().put("document", document).put("fields", fields)
                .put("restrictions", JSONArray().put(restriction))
            val hash = when (revision) { 1L -> oldHash; 2L -> baseHash; else -> "c".repeat(64) }
            return JSONObject().put("device", device).put("owner", owner).put("state", "assigned")
                .put("revision", revision).put("hash", hash).put("policyRevision", 0)
                .put("mode", "wifi").put("approvalUntilMs", WALL + 3_600_000)
                .put("layers", JSONArray().put(template).put(active)).put("effective", effective)
                .put("currentRevision", desiredRevision)
        }

        private fun inventory():String {
            if (restoring) return restoreView(desiredRevision).put("publicationSource", "not_issued")
                .put("activation", JSONObject().put("state", "not_issued").put("activePolicyRevision", 0)).toString()
            if (desiredRevision == 0L) return """{"device":"$device","owner":"$owner","state":"unassigned","revision":0,"currentRevision":0,"hash":"","mode":"","approvalUntilMs":0,"policyRevision":0,"layers":[]}"""
            val ownRevision=if(remoteOwnValue==null)1 else 2
            val ownChanges=remoteOwnValue?.let {"""[{"path":"/schemaVersion","operation":"set","value":$it}]"""}?:"[]"
            val origin=if(remoteOwnValue==null)"""{"layerId":"template-a","kind":"template","revision":1}""" else """{"layerId":"$device","kind":"device","revision":$ownRevision}"""
            val raw="""{"device":"$device","owner":"$owner","state":"assigned","revision":$desiredRevision,"hash":"$baseHash","policyRevision":0,"mode":"wifi","approvalUntilMs":${WALL+3_600_000},"layers":[{"id":"template-a","kind":"template","priority":0,"revision":1,"changes":[{"path":"/schemaVersion","operation":"set","value":1}],"permissions":[{"path":"/schemaVersion","mode":"free"}]},{"id":"$device","kind":"device","priority":0,"revision":$ownRevision,"changes":$ownChanges,"permissions":[]}],"effective":{"document":{"schemaVersion":${remoteOwnValue?:1}},"fields":{"/schemaVersion":$origin},"restrictions":[{"permission":{"path":"/schemaVersion","mode":"free"},"origin":{"layerId":"template-a","kind":"template","revision":1}}]},"currentRevision":$desiredRevision}"""
            inventories.putIfAbsent(desiredRevision,raw)
            return raw
        }
        private fun ready(request:JSONObject):String {
            val p=request.getJSONObject("payload").getJSONObject("proposal");val o=protocol.layerOwnership(session);val id=Identity.hash((o.actor+"\u0000"+request.getString("requestId")).toByteArray())
            val b=p.getJSONArray("bundles").getJSONObject(0)
            val v=JSONObject().put("schemaVersion",1).put("origin",o.apiOrigin).put("actor",o.actor).put("requestId",request.getString("requestId"))
                .put("draftId",p.getString("draftId")).put("draftRevision",p.getLong("draftRevision")).put("draftHash","c".repeat(64))
                .put("targetKind","device").put("targetId",device).put("mode",p.getString("mode")).put("dependencyHash","d".repeat(64)).put("effectiveHash","e".repeat(64))
                .put("recipients",JSONArray().put(JSONObject().put("owner",previewOwner ?: owner).put("device",device).put("thumbprint",Identity.hash("phone-key".toByteArray()))
                    .put("grantHash",Identity.hash("grant".toByteArray())).put("baseRevision",b.getLong("baseRevision")).put("baseHash",b.getString("baseHash")).put("capabilitiesHash","b".repeat(64))))
                .put("issuedAtMs",wall).put("expiresAtMs",wall+120_000)
            val message=Identity.encode("""{"alg":"ES256","typ":"syn443-configuration-preview+jws","kid":"synthetic-preview"}""".toByteArray())+"."+Identity.encode(v.toString().toByteArray())
            val ticket=message+"."+Identity.encode(Identity.derToRaw(Signature.getInstance("SHA256withECDSA").run {initSign(offline.private);update(message.toByteArray(Charsets.US_ASCII));sign()}))
            return JSONObject().put("id",id).put("state","ready").put("result",JSONObject().put("previewId",id).put("ticket",ticket).put("preview",v)).toString()
        }
        private fun control(raw:String):String {
            val request=JSONObject(raw);val action=request.getString("action");val id=request.getString("requestId");val payload=request.getJSONObject("payload")
            if(action in setOf("configuration.inventory.get","configuration.history.get"))requestedDevices+=payload.getString("id")
            val mutation=action in setOf("configuration.layers.draft.put","configuration.layers.draft.discard","configuration.preview.request","configuration.publish")
            val creatingPromotion=action=="configuration.layers.draft.put" && payload.has("promotion")
            if(mutation) {
                val o=protocol.layerOwnership(session)
                val journal=if(creatingPromotion)promotionStore() else store()
                val durable=checkNotNull(journal.recoverOwned(o.serviceHash,o.actor)).pending
                assertNotNull("mutation escaped durable preparation",durable);assertEquals(id,durable!!.requestId);assertArrayEquals(raw.toByteArray(Charsets.UTF_8),durable.body)
                if(creatingPromotion)assertNull("source journal changed",checkNotNull(store().recoverOwned(o.serviceHash,o.actor)).pending)
                sent+=id to raw.toByteArray(Charsets.UTF_8)
                originals[id]?.let {assertEquals(Identity.hash(raw.toByteArray()),it.first);return it.second}
            }
            val result=when(action) {
                "configuration.protocol.get" -> {
                    val protocol = JSONObject().put("version", 1).put("configurationRequestVersion", 1)
                    if (payload.optBoolean("includePromotionPrepare")) {
                        promotionProbes++
                        if (promotionSupported) protocol.put("promotionPrepare", JSONObject().put("version", 1)
                            .put("fields", JSONArray().put("/network/dnsStrategy"))
                            .put("targetKinds", JSONArray().put("group").put("template")))
                    }
                    if(payload.optBoolean("includePromotionDraftCreate") && guardedPromotion)protocol
                        .put("configurationRequestVersion",promotionVersion)
                        .put("promotionDraftCreate",JSONObject().put("version",1).put("fields",JSONArray().put("/network/dnsStrategy"))
                            .put("targetKinds",JSONArray().put("group").put("template")))
                    protocol.toString()
                }
                "configuration.promotion.prepare" -> promotionReply(payload)
                "configuration.inventory.get"->inventory().also {afterInventory?.invoke()}
                "configuration.history.get"->history(payload)
                "configuration.layers.drafts.list"->{if(failList)throw AdminException(AdminFailure.ACCESS_DENIED)
                    JSONObject().put("targetKind","device").put("targetId",device).put("drafts",JSONArray().also {rows->saved?.let {rows.put(JSONObject().put("id",it.getString("id")).put("revision",it.getLong("revision")).put("savedAtMs",it.getLong("savedAtMs")))}}).toString()}
                "configuration.layers.draft.get"->checkNotNull(listOfNotNull(saved,savedDestination).singleOrNull {it.getString("id")==payload.getString("id")}).toString()
                "configuration.layers.draft.put"->{
                    val d=payload.getJSONObject("draft")
                    val revision=if(creatingPromotion)0L else saved?.getLong("revision") ?:0L
                    assertEquals(revision,d.getLong("revision"))
                    val result=JSONObject(d.toString()).put("revision",revision+1).put("savedAtMs",wall)
                    if(creatingPromotion) {
                        assertEquals(setOf("draft","promotion"),payload.keys().asSequence().toSet())
                        assertEquals("template",d.getJSONObject("proposal").getString("targetKind"))
                        assertEquals(checkNotNull(saved).getString("id"),payload.getJSONObject("promotion").getJSONObject("source").getString("draftId"))
                        savedDestination=result
                    } else saved=result
                    result.toString()
                }
                "configuration.preview.request"->{val normal=ready(request);val v=JSONObject(normal);val job=v.getString("id")
                    val terminal=if(rejectPreview.isEmpty())normal else JSONObject().put("id",job).put("state","rejected").put("error",rejectPreview).toString();terminals[job]=terminal
                    if(queuePreview)JSONObject().put("id",job).put("state","queued").toString() else terminal}
                "configuration.publish"->{val owned=protocol.layerOwnership(session);val job=Identity.hash((owned.actor+"\u0000"+id).toByteArray())
                    desiredRevision++;val terminal=JSONObject().put("id",job).put("state","published").put("result",JSONObject().put("heads",JSONArray().put(JSONObject().put("device",device).put("revision",desiredRevision).put("hash","c".repeat(64))))).toString()
                    terminals[job]=terminal;if(queuePublish)JSONObject().put("id",job).put("state","queued").toString() else terminal}
                "configuration.request.get"->checkNotNull(terminals[payload.getString("id")])
                else->throw AssertionError("unexpected fixed action")
            }
            if(mutation)originals[id]=Identity.hash(raw.toByteArray()) to result
            return result
        }
        private fun promotionOutcome(raw:String):String {
            val query=JSONObject(raw)
            val original=Policy.decode64(query.getString("originalBody64"))
            val operation=JSONObject(Policy.utf8(original))
            val id=operation.getString("requestId")
            val owner=protocol.layerOwnership(session)
            val pending=checkNotNull(promotionStore().recoverOwned(owner.serviceHash,owner.actor)?.pending)
            assertArrayEquals(pending.body,original)
            if(query.getString("intent")=="seal_if_absent") {
                assertEquals(2,operation.getInt("version"))
                promotionSeals++
                if(id !in originals)sealedPromotions+=id
            } else {
                assertEquals("lookup",query.getString("intent"))
                promotionLookups++
            }
            val digest=MessageDigest.getInstance("SHA-256").digest(original).joinToString("") {"%02x".format(it.toInt() and 255)}
            val receipt=JSONObject().put("version",1).put("actor",owner.actor)
                .put("action","configuration.layers.draft.put").put("requestId",id).put("bodyHash",digest)
                .put("targetKind","template").put("targetId","template-a")
            if(id !in originals)return receipt.put("outcome",if(id in sealedPromotions)"NO_EFFECT" else "UNKNOWN")
                .put("recordedAtMs",if(id in sealedPromotions)wall else 0L)
                .put("effectKind","").put("effectId","").put("effectRevision",0).toString()
            val saved=checkNotNull(savedDestination)
            assertArrayEquals(sent.single {it.first==id}.second,original)
            assertEquals(originals.getValue(id).second,saved.toString())
            return receipt.put("outcome","RECORDED")
                .put("recordedAtMs",saved.getLong("savedAtMs")).put("effectKind","draft").put("effectId",saved.getString("id"))
                .put("effectRevision",1).toString()
        }
        private fun promotionReply(payload: JSONObject): String {
            assertTrue(promotionSupported)
            val current = JSONObject(inventory())
            val strategy = payload.getString("expectedValue")
            assertEquals("/network/dnsStrategy", payload.getString("field"))
            assertEquals("ipv6_only", strategy)
            assertEquals("template-a", payload.getString("targetId"))
            assertEquals(checkNotNull(saved).getString("id"), payload.getString("sourceDraftId"))
            val layers = current.getJSONArray("layers")
            val target = layers.getJSONObject(0)
            target.put("revision", 2)
            target.getJSONArray("changes").put(JSONObject().put("path", "/network/dnsStrategy")
                .put("operation", "set").put("value", strategy))
            val proposal = JSONObject().put("draftId", payload.getString("targetDraftId")).put("draftRevision", 1)
                .put("targetKind", "template").put("targetId", "template-a").put("mode", "wifi")
                .put("approvalUntilMs", current.getLong("approvalUntilMs"))
                .put("bundles", JSONArray().put(JSONObject().put("device", device).put("baseRevision", desiredRevision)
                    .put("baseHash", baseHash).put("layers", layers)))
            return JSONObject().put("version", 1).put("observedAtMs", wall).put("expiresAtMs", wall + 120_000)
                .put("source", JSONObject().put("device", device).put("baseRevision", desiredRevision).put("baseHash", baseHash)
                    .put("draftId", payload.getString("sourceDraftId")).put("draftRevision", payload.getLong("sourceDraftRevision")))
                .put("target", JSONObject().put("kind", "template").put("id", "template-a").put("revision", 1)
                    .put("hash", "b".repeat(64)))
                .put("field", "/network/dnsStrategy").put("value", strategy)
                .put("recipients", JSONArray().put(JSONObject().put("device",device).put("before", "prefer_ipv4")
                    .put("after", strategy).put("effectiveChanged", true))).put("proposal", proposal).toString()
        }
        override fun close() {
            check(!busy.get()) {"actual_worker_not_confirmed_idle"}
            try {worker {
                protocol.logout(session)
                if(ownsStorage) {
                    KeyStore.getInstance("AndroidKeyStore").apply {load(null)}.deleteEntry(alias)
                    directory.listFiles()?.forEach {file->check(file.name in setOf("editor.bin","editor.bin.bak","editor.bin.new"));check(file.isFile && file.delete())}
                    check(!directory.exists() || directory.delete())
                }
                if(guardedPromotion) {
                    KeyStore.getInstance("AndroidKeyStore").apply {load(null)}.deleteEntry(promotionAlias)
                    val ownPromotion=File(context.noBackupFilesDir,promotionNamespace)
                    ownPromotion.listFiles()?.forEach {file->check(file.name in setOf("editor.bin","editor.bin.bak","editor.bin.new"));check(file.isFile && file.delete())}
                    check(!ownPromotion.exists() || ownPromotion.delete())
                }
            }}finally {executor.shutdown();check(executor.awaitTermination(5,TimeUnit.SECONDS))}
        }
    }
    companion object {
        private const val WALL=1_800_000_000_000L
        private val rsa:KeyPair by lazy {KeyPairGenerator.getInstance("RSA").apply {initialize(2048)}.generateKeyPair()}
        private fun ec()=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
        private fun unsigned(value:BigInteger)=Identity.encode(value.toByteArray().let {if(it[0]==0.toByte())it.copyOfRange(1,it.size) else it})
        private fun date(value:Long)=DateTimeFormatter.ofPattern("EEE, dd MMM yyyy HH:mm:ss 'GMT'",Locale.US).withZone(ZoneOffset.UTC).format(Instant.ofEpochMilli(value))
        private fun signManifest(value:ServiceDescriptor,anchor:TrustAnchor,key:KeyPair):String {
            val header=Canonical.encode(buildJsonObject {put("alg","ES256");put("kid",anchor.id);put("typ","syn443-bootstrap+jws")})
            val input=Identity.encode(header.toByteArray())+"."+Identity.encode(Canonical.encode(Canonical.parse(Canonical.json.encodeToString(value))).toByteArray())
            return input+"."+Identity.encode(Identity.derToRaw(Signature.getInstance("SHA256withECDSA").run {initSign(key.private);update(input.toByteArray(Charsets.US_ASCII));sign()}))
        }

        internal fun verifyHostedConflict(host: Ac27ConflictFixture) {
            Fixture(hosted = host).use { fixture ->
                val opened = fixture.run(AdminEditorCoordinator.Kind.OPEN)
                check(opened.phase == AdminEditorPhase.EDITING && opened.desiredHeadRevision == 1L)
                val proposal = JSONObject(opened.pages.joinToString(""))
                val layers = proposal.getJSONArray("bundles").getJSONObject(0).getJSONArray("layers")
                val own = (0 until layers.length()).map(layers::getJSONObject).single {
                    it.getString("kind") == "device" && it.getString("id") == host.device
                }
                own.put("changes", JSONArray().put(JSONObject().put("path", "/network/dnsStrategy")
                    .put("operation", "set").put("value", "ipv4_only")))
                val local = fixture.run(AdminEditorCoordinator.Kind.SAVE_LOCAL, opened, listOf(proposal.toString()))
                val saved = fixture.run(AdminEditorCoordinator.Kind.SAVE_DRAFT, local)
                val queuedPreview = fixture.run(AdminEditorCoordinator.Kind.PREVIEW, saved)
                check(queuedPreview.phase == AdminEditorPhase.UNCERTAIN)
                val reviewed = fixture.run(AdminEditorCoordinator.Kind.POLL, queuedPreview)
                check(reviewed.phase == AdminEditorPhase.REVIEW && reviewed.reviewBinding.isNotEmpty())
                val captured = fixture.record()
                val queuedPublish = fixture.run(AdminEditorCoordinator.Kind.PUBLISH, reviewed)
                check(queuedPublish.phase == AdminEditorPhase.UNCERTAIN)
                val conflict = fixture.run(AdminEditorCoordinator.Kind.POLL, queuedPublish)
                check(conflict.phase == AdminEditorPhase.CONFLICT && conflict.error == "CONFIGURATION_CONFLICT")
                val retained = fixture.record()
                check(retained.pending == null && captured.proposal.contentEquals(retained.proposal))

                val compared = fixture.compare(AdminEditorCoordinator.ComparisonKind.LOAD, conflict)
                check(compared.error.isEmpty() && !compared.ready && compared.baseRevision == 1L && compared.currentRevision == 2L)
                val overlap = compared.rows.single { it.code == "VALUE_CHANGED" && it.resolvable }
                for ((side, value) in listOf(AdminComparisonSide.BASE to "prefer_ipv4", AdminComparisonSide.LOCAL_VALUE to "ipv4_only",
                    AdminComparisonSide.CURRENT to "prefer_ipv6")) {
                    val detail = fixture.compare(AdminEditorCoordinator.ComparisonKind.DETAIL, conflict, compared, row = overlap.id, side = side)
                    check(detail.error.isEmpty() && checkNotNull(detail.detail).text.contains(value))
                }
                val chosen = fixture.compare(AdminEditorCoordinator.ComparisonKind.RESOLVE, conflict, compared, row = overlap.id, choice = "LOCAL")
                check(chosen.ready && chosen.binding != compared.binding)
                val rebased = fixture.run(AdminEditorCoordinator.Kind.REBASE, conflict, comparisonBinding = chosen.binding)
                check(rebased.phase == AdminEditorPhase.LOCAL_DIRTY && rebased.desiredHeadRevision == 2L && fixture.record().pending == null)
                check(fixture.calls.count { it == AdminLayerAction.PUBLISH } == 1 && AdminLayerAction.HISTORY in fixture.calls)
                fixture.worker { host.finish(fixture.key) }
            }
        }
    }

    @Test fun deviceRestoreUsesBoundHistoryAndOnlyAnExplicitNewPublication() {
        Fixture().use { f ->
            val binding = f.setupHistory()
            val opened = f.roundTrip(f.run(AdminEditorCoordinator.Kind.OPEN_RESTORE, binding = binding))
            assertEquals("", opened.error)
            assertEquals(AdminEditorPhase.EDITING, opened.phase)
            assertFalse(opened.initialAssignment || opened.unassigned || opened.readOnly)
            assertEquals(2L, opened.desiredHeadRevision)
            assertEquals(1L, opened.privateDraftRevision)
            assertTrue(opened.localRevision > 0L)
            assertEquals(listOf(AdminLayerAction.INVENTORY, AdminLayerAction.HISTORY,
                AdminLayerAction.HISTORY, AdminLayerAction.INVENTORY), f.calls)
            assertEquals(List(4) { f.device }, f.requestedDevices)
            val text = opened.pages.joinToString("")
            val draft = JSONObject(text)
            val bundle = draft.getJSONArray("bundles").getJSONObject(0)
            assertEquals(2L, bundle.getLong("baseRevision"))
            assertEquals(f.baseHash, bundle.getString("baseHash"))
            val layers = bundle.getJSONArray("layers")
            assertEquals(2, layers.length())
            val template = layers.getJSONObject(0)
            assertEquals("template-a", template.getString("id"))
            assertEquals(1L, template.getLong("revision"))
            val network = template.getJSONArray("changes").getJSONObject(2)
            assertEquals("/network", network.getString("path"))
            assertEquals("prefer_ipv4", network.getJSONObject("value").getString("dnsStrategy"))
            val active = layers.getJSONObject(1)
            assertEquals(f.device, active.getString("id"))
            assertEquals(3L, active.getLong("revision"))
            assertEquals(0, active.getJSONArray("changes").length())
            val stored = f.record()
            assertEquals("", stored.initialBinding)
            assertNull(stored.pending)
            assertArrayEquals(text.toByteArray(), stored.proposal)
            assertTrue(f.sent.isEmpty())
            assertNull(f.saved)

            f.coordinator = f.newCoordinator()
            val reopened = f.run(AdminEditorCoordinator.Kind.OPEN)
            assertEquals(text, reopened.pages.joinToString(""))
            assertEquals(stored, f.record())
            assertTrue(f.sent.isEmpty())
            val saved = f.run(AdminEditorCoordinator.Kind.SAVE_DRAFT, reopened)
            assertEquals("", saved.error)
            assertEquals(1L, checkNotNull(f.saved).getLong("revision"))
            assertEquals(2L, f.desiredRevision)
            val preview = f.roundTrip(f.run(AdminEditorCoordinator.Kind.PREVIEW, saved))
            assertEquals(AdminEditorPhase.REVIEW, preview.phase)
            assertEquals(listOf(f.device), preview.recipients)
            val review = checkNotNull(f.worker { f.coordinator.comparisonSnapshot(f.access) })
            assertTrue(review.readOnly && review.rows.isNotEmpty())
            assertEquals(2L, review.baseRevision)
            assertEquals(AdminComparisonSection.DIFF, review.section)
            assertEquals(1, review.total)
            val row = review.rows.single()
            assertEquals("/network/dnsStrategy", row.path)
            assertEquals("VALUE_CHANGED", row.code)
            fun detail(side: AdminComparisonSide): String {
                val result = f.compare(AdminEditorCoordinator.ComparisonKind.DETAIL, preview, review, row = row.id, side = side)
                assertEquals("", result.error)
                return checkNotNull(result.detail).text
            }
            assertEquals("\"prefer_ipv6\"", detail(AdminComparisonSide.BEFORE))
            assertEquals("\"prefer_ipv4\"", detail(AdminComparisonSide.AFTER))
            val before = JSONObject(detail(AdminComparisonSide.BEFORE_ORIGIN))
            assertEquals("device", before.getString("kind"))
            assertEquals(f.device, before.getString("layerId"))
            assertEquals(2L, before.getLong("revision"))
            val after = JSONObject(detail(AdminComparisonSide.AFTER_ORIGIN))
            assertEquals("template", after.getString("kind"))
            assertEquals("template-a", after.getString("layerId"))
            assertEquals(1L, after.getLong("revision"))
            assertEquals(2L, f.desiredRevision)
            assertFalse(AdminLayerAction.PUBLISH in f.calls)
            val published = f.roundTrip(f.run(AdminEditorCoordinator.Kind.PUBLISH, preview))
            assertEquals(AdminEditorPhase.PUBLISHED, published.phase)
            assertEquals(3L, published.desiredHeadRevision)
            assertEquals(3L, f.desiredRevision)
            assertEquals(1, f.calls.count { it == AdminLayerAction.PUBLISH })
            assertEquals(3, f.sent.size)
            assertNull(f.record().pending)
        }
    }

    @Test fun deviceRestoreRefusesHeadDriftAndNeverOverwritesAnExistingOperation() {
        Fixture().use { f ->
            val binding = f.setupHistory()
            val opened = f.run(AdminEditorCoordinator.Kind.OPEN_RESTORE, binding = binding)
            val saved = f.run(AdminEditorCoordinator.Kind.SAVE_DRAFT, opened)
            assertEquals("", saved.error)
            f.previewOwner = Identity.hash("another-owner".toByteArray())
            val refused = f.run(AdminEditorCoordinator.Kind.PREVIEW, saved)
            assertEquals("INVALID_REPLY", refused.error)
            assertEquals("", refused.reviewBinding)
            assertTrue(refused.recipients.isEmpty())
            assertNull(f.record().pending)
            assertFalse(AdminLayerAction.PUBLISH in f.calls)
        }
        Fixture().use { f ->
            val binding = f.setupHistory()
            val restore = AdminEditorCoordinator.Kind.OPEN_RESTORE
            assertThrows(IllegalArgumentException::class.java) {
                AdminEditorCoordinator.Command(restore, f.device, binding, localRevision = 1L)
            }
            assertThrows(IllegalArgumentException::class.java) {
                AdminEditorCoordinator.Command(restore, f.device, binding, pages = listOf("{}"))
            }
            assertThrows(IllegalArgumentException::class.java) {
                AdminEditorCoordinator.Command(restore, f.device, "invalid")
            }
            fun failed(expected: String, key: String = binding) {
                val view = f.roundTrip(f.run(restore, binding = key))
                assertEquals(expected, view.error)
                assertEquals(0L, view.localRevision)
                assertTrue(view.readOnly && view.pages.isEmpty() && view.recipients.isEmpty())
                assertEquals(f.device, view.device)
                assertTrue(f.sent.isEmpty())
                assertTrue(f.noLocalCopy())
            }
            failed("RESTORE_CHANGED", Identity.hash("foreign-owner".toByteArray()))
            assertEquals(listOf(AdminLayerAction.INVENTORY), f.calls)
            f.unavailableRead = AdminLayerAction.HISTORY
            failed("TRANSPORT")
            f.unavailableRead = null
            val original = f.owner
            f.afterPrevious = { f.owner = Identity.hash("different-owner".toByteArray()) }
            failed("RESTORE_CHANGED")
            f.owner = original
            f.afterPrevious = { f.desiredRevision++ }
            failed("RESTORE_CHANGED")
            f.desiredRevision = 2
            f.afterPrevious = null
            val first = f.run(restore, binding = binding)
            assertEquals(AdminEditorPhase.EDITING, first.phase)
            val stored = f.record()
            f.coordinator = f.newCoordinator()
            val count = f.calls.size
            val blocked = f.run(restore, binding = binding)
            assertEquals("RESTORE_IN_USE", blocked.error)
            assertTrue(blocked.pages.isEmpty())
            assertEquals(stored, f.record())
            assertEquals(count, f.calls.size)
            val open = f.run(AdminEditorCoordinator.Kind.OPEN)
            f.loseNext = true
            val uncertain = f.run(AdminEditorCoordinator.Kind.SAVE_DRAFT, open)
            assertEquals(AdminEditorPhase.UNCERTAIN, uncertain.phase)
            val held = f.record()
            assertNotNull(held.pending)
            assertEquals(1, f.sent.size)
            assertEquals("RESTORE_IN_USE", f.run(restore, binding = binding).error)
            assertEquals(held, f.record())
            assertEquals(AdminEditorPhase.UNCERTAIN, f.run(AdminEditorCoordinator.Kind.OPEN).phase)
            assertEquals(held, f.record())
            assertEquals(1, f.sent.size)
        }
    }

    @Test fun encryptedFirstAssignmentPublishesOneReviewedRecipientFromTheExactSavedDraft() {
        Fixture().use { f ->
            f.firstAssignment()
            val original = checkNotNull(f.saved).toString()
            val inventory = f.roundTrip(f.run(AdminEditorCoordinator.Kind.OPEN))
            assertEquals(AdminEditorPhase.INVENTORY, inventory.phase)
            assertTrue(inventory.unassigned)
            assertEquals(0L, inventory.localRevision)
            assertTrue(inventory.pages.isEmpty())
            assertEquals(listOf(AdminLayerAction.INVENTORY, AdminLayerAction.DRAFT_LIST), f.calls)
            assertEquals("first-draft", inventory.initialDrafts.single().id)
            val chosen = f.roundTrip(f.openFirst(inventory))
            assertTrue(chosen.initialAssignment && chosen.unassigned)
            assertEquals(2L, chosen.privateDraftRevision)
            assertEquals(0L, chosen.desiredHeadRevision)
            assertEquals(AdminEditorPhase.EDITING, chosen.phase)
            val exact = checkNotNull(f.saved).getJSONObject("proposal").toString()
            assertEquals(exact, chosen.pages.joinToString(""))
            assertArrayEquals(exact.toByteArray(), f.record().proposal)
            assertFalse(chosen.canPreparePromotion)
            val local = f.record()
            assertTrue(editorDigest(local.initialBinding))
            f.coordinator = f.newCoordinator()
            var m = f.run(AdminEditorCoordinator.Kind.OPEN)
            assertEquals(AdminEditorPhase.EDITING, m.phase)
            assertEquals(local, f.record())
            assertTrue(f.sent.isEmpty())

            f.queuePreview = true
            m = f.run(AdminEditorCoordinator.Kind.PREVIEW, m)
            assertEquals(AdminEditorPhase.UNCERTAIN, m.phase)
            assertTrue(m.recipients.isEmpty())
            m = f.roundTrip(f.run(AdminEditorCoordinator.Kind.POLL, m))
            assertEquals(AdminEditorPhase.REVIEW, m.phase)
            assertEquals(listOf(f.device), m.recipients)
            assertTrue(m.reviewDeadlineElapsed > f.now)
            val diff = checkNotNull(f.worker { f.coordinator.comparisonSnapshot(f.access) })
            assertTrue(diff.readOnly && !diff.ready)
            assertEquals(m.comparisonBinding, diff.binding)
            assertEquals(0L, diff.baseRevision)
            assertEquals(0L, diff.currentRevision)
            assertEquals(AdminComparisonSection.DIFF, diff.section)
            assertTrue(diff.rows.isNotEmpty())
            val page = f.compare(AdminEditorCoordinator.ComparisonKind.PAGE, m, diff)
            assertEquals("", page.error)
            assertEquals(diff.binding, page.binding)
            assertEquals(0L, f.desiredRevision)
            assertEquals(1, f.sent.size)

            f.queuePublish = true
            m = f.run(AdminEditorCoordinator.Kind.PUBLISH, m)
            assertEquals(AdminEditorPhase.UNCERTAIN, m.phase)
            m = f.roundTrip(f.run(AdminEditorCoordinator.Kind.POLL, m))
            assertEquals(AdminEditorPhase.PUBLISHED, m.phase)
            assertTrue(m.readOnly && !m.unassigned && m.reviewBinding.isEmpty())
            assertEquals(1L, m.desiredHeadRevision)
            assertEquals(1L, f.desiredRevision)
            assertEquals(local.initialBinding, f.record().initialBinding)
            assertNull(f.record().pending)
            f.run(AdminEditorCoordinator.Kind.CLOSE, m)
            assertEquals(2, f.sent.size)
            assertEquals(1, f.calls.count { it == AdminLayerAction.PUBLISH })
            assertFalse(AdminLayerAction.HISTORY in f.calls)
            assertEquals(original, checkNotNull(f.saved).toString())
        }
    }

    @Test fun initialChoiceRejectsUnlistedChangedEmptyOrUnsupportedServerDrafts() {
        Fixture().use { f ->
            f.firstAssignment()
            val old = f.run(AdminEditorCoordinator.Kind.OPEN)
            val fresh = f.run(AdminEditorCoordinator.Kind.OPEN)
            assertNotEquals(old.documentBinding, fresh.documentBinding)
            assertEquals("INITIAL_DRAFT_CHANGED", f.openFirst(old).error)
            assertEquals("INITIAL_DRAFT_CHANGED", f.openFirst(fresh).error)
            for (row in listOf(AdminInitialDraft("other", 2, f.wall), AdminInitialDraft("first-draft", 1, f.wall),
                    AdminInitialDraft("first-draft", 2, f.wall - 1))) {
                val refused = f.openFirst(row = row)
                assertEquals("INITIAL_DRAFT_CHANGED", refused.error)
                assertTrue(refused.pages.isEmpty())
            }
            assertFalse(AdminLayerAction.DRAFT_GET in f.calls)
            val listed = f.run(AdminEditorCoordinator.Kind.OPEN)
            val saved = checkNotNull(f.saved)
            saved.put("savedAtMs", f.wall - 1)
            assertEquals("INITIAL_DRAFT_CHANGED", f.openFirst(listed).error)
            val proposal = saved.getJSONObject("proposal")
            proposal.getJSONArray("bundles").getJSONObject(0).getJSONArray("layers").getJSONObject(0).put("revision", 2)
            val unsupported = f.openFirst()
            assertEquals("INITIAL_DRAFT_UNSUPPORTED", unsupported.error)
            assertEquals(0L, unsupported.localRevision)
            proposal.put("approvalUntilMs", f.wall - 1)
            assertEquals("INITIAL_DRAFT_CHANGED", f.openFirst().error)
            f.saved = null
            val empty = f.run(AdminEditorCoordinator.Kind.OPEN)
            assertTrue(empty.unassigned && empty.initialDrafts.isEmpty() && empty.documentBinding.isEmpty())
            f.failList = true
            assertEquals("ACCESS_DENIED", f.run(AdminEditorCoordinator.Kind.OPEN).error)
            assertFalse(File(f.directory, "editor.bin").exists())
            assertTrue(f.sent.isEmpty())
        }
    }

    @Test fun initialConfirmationRechecksBodyOwnerTimeRecipientAndNeverRequestsZeroHistory() {
        Fixture().use { f ->
            f.firstAssignment()
            var m = f.openFirst()
            val original = f.record()
            for (kind in listOf(AdminEditorCoordinator.Kind.SAVE_LOCAL, AdminEditorCoordinator.Kind.SAVE_DRAFT,
                    AdminEditorCoordinator.Kind.REBASE, AdminEditorCoordinator.Kind.COMPARE)) {
                assertEquals("LIMITED", f.run(kind, m, listOf("unused")).error)
                assertEquals(original, f.record())
                m = f.run(AdminEditorCoordinator.Kind.OPEN)
            }
            assertTrue(f.sent.isEmpty())
            f.desiredRevision = 1
            assertEquals("INITIAL_DRAFT_CHANGED", f.run(AdminEditorCoordinator.Kind.PREVIEW, m).error)
            assertEquals(AdminEditorPhase.CONFLICT, f.run(AdminEditorCoordinator.Kind.OPEN).phase)
            assertFalse(AdminLayerAction.HISTORY in f.calls)
            assertTrue(f.sent.isEmpty())
            f.desiredRevision = 0
            f.previewOwner = Identity.hash("another-owner".toByteArray())
            m = f.run(AdminEditorCoordinator.Kind.PREVIEW, f.run(AdminEditorCoordinator.Kind.OPEN))
            assertEquals("INVALID_REPLY", m.error)
            assertTrue(m.recipients.isEmpty() && m.comparisonBinding.isEmpty() && m.reviewBinding.isEmpty())
            f.previewOwner = null
            val saved = checkNotNull(f.saved)
            val originalOwner = f.owner
            for (change in listOf("body", "owner", "time", "head")) {
                m = f.run(AdminEditorCoordinator.Kind.PREVIEW, f.run(AdminEditorCoordinator.Kind.OPEN))
                assertEquals(change, AdminEditorPhase.REVIEW, m.phase)
                when (change) {
                    "body" -> saved.getJSONObject("proposal").put("mode", "home_wifi")
                    "owner" -> f.owner = Identity.hash("new-owner".toByteArray())
                    "time" -> saved.put("savedAtMs", f.wall - 1)
                    "head" -> f.desiredRevision = 1
                }
                val denied = f.run(AdminEditorCoordinator.Kind.PUBLISH, m)
                assertEquals(change, "INITIAL_DRAFT_CHANGED", denied.error)
                assertTrue(denied.reviewBinding.isEmpty() && denied.comparisonBinding.isEmpty())
                f.coordinator = f.newCoordinator()
                assertEquals(change, AdminEditorPhase.CONFLICT, f.run(AdminEditorCoordinator.Kind.OPEN).phase)
                assertNull(f.record().pending)
                saved.getJSONObject("proposal").put("mode", "wifi")
                f.owner = originalOwner
                saved.put("savedAtMs", f.wall)
                f.desiredRevision = 0
            }
            f.saved = null
            assertEquals(AdminEditorPhase.CONFLICT, f.run(AdminEditorCoordinator.Kind.OPEN).phase)
            assertFalse(f.calls.any { it == AdminLayerAction.PUBLISH || it == AdminLayerAction.HISTORY })
        }
    }

    @Test fun initialPendingAndRecoveredPreviewStayBoundToTheOriginalDeviceAndOperation() {
        Fixture().use { f ->
            f.firstAssignment()
            val target = f.device
            assertTrue(f.openFirst().initialAssignment)
            fun checkOtherDevice() {
                val retained = f.record()
                val count = f.calls.size
                f.device = "device-b"
                val other = f.roundTrip(f.run(AdminEditorCoordinator.Kind.OPEN))
                assertEquals("OTHER_DRAFT_OPEN", other.error)
                assertEquals(f.device, other.device)
                assertEquals(AdminEditorPhase.CONFLICT, other.phase)
                assertTrue(other.pages.isEmpty() && other.reviewBinding.isEmpty() && other.operationBinding.isEmpty())
                assertEquals(0L, other.localRevision)
                assertEquals(count, f.calls.size)
                assertEquals(retained, f.record())
                f.device = target
            }
            checkOtherDevice()
            var m = f.run(AdminEditorCoordinator.Kind.OPEN)
            f.loseAction = "configuration.preview.request"
            m = f.run(AdminEditorCoordinator.Kind.PREVIEW, m)
            assertEquals(AdminEditorPhase.UNCERTAIN, m.phase)
            val pending = f.record()
            checkOtherDevice()
            f.coordinator = f.newCoordinator()
            m = f.run(AdminEditorCoordinator.Kind.OPEN)
            assertEquals(AdminEditorPhase.UNCERTAIN, m.phase)
            val actor = f.owner
            f.owner = Identity.hash("different-owner".toByteArray())
            m = f.run(AdminEditorCoordinator.Kind.RETRY_EXACT, m)
            assertEquals(AdminEditorPhase.UNCERTAIN, m.phase)
            assertEquals("INITIAL_DRAFT_CHANGED", m.error)
            assertEquals(pending, f.record())
            assertEquals(1, f.sent.size)
            f.owner = actor
            m = f.run(AdminEditorCoordinator.Kind.POLL, m)
            assertEquals(AdminEditorPhase.EDITING, m.phase)
            assertEquals("REVIEW_REQUIRED", m.error)
            assertTrue(m.unassigned && m.initialAssignment && m.reviewBinding.isEmpty() && m.comparisonBinding.isEmpty())
            assertEquals(1, f.sent.size)
            assertNull(f.record().pending)

            m = f.run(AdminEditorCoordinator.Kind.PREVIEW, m)
            assertEquals(AdminEditorPhase.REVIEW, m.phase)
            f.loseAction = "configuration.publish"
            m = f.run(AdminEditorCoordinator.Kind.PUBLISH, m)
            assertEquals(AdminEditorPhase.UNCERTAIN, m.phase)
            val publication = f.record()
            f.coordinator = f.newCoordinator()
            m = f.run(AdminEditorCoordinator.Kind.OPEN)
            assertEquals(3, f.sent.size)
            m = f.run(AdminEditorCoordinator.Kind.RETRY_EXACT, m)
            assertEquals(AdminEditorPhase.UNCERTAIN, m.phase)
            assertEquals(publication, f.record())
            m = f.run(AdminEditorCoordinator.Kind.POLL, m)
            assertEquals(AdminEditorPhase.PUBLISHED, m.phase)
            assertEquals(1L, m.desiredHeadRevision)
            assertEquals(3, f.sent.size)
            assertEquals(1, f.calls.count { it == AdminLayerAction.PUBLISH })
            assertFalse(AdminLayerAction.HISTORY in f.calls)
        }
    }

    @Test fun actualEncryptedEditorCompletesExplicitSavePreviewPublishWithFourRevisionDomainsSeparate() {
        Fixture().use {f->
            var m=f.run(AdminEditorCoordinator.Kind.OPEN);assertEquals(AdminEditorPhase.EDITING,m.phase);assertEquals(1L,m.privateDraftRevision);assertEquals(2L,m.desiredHeadRevision)
            val before=m.pages.joinToString("")
            val candidate=before.replace("\"changes\":[],\"permissions\":[]","\"changes\":[{\"path\":\"/schemaVersion\",\"operation\":\"set\",\"value\":1}],\"permissions\":[]")
            assertNotEquals(before,candidate)
            m=f.run(AdminEditorCoordinator.Kind.SAVE_LOCAL,m,listOf(candidate));assertEquals(AdminEditorPhase.LOCAL_DIRTY,m.phase)
            m=f.run(AdminEditorCoordinator.Kind.SAVE_DRAFT,m);assertEquals(AdminEditorPhase.EDITING,m.phase);assertEquals(1L,m.privateDraftRevision);assertNull(f.record().pending)
            assertEquals(2L,checkNotNull(f.saved).getJSONObject("proposal").getJSONArray("bundles").getJSONObject(0).getJSONArray("layers").getJSONObject(1).getLong("revision"))
            m=f.run(AdminEditorCoordinator.Kind.PREVIEW,m);assertEquals(AdminEditorPhase.REVIEW,m.phase);assertTrue(m.reviewBinding.isNotEmpty());assertTrue(m.reviewDeadlineElapsed>f.now)
            val beforePublish=f.sent.size;m=f.run(AdminEditorCoordinator.Kind.PUBLISH,m);assertEquals(AdminEditorPhase.PUBLISHED,m.phase);assertTrue(m.readOnly);assertEquals(beforePublish+1,f.sent.size);assertNull(f.record().pending)
            assertEquals(3L,m.desiredHeadRevision);assertEquals(3L,f.desiredRevision)
            assertTrue(f.sent.all {it.second.size<=262_144})
        }
    }

    @Test fun promotionReadChecksSavedSourceAndCurrentOwnerWithoutChangingSourceOrPublishing() {
        Fixture().use { f ->
            var model = f.run(AdminEditorCoordinator.Kind.OPEN)
            assertFalse(model.canPreparePromotion)
            val edited = model.pages.joinToString("").replace("\"changes\":[],\"permissions\":[]",
                "\"changes\":[{\"path\":\"/network/dnsStrategy\",\"operation\":\"set\",\"value\":\"ipv6_only\"}],\"permissions\":[]")
            model = f.run(AdminEditorCoordinator.Kind.SAVE_LOCAL, model, listOf(edited))
            assertFalse(model.canPreparePromotion)
            model = f.run(AdminEditorCoordinator.Kind.SAVE_DRAFT, model)
            assertTrue(model.canPreparePromotion)
            val source = f.record()
            val written = f.sent.size
            val remoteSaved = f.saved.toString()
            assertEquals(AdminPromotionView.Unsupported, f.promote(model))
            assertEquals(1, f.promotionProbes)
            assertFalse(AdminLayerAction.PROMOTION_PREPARE in f.calls)
            f.promotionSupported = true
            val prepared = f.promote(model) as AdminPromotionView.Prepared
            assertEquals("template-a", prepared.target)
            assertEquals(AdminDnsStrategy.IPV6_ONLY, prepared.strategy)
            assertEquals(listOf(model.device), prepared.recipients.map { it.device })
            assertTrue(prepared.expiresElapsedMs in (f.now + 1)..(f.now + 120_000))
            assertEquals(2, f.promotionProbes)
            assertEquals(1, f.calls.count { it == AdminLayerAction.PROMOTION_PREPARE })
            val wire = AdminPromotionWire.encode(prepared)
            assertFalse(wire.toString(Charsets.UTF_8).contains("proposal"))
            val roundTrip = AdminPromotionWire.decode(wire) as AdminPromotionView.Prepared
            assertEquals(prepared.expiresElapsedMs, roundTrip.expiresElapsedMs)
            assertEquals(prepared.strategy, roundTrip.strategy)
            val injected = wire.toString(Charsets.UTF_8).dropLast(1) + ",\"proposal\":{}}"
            assertThrows(AdminUiFailure::class.java) { AdminPromotionWire.decode(injected.toByteArray()) }
            assertThrows(java.util.concurrent.ExecutionException::class.java) { f.promote(model, "foreign-template") }
            assertEquals(2, f.promotionProbes)
            assertEquals(source, f.record())
            assertEquals(remoteSaved, f.saved.toString())
            assertEquals(written, f.sent.size)
            assertEquals(AdminEditorPhase.EDITING, f.worker { f.coordinator.snapshot(f.access) }.phase)
            f.enabled = false
            assertThrows(java.util.concurrent.ExecutionException::class.java) { f.promote(model) }
            assertEquals(2, f.promotionProbes)
            assertEquals(written, f.sent.size)
        }
    }
    @Test fun promotionDraftLostAckReplaysOnlyExactPendingWithoutTouchingSourceOrPublishing() {
        Fixture(guardedPromotion=true).use {f->
            f.promotionSupported=true
            val model=f.savedSourceDns()
            val source=f.record()
            val remoteSource=f.saved.toString()
            val expired=f.promote(model) as AdminPromotionView.Prepared
            f.now=expired.expiresElapsedMs
            val writes=f.sent.size
            assertThrows(java.util.concurrent.ExecutionException::class.java) {f.promotionDraft(model,expired)}
            assertEquals(writes,f.sent.size)
            val prepared=f.promote(model) as AdminPromotionView.Prepared
            assertTrue(prepared.saveBinding.isNotEmpty())
            f.loseNext=true
            assertThrows(java.util.concurrent.ExecutionException::class.java) {f.promotionDraft(model,prepared)}
            assertTrue(f.worker {f.coordinator.snapshot(f.access)}.canCheckPromotionDraft)
            val exact=f.sent.last()
            assertEquals(AdminPromotionDraftStatus.SAVED,f.promotionDraft(model,prepared).status)
            assertEquals(exact.first,f.sent.last().first)
            assertArrayEquals(exact.second,f.sent.last().second)
            assertEquals(writes+2,f.sent.size)
            assertEquals(source,f.record())
            assertEquals(remoteSource,f.saved.toString())
            assertEquals(AdminEditorPhase.EDITING,f.worker {f.coordinator.snapshot(f.access)}.phase)
            assertFalse(f.calls.any {it in setOf(AdminLayerAction.PUBLISH,AdminLayerAction.PREVIEW)})
        }
    }
    @Test fun promotionDraftColdRecoveryAfterSourceEditChecksRecordedGuardWithoutReplaying() {
        Fixture(guardedPromotion=true).use {f->
            f.promotionSupported=true
            val model=f.savedSourceDns()
            val prepared=f.promote(model) as AdminPromotionView.Prepared
            f.loseNext=true
            assertThrows(java.util.concurrent.ExecutionException::class.java) {f.promotionDraft(model,prepared)}
            val writes=f.sent.size
            val remoteSource=f.saved.toString()
            val changed=model.pages.joinToString("").replace("ipv6_only","ipv4_only")
            val edited=f.run(AdminEditorCoordinator.Kind.SAVE_LOCAL,model,listOf(changed))
            assertThrows(java.util.concurrent.ExecutionException::class.java) {f.promotionDraft(edited,prepared)}
            val source=f.record()
            f.coordinator=f.newCoordinator()
            val reopened=f.run(AdminEditorCoordinator.Kind.OPEN)
            assertTrue(reopened.canCheckPromotionDraft)
            assertEquals(0,f.promotionLookups)
            assertThrows(java.util.concurrent.ExecutionException::class.java) {f.promotionDraft(reopened,prepared)}
            assertEquals(AdminPromotionDraftStatus.SAVED,f.promotionDraft(reopened).status)
            assertEquals(1,f.promotionLookups)
            assertEquals(writes,f.sent.size)
            assertEquals(source,f.record())
            assertEquals(remoteSource,f.saved.toString())
            assertFalse(f.calls.any {it in setOf(AdminLayerAction.PUBLISH,AdminLayerAction.PREVIEW)})
        }
    }
    @Test fun promotionDraftLookupCannotConfirmAnOlderSavedDestination() {
        Fixture(guardedPromotion=true).use { f ->
            f.promotionSupported=true
            val model=f.savedSourceDns()
            val first=f.promote(model) as AdminPromotionView.Prepared
            assertEquals(AdminPromotionDraftStatus.SAVED,f.promotionDraft(model,first).status)
            val writes=f.sent.size
            val second=f.promote(model) as AdminPromotionView.Prepared
            f.now=second.expiresElapsedMs
            assertThrows(java.util.concurrent.ExecutionException::class.java) {f.promotionDraft(model,second)}
            assertEquals(AdminPromotionDraftStatus.ABSENT,f.promotionDraft(model).status)
            assertEquals(writes,f.sent.size)
            assertEquals(0,f.promotionLookups)
        }
    }

    @Test fun promotionDraftVersionOneUnknownCannotSeal() {
        Fixture(guardedPromotion=true).use { f ->
            f.promotionSupported=true
            val model=f.savedSourceDns()
            val writes=f.sent.size
            f.interruptedPromotion(model)
            val reopened=f.run(AdminEditorCoordinator.Kind.OPEN)
            val lookup=f.promotionDraft(reopened)
            assertEquals(AdminPromotionDraftStatus.UNKNOWN,lookup.status)
            assertTrue(lookup.sealBinding.isEmpty())
            assertThrows(java.util.concurrent.ExecutionException::class.java) {f.promotionDraft(reopened,seal=Identity.random())}
            val next=f.promote(reopened) as AdminPromotionView.Prepared
            assertEquals(AdminPromotionDraftStatus.OTHER_PENDING,f.promotionDraft(reopened,next).status)
            assertEquals(0,f.promotionSeals)
            assertEquals(writes,f.sent.size)
        }
    }

    @Test fun promotionDraftVersionTwoSealRequiresFreshBoundLookupAndVerifiedNoEffect() {
        Fixture(guardedPromotion=true).use { f ->
            f.promotionSupported=true
            f.promotionVersion=2
            val model=f.savedSourceDns()
            val source=f.record()
            val writes=f.sent.size
            f.interruptedPromotion(model)
            val reopened=f.run(AdminEditorCoordinator.Kind.OPEN)
            fun fresh():String {
                val lookup=f.promotionDraft(reopened)
                assertEquals(AdminPromotionDraftStatus.UNKNOWN,lookup.status)
                assertTrue(lookup.sealBinding.isNotEmpty())
                return lookup.sealBinding
            }
            fun rejected(binding:String) {
                assertThrows(java.util.concurrent.ExecutionException::class.java) {f.promotionDraft(reopened,seal=binding)}
            }
            val stale=fresh()
            val replacement=fresh()
            assertNotEquals(stale,replacement)
            rejected(stale)
            rejected(replacement)
            val expired=fresh()
            f.now+=60_000
            rejected(expired)
            val interrupted=fresh()
            val prepared=f.promote(reopened) as AdminPromotionView.Prepared
            rejected(interrupted)
            val mixed=fresh()
            assertThrows(java.util.concurrent.ExecutionException::class.java) {f.promotionDraft(reopened,prepared,mixed)}
            rejected(mixed)
            val priorSession=fresh()
            f.loginAs("synthetic-admin",replaceCoordinator=false)
            rejected(priorSession)
            assertEquals(0,f.promotionSeals)

            val singleUse=fresh()
            f.loseNext=true
            rejected(singleUse)
            assertEquals(1,f.promotionSeals)
            rejected(singleUse)
            assertEquals(1,f.promotionSeals)
            assertTrue(f.worker { f.coordinator.snapshot(f.access) }.canCheckPromotionDraft)
            assertEquals(AdminPromotionDraftStatus.NO_EFFECT,f.promotionDraft(reopened).status)
            assertEquals(AdminPromotionDraftStatus.ABSENT,f.promotionDraft(reopened).status)
            assertEquals(source,f.record())
            assertEquals(writes,f.sent.size)

            f.interruptedPromotion(reopened)
            f.run(AdminEditorCoordinator.Kind.OPEN)
            val confirmed=f.promotionDraft(reopened,seal=fresh())
            assertEquals(AdminPromotionDraftStatus.NO_EFFECT,confirmed.status)
            assertTrue(confirmed.sealBinding.isEmpty())
            assertEquals(2,f.promotionSeals)
            assertEquals(writes,f.sent.size)
            val retry=f.promote(reopened) as AdminPromotionView.Prepared
            assertEquals(AdminPromotionDraftStatus.SAVED,f.promotionDraft(reopened,retry).status)
            assertEquals(writes+1,f.sent.size)
            assertEquals(source,f.record())
        }
    }

    @Test fun trialPreviewOffersOnlyOneSupportedRecipientAndRoundTripsTheWire() {
        Fixture().use { f ->
            val reads = mutableListOf<String>()
            f.trialCapability = { reads += it; true }
            val open = f.run(AdminEditorCoordinator.Kind.OPEN)
            assertFalse(open.canCheckLocalTrial)
            assertTrue(reads.isEmpty())
            f.queuePreview = true
            val pending = f.run(AdminEditorCoordinator.Kind.PREVIEW, open)
            assertFalse(pending.canCheckLocalTrial)
            assertTrue(reads.isEmpty())
            f.now += 1000
            val review = f.run(AdminEditorCoordinator.Kind.POLL, pending)
            assertEquals(AdminEditorPhase.REVIEW, review.phase)
            assertEquals(listOf(review.device), reads)
            assertTrue(review.canCheckLocalTrial)
            val snapshot = f.record()
            val calls = f.calls.toList()
            f.worker {
                val encoded = AdminEditorWire.encode(review)
                try {
                    val decoded = AdminEditorWire.decode(encoded)
                    assertTrue(decoded.canCheckLocalTrial)
                    assertEquals(review.reviewBinding, decoded.reviewBinding)
                    val flag = "\"canCheckLocalTrial\":true"
                    val wire = encoded.toString(Charsets.UTF_8)
                    assertTrue(wire.contains(flag))
                    for (wrong in listOf("\"canCheckLocalTrial\":false", "$flag,$flag",
                        "\"canCheckLocalTrial\":1", "\"canCheckLocalTrial\":null")) {
                        val invalid = wire.replace(flag, wrong).toByteArray()
                        try { assertTrue(runCatching { AdminEditorWire.decode(invalid) }.isFailure) }
                        finally { invalid.fill(0) }
                    }
                } finally { encoded.fill(0) }
            }
            val screen = AtomicBoolean(true)
            val owned = checkNotNull(f.trial(review, screen))
            assertTrue(f.worker { f.coordinator.trialAvailable(owned) })
            assertTrue(owned.claim())
            assertFalse(f.worker { f.coordinator.trialAvailable(owned) })
            assertFalse(f.worker { f.coordinator.snapshot(f.access) }.canCheckLocalTrial)
            assertEquals(snapshot, f.record())
            assertEquals(calls, f.calls)
            assertEquals(1, reads.size)
        }
    }

    @Test fun trialPreviewOptionalReadFailureLeavesReviewIntactAndNeverAuthorizesACheck() {
        Fixture().use { f ->
            val open = f.run(AdminEditorCoordinator.Kind.OPEN)
            var attempts = 0
            f.trialCapability = { attempts++; throw AdminException(AdminFailure.TRANSPORT) }
            val review = f.run(AdminEditorCoordinator.Kind.PREVIEW, open)
            assertEquals(1, attempts)
            assertEquals(AdminEditorPhase.REVIEW, review.phase)
            assertFalse(review.canCheckLocalTrial)
            val obj = checkNotNull(f.trial(review, AtomicBoolean(true)))
            assertFalse(f.worker { f.coordinator.trialAvailable(obj) })
            val old = f.worker { AdminEditorWire.encode(review) }
            try { assertFalse(old.toString(Charsets.UTF_8).contains("canCheckLocalTrial")) }
            finally { old.fill(0) }
            f.trialCapability = { attempts++; true }
            val still = f.worker { f.coordinator.snapshot(f.access) }
            assertEquals(review.reviewBinding, still.reviewBinding)
            assertFalse(still.canCheckLocalTrial)
            assertEquals(1, attempts)
            val next = f.run(AdminEditorCoordinator.Kind.PREVIEW, review)
            assertEquals(2, attempts)
            assertNotEquals(review.reviewBinding, next.reviewBinding)
            assertTrue(next.canCheckLocalTrial)
            assertFalse(f.worker { f.coordinator.trialAvailable(obj) })
            f.now = next.reviewDeadlineElapsed
            assertFalse(f.worker { f.coordinator.snapshot(f.access) }.canCheckLocalTrial)
        }
    }

    @Test fun trialPreviewAllowsOneAttemptAcrossScreensUntilANewReview() {
        Fixture().use { f ->
            val screen = AtomicBoolean(true)
            val review = f.run(AdminEditorCoordinator.Kind.PREVIEW, f.run(AdminEditorCoordinator.Kind.OPEN))
            val first = checkNotNull(f.trial(review, screen))
            val second = checkNotNull(f.trial(review, AtomicBoolean(true)))
            assertTrue(first.claim())
            assertFalse(first.claim())
            assertFalse(second.claim())
            screen.set(false)
            assertFalse(first.current())
            assertFalse(checkNotNull(f.trial(review, AtomicBoolean(true))).claim())

            val next = f.run(AdminEditorCoordinator.Kind.PREVIEW, review)
            assertNotEquals(review.reviewBinding, next.reviewBinding)
            assertFalse(second.current())
            assertTrue(checkNotNull(f.trial(next, AtomicBoolean(true))).claim())
        }
    }

    @Test fun trialPreviewOnlyCapturesExactLiveReviewWithoutMutation() {
        Fixture().use { f ->
            val screen = AtomicBoolean(true)
            val open = f.run(AdminEditorCoordinator.Kind.OPEN)
            assertNull(f.trial(open, screen))
            f.queuePreview = true
            val queued = f.run(AdminEditorCoordinator.Kind.PREVIEW, open)
            assertEquals(AdminEditorPhase.UNCERTAIN, queued.phase)
            assertNull(f.trial(queued, screen))
            f.now += 1000
            val ready = f.run(AdminEditorCoordinator.Kind.POLL, queued)
            assertEquals(AdminEditorPhase.REVIEW, ready.phase)
            val issued = f.now
            val original = f.record()
            val calls = f.calls.toList()
            val sent = f.sent.size
            f.now += 3000
            val captured = checkNotNull(f.trial(ready, screen))
            assertEquals(issued, captured.owner.observedElapsedMs)
            assertTrue(captured.owner.sameLocalSession(f.worker { f.access.ownership() }))
            assertEquals("AdminTrialPreview([redacted])", captured.toString())
            assertEquals(ready.device, JSONObject(captured.preview.wireJson()).getJSONObject("preview").getString("targetId"))
            assertNull(f.trial(ready, screen, document = Identity.random()))
            assertNull(f.trial(ready, screen, revision = ready.localRevision + 1))
            assertNull(f.trial(ready, screen, review = Identity.random()))
            assertNull(f.trial(ready, screen, deadline = ready.reviewDeadlineElapsed + 1))
            assertNull(f.worker {
                f.coordinator.captureTrialPreview(ready.documentBinding, ready.localRevision, ready.reviewBinding,
                    ready.reviewDeadlineElapsed, f.access)
            })
            assertTrue(captured.current())
            assertSame(captured.preview, checkNotNull(f.trial(ready, screen)).preview)
            assertEquals(original, f.record())
            assertEquals(calls, f.calls)
            assertEquals(sent, f.sent.size)
            assertEquals(ready.reviewBinding, f.worker { f.coordinator.snapshot(f.access) }.reviewBinding)

            f.queuePreview = false
            val replacement = f.run(AdminEditorCoordinator.Kind.PREVIEW, ready)
            assertEquals(AdminEditorPhase.REVIEW, replacement.phase)
            assertFalse(captured.current())
            assertNull(f.trial(ready, screen))
            val fresh = checkNotNull(f.trial(replacement, screen))
            assertNotEquals(captured.preview.previewId, fresh.preview.previewId)
            val edited = f.run(AdminEditorCoordinator.Kind.SAVE_LOCAL, replacement, replacement.pages)
            assertEquals(AdminEditorPhase.LOCAL_DIRTY, edited.phase)
            assertFalse(fresh.current())
            assertNull(f.trial(replacement, screen))
            val lastReview = f.run(AdminEditorCoordinator.Kind.PREVIEW, edited)
            val closing = checkNotNull(f.trial(lastReview, screen))
            assertEquals(AdminEditorPhase.INVENTORY, f.run(AdminEditorCoordinator.Kind.CLOSE, lastReview).phase)
            assertFalse(closing.current())
            assertFalse(AdminLayerAction.PUBLISH in f.calls)
        }
    }

    @Test fun trialPreviewCannotOutliveForegroundSessionOrDeadline() {
        Fixture().use { f ->
            val screen = AtomicBoolean(true)
            val ready = f.run(AdminEditorCoordinator.Kind.PREVIEW, f.run(AdminEditorCoordinator.Kind.OPEN))
            val first = checkNotNull(f.trial(ready, screen))
            assertNull(f.trial(ready, screen) { screen.set(false) })
            assertFalse(screen.get())
            assertFalse(first.current())
            val reopened = AtomicBoolean(true)
            val second = checkNotNull(f.trial(ready, reopened))
            assertSame(first.preview, second.preview)
            assertTrue(second.current())
            assertFalse(first.current())
            val deadline = second.owner.sessionUntilElapsedMs
            f.loginAs("synthetic-admin", replaceCoordinator = false)
            assertEquals(deadline, f.originalSessionDeadline())
            assertFalse(second.current())
            assertNull(f.trial(ready, reopened))

            f.queuePreview = true
            val queued = f.run(AdminEditorCoordinator.Kind.PREVIEW, ready)
            assertEquals(AdminEditorPhase.UNCERTAIN, queued.phase)
            f.loginAs("synthetic-admin", replaceCoordinator = false)
            val late = f.run(AdminEditorCoordinator.Kind.POLL, queued)
            assertEquals(AdminEditorPhase.REVIEW, late.phase)
            assertNull(f.trial(late, reopened))
            f.queuePreview = false
            val fresh = f.run(AdminEditorCoordinator.Kind.PREVIEW, late)
            val expiring = checkNotNull(f.trial(fresh, reopened))
            f.now = fresh.reviewDeadlineElapsed
            assertFalse(expiring.current())
            assertNull(f.trial(fresh, reopened))
            f.now--
            assertFalse(expiring.current())
            assertFalse(AdminLayerAction.PUBLISH in f.calls)
        }
    }

    @Test fun trialPreviewRejectsInitialReplayAndChangedStoredRevision() {
        val screen = AtomicBoolean(true)
        Fixture().use { f ->
            f.firstAssignment()
            val ready = f.run(AdminEditorCoordinator.Kind.PREVIEW, f.openFirst())
            assertEquals(AdminEditorPhase.REVIEW, ready.phase)
            assertTrue(ready.initialAssignment)
            assertNull(f.trial(ready, screen))
        }
        Fixture().use { f ->
            val open = f.run(AdminEditorCoordinator.Kind.OPEN)
            f.loseNext = true
            assertEquals(AdminEditorPhase.UNCERTAIN, f.run(AdminEditorCoordinator.Kind.PREVIEW, open).phase)
            f.coordinator = f.newCoordinator()
            val replay = f.run(AdminEditorCoordinator.Kind.POLL, f.run(AdminEditorCoordinator.Kind.OPEN))
            assertEquals(AdminEditorPhase.LOCAL_DIRTY, replay.phase)
            assertNull(f.trial(replay, screen))
            val ready = f.run(AdminEditorCoordinator.Kind.PREVIEW, replay)
            val captured = checkNotNull(f.trial(ready, screen))
            val original = f.record()
            val newer = f.worker { f.store().edit(original, original.proposal) }
            assertTrue(newer.revision > ready.localRevision)
            val before = f.calls.size
            assertNull(f.trial(ready, screen))
            assertFalse(captured.current())
            assertEquals(newer, f.record())
            assertEquals(before, f.calls.size)
            assertFalse(AdminLayerAction.PUBLISH in f.calls)
        }
    }

    @Test fun freshQueuedJobsNeedExplicitPollAndOriginalReviewBindingBeforePublication() {
        Fixture().use {f->
            f.queuePreview=true;var m=f.run(AdminEditorCoordinator.Kind.OPEN);m=f.run(AdminEditorCoordinator.Kind.PREVIEW,m)
            assertEquals(AdminEditorPhase.UNCERTAIN,m.phase);val count=f.calls.size;f.worker {f.coordinator.snapshot(f.access)};assertEquals(count,f.calls.size)
            m=f.run(AdminEditorCoordinator.Kind.POLL,m);assertEquals(AdminEditorPhase.REVIEW,m.phase)
            val sent=f.sent.size
            val denied=f.worker {f.coordinator.execute(AdminEditorCoordinator.Command(AdminEditorCoordinator.Kind.PUBLISH,m.device,m.documentBinding,m.localRevision,
                reviewBinding="foreign",reviewDeadline=m.reviewDeadlineElapsed),f.access)}
            assertNotEquals(AdminEditorPhase.PUBLISHED,denied.phase);assertEquals(sent,f.sent.size)
            m=f.run(AdminEditorCoordinator.Kind.PREVIEW,denied);assertEquals(AdminEditorPhase.UNCERTAIN,m.phase);m=f.run(AdminEditorCoordinator.Kind.POLL,m)
            f.now=m.reviewDeadlineElapsed+1
            val expired=f.run(AdminEditorCoordinator.Kind.PUBLISH,m);assertNotEquals(AdminEditorPhase.PUBLISHED,expired.phase);assertEquals(sent+1,f.sent.size)
        }
    }
    @Test fun processRecreationRecoversPendingWithoutSendingAndRestoredReadyRequiresNewPreview() {
        Fixture().use {f->
            var m=f.run(AdminEditorCoordinator.Kind.OPEN);f.loseNext=true;m=f.run(AdminEditorCoordinator.Kind.PREVIEW,m)
            assertEquals(AdminEditorPhase.UNCERTAIN,m.phase);val original=f.record().pending!!;val count=f.calls.size
            f.coordinator=f.newCoordinator();m=f.run(AdminEditorCoordinator.Kind.OPEN);assertEquals(AdminEditorPhase.UNCERTAIN,m.phase);assertEquals(count,f.calls.size)
            m=f.run(AdminEditorCoordinator.Kind.POLL,m);assertEquals(AdminEditorPhase.LOCAL_DIRTY,m.phase);assertEquals("",m.reviewBinding);assertNull(f.record().pending)
            assertEquals(original.requestId,f.sent.single().first)
            m=f.run(AdminEditorCoordinator.Kind.PREVIEW,m);assertEquals(AdminEditorPhase.REVIEW,m.phase)
        }
    }
    @Test fun uncertainDraftSaveReplaysExactBodyIdAndNeverInventsAJobOrSavedCas() {
        Fixture().use {f->
            var m=f.run(AdminEditorCoordinator.Kind.OPEN);f.loseNext=true;m=f.run(AdminEditorCoordinator.Kind.SAVE_DRAFT,m)
            assertEquals(AdminEditorPhase.UNCERTAIN,m.phase);val first=f.sent.single();assertNotNull(f.record().pending)
            val count=f.calls.size;m=f.run(AdminEditorCoordinator.Kind.POLL,m);assertEquals(AdminEditorPhase.UNCERTAIN,m.phase);assertEquals(count,f.calls.size)
            m=f.run(AdminEditorCoordinator.Kind.RETRY_EXACT,m);assertEquals(AdminEditorPhase.EDITING,m.phase);assertEquals(1L,m.privateDraftRevision)
            assertEquals(first.first,f.sent.last().first);assertArrayEquals(first.second,f.sent.last().second);assertNull(f.record().pending)
        }
    }
    @Test fun invalidLocalTextAndStaleUiCasStayEncryptedWithoutMutationAndSurrogatePagesStayWhole() {
        Fixture().use {f->
            val original=f.run(AdminEditorCoordinator.Kind.OPEN);val raw="x".repeat(8191)+"\uD83D\uDE00"+"tail"
            val inputPages=listOf(raw.substring(0,8191),raw.substring(8191))
            assertTrue(inputPages.all {it.length<=8192 && !it.last().isHighSurrogate() && !it.first().isLowSurrogate()})
            var m=f.run(AdminEditorCoordinator.Kind.SAVE_LOCAL,original,inputPages);assertEquals(AdminEditorPhase.LOCAL_DIRTY,m.phase)
            assertEquals(raw,m.pages.joinToString(""));assertEquals(2,m.pages.size);assertTrue(m.pages.all {it.length<=8192 && !it.last().isHighSurrogate() && !it.first().isLowSurrogate()})
            assertEquals(inputPages,m.pages)
            val count=f.sent.size;m=f.run(AdminEditorCoordinator.Kind.PREVIEW,m);assertEquals(AdminEditorPhase.LOCAL_DIRTY,m.phase);assertEquals(count,f.sent.size)
            val stale=f.run(AdminEditorCoordinator.Kind.SAVE_LOCAL,original,listOf("stale"));assertEquals(AdminEditorPhase.CONFLICT,stale.phase)
            assertEquals(raw,f.record().proposal.toString(Charsets.UTF_8))
            var failure:Exception?=null
            InstrumentationRegistry.getInstrumentation().runOnMainSync {try {f.coordinator.snapshot(f.access)}catch(e:Exception){failure=e}}
            assertTrue(failure is AdminEditorStorageException)
        }
    }
    @Test fun accessRevokedAfterDispatchKeepsDurablePendingAndDoesNotFollowAnotherAuthority() {
        Fixture().use {f->
            var m=f.run(AdminEditorCoordinator.Kind.OPEN);f.revokeNext=true;m=f.run(AdminEditorCoordinator.Kind.PREVIEW,m)
            assertEquals(AdminEditorPhase.NEEDS_REAUTH,m.phase);assertTrue(m.pages.isEmpty());assertEquals(1,f.sent.size)
            f.enabled=true
            assertNotNull(f.record().pending)
            f.coordinator=f.newCoordinator();m=f.run(AdminEditorCoordinator.Kind.OPEN);assertEquals(AdminEditorPhase.UNCERTAIN,m.phase)
            val count=f.sent.size;m=f.run(AdminEditorCoordinator.Kind.CLOSE,m);assertEquals(AdminEditorPhase.UNCERTAIN,m.phase);assertEquals(count,f.sent.size)
        }
        for(closed in listOf(false,true))Fixture().use {f->
            val opened=f.run(AdminEditorCoordinator.Kind.OPEN);val original=f.record()
            if(closed)f.run(AdminEditorCoordinator.Kind.CLOSE,opened)
            val before=File(f.directory,"editor.bin").readBytes()
            val previousReads=f.requestedDevices.size
            f.loginAs("synthetic-second-admin")
            f.device="device-b"
            val next=f.run(AdminEditorCoordinator.Kind.OPEN)
            if(closed) {
                assertEquals(AdminEditorPhase.EDITING,next.phase);val replacement=f.record()
                assertEquals(original.owner.serviceHash,replacement.owner.serviceHash);assertNotEquals(original.owner.actor,replacement.owner.actor)
                assertNotEquals(original.owner.draftId,replacement.owner.draftId);assertTrue(replacement.revision>original.revision+1)
                assertEquals("device-b",replacement.owner.deviceId)
            } else {
                assertEquals(AdminEditorPhase.UNAVAILABLE,next.phase);assertEquals("ACCESS_DENIED",next.error)
                assertTrue(next.pages.isEmpty());assertTrue(next.parents.isEmpty());assertEquals(0L,next.localRevision)
                assertArrayEquals(before,File(f.directory,"editor.bin").readBytes())
                f.worker {assertEquals(original,f.store().load(original.owner))}
            }
            assertEquals(listOf("device-b"),f.requestedDevices.drop(previousReads))
            assertTrue(f.sent.isEmpty()) // Inventory is an authorized read; no mutation escaped.
        }
        for(closed in listOf(false,true))Fixture().use {originalService->
            val opened=originalService.run(AdminEditorCoordinator.Kind.OPEN);val original=originalService.record()
            if(closed)originalService.run(AdminEditorCoordinator.Kind.CLOSE,opened)
            val before=File(originalService.directory,"editor.bin").readBytes()
            // A separately signed service/root binding shares only this test's
            // exact AES namespace. The outer owner alone performs file cleanup.
            Fixture(sharedStorage=originalService).use {nextService->
                nextService.device="device-b"
                val next=nextService.run(AdminEditorCoordinator.Kind.OPEN)
                if(closed) {
                    assertEquals(AdminEditorPhase.EDITING,next.phase);val replacement=nextService.record()
                    assertNotEquals(original.owner.serviceHash,replacement.owner.serviceHash);assertEquals(original.owner.actor,replacement.owner.actor)
                    assertTrue(replacement.revision>original.revision+1)
                    assertEquals("device-b",replacement.owner.deviceId)
                } else {
                    assertEquals(AdminEditorPhase.UNAVAILABLE,next.phase);assertEquals("ACCESS_DENIED",next.error)
                    assertTrue(next.pages.isEmpty());assertTrue(next.parents.isEmpty());assertEquals(0L,next.localRevision)
                    assertArrayEquals(before,File(originalService.directory,"editor.bin").readBytes())
                    originalService.worker {assertEquals(original,originalService.store().load(original.owner))}
                }
                assertEquals(listOf("device-b"),nextService.requestedDevices)
                assertTrue(nextService.sent.isEmpty())
            }
        }
    }
    @Test fun compareAndChangedHeadRebaseFailClosedWithoutFlatteningOrDroppingPrivateEdits() {
        Fixture().use {f->
            var m=f.run(AdminEditorCoordinator.Kind.OPEN);val before=f.record().proposal
            f.desiredRevision=3
            val denied=f.run(AdminEditorCoordinator.Kind.REBASE,m);assertEquals(AdminEditorPhase.CONFLICT,denied.phase);assertEquals("COMPARISON_STALE",denied.error)
            assertArrayEquals(before,f.record().proposal)
            val compared=f.compare(AdminEditorCoordinator.ComparisonKind.LOAD,m)
            assertEquals("",compared.error);assertTrue(compared.ready);assertEquals(2L,compared.baseRevision);assertEquals(3L,compared.currentRevision)
            m=f.run(AdminEditorCoordinator.Kind.REBASE,m,comparisonBinding=compared.binding)
            assertEquals(AdminEditorPhase.LOCAL_DIRTY,m.phase);assertEquals(3L,m.desiredHeadRevision);assertEquals(1L,m.privateDraftRevision)
            val applied=JSONObject(m.pages.joinToString("")).getJSONArray("bundles").getJSONObject(0)
            assertEquals(3L,applied.getLong("baseRevision"));assertEquals(f.baseHash,applied.getString("baseHash"))
            assertEquals(1L,applied.getJSONArray("layers").getJSONObject(0).getLong("revision"));assertTrue(f.sent.isEmpty())
            assertNotEquals(before.toString(Charsets.UTF_8),f.record().proposal.toString(Charsets.UTF_8))
            assertEquals("",f.worker {f.coordinator.snapshot(f.access)}.comparisonBinding)
            m=f.run(AdminEditorCoordinator.Kind.CLOSE,m);assertEquals(AdminEditorPhase.INVENTORY,m.phase);assertTrue(m.pages.isEmpty())
        }
    }
    @Test fun comparisonMetadataDetailsAndResolutionBindingsPrecedeExplicitLocalOnlyApply() {
        Fixture().use {f->
            var m=f.run(AdminEditorCoordinator.Kind.OPEN)
            val edited=m.pages.joinToString("").replace("\"changes\":[],\"permissions\":[]","\"changes\":[{\"path\":\"/schemaVersion\",\"operation\":\"set\",\"value\":2}],\"permissions\":[]")
            m=f.run(AdminEditorCoordinator.Kind.SAVE_LOCAL,m,listOf(edited));val retained=f.record()
            f.desiredRevision=3;f.remoteOwnValue=3
            val c=f.compare(AdminEditorCoordinator.ComparisonKind.LOAD,m);assertEquals("",c.error);assertFalse(c.ready);assertEquals(1,c.total)
            val conflict=c.rows.single();assertEquals("VALUE_CHANGED",conflict.code);assertTrue(conflict.resolvable)
            assertEquals("AdminComparisonRow([redacted])",conflict.toString());assertNull(c.detail)
            val reads=f.calls.size
            val detail=f.compare(AdminEditorCoordinator.ComparisonKind.DETAIL,m,c,row=conflict.id,side=AdminComparisonSide.LOCAL_VALUE)
            assertEquals("",detail.error);assertTrue(checkNotNull(detail.detail).text.contains("\"value\":2"));assertEquals(reads,f.calls.size)
            val local=f.compare(AdminEditorCoordinator.ComparisonKind.RESOLVE,m,c,row=conflict.id,choice="LOCAL")
            assertTrue(local.ready);assertNotEquals(c.binding,local.binding);assertEquals(retained,f.record());assertTrue(f.sent.isEmpty())
            val stale=f.compare(AdminEditorCoordinator.ComparisonKind.PAGE,m,c);assertEquals("COMPARISON_STALE",stale.error);assertTrue(stale.rows.isEmpty())
            val current=f.compare(AdminEditorCoordinator.ComparisonKind.RESOLVE,m,local,row=conflict.id,choice="CURRENT")
            assertTrue(current.ready);assertNotEquals(local.binding,current.binding)
            val chosen=f.compare(AdminEditorCoordinator.ComparisonKind.RESOLVE,m,current,row=conflict.id,choice="LOCAL")
            assertTrue(chosen.ready);assertEquals(local.binding,chosen.binding)
            val diff=f.compare(AdminEditorCoordinator.ComparisonKind.PAGE,m,chosen,section=AdminComparisonSection.DIFF)
            assertEquals("VALUE_CHANGED",diff.rows.single().code);assertNull(diff.detail);assertEquals(reads,f.calls.size)
            val refused=f.run(AdminEditorCoordinator.Kind.REBASE,m,comparisonBinding=current.binding)
            assertEquals("COMPARISON_STALE",refused.error);assertEquals(retained,f.record())
            m=f.run(AdminEditorCoordinator.Kind.REBASE,m,comparisonBinding=chosen.binding)
            assertEquals(AdminEditorPhase.LOCAL_DIRTY,m.phase);assertTrue(f.sent.isEmpty());assertTrue(m.localRevision>retained.revision)
            val layers=JSONObject(m.pages.joinToString("")).getJSONArray("bundles").getJSONObject(0).getJSONArray("layers")
            assertEquals(3L,layers.getJSONObject(1).getLong("revision"));assertEquals(2,layers.getJSONObject(1).getJSONArray("changes").getJSONObject(0).getInt("value"))
            assertTrue(m.pages.joinToString("").contains("\"id\":\"template-a\",\"kind\":\"template\",\"priority\":0,\"revision\":1"))
            assertEquals("",m.comparisonBinding);assertEquals("",m.reviewBinding)
        }
    }
    @Test fun comparisonApplyRechecksFreshHeadSavedDraftCasAndActualEncryptedRecord() {
        for(change in listOf("head","draft","store"))Fixture().use {f->
            var m=f.run(AdminEditorCoordinator.Kind.OPEN);m=f.run(AdminEditorCoordinator.Kind.SAVE_DRAFT,m)
            val c=f.compare(AdminEditorCoordinator.ComparisonKind.LOAD,m);assertTrue(c.ready)
            val retained=f.record();val sent=f.sent.size
            when(change) {
                "head"->f.desiredRevision++
                "draft"->{checkNotNull(f.saved).put("revision",2);checkNotNull(f.saved).getJSONObject("proposal").put("draftRevision",2)}
                else->f.afterInventory={f.afterInventory=null;val actual=f.store().load(retained.owner);f.store().edit(actual,actual.proposal)}
            }
            val denied=f.run(AdminEditorCoordinator.Kind.REBASE,m,comparisonBinding=c.binding)
            assertEquals(change,"COMPARISON_STALE",denied.error);assertEquals(AdminEditorPhase.CONFLICT,denied.phase);assertEquals(sent,f.sent.size)
            val after=f.record();assertArrayEquals(retained.proposal,after.proposal);assertNull(after.pending)
            assertEquals(if(change=="store")retained.revision+1 else retained.revision,after.revision)
            assertEquals("",denied.comparisonBinding)
        }
    }
    @Test fun normalPreviewRetainsReadOnlySameProposalDiffWithoutRenewingOriginalDeadline() {
        Fixture().use {f->
            var m=f.run(AdminEditorCoordinator.Kind.OPEN)
            val raw=m.pages.joinToString("").replace("\"changes\":[],\"permissions\":[]","\"changes\":[{\"path\":\"/schemaVersion\",\"operation\":\"set\",\"value\":2}],\"permissions\":[]")
            m=f.run(AdminEditorCoordinator.Kind.SAVE_LOCAL,m,listOf(raw));f.queuePreview=true
            m=f.run(AdminEditorCoordinator.Kind.PREVIEW,m);assertEquals(AdminEditorPhase.UNCERTAIN,m.phase)
            assertNull(f.worker {f.coordinator.comparisonSnapshot(f.access)})
            m=f.run(AdminEditorCoordinator.Kind.POLL,m);assertEquals(AdminEditorPhase.REVIEW,m.phase)
            val deadline=m.reviewDeadlineElapsed;val review=m.reviewBinding;val retained=f.record();val calls=f.calls.size
            val c=checkNotNull(f.worker {f.coordinator.comparisonSnapshot(f.access)})
            assertTrue(c.readOnly);assertFalse(c.ready);assertEquals(m.comparisonBinding,c.binding);assertEquals(AdminComparisonSection.DIFF,c.section)
            assertEquals(2L,c.baseRevision);assertEquals(2L,c.currentRevision)
            val entry=c.rows.single();val detail=f.compare(AdminEditorCoordinator.ComparisonKind.DETAIL,m,c,row=entry.id,side=AdminComparisonSide.AFTER)
            assertEquals("2",checkNotNull(detail.detail).text);assertEquals(c.binding,detail.binding)
            f.now+=30_000
            val snapshot=f.worker {f.coordinator.snapshot(f.access)};assertEquals(deadline,snapshot.reviewDeadlineElapsed);assertEquals(review,snapshot.reviewBinding)
            assertEquals(calls,f.calls.size);assertEquals(retained,f.record())
            f.now=deadline+1
            val historical=f.compare(AdminEditorCoordinator.ComparisonKind.PAGE,m,c,section=AdminComparisonSection.DIFF)
            assertEquals("",historical.error);assertTrue(historical.readOnly);assertEquals(c.binding,historical.binding)
            val expired=f.run(AdminEditorCoordinator.Kind.PUBLISH,m);assertEquals("REVIEW_EXPIRED",expired.error);assertEquals(calls,f.calls.size)
            val denied=f.run(AdminEditorCoordinator.Kind.REBASE,expired,comparisonBinding=c.binding)
            assertEquals("COMPARISON_READ_ONLY",denied.error);assertEquals(retained,f.record());assertEquals(1,f.sent.size)
        }
    }
    @Test fun comparisonBoundsAndBootOrAccountLossNeverExposeStaleDetailsOrChangeEncryptedDraft() {
        Fixture().use {f->
            val m=f.run(AdminEditorCoordinator.Kind.OPEN);val c=f.compare(AdminEditorCoordinator.ComparisonKind.LOAD,m)
            val retained=f.record();val calls=f.calls.size
            val invalid=f.compare(AdminEditorCoordinator.ComparisonKind.PAGE,m,c,offset=-1);assertEquals("INVALID_COMPARISON",invalid.error)
            val stale=f.compare(AdminEditorCoordinator.ComparisonKind.DETAIL,m,c,row=Identity.random());assertEquals("COMPARISON_STALE",stale.error);assertNull(stale.detail)
            assertEquals(c.binding,checkNotNull(f.worker {f.coordinator.comparisonSnapshot(f.access)}).binding)
            f.enabled=false
            val revoked=f.compare(AdminEditorCoordinator.ComparisonKind.PAGE,m,c);assertEquals("REAUTHENTICATE",revoked.error);assertTrue(revoked.rows.isEmpty());assertNull(revoked.detail)
            f.enabled=true
            assertEquals("COMPARISON_STALE",f.compare(AdminEditorCoordinator.ComparisonKind.PAGE,m,c).error)
            val fresh=f.compare(AdminEditorCoordinator.ComparisonKind.LOAD,m);assertEquals("",fresh.error)
            f.boot++
            val boot=f.compare(AdminEditorCoordinator.ComparisonKind.PAGE,m,fresh);assertEquals("REAUTHENTICATE",boot.error);assertTrue(boot.rows.isEmpty())
            assertEquals(calls+2,f.calls.size) // fresh inventory and complete draft-list only.
            assertEquals(retained,f.worker {f.store().load(retained.owner)});assertTrue(f.sent.isEmpty())
        }
    }
    @Test fun comparisonDetailsAreExplicitBoundedPagesAndNeverReturnAnotherRowOrSection() {
        Fixture().use {f->
            var m=f.run(AdminEditorCoordinator.Kind.OPEN)
            val large="x".repeat(9000)
            val raw=m.pages.joinToString("").replace("\"changes\":[],\"permissions\":[]","\"changes\":[{\"path\":\"/schemaVersion\",\"operation\":\"set\",\"value\":\"$large\"}],\"permissions\":[]")
            m=f.run(AdminEditorCoordinator.Kind.SAVE_LOCAL,m,raw.chunked(8192))
            val c=f.compare(AdminEditorCoordinator.ComparisonKind.LOAD,m,section=AdminComparisonSection.DIFF)
            assertTrue(c.ready);assertNull(c.detail);val row=c.rows.single();val calls=f.calls.size
            val first=f.compare(AdminEditorCoordinator.ComparisonKind.DETAIL,m,c,row=row.id,side=AdminComparisonSide.AFTER)
            val second=f.compare(AdminEditorCoordinator.ComparisonKind.DETAIL,m,c,row=row.id,side=AdminComparisonSide.AFTER,page=1)
            assertEquals(2,checkNotNull(first.detail).totalPages);assertEquals(8192,first.detail!!.text.length)
            assertEquals("\"$large\"",first.detail!!.text+second.detail!!.text)
            val foreign=f.compare(AdminEditorCoordinator.ComparisonKind.DETAIL,m,c,row=Identity.random(),side=AdminComparisonSide.AFTER)
            assertEquals("COMPARISON_STALE",foreign.error);assertNull(foreign.detail)
            val wrong=f.compare(AdminEditorCoordinator.ComparisonKind.DETAIL,m,c,section=AdminComparisonSection.CONFLICTS,row=row.id,side=AdminComparisonSide.AFTER)
            assertEquals("COMPARISON_STALE",wrong.error);assertNull(wrong.detail)
            val page=f.compare(AdminEditorCoordinator.ComparisonKind.PAGE,m,c);assertNull(page.detail);assertEquals(calls,f.calls.size);assertTrue(f.sent.isEmpty())
        }
    }
    @Test fun recoveredPrivateDraftCasRequiresCompleteListAndCheckedGetRatherThanLocalRevisionGuess() {
        Fixture().use {f->
            var m=f.run(AdminEditorCoordinator.Kind.OPEN);m=f.run(AdminEditorCoordinator.Kind.SAVE_DRAFT,m)
            assertEquals(1L,m.privateDraftRevision)
            f.coordinator=f.newCoordinator();f.failList=true;m=f.run(AdminEditorCoordinator.Kind.OPEN);assertEquals(AdminEditorPhase.UNAVAILABLE,m.phase)
            val sent=f.sent.size;assertEquals(1,sent)
            f.failList=false;m=f.run(AdminEditorCoordinator.Kind.OPEN);assertEquals(AdminEditorPhase.EDITING,m.phase)
            assertTrue(f.calls.contains(AdminLayerAction.DRAFT_LIST));assertTrue(f.calls.contains(AdminLayerAction.DRAFT_GET))
            m=f.run(AdminEditorCoordinator.Kind.SAVE_DRAFT,m);assertEquals(2L,m.privateDraftRevision);assertEquals(sent+1,f.sent.size)
        }
    }

    @Test fun existingDraftAllowsOnlyLocalSaveOfflineAndReconnectChecksChangedHead() {
        Fixture().use {f->
            var model=f.run(AdminEditorCoordinator.Kind.OPEN)
            model=f.run(AdminEditorCoordinator.Kind.SAVE_DRAFT,model)
            assertEquals(1,f.sent.size)
            f.coordinator=f.newCoordinator()
            f.unavailableRead=AdminLayerAction.DRAFT_LIST
            model=f.run(AdminEditorCoordinator.Kind.OPEN)
            assertEquals(AdminEditorPhase.UNAVAILABLE,model.phase)
            assertTrue(model.pages.isEmpty())
            f.unavailableRead=null
            assertEquals(AdminEditorPhase.EDITING,f.run(AdminEditorCoordinator.Kind.OPEN).phase)
            f.unavailableRead=AdminLayerAction.DRAFT_LIST
            model=f.run(AdminEditorCoordinator.Kind.OPEN)
            assertEquals(AdminEditorPhase.LOCAL_OFFLINE,model.phase)
            assertEquals(0L,model.desiredHeadRevision)
            assertTrue(model.parents.isEmpty())
            assertEquals("",model.reviewBinding)
            val edited=model.pages.joinToString("").replace("\"changes\":[],\"permissions\":[]",
                "\"changes\":[{\"path\":\"/schemaVersion\",\"operation\":\"set\",\"value\":2}],\"permissions\":[]")
            assertNotEquals(model.pages.joinToString(""),edited)
            val calls=f.calls.size
            val invalid=f.run(AdminEditorCoordinator.Kind.SAVE_LOCAL,model,revision=model.localRevision+1)
            assertEquals(AdminEditorPhase.LOCAL_OFFLINE,invalid.phase)
            assertEquals("CONFLICT",invalid.error)
            model=f.run(AdminEditorCoordinator.Kind.SAVE_LOCAL,model,listOf(edited))
            assertEquals(AdminEditorPhase.LOCAL_OFFLINE,model.phase)
            assertEquals(edited,f.record().proposal.toString(Charsets.UTF_8))
            for(kind in listOf(AdminEditorCoordinator.Kind.SAVE_DRAFT,AdminEditorCoordinator.Kind.PREVIEW,
                AdminEditorCoordinator.Kind.PUBLISH,AdminEditorCoordinator.Kind.RETRY_EXACT,AdminEditorCoordinator.Kind.CLOSE)) {
                val blocked=f.run(kind,model)
                assertEquals(AdminEditorPhase.LOCAL_OFFLINE,blocked.phase)
                assertEquals("OFFLINE_ONLY",blocked.error)
            }
            assertEquals("OFFLINE_ONLY",f.compare(AdminEditorCoordinator.ComparisonKind.LOAD,model).error)
            assertEquals(calls,f.calls.size)
            assertNull(f.record().pending)

            f.unavailableRead=null;f.desiredRevision=3
            model=f.run(AdminEditorCoordinator.Kind.OPEN,model)
            assertEquals(AdminEditorPhase.CONFLICT,model.phase)
            assertEquals(3L,model.desiredHeadRevision)
            assertEquals(edited,model.pages.joinToString(""))
            assertEquals(1,f.sent.size)
        }
    }

    @Test fun offlineOpenNeverCreatesDraftOrReplacesUncertainMutationOrExpiredOwner() {
        Fixture().use {f->
            f.unavailableRead=AdminLayerAction.INVENTORY
            val empty=f.run(AdminEditorCoordinator.Kind.OPEN)
            assertEquals(AdminEditorPhase.UNAVAILABLE,empty.phase)
            assertTrue(empty.pages.isEmpty())
            assertFalse(File(f.directory,"editor.bin").exists())

            f.unavailableRead=null
            val opened=f.run(AdminEditorCoordinator.Kind.OPEN)
            f.loseNext=true
            val lost=f.run(AdminEditorCoordinator.Kind.SAVE_DRAFT,opened)
            assertEquals(AdminEditorPhase.UNCERTAIN,lost.phase)
            val pending=checkNotNull(f.record().pending)
            val calls=f.calls.size
            f.unavailableRead=AdminLayerAction.INVENTORY
            f.coordinator=f.newCoordinator()
            assertEquals(AdminEditorPhase.UNCERTAIN,f.run(AdminEditorCoordinator.Kind.OPEN).phase)
            assertEquals(calls,f.calls.size)
            assertEquals(pending.requestId,f.record().pending?.requestId)
            assertArrayEquals(pending.body,checkNotNull(f.record().pending).body)
            f.boot++
            val retired=f.run(AdminEditorCoordinator.Kind.OPEN)
            assertEquals(AdminEditorPhase.NEEDS_REAUTH,retired.phase)
            assertTrue(retired.pages.isEmpty())
            assertEquals("",retired.operationBinding)
            assertEquals(calls,f.calls.size)
            assertEquals(1,f.sent.size)
        }
    }

    @Test fun knownDeniedDraftCannotResumeOfflineUntilServerRevalidatesIt() {
        Fixture().use {f->
            f.run(AdminEditorCoordinator.Kind.OPEN)
            val opened=f.run(AdminEditorCoordinator.Kind.OPEN)
            val before=f.record().proposal
            f.unavailableRead=AdminLayerAction.INVENTORY
            var model=f.run(AdminEditorCoordinator.Kind.OPEN,opened)
            assertEquals(AdminEditorPhase.LOCAL_OFFLINE,model.phase)
            f.unavailableRead=null;f.failList=true
            model=f.run(AdminEditorCoordinator.Kind.OPEN,model)
            assertEquals(AdminEditorPhase.UNAVAILABLE,model.phase)
            assertEquals("ACCESS_DENIED",model.error)
            assertTrue(model.pages.isEmpty())
            f.unavailableRead=AdminLayerAction.INVENTORY;f.failList=false
            model=f.run(AdminEditorCoordinator.Kind.OPEN)
            assertEquals(AdminEditorPhase.UNAVAILABLE,model.phase)
            assertTrue(model.pages.isEmpty())
            f.coordinator=f.newCoordinator()
            model=f.run(AdminEditorCoordinator.Kind.OPEN)
            assertEquals(AdminEditorPhase.UNAVAILABLE,model.phase)
            assertTrue(model.pages.isEmpty())
            assertArrayEquals(before,f.record().proposal)
            assertTrue(f.sent.isEmpty())

            f.unavailableRead=null
            assertEquals(AdminEditorPhase.LOCAL_DIRTY,f.run(AdminEditorCoordinator.Kind.OPEN).phase)
            f.unavailableRead=AdminLayerAction.INVENTORY
            var local=f.run(AdminEditorCoordinator.Kind.OPEN)
            assertEquals(AdminEditorPhase.LOCAL_OFFLINE,local.phase)
            val savedFile=File(f.directory,"editor.bin")
            val retained=savedFile.readBytes()
            f.loginAs("synthetic-admin",replaceCoordinator=false)
            val replaced=f.run(AdminEditorCoordinator.Kind.SAVE_LOCAL,local,listOf("different session"))
            assertEquals(AdminEditorPhase.NEEDS_REAUTH,replaced.phase)
            assertTrue(replaced.pages.isEmpty())
            assertArrayEquals(retained,savedFile.readBytes())

            f.unavailableRead=null
            assertEquals(AdminEditorPhase.LOCAL_DIRTY,f.run(AdminEditorCoordinator.Kind.OPEN).phase)
            f.unavailableRead=AdminLayerAction.INVENTORY
            local=f.run(AdminEditorCoordinator.Kind.OPEN)
            assertEquals(AdminEditorPhase.LOCAL_OFFLINE,local.phase)
            f.now=f.originalSessionDeadline()
            val expired=f.run(AdminEditorCoordinator.Kind.SAVE_LOCAL,local,listOf("expired session"))
            assertEquals(AdminEditorPhase.NEEDS_REAUTH,expired.phase)
            assertTrue(expired.pages.isEmpty())
            assertArrayEquals(retained,savedFile.readBytes())
            assertTrue(f.sent.isEmpty())
        }
    }
    @Test fun verifiedServerTerminalErrorsResolveExactPendingAndExposeOnlyFiniteUppercaseCodes() {
        Fixture().use {f->
            f.queuePreview=true;f.rejectPreview="unsupported"
            val opened=f.run(AdminEditorCoordinator.Kind.OPEN)
            val before=f.record().proposal
            val queued=f.run(AdminEditorCoordinator.Kind.PREVIEW,opened)
            assertEquals(AdminEditorPhase.UNCERTAIN,queued.phase)
            val rejected=f.run(AdminEditorCoordinator.Kind.POLL,queued)
            assertEquals(AdminEditorPhase.LOCAL_DIRTY,rejected.phase)
            assertEquals("UNSUPPORTED_CHAIN",rejected.error)
            assertTrue(adminEditorErrorText(rejected.error).contains("Цепочка прокси"))
            assertNull(f.record().pending);assertArrayEquals(before,f.record().proposal)
            assertEquals("",rejected.reviewBinding);assertEquals(1,f.sent.size)
            assertFalse(f.calls.contains(AdminLayerAction.PUBLISH))
        }
        for((wire,code,expected) in listOf(Triple("configuration_conflict","CONFIGURATION_CONFLICT",AdminEditorPhase.CONFLICT),
            Triple("configuration_denied","ACCESS_DENIED",AdminEditorPhase.LOCAL_DIRTY))) {
            Fixture().use {f->
                var m=f.run(AdminEditorCoordinator.Kind.OPEN);val before=f.record().proposal;f.rejectPreview=wire
                m=f.run(AdminEditorCoordinator.Kind.PREVIEW,m)
                assertEquals(expected,m.phase);assertEquals(code,m.error);assertNull(f.record().pending)
                assertArrayEquals(before,f.record().proposal);assertEquals("",m.reviewBinding);assertEquals(1,f.sent.size)
            }
        }
    }
    @Test fun rollbackAndCorruptEncryptedRecoveryCannotWriteSendOrReplaceTheUnknownOwner() {
        Fixture().use {f->
            val m=f.run(AdminEditorCoordinator.Kind.OPEN);val file=File(f.directory,"editor.bin");val before=file.readBytes()
            f.now=999
            val denied=f.run(AdminEditorCoordinator.Kind.SAVE_LOCAL,m,listOf("must not persist"))
            assertEquals(AdminEditorPhase.NEEDS_REAUTH,denied.phase);assertArrayEquals(before,file.readBytes());assertTrue(f.sent.isEmpty())
        }
        Fixture().use {f->
            f.run(AdminEditorCoordinator.Kind.OPEN);val file=File(f.directory,"editor.bin")
            val corrupt=f.worker {file.readBytes().also {it[it.lastIndex]=(it.last().toInt() xor 1).toByte();file.writeBytes(it)}}
            val count=f.calls.size;f.coordinator=f.newCoordinator()
            val denied=f.run(AdminEditorCoordinator.Kind.OPEN)
            assertEquals(AdminEditorPhase.UNAVAILABLE,denied.phase);assertEquals("STORAGE_CORRUPT",denied.error)
            assertTrue(denied.pages.isEmpty());assertEquals(count,f.calls.size);assertArrayEquals(corrupt,file.readBytes())
        }
    }
}
