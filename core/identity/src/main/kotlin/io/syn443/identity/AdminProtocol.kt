package io.syn443.identity

import io.syn443.identity.AdminIdentity.Companion.integer
import io.syn443.identity.AdminIdentity.Companion.text
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.*

/** Synchronous administrative OAuth worker. Android persistence/UI and API actions are separate layers. */
class AdminProtocol internal constructor(private val identity:AdminIdentity,private val key:ProofKey,private val exchange:IdentityExchange,
    private val boot:()->Int,private val elapsed:()->Long,private val admission:AdminDiscoveryGuard?=null) {
    val authority:String get()=identity.authority
    val thumbprint:String=Identity.thumbprint(key.publicKey)
    private val oidc=identity.metadata.issuer+"/protocol/openid-connect"
    private data class Started(val boot:Int,val elapsed:Long)
    private fun start()=Started(boot(),elapsed()).also {require(it.boot>=0 && it.elapsed>=0)}
    private fun observed(reply:Reply,started:Started,floor:TrustedTime?=null):TrustedTime {
        val ended=elapsed();require(boot()==started.boot)
        return TrustedTime.observe(requireNotNull(reply.single("date")),started.boot,started.elapsed,ended,floor)
    }
    private fun request(scope:IdentityScope,method:String,url:String,body:ByteArray?=null,
        proof:String?=null,anonymous:Boolean=false,beforeDispatch:()->Unit={}):Reply=scope.request {
        val headers=linkedMapOf("Cache-Control" to "no-store")
        if(body!=null)headers["Content-Type"]="application/x-www-form-urlencoded"
        if(proof!=null)headers["DPoP"]=proof
        admission?.check(requireDiscovered=!anonymous,anonymous=anonymous)
        beforeDispatch()
        exchange.request(method,url,headers.toMap(),body?.copyOf(),it,65_536).also {
            admission?.check(requireDiscovered=!anonymous,anonymous=anonymous)
        }
    }
    private fun json(reply:Reply):JsonObject {
        require(reply.body.size in 1..65_536 &&
            reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase()=="application/json")
        return Identity.objectJSON(Policy.utf8(reply.body))
    }
    private fun status(reply:Reply) {
        if(reply.status!=200)throw AdminException(when(reply.status) {
            400,401->AdminFailure.REAUTHENTICATE
            403->forbidden(reply)
            else->AdminFailure.INVALID_REPLY
        })
    }
    private fun catalogCode(reply:Reply):String? = runCatching {
            require(reply.body.size in 1..128 &&
                reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase()=="application/json")
            val challenge=Identity.objectJSON(Policy.utf8(reply.body))
            require(challenge.keys==setOf("code"))
            challenge.getValue("code").text().also { require(it.matches(Regex("[a-z_]{1,64}"))) }
        }.getOrNull()
    /** This finite catalog denial is not a nonce challenge or permission grant. */
    private fun forbidden(reply:Reply):AdminFailure =
        if(catalogCode(reply)=="catalog_reauthentication_required")AdminFailure.REAUTHENTICATE else AdminFailure.ACCESS_DENIED
    private inline fun <T> checked(block:()->T):T=try {block()}
        catch(e:AdminException){throw e}
        catch(e:DeliveryException){throw AdminException(if(e.reason==DeliveryFailure.CANCELLED)AdminFailure.CANCELLED else AdminFailure.TRANSPORT)}
        catch(_:Exception){throw AdminException(AdminFailure.INVALID_REPLY)}

    fun newPending(generation:Long):AdminPending=checked {
        admission?.check()
        identity.pending(generation,thumbprint,boot(),elapsed())
    }
    fun authorization(pending:AdminPending,generation:Long):String=checked {
        admission?.check(requireDiscovered=true)
        identity.authorization(pending,generation,thumbprint,boot(),elapsed()).also {admission?.check(requireDiscovered=true)}
    }
    /** Worker-only deadline for a verified reply. It cannot authorize another request. */
    fun handoffUntilElapsedMs():Long =
        admission?.handoffUntilElapsedMs() ?:throw AdminException(AdminFailure.REAUTHENTICATE)

    /** Discovery is anchored only to the signed administrative issuer. No browser/device-origin fallback. */
    fun discover(scope:IdentityScope,floor:TrustedTime?=null):AdminIssuerState=checked {
        floor?.window(boot(),elapsed())
        admission?.check(anonymous=true)
        val prior=admission?.priorTime()
        val effectiveFloor=if(prior==null)floor else if(floor==null)prior else this.floor(floor,prior)
        val started=start()
        val reply=request(scope,"GET",identity.metadata.issuer+"/.well-known/openid-configuration",anonymous=true)
        status(reply);val data=json(reply)
        require(data.getValue("issuer").text()==identity.metadata.issuer &&
            data.getValue("authorization_endpoint").text()==oidc+"/auth" &&
            data.getValue("token_endpoint").text()==oidc+"/token" && data.getValue("jwks_uri").text()==oidc+"/certs")
        fun supports(name:String,value:String) {
            val values=data.getValue(name).jsonArray.map {it.text()}
            require(values.size in 1..32 && values.distinct().size==values.size && value in values)
        }
        supports("id_token_signing_alg_values_supported","RS256")
        supports("dpop_signing_alg_values_supported","ES256")
        supports("code_challenge_methods_supported","S256")
        val initial=observed(reply,started,effectiveFloor)
        val keysStarted=start()
        val jwks=request(scope,"GET",oidc+"/certs",anonymous=true)
        status(jwks);json(jwks)
        val state=scope.request {
            val keys=Identity.rsaKeys(Policy.utf8(jwks.body))
            val time=observed(jwks,keysStarted,initial)
            admission?.check(time=time,anonymous=true)
            AdminIssuerState(keys,time,authority,thumbprint)
        }
        val accepted=admission?.record(state.time)
        if(accepted==null)state else AdminIssuerState(state.keys,accepted,authority,thumbprint)
    }
    private fun validateIssuer(issuer:AdminIssuerState) {
        admission?.check(time=issuer.time,requireDiscovered=true)
        require(issuer.authority==authority && issuer.keyThumbprint==thumbprint)
        issuer.time.window(boot(),elapsed())
    }
    private data class Delivered(val data:JsonObject,val time:TrustedTime) {
        override fun toString()="AdminDelivered([redacted])"
    }
    private fun token(body:ByteArray,initialFloor:TrustedTime,scope:IdentityScope,
        guard:()->Unit={},beforeFirstDispatch:()->Unit={}):Delivered {
        require(body.size in 1..8192)
        var nonce="";var floor=initialFloor
        for(attempt in 0..1) {
            val started=start()
            require(Identity.thumbprint(key.publicKey)==thumbprint)
            val proof=Identity.proof(key.publicKey,key::sign,"POST",oidc+"/token",
                floor.proofSecond(started.boot,started.elapsed),nonce=nonce)
            val reply=request(scope,"POST",oidc+"/token",body,proof) {
                val now=elapsed()
                require(boot()==started.boot && now>=started.elapsed && now-started.elapsed<=20_000 &&
                    Identity.thumbprint(key.publicKey)==thumbprint)
                floor.window(started.boot,now)
                guard()
                if(attempt==0)beforeFirstDispatch()
            }
            if(reply.status in setOf(400,401) && attempt==0 && json(reply)["error"]?.text()=="use_dpop_nonce") {
                nonce=requireNotNull(reply.single("dpop-nonce")).also {
                    require(it.length in 1..256 && it.all {c->c.code in 33..126})
                }
                floor=observed(reply,started,floor)
                continue
            }
            status(reply)
            // A successful response is never retried, even if its body, Date or token is invalid.
            return Delivered(json(reply),observed(reply,started,floor))
        }
        throw AdminException(AdminFailure.REAUTHENTICATE)
    }
    fun exchangeCallback(raw:String,pending:AdminPending,generation:Long,issuer:AdminIssuerState,scope:IdentityScope):AdminSession=checked {
        validateIssuer(issuer)
        val code=identity.callback(raw,pending,generation,thumbprint,boot(),elapsed())
        val body=Identity.form(linkedMapOf("grant_type" to "authorization_code","client_id" to AdminBootstrap.CLIENT_ID,
            "redirect_uri" to AdminBootstrap.CALLBACK,"code_verifier" to pending.verifier,"code" to code)).toByteArray(Charsets.UTF_8)
        val result=token(body,issuer.time,scope,guard={
            identity.binding(pending,generation,thumbprint,boot(),elapsed())
            require(pending.consumed.get())
        })
        scope.request {session(result,issuer,pending.nonce,null).also {admission?.check(time=result.time,requireDiscovered=true)}}
    }
    private fun validateSession(session:AdminSession,unused:Boolean=true,admit:Boolean=true) {
        if(admit)admission?.check(time=session.time,requireDiscovered=true)
        require(session.authority==authority && session.keyThumbprint==thumbprint && session.bootCount==boot())
        session.time.window(boot(),elapsed())
        if(session.family.isClosed() || unused && !session.available())throw AdminException(AdminFailure.REAUTHENTICATE)
        if(elapsed()>=session.sessionUntilElapsedMs)throw AdminException(AdminFailure.SESSION_EXPIRED)
    }
    private fun floor(first:TrustedTime,second:TrustedTime):TrustedTime {
        val now=elapsed();val currentBoot=boot()
        val a=first.window(currentBoot,now);val b=second.window(currentBoot,now)
        require(a.lowerMs<=Math.addExact(b.upperMs,30_000) && b.lowerMs<=Math.addExact(a.upperMs,30_000))
        return TrustedTime(currentBoot,now,maxOf(a.lowerMs,b.lowerMs),maxOf(a.upperMs,b.upperMs))
    }
    /** Only a nonce challenge can repeat the same refresh inside one operation. Uncertain dispatch retires it. */
    fun refresh(previous:AdminSession,issuer:AdminIssuerState,scope:IdentityScope):AdminSession {
        var dispatched=false
        try {
            return checked {
                validateSession(previous);validateIssuer(issuer)
                val trusted=floor(previous.time,issuer.time)
                val body=refreshBody(previous.refreshToken)
                val result=token(body,trusted,scope,guard={validateSession(previous,false);validateIssuer(issuer)}) {
                    if(!previous.consume())throw AdminException(AdminFailure.REAUTHENTICATE)
                    dispatched=true
                }
                scope.request {session(result,issuer,previous.originalNonce,previous).also {
                    admission?.check(time=result.time,requireDiscovered=true)
                }}
            }
        } catch(e:AdminException) {
            // The transport cannot prove whether a dispatched rotating refresh was committed.
            // A new operation must never replay it; cancellation before dispatch remains cancellation.
            if(dispatched)throw AdminException(AdminFailure.REAUTHENTICATE)
            throw e
        }
    }
    private fun session(delivered:Delivered,issuer:AdminIssuerState,nonce:String,previous:AdminSession?):AdminSession {
        if(previous?.family?.isClosed()==true)throw AdminException(AdminFailure.REAUTHENTICATE)
        val data=delivered.data;require(data.getValue("token_type").text()=="DPoP")
        val access=data.getValue("access_token").text();val refresh=data.getValue("refresh_token").text()
        require(access.length in 24..16_384 && refresh.length in 24..16_384 && access!=refresh &&
            access.all {it.code in 33..126} && refresh.all {it.code in 33..126})
        require(refreshBody(refresh).size<=8192)
        require(previous==null || access!=previous.accessToken && refresh!=previous.refreshToken)
        val expires=data.getValue("expires_in").integer();val refreshExpires=data.getValue("refresh_expires_in").integer()
        require(expires in 1..600 && refreshExpires in 1..86_400)
        val id=data["id_token"]?.text()
        val now=elapsed();val currentBoot=boot();val window=delivered.time.window(currentBoot,now)
        val principal=identity.tokens(id,access,issuer.keys,thumbprint,nonce,window,previous==null,previous?.subject)
        val expiry=Math.multiplyExact(principal.accessExpiresSeconds,1000)
        // expires_in and signed exp must describe the same expiry within HTTPS Date precision/RTT.
        require(expiry>=Math.addExact(delivered.time.lowerMs,(expires-1)*1000) &&
            expiry<=Math.addExact(delivered.time.upperMs,(expires+1)*1000))
        data["scope"]?.let {
            val scopes=AdminIdentity.scope(it.text())
            val accessClaims=Identity.objectJSON(Policy.utf8(Policy.decode64(access.split('.')[1])))
            require(scopes==AdminIdentity.scope(accessClaims.getValue("scope").text()))
        }
        val accessDeadline=Math.addExact(now,expiry-window.upperMs)
        val serverRefreshDeadline=Math.addExact(delivered.time.elapsedMs,
            Math.addExact(delivered.time.lowerMs,refreshExpires*1000)-delivered.time.upperMs)
        val deadline=minOf(serverRefreshDeadline,previous?.sessionUntilElapsedMs ?:
            Math.addExact(delivered.time.elapsedMs,28_800_000-(delivered.time.upperMs-delivered.time.lowerMs)))
        require(accessDeadline>now && deadline>now)
        return AdminSession(access,refresh,principal.subject,thumbprint,authority,currentBoot,
            minOf(accessDeadline,deadline),deadline,delivered.time,nonce,previous?.family?:AdminSessionFamily()).also {
            if(!it.available())throw AdminException(AdminFailure.REAUTHENTICATE)
        }
    }
    private fun refreshBody(refresh:String)=Identity.form(linkedMapOf("grant_type" to "refresh_token",
        "client_id" to AdminBootstrap.CLIENT_ID,"refresh_token" to refresh)).toByteArray(Charsets.UTF_8)
    private fun controlAccess(session:AdminSession,time:TrustedTime?=null,admit:Boolean=true) {
        if(admission==null)throw AdminException(AdminFailure.REAUTHENTICATE)
        validateSession(session,admit=admit)
        require(Identity.thumbprint(key.publicKey)==thumbprint)
        if(elapsed()>=session.accessUntilElapsedMs)throw AdminException(AdminFailure.REAUTHENTICATE)
        val expiry=Math.addExact(session.time.upperMs,session.accessUntilElapsedMs-session.time.elapsedMs)
        admission.priorTime()?.let {
            if(it.window(boot(),elapsed()).upperMs>=expiry)throw AdminException(AdminFailure.REAUTHENTICATE)
        }
        time?.let {
            if(admit)admission.check(time=it,requireDiscovered=true)
            // A newly observed server clock can reject an access token; it can never extend its lease.
            if(it.window(boot(),elapsed()).upperMs>=expiry)throw AdminException(AdminFailure.REAUTHENTICATE)
        }
    }
    private fun <T> controlRead(read:AdminControl.Read,target:String,current:AdminSession,scope:IdentityScope,prefix:String="",
        includeReportExpiry:Boolean=false,owner:String="",includeSelectedRoute:Boolean=false,
        window:AdminDiagnosticWindow?=null,unavailable:(()->T)?=null,reviewRequestId:String?=null,
        parse:(JsonObject,TimeWindow,String,Boolean)->T):T=checked {
        controlAccess(current)
        val guard=checkNotNull(admission)
        val prior=guard.priorTime()
        val trusted=if(prior==null)current.time else floor(current.time,prior)
        val started=start();val url=identity.metadata.apiOrigin+AdminControl.PATH
        fun checkBudget() {
            val now=elapsed()
            require(boot()==started.boot && now>=started.elapsed && now-started.elapsed<20_000)
            if(!current.available() || now>=current.accessUntilElapsedMs)throw AdminException(AdminFailure.REAUTHENTICATE)
        }
        val extended=includeReportExpiry || includeSelectedRoute
        fun send(legacy:Boolean):Reply {
            val body=AdminControl.request(read,target,prefix,includeReportExpiry && !legacy,owner,
                includeSelectedRoute && !legacy,window,reviewRequestId)
            val proof=scope.request {
                controlAccess(current)
                checkBudget()
                Identity.proof(key.publicKey,key::sign,"POST",url,trusted.proofSecond(started.boot,elapsed()),
                    token=current.accessToken,body=body)
            }
            // DNS and TLS on a compatibility read must not renew the original dispatch budget.
            val beforeWrite:(()->Unit)?=if(legacy) ::checkBudget else null
            return scope.request(checkDispatch=beforeWrite) {
                controlAccess(current)
                checkBudget()
                exchange.request("POST",url,mapOf("Content-Type" to "application/json","Cache-Control" to "no-store",
                    "Authorization" to "DPoP ${current.accessToken}","DPoP" to proof),body.copyOf(),it,read.maxReply).also {
                    controlAccess(current)
                }
            }
        }
        // An older schema can reject the optional field after consuming the proof.
        // Never reuse its body, request ID, proof or clock as authority for the second read.
        val first=send(legacy=false)
        val legacy=owner.isEmpty() && extended && first.status==400 && first.headers.keys.none {it.equals("dpop-nonce",true)} &&
            catalogCode(first)=="catalog_invalid"
        val reply=if(legacy)send(legacy=true) else first
        val missing=if(read==AdminControl.Read.DIAGNOSTIC_RESULT && reply.status==404 &&
            reply.headers.keys.none {it.equals("dpop-nonce",true)} &&
            catalogCode(reply)=="diagnostic_result_unavailable")unavailable else null
        if(reply.status!=200 && missing==null)throw AdminException(when(reply.status) {
            401->AdminFailure.REAUTHENTICATE
            403->forbidden(reply)
            in 500..599->AdminFailure.TRANSPORT
            else->AdminFailure.INVALID_REPLY
        })
        val time=observed(reply,started,trusted)
        val result=scope.request {
            if(missing!=null) {
                // Even an unavailable result requires a current, uncanceled read and a trusted clock.
                controlAccess(current,time)
                return@request missing()
            }
            require(reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase()=="application/json")
            require(reply.body.size in 1..read.maxReply)
            val wire=Policy.utf8(reply.body)
            val document=AdminControl.objectReply(wire,read)
            controlAccess(current,time)
            parse(document,time.window(boot(),elapsed()),wire,extended && !legacy).also {controlAccess(current,time)}
        }
        val accepted=guard.record(time)
        controlAccess(current,accepted,admit=false)
        result
    }
    fun listUsers(after:String,session:AdminSession,scope:IdentityScope,prefix:String=""):AdminUserPage =
        controlRead(AdminControl.Read.USERS,after,session,scope,prefix) {document,time,wire,_->
            AdminControl.users(document,after,time,wire,prefix)
        }
    fun listDevices(after:String,session:AdminSession,scope:IdentityScope,prefix:String="",
        includeReportExpiry:Boolean=false,owner:String=""):AdminDevicePage =
        controlRead(AdminControl.Read.DEVICES,after,session,scope,prefix,includeReportExpiry,owner) {document,time,wire,timed->
            AdminControl.devices(document,after,time,wire,prefix,timed).also {
                // Owner selection requires a server that already supports report expiry.
                if(owner.isNotEmpty() && includeReportExpiry)require(it.reportExpiry)
            }
        }
    fun deviceConfiguration(id:String,session:AdminSession,scope:IdentityScope,
        includeReportExpiry:Boolean=false):AdminDeviceConfiguration =
        controlRead(AdminControl.Read.CONFIGURATION,id,session,scope,includeReportExpiry=includeReportExpiry) {document,time,wire,timed->
            AdminControl.configuration(document,id,time,wire,timed)
        }
    fun deviceRuntime(id:String,session:AdminSession,scope:IdentityScope,
        includeSelectedRoute:Boolean=false):AdminDeviceRuntime =
        controlRead(AdminControl.Read.RUNTIME,id,session,scope,includeSelectedRoute=includeSelectedRoute) {document,time,wire,requested->
            AdminControl.runtime(document,id,time,wire,requested)
        }
    fun revocationStatus(id:String,session:AdminSession,scope:IdentityScope):AdminRevocationStatus = checked {
        val lookup=start()
        val requestId=Identity.random()
        controlRead(AdminControl.Read.REVOCATION,id,session,scope,reviewRequestId=requestId) {document,time,wire,_->
            AdminControl.revocationStatus(document,id,time,wire) { observed ->
                // The server audits whole seconds before reading the peer status.
                // Neither a slow lookup nor the subsecond of its reply extends the review.
                val received=elapsed()
                val serverUntil=observed/1000*1000+180_000
                val until=minOf(Math.addExact(lookup.elapsed,179_000L),session.accessUntilElapsedMs,
                    session.sessionUntilElapsedMs,Math.addExact(received,serverUntil-time.upperMs))
                if(boot()!=lookup.boot || received<lookup.elapsed || received>=until)null
                else AdminRevocationReview(this,session,requestId,received,until,serverUntil)
            }
        }
    }

    /** Consume one explicit review before signing. An uncertain result requires a new status read. */
    fun applyRevocation(review:AdminRevocationStatus,confirmDevice:String,session:AdminSession,
                        scope:IdentityScope):AdminRevocationReceipt = checked {
        val ticket=review.consume(this,session)
        val guard=checkNotNull(admission)
        val started=start()
        val requestId=Identity.random()
        val body=AdminControl.revocationBody(review.device,confirmDevice,ticket.requestId,requestId)
        try {
            // The final write check also runs on the HTTP worker after DNS and TLS.
            // Use only local clocks and ownership there, never a new discovery lookup.
            fun checkWindow(time:TrustedTime?=null) {
                val now=elapsed()
                val currentBoot=boot()
                if(currentBoot!=session.bootCount || started.boot!=currentBoot || !session.available() ||
                    started.elapsed<ticket.receivedElapsedMs || now<started.elapsed ||
                    now-started.elapsed>=20_000 || now>=ticket.untilElapsedMs)
                    throw DeliveryException(DeliveryFailure.CANCELLED)
                val latest=checkNotNull(guard.priorTime()).window(currentBoot,now).upperMs
                val upper=maxOf(latest,time?.window(currentBoot,now)?.upperMs?:0L)
                if(upper>=ticket.untilServerMs ||
                    upper>=Math.addExact(session.time.upperMs,session.accessUntilElapsedMs-session.time.elapsedMs))
                    throw DeliveryException(DeliveryFailure.CANCELLED)
            }
            checkWindow()
            controlAccess(session)
            val trusted=floor(session.time,checkNotNull(guard.priorTime()))
            val url=identity.metadata.apiOrigin+AdminControl.PATH
            val proof=scope.request {
                controlAccess(session)
                checkWindow()
                Identity.proof(key.publicKey,key::sign,"POST",url,trusted.proofSecond(started.boot,elapsed()),
                    token=session.accessToken,body=body,maxBody=AdminControl.REVOCATION_LIMIT)
            }
            val reply=scope.request(checkDispatch={checkWindow()}) {
                controlAccess(session)
                checkWindow()
                exchange.request("POST",url,mapOf("Content-Type" to "application/json","Cache-Control" to "no-store",
                    "Authorization" to "DPoP ${session.accessToken}","DPoP" to proof),body.copyOf(),it,AdminControl.REVOCATION_LIMIT)
                    .also {controlAccess(session)}
            }
            if(reply.status!=200)throw AdminException(actionFailure(reply))
            require(reply.headers.keys.none {it.equals("dpop-nonce",true)} &&
                reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase()=="application/json")
            val time=observed(reply,started,trusted)
            val result=scope.request {
                controlAccess(session,time)
                checkWindow(time)
                AdminControl.revocationReceipt(reply.body,review,requestId,time.window(boot(),elapsed()))
                    .also {controlAccess(session,time)}
            }
            val accepted=guard.record(time)
            controlAccess(session,accepted,admit=false)
            checkWindow(accepted)
            scope.ensureActive()
            result
        } finally {body.fill(0)}
    }

    // Invitations use the ordinary administrative session and the exact device
    // service that supplied its signed discovery. No authority comes from a QR.
    private fun invitationDeadline(until: Long, now: Long, upper: Long, session: AdminSession): Long {
        val remaining = Math.subtractExact(Math.multiplyExact(until, 1000L), upper)
        if (remaining <= 0L) return 0L
        // Subtract the same 200 ppm allowance as TrustedTime.window.
        val delta = minOf(remaining, 600_000L)
        return minOf(session.accessUntilElapsedMs, session.sessionUntilElapsedMs,
            Math.addExact(now, delta - (delta + 4999L) / 5000L))
    }

    /** Local preview. No request, proof or server-side invitation is created. */
    fun prepareInvitation(owner: String, grantHash: String, minutes: Int, session: AdminSession): AdminInvitationIssue = checked {
        if (!AdminIdentity.digest(owner) || !AdminIdentity.digest(grantHash) || minutes !in 1..10)
            throw AdminException(AdminFailure.INVALID_CONFIGURATION)
        controlAccess(session)
        val guard = checkNotNull(admission)
        val service = guard.invitationService()
        val signed = checkNotNull(service.invitationFloor)
        val trusted = floor(session.time, checkNotNull(guard.priorTime()))
        val started = start()
        val window = trusted.window(started.boot, started.elapsed)
        val expires = minOf(service.expiresSeconds, window.lowerMs / 1000L + minutes * 60L)
        val until = invitationDeadline(expires, started.elapsed, window.upperMs, session)
        if (until <= started.elapsed) throw AdminException(AdminFailure.REAUTHENTICATE)
        AdminInvitationIssue(this, session, owner, grantHash, signed.serviceId, signed.revision,
            expires, until, started.elapsed, Identity.random())
    }

    /** Read one authorized assignment. A signed issue request is a separate user action. */
    fun resolveInvitation(owner: String, minutes: Int, session: AdminSession, scope: IdentityScope): AdminInvitationIssue {
        if (!AdminIdentity.digest(owner) || minutes !in 1..10)
            throw AdminException(AdminFailure.INVALID_CONFIGURATION)
        return invitationRequest(session, scope, 0, Long.MAX_VALUE, Long.MAX_VALUE,
            AdminInvitationWire.RECIPIENT_LIMIT,
            body = { AdminInvitationWire.recipient(owner, Identity.random()) },
            decode = { bytes, service, time ->
                val recipient = AdminInvitationWire.recipient(bytes, owner)
                val floor = checkNotNull(service.invitationFloor)
                // Never accept another service, a stale signed revision, or a
                // server deadline outside the descriptor we verified locally.
                require(recipient.serviceId == floor.serviceId && recipient.bootstrapRevision == floor.revision)
                require(recipient.maximumExpires <= service.expiresSeconds)
                require(recipient.observedAt in (time.lowerMs / 1000L - 20L)..(time.upperMs / 1000L + 30L))
                recipient
            }) { recipient, received, time ->
                // The ten-minute limit starts at the observation. Slow delivery
                // or an over-eager server clock cannot grant a longer window.
                val expires = minOf(recipient.maximumExpires,
                    minOf(recipient.observedAt, time.lowerMs / 1000L) + minutes * 60L)
                val until = invitationDeadline(expires, received, time.upperMs, session)
                if (until <= received) throw AdminException(AdminFailure.CANCELLED)
                AdminInvitationIssue(this, session, recipient.owner, recipient.grantHash,
                    recipient.serviceId, recipient.bootstrapRevision, expires, until, received, Identity.random())
            }
    }

    fun issueInvitation(draft: AdminInvitationIssue, session: AdminSession, scope: IdentityScope): AdminInvitationSnapshot = checked {
        draft.begin(this, session)
        var recoverable = false
        try {
            invitationExchange(session, scope, draft.createdElapsedMs, draft.untilElapsedMs, draft.expires, AdminInvitationWire.ISSUED_LIMIT,
                body = { AdminInvitationWire.issue(draft.owner, draft.grantHash, draft.serviceId, draft.revision,
                    draft.expires, draft.requestId) }) { bytes, service, time ->
                AdminInvitationWire.issued(bytes, draft.owner, draft.expires) { link ->
                    val signed = checkNotNull(service.invitationFloor)
                    val verified = BootstrapTrust.authenticate(link, checkNotNull(service.invitationAnchor),
                        signed, time.lowerMs / 1000L)
                    require(verified.floor == signed && signed.serviceId == draft.serviceId &&
                        signed.revision == draft.revision && verified.descriptor.expires >= draft.expires)
                }
            }
        } catch (error: AdminException) {
            recoverable = error.reason == AdminFailure.TRANSPORT || error.reason == AdminFailure.INVALID_REPLY
            throw error
        } finally { draft.finish(recoverable) }
    }

    fun inspectInvitation(id: String, session: AdminSession, scope: IdentityScope): AdminInvitationSnapshot =
        invitationExchange(session, scope, 0, Long.MAX_VALUE, Long.MAX_VALUE, AdminInvitationWire.VIEW_LIMIT,
            reviewed = true, body = { AdminInvitationWire.get(id, Identity.random()) }) { bytes, _, _ ->
            AdminInvitationWire.view(bytes, id)
        }

    fun approveInvitation(snapshot: AdminInvitationSnapshot, pairCode: String, session: AdminSession,
                          scope: IdentityScope): AdminInvitationSnapshot =
        updateInvitation(snapshot, pairCode, session, scope)

    fun revokeInvitation(snapshot: AdminInvitationSnapshot, session: AdminSession, scope: IdentityScope): AdminInvitationSnapshot =
        updateInvitation(snapshot, null, session, scope)

    private fun updateInvitation(snapshot: AdminInvitationSnapshot, pairCode: String?, session: AdminSession,
                                 scope: IdentityScope): AdminInvitationSnapshot {
        snapshot.take(this, session, pairCode != null)
        val review = snapshot.result
        return invitationExchange(session, scope, snapshot.receivedElapsedMs, snapshot.untilElapsedMs,
            review.expires, AdminInvitationWire.VIEW_LIMIT, body = {
                if (pairCode == null) AdminInvitationWire.revoke(review.id, review.version, Identity.random())
                else AdminInvitationWire.approve(review.id, review.version, review.thumbprint, pairCode, Identity.random())
            }) { bytes, _, _ ->
            AdminInvitationWire.view(bytes, review.id).also { result ->
                require(result.owner == review.owner && result.expires == review.expires && result.version > review.version)
                if (pairCode == null) require(result.state == "revoked")
                else require(result.state == "provisioning" && result.thumbprint == review.thumbprint)
            }
        }
    }

    // One dispatch at most per explicit action. Do not retry a write on a
    // challenge, cancellation, timeout, malformed response or changed session.
    private fun invitationExchange(session: AdminSession, scope: IdentityScope, earliest: Long, deadline: Long,
                                   expires: Long, maxBytes: Int, reviewed: Boolean = false, body: () -> ByteArray,
                                   decode: (ByteArray, AdminDiscovery, TimeWindow) -> AdminInvitationResult): AdminInvitationSnapshot =
        invitationRequest(session, scope, earliest, deadline, expires, maxBytes, body, decode) { result, received, time ->
            val until = invitationDeadline(result.expires, received, time.upperMs, session)
            if (result.link.isNotEmpty() && received >= until) throw AdminException(AdminFailure.CANCELLED)
            AdminInvitationSnapshot(this, session, result, received, until, reviewed)
        }

    private fun <T, R> invitationRequest(session: AdminSession, scope: IdentityScope, earliest: Long, deadline: Long,
                                         expires: Long, maxBytes: Int, body: () -> ByteArray,
                                         decode: (ByteArray, AdminDiscovery, TimeWindow) -> T,
                                         accept: (T, Long, TimeWindow) -> R): R = checked {
        scope.ensureActive()
        controlAccess(session)
        val guard = checkNotNull(admission)
        val service = guard.invitationService()
        val trusted = floor(session.time, checkNotNull(guard.priorTime()))
        val started = start()
        val url = identity.metadata.apiOrigin + AdminControl.PATH
        val upperLimit = minOf(Math.multiplyExact(minOf(expires, service.expiresSeconds), 1000L),
            Math.addExact(session.time.upperMs, session.accessUntilElapsedMs - session.time.elapsedMs))
        fun window(latest: TrustedTime = trusted): TimeWindow {
            val now = elapsed()
            if (started.boot != boot() || started.boot != session.bootCount || !session.available() ||
                started.elapsed < earliest || now < started.elapsed || now - started.elapsed >= 20_000 ||
                now >= session.accessUntilElapsedMs || now >= deadline) throw DeliveryException(DeliveryFailure.CANCELLED)
            val bounds = latest.window(started.boot, now)
            if (bounds.upperMs >= upperLimit) throw DeliveryException(DeliveryFailure.CANCELLED)
            return bounds
        }
        window()
        val raw = body()
        try {
            val proof = scope.request {
                controlAccess(session)
                window()
                Identity.proof(key.publicKey, key::sign, "POST", url, trusted.proofSecond(started.boot, elapsed()),
                    token = session.accessToken, body = raw, maxBody = 1024)
            }
            val reply = scope.request(checkDispatch = { window() }) {
                controlAccess(session)
                window()
                exchange.request("POST", url, mapOf("Content-Type" to "application/json", "Cache-Control" to "no-store",
                    "Authorization" to "DPoP " + session.accessToken, "DPoP" to proof), raw.copyOf(), it, maxBytes)
                    .also { controlAccess(session) }
            }
            if (reply.status != 200) throw AdminException(actionFailure(reply))
            require(reply.headers.keys.none { it.equals("dpop-nonce", true) } &&
                reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase() == "application/json")
            val time = observed(reply, started, trusted)
            val result = scope.request {
                controlAccess(session, time)
                decode(reply.body, service, window(time)).also { controlAccess(session, time) }
            }
            val accepted = guard.record(time)
            controlAccess(session, accepted, admit = false)
            val received = elapsed()
            val finalWindow = window(accepted)
            scope.ensureActive()
            accept(result, received, finalWindow)
        } finally { raw.fill(0) }
    }

    private fun actionFailure(reply:Reply):AdminFailure {
        val code=catalogCode(reply)
        return when {
            reply.status==401->AdminFailure.REAUTHENTICATE
            reply.status==403->forbidden(reply)
            reply.status==409 && code=="catalog_revision_conflict"->AdminFailure.CONFLICT
            reply.status==400 && code=="catalog_invalid"->AdminFailure.INVALID_CONFIGURATION
            reply.status==429 && code=="catalog_quota"->AdminFailure.LIMITED
            reply.status in 500..599->AdminFailure.TRANSPORT
            else->AdminFailure.INVALID_REPLY
        }
    }
    fun diagnosticWindow(id:String,session:AdminSession,scope:IdentityScope):AdminDiagnosticWindow =
        controlRead(AdminControl.Read.DIAGNOSTIC_WINDOW,id,session,scope) {document,time,wire,_->
            AdminDiagnostics.window(document,id,time,wire)
        }
    fun diagnosticResult(id:String,window:AdminDiagnosticWindow,session:AdminSession,
        scope:IdentityScope):AdminDiagnosticResult? =
        controlRead<AdminDiagnosticResult?>(AdminControl.Read.DIAGNOSTIC_RESULT,id,session,scope,
            window=window,unavailable={null}) {document,time,wire,_->
            AdminDiagnostics.result(document,window,time,wire)
        }
    /** Stable actor binding for private drafts. This value is not a role or MFA grant. */
    fun layerActor(current:AdminSession):String=checked {
        controlAccess(current)
        Identity.hash((identity.metadata.issuer+"\u0000"+current.subject).toByteArray(Charsets.UTF_8))
    }
    /** Offline editing may outlive the short access token, never the original
     * session, current signed discovery, BOOT or verified account. Value only. */
    fun layerOwnership(current:AdminSession):AdminLayerOwnership=checked {
        require(admission!=null)
        validateSession(current)
        val prior=admission.priorTime()
        val trusted=if(prior==null)current.time else floor(current.time,prior)
        val now=elapsed()
        val window=trusted.window(boot(),now)
        validateSession(current)
        AdminLayerOwnership(identity.editorServiceHash,
            Identity.hash((identity.metadata.issuer+"\u0000"+current.subject).toByteArray(Charsets.UTF_8)),
            identity.metadata.apiOrigin,window,boot(),now,current.sessionUntilElapsedMs,identity.serviceBinding,current.family)
    }
    /** Compute once on the controller worker after a checked response. UI clocks
     * cannot renew the review ticket by reopening a dialog or receiving it late. */
    fun layerReviewDeadline(preview:AdminLayerPreview,current:AdminSession):Long=checked {
        val owned=layerOwnership(current)
        require(!preview.replayOnly && preview.context.actor==owned.actor && preview.context.origin==owned.apiOrigin)
        val reviewUntil=minOf(preview.expiresAtMs,Math.addExact(preview.issuedAtMs,90_000))
        val remaining=reviewUntil-owned.time.upperMs
        require(remaining in 1..90_000)
        minOf(Math.addExact(owned.observedElapsedMs,remaining),owned.sessionUntilElapsedMs)
    }
    /** Exactly one explicit layer operation. Caller journals mutation bytes before
     * invoking this method and owns reconciliation of an uncertain response. */
    fun layerAction(action:AdminLayerRequest,current:AdminSession,scope:IdentityScope):AdminLayerReply=checked {
        controlAccess(current)
        val expected=action.expected
        require(expected.actor.isEmpty() || expected.actor==layerActor(current))
        require(expected.origin.isEmpty() || expected.origin==identity.metadata.apiOrigin)
        val guard=checkNotNull(admission)
        val body=action.bodyBytes()
        try {
            require(body.size in 1..262_144)
            val prior=guard.priorTime()
            val trusted=if(prior==null)current.time else floor(current.time,prior)
            val started=start();val url=identity.metadata.apiOrigin+AdminControl.PATH
            val proof=scope.request {
                controlAccess(current)
                Identity.proof(key.publicKey,key::sign,"POST",url,trusted.proofSecond(started.boot,started.elapsed),
                    token=current.accessToken,body=body,maxBody=262_144)
            }
            val reply=scope.request {
                val now=elapsed()
                require(boot()==started.boot && now>=started.elapsed && now-started.elapsed<=20_000)
                controlAccess(current)
                val headers=linkedMapOf("Content-Type" to "application/json","Cache-Control" to "no-store",
                    "Authorization" to "DPoP ${current.accessToken}","DPoP" to proof)
                // Request only a finite rejection reason. The web review also
                // adds metadata to a successful preview, outside our schema.
                if(action.action==AdminLayerAction.REQUEST_GET)headers["X-SYN443-Configuration-Review"]="reasons"
                exchange.request("POST",url,headers.toMap(),body.copyOf(),it,action.maxReplyBytes)
                    .also {controlAccess(current)}
            }
            if(reply.status!=200)throw AdminException(actionFailure(reply))
            val time=observed(reply,started,trusted)
            val result=scope.request {
                require(reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase()=="application/json")
                require(reply.body.size in 1..action.maxReplyBytes)
                controlAccess(current,time)
                AdminLayerControl.parseReply(action,Policy.utf8(reply.body),time.window(boot(),elapsed()))
                    .also {controlAccess(current,time)}
            }
            val accepted=guard.record(time)
            controlAccess(current,accepted,admit=false)
            result
        }finally {body.fill(0)}
    }
    /** Single explicit foreground operation. The caller must fence the enrolled
     * session, selected device, policy and foreground owner even on the HTTP worker. */
    fun admitLocalTrial(
        intent: LocalTrialIntent,
        receipt: LocalTrialReceipt,
        current: AdminSession,
        scope: IdentityScope,
        andDeviceCurrent: (AdminLayerOwnership, TimeWindow) -> Boolean,
    ): LocalTrialAdmission = checked {
        scope.ensureActive()
        val owner = layerOwnership(current)
        intent.checkOwner(owner)
        intent.checkSubmitted(receipt.submitted)
        require(receipt.witness === intent.witness && receipt.time.boot == receipt.submitted.time.boot &&
            receipt.time.elapsedMs >= receipt.submitted.time.elapsedMs &&
            receipt.time.lowerMs >= receipt.submitted.time.lowerMs && receipt.time.upperMs >= receipt.submitted.time.upperMs)
        val guard = checkNotNull(admission)
        val trusted = floor(floor(current.time, checkNotNull(guard.priorTime())), receipt.time)
        val started = start()
        val mfaUntil = LocalTrialAdmission.mfaUntil(current, identity.metadata.assuranceAcr,
            trusted.window(started.boot, started.elapsed))
        val device = receipt.submitted.session
        require(receipt.expiresAtMs <= minOf(device.accessUntilMs, device.refreshUntilMs,
            Math.addExact(receipt.time.upperMs, 180_000L)))
        val limit = minOf(receipt.expiresAtMs, intent.previewExpiresAtMs, mfaUntil)
        val url = owner.apiOrigin + AdminControl.PATH
        fun ownerAt(anchor: TrustedTime, at: Long) = AdminLayerOwnership(
            owner.serviceHash, owner.actor, owner.apiOrigin, anchor.window(boot(), at), started.boot,
            at, current.sessionUntilElapsedMs, owner.legacyServiceHash, current.family,
        ).also { intent.checkOwner(it) }
        fun live(latest: TrustedTime = trusted, until: Long = limit) {
            scope.ensureActive()
            controlAccess(current, latest)
            val anchor = floor(latest, checkNotNull(guard.priorTime()))
            val now = elapsed()
            val active = ownerAt(anchor, now)
            val window = active.time
            if (window.upperMs >= mfaUntil) throw AdminException(AdminFailure.REAUTHENTICATE)
            require(until <= limit && window.upperMs < until)
            if (!andDeviceCurrent(active, window)) throw DeliveryException(DeliveryFailure.CANCELLED)
            scope.ensureActive()
            val end = elapsed()
            if (!current.available() || boot() != started.boot || end < now || end - started.elapsed !in 0L..20_000L ||
                end >= current.accessUntilElapsedMs || anchor.window(started.boot, end).upperMs >= until)
                throw DeliveryException(DeliveryFailure.CANCELLED)
            if (end != now) ownerAt(anchor, end)
        }
        live()
        if (!intent.claimAdmission()) throw AdminException(AdminFailure.CANCELLED)
        val body = LocalTrialAdmission.body(intent, receipt)
        try {
            val proof = scope.request {
                live()
                Identity.proof(key.publicKey, key::sign, "POST", url, trusted.proofSecond(started.boot, elapsed()),
                    token = current.accessToken, body = body, maxBody = LocalTrialAdmission.MAX_REQUEST)
            }
            val reply = scope.request(checkDispatch = { live() }) { child ->
                live()
                exchange.request("POST", url, mapOf("Content-Type" to "application/json", "Cache-Control" to "no-store",
                    "Authorization" to "DPoP ${current.accessToken}", "DPoP" to proof), body, child, LocalTrialAdmission.MAX_REPLY)
                    .also { live() }
            }
            require(reply.body.size <= LocalTrialAdmission.MAX_REPLY &&
                reply.headers.keys.none { it.equals("dpop-nonce", ignoreCase = true) })
            if (reply.status != 200) throw AdminException(actionFailure(reply))
            val observed = observed(reply, started, trusted)
            val until = scope.request {
                val expires = LocalTrialAdmission.expiry(reply, intent)
                live(observed, expires)
                expires
            }
            val accepted = guard.record(observed)
            live(accepted, until)
            scope.ensureActive()
            LocalTrialAdmission(intent, receipt, until, accepted)
        } finally {
            body.fill(0)
        }
    }

    /** Obtains one online receipt from the verified administrative service for a confirmed local reset. */
    fun authorizeRouteAdvisoryReset(
        action: RouteAdvisoryResetRequest,
        current: AdminSession,
        scope: IdentityScope,
    ): RouteAdvisoryResetAuthorization = checked {
        checkAdvisoryResetOwner(action, current)
        controlAccess(current)
        val guard = checkNotNull(admission)
        val body = action.bytes()
        val limit = RouteAdvisoryResetAuthorization.MAX_BYTES
        try {
            require(body.size in 1..limit)
            val trusted = guard.priorTime()?.let { floor(current.time, it) } ?: current.time
            val started = start()
            val url = identity.metadata.apiOrigin + AdminControl.PATH
            val proof = scope.request {
                checkAdvisoryResetOwner(action, current)
                controlAccess(current)
                if (!action.dispatch()) throw AdminException(AdminFailure.CANCELLED)
                Identity.proof(key.publicKey, key::sign, "POST", url, trusted.proofSecond(started.boot, started.elapsed),
                    token = current.accessToken, body = body, maxBody = limit)
            }
            val reply = scope.request {
                checkAdvisoryResetOwner(action, current)
                controlAccess(current)
                val now = elapsed()
                require(boot() == started.boot && now - started.elapsed in 0L..20_000L)
                exchange.request("POST", url, mapOf("Content-Type" to "application/json", "Cache-Control" to "no-store",
                    "Authorization" to "DPoP ${current.accessToken}", "DPoP" to proof), body.copyOf(), it, limit)
                    .also {
                        checkAdvisoryResetOwner(action, current)
                        controlAccess(current)
                    }
            }
            require(reply.body.size <= limit && reply.headers.keys.none { it.equals("dpop-nonce", true) })
            if (reply.status != 200) throw AdminException(when (reply.status) {
                401 -> AdminFailure.REAUTHENTICATE
                403 -> forbidden(reply)
                409 -> AdminFailure.CONFLICT
                429 -> AdminFailure.LIMITED
                in 500..599 -> AdminFailure.TRANSPORT
                else -> AdminFailure.INVALID_REPLY
            })
            val observedTime = observed(reply, started, trusted)
            scope.request {
                checkAdvisoryResetOwner(action, current)
                controlAccess(current, observedTime)
                require(reply.body.isNotEmpty() &&
                    reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase() == "application/json")
                val result = RouteAdvisoryResetAuthorization.verify(
                    action, Identity.hash(body), Policy.utf8(reply.body), observedTime, boot(), elapsed(),
                )
                val accepted = guard.record(observedTime)
                checkAdvisoryResetOwner(action, current)
                controlAccess(current, accepted, admit = false)
                require(result.current(boot(), elapsed()))
                result
            }
        } finally {
            body.fill(0)
        }
    }

    private fun checkAdvisoryResetOwner(action: RouteAdvisoryResetRequest, current: AdminSession) {
        if (!action.current(current, boot(), elapsed())) throw AdminException(AdminFailure.CANCELLED)
    }

    /** Read-only eligibility for a NEW mutation only. No cached feature grant,
     * session/MFA renewal or reinterpretation of a retained operation. */
    fun configurationRequestVersion(current: AdminSession, scope: IdentityScope): Int =
        configurationProtocol(current, scope).requestVersion

    fun promotionPrepareSupported(current: AdminSession, scope: IdentityScope): Boolean =
        configurationProtocol(current, scope, ConfigurationFeature.PREPARE).featureSupported

    fun promotionDraftCreateVersion(current: AdminSession, scope: IdentityScope): Int? =
        configurationProtocol(current, scope, ConfigurationFeature.CREATE).let { if(it.featureSupported)it.requestVersion else null }

    /** Read support only. Actual admission independently checks the current MFA evidence. */
    fun localTrialPreflightSupported(current: AdminSession, scope: IdentityScope): Boolean =
        configurationProtocol(current, scope, ConfigurationFeature.LOCAL_TRIAL).featureSupported

    /** Separate capability discovery. The reviewed trial still needs explicit confirmation. */
    fun localTrialLaunchSupported(current: AdminSession, scope: IdentityScope): Boolean =
        configurationProtocol(current, scope, ConfigurationFeature.LOCAL_TRIAL_LAUNCH).featureSupported

    private enum class ConfigurationFeature(val requestField: String, val replyField: String, val trialMode: String? = null) {
        PREPARE("includePromotionPrepare","promotionPrepare"),
        CREATE("includePromotionDraftCreate","promotionDraftCreate"),
        LOCAL_TRIAL("includeLocalTrialPreflight", "localTrialPreflight", "checkOnly"),
        LOCAL_TRIAL_LAUNCH("includeLocalTrialLaunch", "localTrialLaunch", "confirmAfterReview")
    }

    private class ConfigurationProtocol(val requestVersion: Int, val featureSupported: Boolean)

    private fun configurationProtocol(current: AdminSession, scope: IdentityScope,
                                      feature: ConfigurationFeature? = null): ConfigurationProtocol = checked {
        controlAccess(current)
        val trialMode = feature?.trialMode
        val trial = trialMode != null
        val guard=checkNotNull(admission)
        val body=Canonical.encode(buildJsonObject {
            put("version",1);put("action","configuration.protocol.get")
            put("requestId",Identity.random())
            put("payload",buildJsonObject { if(feature!=null)put(feature.requestField,true) })
        }).toByteArray(Charsets.UTF_8)
        try {
            require(body.size in 1..8192)
            val prior=guard.priorTime()
            val trusted=if(prior==null)current.time else floor(current.time,prior)
            val started=start();val url=identity.metadata.apiOrigin+AdminControl.PATH
            val proof=scope.request {
                controlAccess(current)
                Identity.proof(key.publicKey,key::sign,"POST",url,trusted.proofSecond(started.boot,started.elapsed),
                    token=current.accessToken,body=body)
            }
            val checkWrite: (() -> Unit)? = if (!trial) null else ({
                val at = elapsed()
                if (!current.available() || boot() != started.boot || at - started.elapsed !in 0L..20_000L ||
                    at >= minOf(current.accessUntilElapsedMs, current.sessionUntilElapsedMs))
                    throw DeliveryException(DeliveryFailure.CANCELLED)
            })
            val reply=scope.request(checkDispatch = checkWrite) {
                val now=elapsed()
                require(boot()==started.boot && now>=started.elapsed && now-started.elapsed<=20_000)
                controlAccess(current)
                exchange.request("POST",url,mapOf("Content-Type" to "application/json","Cache-Control" to "no-store",
                    "Authorization" to "DPoP ${current.accessToken}","DPoP" to proof),body.copyOf(),it,4096)
                    .also {controlAccess(current)}
            }
            require(reply.body.size<=4096 && reply.headers.keys.none {it.equals("dpop-nonce",true)})
            val featureUnavailable = feature != null && reply.status == 403 && when (catalogCode(reply)) {
                "catalog_denied" -> true
                "catalog_reauthentication_required" -> trial
                else -> false
            }
            if(featureUnavailable || reply.status==404 || reply.status==405 || reply.status==400 && catalogCode(reply)=="catalog_invalid") {
                // An unsupported read provides no trusted clock or new authority.
                return@checked scope.request { controlAccess(current); ConfigurationProtocol(1, false) }
            }
            if(reply.status!=200) {
                val code=catalogCode(reply)
                throw AdminException(when {
                    reply.status==401->AdminFailure.REAUTHENTICATE
                    reply.status==403->forbidden(reply)
                    reply.status==409 && code=="catalog_revision_conflict"->AdminFailure.CONFLICT
                    reply.status==429 && code=="catalog_quota"->AdminFailure.LIMITED
                    reply.status in 500..599->AdminFailure.TRANSPORT
                    else->AdminFailure.INVALID_REPLY
                })
            }
            val time=observed(reply,started,trusted)
            val protocol=scope.request {
                require(reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase()=="application/json" && reply.body.isNotEmpty())
                controlAccess(current,time)
                val value=Identity.objectJSON(Policy.utf8(reply.body))
                val baseFields = setOf("version", "configurationRequestVersion")
                val descriptorField = feature?.replyField?.takeIf { it in value }
                require(value.keys == if(descriptorField!=null)baseFields+descriptorField else baseFields)
                val schema=value.getValue("version").jsonPrimitive
                val selected=value.getValue("configurationRequestVersion").jsonPrimitive
                require(!schema.isString && schema.content=="1" && !selected.isString && selected.content in setOf("1","2"))
                if (descriptorField!=null) {
                    val descriptor = value.getValue(descriptorField).jsonObject
                    if (trialMode != null) require(descriptor == buildJsonObject {
                        put("version", 1)
                        put("witnessVersion", 2)
                        put("admissionVersion", 1)
                        put("reviewVersion", 1)
                        put("deliveryVersion", 1)
                        put("targetKind", "ownDevice")
                        put("mode", trialMode)
                    }) else require(descriptor.keys == setOf("version", "fields", "targetKinds") &&
                        descriptor["version"] == JsonPrimitive(1) &&
                        descriptor["fields"] == JsonArray(listOf(JsonPrimitive(AdminLayerControl.PROMOTION_FIELD))) &&
                        descriptor["targetKinds"] == JsonArray(AdminPromotionTargetKind.entries.map { JsonPrimitive(it.wire) }))
                }
                controlAccess(current,time)
                ConfigurationProtocol(selected.content.toInt(), descriptorField != null && (!trial || selected.content == "2"))
            }
            val accepted=guard.record(time)
            controlAccess(current,accepted,admit=false)
            if (trial) scope.ensureActive()
            protocol
        }finally {body.fill(0)}
    }
    /** An explicit lookup/seal of exact retained bytes. The result is a value
     * receipt, never a fresh preview, publication or device activation grant. */
    fun operationReconcile(action:AdminOperationRequest,current:AdminSession,scope:IdentityScope):AdminOperationReceipt=checked {
        controlAccess(current)
        require(action.actor==layerActor(current) && action.origin==identity.metadata.apiOrigin)
        val url=identity.metadata.apiOrigin+"/v1/control/configuration/reconcile"
        require(action.uri==url && action.maxReplyBytes==1_048_576)
        val guard=checkNotNull(admission);val body=action.bodyBytes()
        try {
            // Canonical four-field framing of a full256KiB original remains
            // below350000 bytes, so existing proof admission needs no widening.
            require(body.size in 1..360_448)
            val prior=guard.priorTime()
            val trusted=if(prior==null)current.time else floor(current.time,prior)
            val started=start()
            val proof=scope.request {
                controlAccess(current)
                Identity.proof(key.publicKey,key::sign,"POST",url,trusted.proofSecond(started.boot,started.elapsed),
                    token=current.accessToken,body=body,maxBody=360_448)
            }
            val reply=scope.request {
                val now=elapsed()
                require(boot()==started.boot && now>=started.elapsed && now-started.elapsed<=20_000)
                controlAccess(current)
                exchange.request("POST",url,mapOf("Content-Type" to "application/json","Cache-Control" to "no-store",
                    "Authorization" to "DPoP ${current.accessToken}","DPoP" to proof),body.copyOf(),it,action.maxReplyBytes)
                    .also {controlAccess(current)}
            }
            if(reply.status!=200) {
                val code=catalogCode(reply)
                throw AdminException(when {
                    reply.status==401->AdminFailure.REAUTHENTICATE
                    reply.status==403->forbidden(reply)
                    reply.status==409 && code=="catalog_revision_conflict"->AdminFailure.CONFLICT
                    reply.status==400 && code=="catalog_invalid"->AdminFailure.INVALID_CONFIGURATION
                    reply.status==429 && code=="catalog_quota"->AdminFailure.LIMITED
                    reply.status in setOf(404,405) || reply.status in 500..599->AdminFailure.TRANSPORT
                    else->AdminFailure.INVALID_REPLY
                })
            }
            val time=observed(reply,started,trusted)
            val result=scope.request {
                require(reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase()=="application/json")
                require(reply.body.size in 1..action.maxReplyBytes)
                controlAccess(current,time)
                AdminOperationReconcile.parseReply(action,Policy.utf8(reply.body),time.window(boot(),elapsed()))
                    .also {controlAccess(current,time)}
            }
            val accepted=guard.record(time)
            controlAccess(current,accepted,admit=false)
            result
        }finally {body.fill(0)}
    }
    /** No transport call and no device identity mutation, including after BOOT or expiry. */
    fun logout(session:AdminSession):AdminLogout=checked {
        require(session.authority==authority && session.keyThumbprint==thumbprint)
        session.retire();AdminLogout(authority,thumbprint)
    }
    companion object {
        /** Source must return one atomically verified current trust snapshot, on a background worker. */
        fun fromDiscovery(source:()->AdminDiscovery?,key:ProofKey,exchange:IdentityExchange,
            boot:()->Int,elapsed:()->Long):AdminProtocol {
            val initial=try {source()} catch(_:Exception) {null}
                ?:throw AdminException(AdminFailure.REAUTHENTICATE)
            return AdminProtocol(initial.identity(),key,exchange,boot,elapsed,AdminDiscoveryGuard(initial,source,boot,elapsed))
        }
    }
}
