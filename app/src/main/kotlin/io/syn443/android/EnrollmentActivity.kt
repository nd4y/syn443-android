package io.syn443.android

import android.content.Intent
import android.graphics.ImageDecoder
import android.net.Uri
import android.os.Bundle
import android.os.SystemClock
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.viewModelScope
import com.google.zxing.*
import com.google.zxing.common.HybridBinarizer
import io.syn443.android.vpn.BootstrapTrustStore
import io.syn443.identity.BootstrapTrust
import io.syn443.identity.Identity
import kotlinx.coroutines.*
import org.json.JSONObject
import java.io.File
import java.io.InputStream
import java.nio.ByteBuffer
import java.util.UUID

/** Incoming content is preview-only. No key/code leaves this device before the
 * explicit binding confirmation and installation-root verification. */
class EnrollmentActivity:ComponentActivity() {
    internal companion object {
        const val KEYCLOAK_SETUP = "io.syn443.android.action.KEYCLOAK_SETUP"
    }
    private val model by lazy {ViewModelProvider(this)[EnrollmentModel::class.java]}

    override fun onCreate(savedInstanceState:Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if(model.review==null)receive(if(savedInstanceState==null)intent else Intent())
        else intent=Intent(this,EnrollmentActivity::class.java)
        setContent {
            Syn443Theme {
                Surface(Modifier.fillMaxSize()) {
                    val review=checkNotNull(model.review)
                    key(review) {
                        EnrollmentScreen(review,model.viewModelScope,lifecycle,model.keycloakSetup,onExit={ finish() }) { browser ->
                            startActivity(Intent(this,MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_REORDER_TO_FRONT))
                            if(browser!=null)startActivity(Intent(Intent.ACTION_VIEW,browser.toUri()).addCategory(Intent.CATEGORY_BROWSABLE))
                            finish()
                        }
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent:Intent) {
        super.onNewIntent(intent)
        receive(intent)
    }

    private fun receive(source:Intent) {
        val raw=source.dataString?.takeIf {source.action==Intent.ACTION_VIEW}
        val next = when {
            raw == null -> ""
            raw.startsWith("syn443://") -> scannedInvitation(raw)
            else -> runCatching { BootstrapTrust.unwrapAppLink(raw, BuildConfig.ENROLLMENT_LINK_HOST) }.getOrNull()
        }
        intent = Intent(this, EnrollmentActivity::class.java)
        model.receive(next, source.action == KEYCLOAK_SETUP)
    }
}

/** Only the picker grants file access. The file is the same bounded service
 * link as a QR, without an anchor, a registration code or an alternate parser. */
internal object ServiceLinkFile {
    fun decode(context:android.content.Context,uri:Uri):String {
        require(uri.scheme=="content" && !uri.authority.isNullOrBlank())
        return requireNotNull(context.contentResolver.openInputStream(uri)).use(::read)
    }

    fun read(input:InputStream):String {
        val bytes=ByteArray(BootstrapTrust.SERVICE_PREFIX.length+BootstrapTrust.MAX_MANIFEST+1)
        return try {
            var size=0
            while(size<bytes.size) {
                val count=input.read(bytes,size,bytes.size-size)
                if(count<0)break
                require(count>0)
                size+=count
            }
            require(size in 1 until bytes.size)
            Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes,0,size)).toString().also {
                BootstrapTrust.serviceManifest(it)
            }
        } finally {bytes.fill(0)}
    }
}

internal object InvitationQr {
    fun decode(context:android.content.Context,uri:Uri):String {
        require(uri.scheme=="content")
        val bytes=context.contentResolver.openInputStream(uri).use {input->
            requireNotNull(input);val output=java.io.ByteArrayOutputStream();val buffer=ByteArray(16384)
            while(true){val count=input.read(buffer);if(count<0)break;require(output.size()+count<=16*1024*1024);output.write(buffer,0,count)}
            output.toByteArray()
        }
        val bitmap=ImageDecoder.decodeBitmap(ImageDecoder.createSource(java.nio.ByteBuffer.wrap(bytes))){decoder,info,_->
            val width=info.size.width;val height=info.size.height
            require(width in 1..16384 && height in 1..16384 && width.toLong()*height<=32_000_000)
            val scale=maxOf(width,height).toDouble()/2048
            if(scale>1)decoder.setTargetSize((width/scale).toInt().coerceAtLeast(1),(height/scale).toInt().coerceAtLeast(1))
            decoder.allocator=ImageDecoder.ALLOCATOR_SOFTWARE
        }
        return try {
            val pixels=IntArray(bitmap.width*bitmap.height);bitmap.getPixels(pixels,0,bitmap.width,0,0,bitmap.width,bitmap.height)
            val source=RGBLuminanceSource(bitmap.width,bitmap.height,pixels)
            val hints=mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),DecodeHintType.TRY_HARDER to true)
            val reader=MultiFormatReader()
            fun read(luminance:LuminanceSource,pure:Boolean=false):com.google.zxing.Result? {
                reader.reset()
                return try {
                    reader.decode(BinaryBitmap(HybridBinarizer(luminance)),
                        if(pure)hints+(DecodeHintType.PURE_BARCODE to true) else hints)
                } catch(_:NotFoundException) {
                    null
                }
            }
            val inverted=source.invert()
            // Clean QR images can be read directly if finder-pattern detection
            // fails. The link still passes the same bounded invitation parser.
            val result=read(source) ?: read(inverted) ?: read(source,true) ?: read(inverted,true)
                ?: throw NotFoundException.getNotFoundInstance()
            requireNotNull(scannedInvitation(result.text))
        } finally {bitmap.recycle();bytes.fill(0)}
    }
}

/** Only the current Activity's memory owns the link, review and hand-off.
 * Secrets do not enter saved instance state or persistent storage. */
internal class EnrollmentModel:ViewModel() {
    var review by mutableStateOf<EnrollmentReview?>(null)
        private set

    var keycloakSetup by mutableStateOf(false)
        private set

    fun receive(raw:String?, forLogin:Boolean=false) {
        // Messenger redelivery may use a different carrier for the same invitation.
        if(!raw.isNullOrEmpty() && review?.incoming==raw)return
        review?.retire()
        keycloakSetup=forLogin && raw==""
        review=EnrollmentReview(raw)
    }

    override fun onCleared() {review?.retire()}
}

internal class EnrollmentReview(val incoming:String?,private val elapsed:()->Long=SystemClock::elapsedRealtime) {
    class Ticket(val id:String,val created:Long)
    class Verified(val ticket:Ticket,val service:String,val origin:String,val issuer:String,val revision:Long,
                   val profile:Boolean=false,val panelOrigin:String="",val previousIssuer:String="",
                   val realmConfirmation:String="") {
        fun matches(other:Verified)=ticket===other.ticket && service==other.service && origin==other.origin &&
            issuer==other.issuer && revision==other.revision && profile==other.profile && panelOrigin==other.panelOrigin &&
            previousIssuer==other.previousIssuer && realmConfirmation==other.realmConfirmation
    }
    class Handoff(val manual:Boolean,val created:Long,val profileTicket:String?=null) {
        /** An earlier profile can already be ready. Only this save can acknowledge this review. */
        fun saved(status:JSONObject):Boolean {
            check(profileTicket!=null)
            if(status.opt("busy")==true)return false
            check(status.opt("busy")==false && status.opt("phase")=="SIGNED_OUT" &&
                status.opt("profileReady")==true && status.opt("profileTicket")==profileTicket)
            return true
        }
    }
    private var initialPreview=incoming?.startsWith(BootstrapTrust.SERVICE_PREFIX)==true
    var link by mutableStateOf(incoming.orEmpty())
        private set
    var message by mutableStateOf(if(incoming==null)"Ссылка недействительна. Вставьте ссылку SYN443 или отсканируйте QR-код." else "")
    var busy by mutableStateOf(false)
        private set
    var ticket by mutableStateOf<Ticket?>(null)
        private set
    var preview by mutableStateOf<Verified?>(null)
        private set
    var handoff by mutableStateOf<Handoff?>(null)
        private set
    @Volatile var retired=false
        private set

    fun retire() {
        retired=true
        ticket=null;preview=null;handoff=null;link=""
    }
    fun edit(value:String,note:String="") {
        if(retired || busy || value.length>BootstrapTrust.MAX_LINK)return
        initialPreview=false
        ticket=null;preview=null;link=value;message=note
    }
    private fun reset(note:String) {
        if(retired)return
        busy=false;ticket=null;preview=null;handoff=null;message=note
    }
    private fun expired()=reset("Время проверки истекло. Проверьте ссылку ещё раз.")
    // Time starts before admission. The controller owns the authoritative deadline.
    private fun current(t:Ticket)=!retired && elapsed()-t.created in 0L until 120_000L

    suspend fun requestInitial(admit:suspend (String,String)->Boolean) {
        if(initialPreview)request(admit)
    }
    suspend fun request(admit:suspend (String,String)->Boolean) {
        if(retired || busy || link.isBlank())return
        initialPreview=false
        busy=true;preview=null;ticket=null;message=""
        val next=Ticket(UUID.randomUUID().toString().replace("-",""),elapsed())
        val ok=try {admit(next.id,link)}catch(e:CancellationException){throw e}catch(_:Exception){false}
        if(retired)return
        if(!ok)reset("Завершите текущую сессию или дождитесь операции.")
        else if(!current(next))expired()
        else ticket=next
    }
    private fun proof(t:Ticket,result:JSONObject?):Verified? {
        if(result==null || result.optString("state")!="verified")return null
        val service=result.opt("serviceId") as? String ?:return null
        val origin=result.opt("origin") as? String ?:return null
        val issuer=result.opt("issuer") as? String ?:return null
        val number=when(val revision=result.opt("revision")) {
            is Int->revision.toLong()
            is Long->revision
            else->return null
        }
        if(service.isBlank() || origin.isBlank() || issuer.isBlank() || number<=0)return null
        val profile=link.startsWith(BootstrapTrust.SERVICE_PREFIX)
        val change=result.has("previousIssuer") || result.has("realmConfirmation")
        if(!profile) {
            if(change || result.has("profile") || result.has("panelOrigin"))return null
            return Verified(t,service,origin,issuer,number)
        }
        if(result.opt("profile")!=true)return null
        val panel=result.opt("panelOrigin") as? String ?:return null
        val previous=if(change) (result.opt("previousIssuer") as? String ?:return null) else ""
        val confirmation=if(change) (result.opt("realmConfirmation") as? String ?:return null) else ""
        try {
            BootstrapTrust.serviceManifest(link)
            Identity.controlOrigin(origin)
            Identity.https(issuer)
            if(panel.isNotEmpty())Identity.controlOrigin(panel)
            if(change && (!confirmation.matches(Regex("[A-Za-z0-9_-]{43}")) ||
                !BootstrapTrustStore.sameOriginRealmChange(previous,issuer)))return null
        } catch(_:Exception){return null}
        return Verified(t,service,origin,issuer,number,true,panel,previous,confirmation)
    }
    /** A verified review is checked once on return. Only initial verification polls. */
    suspend fun verify(t:Ticket,lookup:suspend (String)->JSONObject?) {
        if(retired || ticket!==t)return
        busy=true
        repeat(100) {
            currentCoroutineContext().ensureActive()
            if(retired || ticket!==t)return
            if(!current(t))return expired()
            val result=try {lookup(t.id)}catch(e:CancellationException){throw e}catch(_:Exception){null}
            currentCoroutineContext().ensureActive()
            if(retired || ticket!==t)return
            if(!current(t) || result?.optString("state")=="gone")return expired()
            val next=proof(t,result)
            if(next!=null && preview?.matches(next)!=false) {
                preview=next
                busy=false
                return
            }
            if(preview!=null || result?.optString("state")!="pending")
                return reset("Не удалось проверить подпись. Проверьте ссылку и повторите попытку.")
            delay(100)
        }
        reset("Проверка не завершена. Повторите попытку.")
    }
    suspend fun expireWhenDue(t:Ticket) {
        if(ticket!==t || retired)return
        delay((120_000L-(elapsed()-t.created)).coerceIn(0L,120_000L))
        if(ticket===t && !current(t))expired()
    }
    suspend fun confirm(expected:Verified,manual:Boolean,lookup:suspend (String)->JSONObject?,
                        start:suspend (String,Boolean)->Boolean) =
        commit(expected,manual,false,lookup) {id->start(id,manual)}

    suspend fun save(expected:Verified,lookup:suspend (String)->JSONObject?,saveProfile:suspend (String)->Boolean) =
        commit(expected,false,true,lookup,start=saveProfile)

    suspend fun changeRealm(expected:Verified,lookup:suspend (String)->JSONObject?,
                            confirm:suspend (String,String)->Boolean) =
        commit(expected,false,true,lookup,changingRealm=true) {id->confirm(id,expected.realmConfirmation)}

    private suspend fun commit(expected:Verified,manual:Boolean,saveOnly:Boolean,lookup:suspend (String)->JSONObject?,
                               changingRealm:Boolean=false,start:suspend (String)->Boolean) {
        if(retired || busy || preview!==expected || ticket!==expected.ticket)return
        if(changingRealm!=expected.previousIssuer.isNotEmpty())return
        if((manual && expected.profile) || (saveOnly && !expected.profile))return
        val t=expected.ticket
        if(!current(t))return expired()
        // Claim the action before any suspension, including a second button tap.
        busy=true;ticket=null;preview=null
        val result=try {lookup(t.id)}catch(e:CancellationException){throw e}catch(_:Exception){null}
        currentCoroutineContext().ensureActive()
        if(retired)return
        if(!current(t) || result?.optString("state")=="gone")return expired()
        val verified=proof(t,result)
        if(verified==null || !expected.matches(verified))return reset("Проверьте ссылку заново.")
        // The provider still atomically checks and consumes the same opaque ticket.
        val accepted=try {start(t.id)}catch(e:CancellationException){throw e}catch(_:Exception){false}
        if(retired)return
        if(!accepted)return reset("Не удалось подтвердить действие. Проверьте статус входа и ссылку ещё раз.")
        if(!saveOnly)link=""
        handoff=Handoff(manual,elapsed(),if(saveOnly)t.id else null)
    }
    fun finish(expected:Handoff,error:Boolean=false):Boolean {
        if(retired || handoff!==expected)return false
        handoff=null
        if(error)reset(if(expected.profileTicket!=null)"Не удалось подтвердить сохранение сервиса. Проверьте ссылку ещё раз."
            else "Не удалось открыть вход. Проверьте статус сессии на главном экране.")
        else link=""
        return true
    }
}

private class EnrollmentCalls(context:android.content.Context,private val review:EnrollmentReview) {
    private val resolver=context.applicationContext.contentResolver
    private val endpoint="content://io.syn443.control".toUri()
    suspend fun command(method:String,arg:String?=null,extras:Bundle?=null)=withContext(Dispatchers.IO) {
        if(review.retired)null else resolver.call(endpoint,method,arg,extras)
    }
    suspend fun lookup(id:String):JSONObject?=command("auth-invite-result",id)?.getString("json")?.let {JSONObject(it)}
    suspend fun admit(id:String,link:String)=command("auth-invite-preview",id,Bundle().apply {putString("link",link)})?.getBoolean("admitted")==true
    suspend fun start(id:String,manual:Boolean)=command(if(manual)"auth-invite-start" else "auth-service-start",id)?.getBoolean("ok")==true
    suspend fun save(id:String)=command("auth-profile-save",id)?.getBoolean("ok")==true
    suspend fun changeRealm(id:String,confirmation:String)=command("auth-profile-change-realm",id,
        Bundle().apply {putString("confirmation",confirmation)})?.getBoolean("ok")==true
}

@Composable private fun EnrollmentScreen(review:EnrollmentReview,owner:CoroutineScope,lifecycle:Lifecycle,keycloakSetup:Boolean,onExit:()->Unit,onStarted:(String?)->Unit) {
    val context=LocalContext.current
    val scope=rememberCoroutineScope()
    val calls=remember(review){EnrollmentCalls(context,review)}
    var decoding by remember {mutableStateOf(false)}
    var rotating by remember { mutableStateOf(false) }
    val busy=review.busy || decoding || rotating
    var rotation by remember {mutableStateOf("")}
    var showRotation by remember {mutableStateOf(false)}
    // Older versions captured a photo here. A process death could outlive its cleanup.
    LaunchedEffect(Unit) { withContext(Dispatchers.IO) { File(context.cacheDir,"enrollment-camera/frame.jpg").delete() } }
    LaunchedEffect(review) {
        // The controller can preview an incoming signed service locally. Saving,
        // Keycloak and manual registration always need a second, explicit action.
        owner.launch {review.requestInitial(calls::admit)}
    }
    fun decode(uri:Uri,serviceFile:Boolean=false) {scope.launch {
        decoding=true
        review.edit("")
        try {
            val link=if(serviceFile)withContext(Dispatchers.IO){ServiceLinkFile.decode(context,uri)}
                else withContext(Dispatchers.Default){InvitationQr.decode(context,uri)}
            review.edit(link,if(serviceFile)"Файл прочитан. Проверьте сервис." else "QR прочитан. Проверьте ссылку.")
        }
        catch(e:CancellationException){throw e}
        catch(_:Exception){review.message=if(serviceFile)"Выберите файл .syn443 с одной ссылкой на сервис."
            else "Не удалось прочитать ссылку SYN443 из QR."}
        finally {decoding=false}
    }}
    val image=rememberLauncherForActivityResult(ActivityResultContracts.GetContent()){uri->if(uri!=null)decode(uri)}
    val file=rememberLauncherForActivityResult(ActivityResultContracts.GetContent()){uri->if(uri!=null)decode(uri,true)}
    val camera=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()){result->
        val scanned=scannedInvitation(result.data?.getStringExtra(InvitationScannerActivity.EXTRA_LINK))
        if(result.resultCode==android.app.Activity.RESULT_OK && scanned!=null) {
            review.edit(scanned,"QR прочитан. Проверьте ссылку.")
        } else {
            review.message="Сканирование завершено. Можно вставить ссылку или выбрать QR из фото."
        }
    }
    val ticket=review.ticket
    LaunchedEffect(review,ticket,lifecycle) {
        if(ticket!=null)lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            review.verify(ticket,calls::lookup)
            review.expireWhenDue(ticket)
        }
    }
    val handoff=review.handoff
    LaunchedEffect(review,handoff,lifecycle) {
        if(handoff!=null)lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            if(review.handoff!==handoff)return@repeatOnLifecycle
            try {
                var browser:String?=null
                if(!handoff.manual)withTimeout((15_000L-(SystemClock.elapsedRealtime()-handoff.created)).coerceIn(0L,15_000L)) {
                    while(browser==null) {
                        if(review.handoff!==handoff)return@withTimeout
                        val status=JSONObject(calls.command("auth-status")?.getString("json")?:"{}")
                        if(handoff.profileTicket!=null) {
                            if(handoff.saved(status))break
                        }
                        else if(status.optBoolean("browserReady"))browser=calls.command("auth-browser",status.optLong("generation",-1).toString())?.getString("url")
                        else if(!status.optBoolean("busy"))error("browser preparation failed")
                        if(browser==null)delay(100)
                    }
                }
                if(review.handoff===handoff) {
                    onStarted(browser)
                    review.finish(handoff)
                }
            } catch(_:TimeoutCancellationException) {
                review.finish(handoff,error=true)
            } catch(e:CancellationException) {
                throw e
            } catch(_:Exception) {
                review.finish(handoff,error=true)
            }
        }
    }
    val scroll = rememberScrollState()
    fun goBack() {
        when {
            showRotation -> { showRotation=false; rotation="" }
            review.preview != null && !busy -> review.edit(review.link)
            else -> onExit()
        }
    }
    BackHandler { goBack() }
    // A verified service replaces the input form. A large font or keyboard
    // must not leave the verified origin scrolled off the top of the screen.
    LaunchedEffect(review.preview) { if (review.preview != null) scroll.scrollTo(0) }
    Column(Modifier.fillMaxSize().safeDrawingPadding().imePadding().verticalScroll(scroll).padding(20.dp),
        verticalArrangement=Arrangement.spacedBy(12.dp)) {
        Syn443BackButton(onClick=::goBack, modifier=Modifier.testTag("enrollment-back"))
        val service=review.link.startsWith(BootstrapTrust.SERVICE_PREFIX)
        Text(if(keycloakSetup) "Вход через Keycloak" else if(service)"Сервис SYN443" else "Привязка SYN443",
            style=MaterialTheme.typography.headlineMediumEmphasized, modifier=Modifier.testTag("invite-title").semantics { heading() })
        if(review.handoff?.profileTicket!=null) {
            Text("Сохраняем сервис…", Modifier.testTag("service-saving"))
        } else if (review.preview == null) {
            Text(if(keycloakSetup)
                "Приглашение не требуется. Выберите файл .syn443, вставьте ссылку на сервис или отсканируйте QR-код. Пароль вводится только в браузере."
            else "Укажите сервис для входа через Keycloak или откройте приглашение для привязки без пароля.")
            Text("Нужен доступ к серверу SYN443. Для входа через Keycloak также нужен доступ к серверу входа.",
                Modifier.testTag("invite-network-help"), style=MaterialTheme.typography.bodySmall)
            OutlinedTextField(value=review.link,onValueChange={review.edit(it)},label={Text("Ссылка syn443://")},
                visualTransformation=PasswordVisualTransformation(),keyboardOptions=KeyboardOptions(keyboardType=KeyboardType.Password,autoCorrectEnabled=false),modifier=Modifier.fillMaxWidth().testTag("invite-link"),enabled=!busy,maxLines=3)
            FlowRow(horizontalArrangement=Arrangement.spacedBy(8.dp), verticalArrangement=Arrangement.spacedBy(4.dp)) {
                FilledTonalButton(shapes = ButtonDefaults.shapes(), enabled=!busy,onClick={runCatching {image.launch("image/*")}.onFailure {review.message="Не удалось открыть выбор изображения."}},modifier=Modifier.testTag("invite-image")){Text("QR из фото")}
                FilledTonalButton(shapes = ButtonDefaults.shapes(), enabled=!busy,onClick={
                    runCatching { camera.launch(Intent(context,InvitationScannerActivity::class.java)) }
                        .onFailure { review.message="Камера недоступна. Выберите QR из фото или вставьте ссылку." }
                },modifier=Modifier.testTag("invite-camera")){Text("Сканировать QR")}
            }
            OutlinedButton(shapes = ButtonDefaults.shapes(), enabled=!busy,onClick={runCatching {file.launch("*/*")}.onFailure {review.message="Не удалось открыть выбор файла."}},
                modifier=Modifier.fillMaxWidth().testTag("service-file")){Text("Выбрать файл сервиса")}
            Button(shapes = ButtonDefaults.shapes(), enabled=!busy && review.link.isNotBlank(),onClick={owner.launch {review.request(calls::admit)}},
                modifier=Modifier.fillMaxWidth().testTag("invite-preview")){Text(when {
                    busy -> "Проверка…"
                    service || keycloakSetup -> "Проверить сервис"
                    else -> "Проверить приглашение"
                })}
        }
        review.preview?.let {verified->
            EnrollmentVerifiedActions(verified,busy,keycloakSetup,
                login={owner.launch {review.confirm(verified,false,calls::lookup,calls::start)}},
                save={owner.launch {review.save(verified,calls::lookup,calls::save)}},
                changeRealm={owner.launch {review.changeRealm(verified,calls::lookup,calls::changeRealm)}},
                manual={owner.launch {review.confirm(verified,true,calls::lookup,calls::start)}})
        }
        if(review.message.isNotEmpty())Text(review.message,Modifier.testTag("invite-message").semantics { liveRegion=LiveRegionMode.Polite })
        if (review.preview != null) {
            TextButton(shapes = ButtonDefaults.shapes(), enabled=!busy, onClick={review.edit("")}, modifier=Modifier.testTag("invite-change")) {
                Text(if(service || keycloakSetup)"Другой сервис" else "Другое приглашение")
            }
        }
        TextButton(shapes = ButtonDefaults.shapes(), enabled=!busy, onClick={showRotation=!showRotation; if(!showRotation) rotation=""},
            modifier=Modifier.testTag("rotation-toggle")) {
            Text(if(showRotation) "Скрыть смену корня доверия" else "Смена корня доверия")
        }
        if(showRotation){
            Text("Только сертификат перехода с подписями прежнего и нового корня. Новый ключ из ссылки сам по себе не принимается.")
            OutlinedTextField(rotation,{if(it.length<=16384)rotation=it},enabled=!busy,maxLines=3,label={Text("Сертификат перехода")},modifier=Modifier.fillMaxWidth())
            Button(shapes = ButtonDefaults.shapes(), enabled=!busy && rotation.isNotBlank(),onClick={
                if (rotating) return@Button
                rotating=true
                scope.launch {
                val result=try { calls.command("auth-trust-rotation",rotation) }
                    catch (e:CancellationException) { throw e }
                    catch (_:Exception) { null }
                    finally { rotating=false }
                review.message=if(result?.getBoolean("ok")==true)"Проверка сертификата запущена. Результат появится в статусе входа." else "Не удалось принять сертификат."
                if(result?.getBoolean("ok")==true)rotation=""
            }}){Text("Проверить переход")}
        }
    }
}

@Composable internal fun EnrollmentVerifiedActions(
    verified:EnrollmentReview.Verified,busy:Boolean,keycloakSetup:Boolean,
    login:()->Unit,save:()->Unit,manual:()->Unit,changeRealm:(()->Unit)?=null,
) {
    Text("Сервис: "+verified.service,Modifier.testTag("invite-service"),style=MaterialTheme.typography.titleLargeEmphasized)
    Text("Сервер: "+verified.origin)
    val changingRealm=verified.previousIssuer.isNotEmpty()
    if(changingRealm) {
        Text("Изменение входа через Keycloak",style=MaterialTheme.typography.titleMediumEmphasized)
        Text("Прежний адрес входа: "+verified.previousIssuer,Modifier.testTag("service-previous-issuer"))
    }
    val issuerLabel=if(changingRealm)"Новый адрес входа" else "Сервер входа"
    Text("$issuerLabel: "+verified.issuer,Modifier.testTag("invite-issuer"))
    if(verified.profile && verified.panelOrigin.isNotEmpty())
        Text("Панель управления: "+verified.panelOrigin,Modifier.testTag("service-panel-origin"))
    Text("Подпись проверена. Продолжайте, только если узнаёте адреса.")
    if(changingRealm) {
        Text("Изменится только адрес входа в сервис. Вход в аккаунт и подключение VPN не начнутся.")
        Button(shapes=ButtonDefaults.shapes(),enabled=!busy && changeRealm!=null,onClick={changeRealm?.invoke()},
            modifier=Modifier.fillMaxWidth().testTag("service-change-realm")) {
            Text("Подтвердить смену адреса входа")
        }
        return
    }
    Button(shapes = ButtonDefaults.shapes(), enabled=!busy,onClick=login,modifier=Modifier.fillMaxWidth().testTag("service-keycloak")) {
        Text(if(verified.profile)"Войти через Keycloak" else "Войти в сервис через Keycloak")
    }
    if(verified.profile) {
        Text(if(verified.panelOrigin.isNotEmpty())
            "Для администрирования сохраните сервис и откройте панель с главного экрана. Привязывать это устройство к VPN не нужно."
            else "Можно сохранить сервис и войти позже. Ссылка на панель управления в этом профиле отсутствует.")
        OutlinedButton(shapes = ButtonDefaults.shapes(), enabled=!busy,onClick=save,modifier=Modifier.fillMaxWidth().testTag("service-save")) {
            Text("Сохранить сервис")
        }
    } else if(!keycloakSetup) {
        Text("Без Keycloak привязку должен подтвердить администратор.")
        OutlinedButton(shapes = ButtonDefaults.shapes(), enabled=!busy,onClick=manual,modifier=Modifier.fillMaxWidth().testTag("invite-confirm")) {
            Text("Привязать это устройство")
        }
    }
}
