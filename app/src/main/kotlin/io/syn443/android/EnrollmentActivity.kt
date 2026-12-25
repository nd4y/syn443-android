package io.syn443.android

import android.content.Intent
import android.graphics.ImageDecoder
import android.net.Uri
import android.os.Bundle
import android.os.SystemClock
import android.view.WindowManager
import androidx.activity.ComponentActivity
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
import io.syn443.identity.BootstrapTrust
import kotlinx.coroutines.*
import org.json.JSONObject
import java.io.File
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
                        EnrollmentScreen(review,model.viewModelScope,lifecycle,model.keycloakSetup) { browser ->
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
            result.text.also {require(it.length<=BootstrapTrust.MAX_LINK);BootstrapTrust.parse(it)}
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
    class Verified(val ticket:Ticket,val service:String,val origin:String,val issuer:String,val revision:Long) {
        fun matches(other:Verified)=ticket===other.ticket && service==other.service && origin==other.origin &&
            issuer==other.issuer && revision==other.revision
    }
    class Handoff(val manual:Boolean,val created:Long)
    var link by mutableStateOf(incoming.orEmpty())
        private set
    var message by mutableStateOf(if(incoming==null)"Ссылка приглашения недействительна. Вставьте приглашение или отсканируйте QR-код." else "")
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
        ticket=null;preview=null;link=value;message=note
    }
    private fun reset(note:String) {
        if(retired)return
        busy=false;ticket=null;preview=null;handoff=null;message=note
    }
    private fun expired()=reset("Время проверки истекло. Проверьте приглашение ещё раз.")
    // Time starts before admission. The controller owns the authoritative deadline.
    private fun current(t:Ticket)=!retired && elapsed()-t.created in 0L until 120_000L

    suspend fun request(admit:suspend (String,String)->Boolean) {
        if(retired || busy || link.isBlank())return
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
        if(service.isBlank() || origin.isBlank() || issuer.isBlank())return null
        return if(number>0)Verified(t,service,origin,issuer,number)else null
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
                return reset("Проверка приглашения не пройдена. Проверьте ссылку и повторите попытку.")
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
                        start:suspend (String,Boolean)->Boolean) {
        if(retired || busy || preview!==expected || ticket!==expected.ticket)return
        val t=expected.ticket
        if(!current(t))return expired()
        // Claim the action before any suspension, including a second button tap.
        busy=true;ticket=null;preview=null
        val result=try {lookup(t.id)}catch(e:CancellationException){throw e}catch(_:Exception){null}
        currentCoroutineContext().ensureActive()
        if(retired)return
        if(!current(t) || result?.optString("state")=="gone")return expired()
        val verified=proof(t,result)
        if(verified==null || !expected.matches(verified))return reset("Проверьте приглашение заново.")
        // The provider still atomically checks and consumes the same opaque ticket.
        val accepted=try {start(t.id,manual)}catch(e:CancellationException){throw e}catch(_:Exception){false}
        if(retired)return
        if(!accepted)return reset("Не удалось подтвердить приглашение. Проверьте статус входа и приглашение ещё раз.")
        link=""
        handoff=Handoff(manual,elapsed())
    }
    fun finish(expected:Handoff,error:Boolean=false):Boolean {
        if(retired || handoff!==expected)return false
        handoff=null
        if(error)reset("Не удалось открыть вход. Проверьте статус сессии на главном экране.")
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
}

@Composable private fun EnrollmentScreen(review:EnrollmentReview,owner:CoroutineScope,lifecycle:Lifecycle,keycloakSetup:Boolean,onStarted:(String?)->Unit) {
    val context=LocalContext.current
    val scope=rememberCoroutineScope()
    val calls=remember(review){EnrollmentCalls(context,review)}
    var decoding by remember {mutableStateOf(false)}
    val busy=review.busy || decoding
    var rotation by remember {mutableStateOf("")}
    var showRotation by remember {mutableStateOf(false)}
    // Older versions captured a photo here. A process death could outlive its cleanup.
    LaunchedEffect(Unit) { withContext(Dispatchers.IO) { File(context.cacheDir,"enrollment-camera/frame.jpg").delete() } }
    fun decode(uri:Uri) {scope.launch {
        decoding=true
        review.edit(review.link)
        try {review.edit(withContext(Dispatchers.Default){InvitationQr.decode(context,uri)},"QR прочитан. Проверьте приглашение.")}
        catch(e:CancellationException){throw e}
        catch(_:Exception){review.message="Не удалось прочитать приглашение из QR."}
        finally {decoding=false}
    }}
    val image=rememberLauncherForActivityResult(ActivityResultContracts.GetContent()){uri->if(uri!=null)decode(uri)}
    val camera=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()){result->
        val scanned=scannedInvitation(result.data?.getStringExtra(InvitationScannerActivity.EXTRA_LINK))
        if(result.resultCode==android.app.Activity.RESULT_OK && scanned!=null) {
            review.edit(scanned,"QR прочитан. Проверьте приглашение.")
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
                        if(status.optBoolean("browserReady"))browser=calls.command("auth-browser",status.optLong("generation",-1).toString())?.getString("url")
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
    Column(Modifier.fillMaxSize().safeDrawingPadding().verticalScroll(rememberScrollState()).padding(24.dp),verticalArrangement=Arrangement.spacedBy(12.dp)) {
        Text(if(keycloakSetup) "Вход через Keycloak" else "Привязка SYN443",
            style=MaterialTheme.typography.headlineMedium, modifier=Modifier.testTag("invite-title"))
        if (review.preview == null) {
            Text(if(keycloakSetup)
                "Вставьте ссылку или выберите QR-код от администратора. Проверьте приглашение и адрес сервера. Пароль вводится только в браузере."
            else "Откройте приглашение от администратора. После проверки выберите вход через Keycloak или привязку без пароля.")
            Text("Нужен доступ к серверу SYN443. Для входа через Keycloak также нужен доступ к серверу входа.",
                Modifier.testTag("invite-network-help"), style=MaterialTheme.typography.bodySmall)
            OutlinedTextField(value=review.link,onValueChange={review.edit(it)},label={Text("Ссылка syn443://")},
                visualTransformation=PasswordVisualTransformation(),keyboardOptions=KeyboardOptions(keyboardType=KeyboardType.Password,autoCorrectEnabled=false),modifier=Modifier.fillMaxWidth().testTag("invite-link"),enabled=!busy,maxLines=3)
            Row(horizontalArrangement=Arrangement.spacedBy(8.dp)) {
                Button(enabled=!busy,onClick={runCatching {image.launch("image/*")}.onFailure {review.message="Не удалось открыть выбор изображения."}},modifier=Modifier.testTag("invite-image")){Text("QR из фото")}
                Button(enabled=!busy,onClick={camera.launch(Intent(context,InvitationScannerActivity::class.java))},modifier=Modifier.testTag("invite-camera")){Text("Сканировать QR")}
            }
            Button(enabled=!busy && review.link.isNotBlank(),onClick={owner.launch {review.request(calls::admit)}},
                modifier=Modifier.testTag("invite-preview")){Text(if(busy)"Проверка…" else "Проверить приглашение")}
        }
        review.preview?.let {verified->
            Text("Сервис: "+verified.service,Modifier.testTag("invite-service"))
            Text("Сервер: "+verified.origin)
            Text("Сервер входа: "+verified.issuer,Modifier.testTag("invite-issuer"))
            Text("Подпись проверена. Продолжайте, только если узнаёте адреса.")
            Button(enabled=!busy,onClick={owner.launch {review.confirm(verified,false,calls::lookup,calls::start)}},
                modifier=Modifier.fillMaxWidth().testTag("service-keycloak")){Text("Войти в сервис через Keycloak")}
            if(!keycloakSetup) {
                Text("Без Keycloak привязку должен подтвердить администратор.")
                OutlinedButton(enabled=!busy,onClick={owner.launch {review.confirm(verified,true,calls::lookup,calls::start)}},
                    modifier=Modifier.fillMaxWidth().testTag("invite-confirm")){Text("Привязать это устройство")}
            }
        }
        if(review.message.isNotEmpty())Text(review.message,Modifier.testTag("invite-message"))
        if (review.preview != null) {
            TextButton(enabled=!busy, onClick={review.edit("")}, modifier=Modifier.testTag("invite-change")) {
                Text("Другое приглашение")
            }
        }
        TextButton(onClick={showRotation=!showRotation}){Text("Смена корня доверия")}
        if(showRotation){
            Text("Только сертификат перехода с подписями прежнего и нового корня. Новый ключ из ссылки сам по себе не принимается.")
            OutlinedTextField(rotation,{if(it.length<=16384)rotation=it},label={Text("Сертификат перехода")},modifier=Modifier.fillMaxWidth())
            Button(enabled=!busy && rotation.isNotBlank(),onClick={scope.launch {
                val result=runCatching {calls.command("auth-trust-rotation",rotation)}.getOrNull()
                review.message=if(result?.getBoolean("ok")==true)"Проверка сертификата запущена. Результат появится в статусе входа." else "Не удалось принять сертификат."
                rotation=""
            }}){Text("Проверить переход")}
        }
    }
}
