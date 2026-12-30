package io.syn443.android.admin

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.graphics.Bitmap
import android.graphics.Color
import android.os.Build
import android.os.PersistableBundle
import android.os.SystemClock
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.findViewTreeLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.WriterException
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import io.syn443.android.invitationAction
import io.syn443.identity.BootstrapTrust
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

/** One opaque pixel per module, including the four-module white border. */
internal fun adminInvitationQr(link: String): Bitmap? {
    // An ASCII enrollment URI uses byte mode. Version 40-L holds at most 2953 bytes.
    if (link.length !in 1..2953) return null
    for (level in listOf(ErrorCorrectionLevel.M, ErrorCorrectionLevel.L)) {
        val matrix = try {
            QRCodeWriter().encode(link, BarcodeFormat.QR_CODE, 0, 0, mapOf(
                EncodeHintType.MARGIN to 4, EncodeHintType.ERROR_CORRECTION to level,
            ))
        } catch (_: WriterException) {
            continue
        }
        val width = matrix.width
        val pixels = IntArray(width * width) { i ->
            if (matrix[i % width, i / width]) Color.BLACK else Color.WHITE
        }
        return Bitmap.createBitmap(pixels, width, width, Bitmap.Config.ARGB_8888)
    }
    return null
}

internal fun adminInvitationClip(link: String): ClipData =
    ClipData.newPlainText("Приглашение SYN443", link).apply {
        description.extras = PersistableBundle().apply {
            val sensitive = if (Build.VERSION.SDK_INT >= 33) ClipDescription.EXTRA_IS_SENSITIVE
                else "android.content.extra.IS_SENSITIVE"
            putBoolean(sensitive, true)
        }
    }

@Composable
private fun InvitationQr(link: String) {
    var image by remember { mutableStateOf<Bitmap?>(null) }
    var ready by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        image = withContext(Dispatchers.Default) { adminInvitationQr(link) }
        ready = true
    }
    // Only the measured width matters. Keep the image, fallback and loading
    // label in the same composition as the link when it expires or is hidden.
    var pixels by remember { mutableIntStateOf(-1) }
    Box(Modifier.widthIn(max = 360.dp).fillMaxWidth().onSizeChanged { pixels = it.width }) {
        val bitmap = image
        if (!ready || pixels < 0) {
            Text("Готовим QR-код…")
        } else if (bitmap == null || pixels < bitmap.width) {
            Text("QR-код не помещается. Скопируйте ссылку и передайте её получателю.",
                Modifier.testTag("admin-invite-qr-unavailable").semantics { liveRegion = LiveRegionMode.Polite })
        } else {
            val qr = remember(bitmap) { bitmap.asImageBitmap() }
            Canvas(Modifier.fillMaxWidth().aspectRatio(1f).testTag("admin-invite-qr").semantics {
                role = Role.Image
                contentDescription = "QR-код для привязки нового устройства"
            }) {
                // Keep edges on pixel boundaries even on fractional-density displays.
                val side = size.minDimension.toInt() / qr.width * qr.width
                if (side > 0) drawImage(qr, srcOffset = IntOffset.Zero, srcSize = IntSize(qr.width, qr.height),
                    dstOffset = IntOffset((size.width.toInt() - side) / 2, (size.height.toInt() - side) / 2),
                    dstSize = IntSize(side, side), filterQuality = FilterQuality.None)
            }
        }
    }
}

/** Only an authenticated in-memory link, inside the caller's secure AdminAccessFrame. */
@Composable
internal fun AdminInvitationLink(
    link: String,
    untilElapsedMs: Long,
    enabled: Boolean,
    conceal: () -> Unit,
    elapsedMs: () -> Long = SystemClock::elapsedRealtime,
    copy: ((String) -> Boolean)? = null,
) {
    val host = LocalView.current
    val lifecycle = host.findViewTreeLifecycleOwner()?.lifecycle
    val window = LocalWindowInfo.current
    val visit = remember(host, lifecycle, link, untilElapsedMs) { Any() }
    val now by rememberUpdatedState(elapsedMs)
    var retired by remember(visit) { mutableStateOf(false) }
    val hide = rememberDraftConfirmation(visit) {
        retired = true
        conceal()
    }
    val valid = remember(visit) {
        link.length in 1..BootstrapTrust.MAX_LINK && link.startsWith("syn443://enroll/v1?") &&
            link.all { it.code in 33..126 }
    }
    fun fresh() = valid && !retired && now() in 0L until untilElapsedMs
    DisposableEffect(visit) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_PAUSE || event == Lifecycle.Event.ON_STOP ||
                event == Lifecycle.Event.ON_DESTROY || !fresh()) hide()
        }
        lifecycle?.addObserver(observer)
        onDispose { lifecycle?.removeObserver(observer) }
    }
    val visible = fresh() && lifecycle != null
    LaunchedEffect(visit, visible) {
        val start = now()
        if (visible && start in 0L until untilElapsedMs) delay(untilElapsedMs - start)
        hide()
    }
    // Keep ownership and the lifecycle observer in fixed positions. Commit
    // removal of the old controls before presenting a replacement. A pending
    // gesture, clipboard action or late bitmap must not follow a new link.
    var presented by remember { mutableStateOf(visit) }
    if (presented !== visit) {
        SideEffect { presented = visit }
        return
    }
    if (visible && lifecycle != null) {
        var attempt by remember { mutableIntStateOf(0) }
        var copied by remember { mutableStateOf<Boolean?>(null) }
        val focused = window.isWindowFocused
        val copyVisit = remember(visit, attempt, enabled, focused) { Any() }
        val transfer = rememberDraftConfirmation(copyVisit) {
            if (!fresh() || !host.isAttachedToWindow || lifecycle.currentState != Lifecycle.State.RESUMED) {
                hide()
            } else if (enabled && focused && host.hasWindowFocus()) {
                attempt++
                copied = try {
                    if (copy != null) copy(link)
                    else {
                        val clipboard = host.context.getSystemService(ClipboardManager::class.java)
                        val clip = adminInvitationClip(link)
                        if (clipboard == null || !host.hasWindowFocus() || !fresh()) false
                        else {
                            clipboard.setPrimaryClip(clip)
                            true
                        }
                    }
                } catch (_: RuntimeException) {
                    false
                }
            }
        }
        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Передайте приглашение только получателю.", style = MaterialTheme.typography.bodyMedium)
            InvitationQr(link)
            val button = Modifier.fillMaxWidth().heightIn(min = 48.dp)
            val insets = PaddingValues(horizontal = 8.dp, vertical = 10.dp)
            FilledTonalButton(shapes = ButtonDefaults.shapes(),
                onClick = invitationAction("admin-invite-copy", enabled && focused, transfer),
                enabled = enabled && focused,
                modifier = button.testTag("admin-invite-copy"), contentPadding = insets) {
                Text("Скопировать ссылку", textAlign = TextAlign.Center)
            }
            copied?.let { success ->
                Text(if (success) "Ссылка скопирована." else "Не удалось скопировать ссылку. Попробуйте ещё раз.",
                    Modifier.testTag("admin-invite-copy-status").semantics { liveRegion = LiveRegionMode.Polite },
                    style = MaterialTheme.typography.bodyMedium)
            }
            OutlinedButton(shapes = ButtonDefaults.shapes(),
                onClick = invitationAction("admin-invite-conceal", true, hide),
                modifier = button.testTag("admin-invite-conceal"), contentPadding = insets) {
                Text("Скрыть приглашение", textAlign = TextAlign.Center)
            }
        }
    }
}
