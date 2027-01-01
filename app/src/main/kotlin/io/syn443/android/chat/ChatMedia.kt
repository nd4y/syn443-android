@file:androidx.annotation.OptIn(androidx.media3.common.util.UnstableApi::class)
package io.syn443.android.chat

import android.content.Context
import android.graphics.Bitmap
import android.graphics.ImageDecoder
import android.graphics.Matrix
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.SystemClock
import android.provider.OpenableColumns
import androidx.media3.common.MediaItem
import androidx.media3.common.MimeTypes
import androidx.media3.common.util.Clock
import androidx.media3.effect.FrameDropEffect
import androidx.media3.common.util.Size
import androidx.media3.effect.MatrixTransformation
import androidx.media3.exoplayer.mediacodec.MediaCodecSelector
import androidx.media3.transformer.*
import kotlinx.coroutines.*
import kotlinx.coroutines.android.asCoroutineDispatcher
import java.io.File
import kotlin.coroutines.ContinuationInterceptor

data class PreparedMedia(val file:File,val name:String,val mime:String,val kind:String):AutoCloseable {
    override fun close() {file.delete()}
}
object ChatMedia {
    // Media3 supplies square-pixel input dimensions after interpreting its display transform.
    private class BoundedVideoFrame : MatrixTransformation {
        private val identity = Matrix()

        override fun configure(inputWidth: Int, inputHeight: Int): Size {
            val scale = minOf(1.0, 1280.0 / maxOf(inputWidth, inputHeight),
                720.0 / minOf(inputWidth, inputHeight))
            fun evenDimension(value: Int) = ((value * scale / 2).toInt() * 2).coerceAtLeast(2)
            return Size(evenDimension(inputWidth), evenDimension(inputHeight))
        }

        override fun getMatrix(presentationTimeUs: Long): Matrix = identity
    }

    internal val decoderSelector=MediaCodecSelector {mime,secure,tunneling->
        val defaults=MediaCodecSelector.DEFAULT.getDecoderInfos(mime,secure,tunneling)
        // API37's emulator H264 decoder fails while draining real 1080p input.
        // Keep the device's normal hardware order; exclude only that exact
        // virtual codec, letting Media3 use the remaining platform decoder.
        if(android.os.Build.VERSION.SDK_INT>=37)
            defaults.filterNot {it.name=="c2.goldfish.h264.decoder"}
        else defaults
    }
    internal fun safeName(value: String): String = buildString {
        var index = 0
        while (index < value.length && length < 60) {
            val point = value.codePointAt(index)
            val units = Character.charCount(point)
            index += units
            if (Character.isISOControl(point) || point == '/'.code || point == '\\'.code ||
                Character.getType(point) == Character.FORMAT.toInt() ||
                Character.getType(point) == Character.SURROGATE.toInt()) continue
            if (length + units > 60) break
            appendCodePoint(point)
        }
    }.trim().takeUnless { it.isEmpty() || it == "." || it == ".." } ?: "attachment"
    internal fun videoBitrate(durationMs: Long): Int {
        if (durationMs !in 1..900_000L) throw ChatFailure("MEDIA_UNSUPPORTED")
        // Reserve ten percent for the container and 96 kbit/s for AAC.
        val bitrate = ChatLimits.file.toLong() * 8 * 900 / durationMs - 96_000
        if (bitrate < 160_000) throw ChatFailure("MEDIA_UNSUPPORTED")
        return bitrate.coerceAtMost(2_000_000).toInt()
    }

    // Media3 requires one application looper for start, callbacks, polling and cancel.
    // Keep synchronous codec work off the composer thread, including looper startup.
    private suspend fun onVideoLooper(block: suspend CoroutineScope.(Looper) -> Unit) =
        withContext(Dispatchers.IO) {
            val worker = HandlerThread("chat-video").apply { start() }
            try {
                val looper = requireNotNull(worker.looper)
                withContext(Handler(looper).asCoroutineDispatcher()) { block(looper) }
            } finally {
                worker.quitSafely()
                // We are back on Dispatchers.IO. Never join the codec's own looper.
                worker.join(1_000)
            }
        }

    // A short clip can finish naturally while the first surface buffers drain.
    // Charge startup time to that budget and retain the original minimum wait.
    internal fun startupDrainMillis(durationMs: Long, elapsedMs: Long): Long {
        if (durationMs !in 1L..5_000L) return 1_500L
        return (12_000L - elapsedMs.coerceAtLeast(0L)).coerceAtLeast(1_500L)
    }

    internal suspend fun closeExport(
        done: CompletableDeferred<Unit>, cancellingStartup: Boolean,
        durationMs: Long, elapsedMs: Long, cancel: () -> Unit,
    ) {
        if (done.isCompleted) return
        withContext(NonCancellable) {
            // join suspends on the application looper so both terminal callbacks
            // can release the encoder without replacing the owner's cancellation.
            if (cancellingStartup) {
                withTimeoutOrNull(startupDrainMillis(durationMs, elapsedMs)) { done.join() }
            }
            if (!done.isCompleted) {
                try { cancel() } finally { done.cancel() }
            }
        }
    }

    suspend fun prepare(context:Context,uri:Uri,compress:Boolean,progress:(String)->Unit):PreparedMedia =
        prepare(context, uri, compress, progress) { transformer, item, output ->
            transformer.start(item, output.path)
        }

    internal suspend fun prepare(
        context: Context, uri: Uri, compress: Boolean, progress: (String) -> Unit,
        startExport: suspend (Transformer, EditedMediaItem, File) -> Unit,
    ): PreparedMedia {
        require(uri.scheme=="content")
        val raw=ChatScratch.input(context.cacheDir)
        val output=ChatScratch.output(context.cacheDir)
        var preparingVideo = false
        var transferred: File? = null
        fun finish(file: File, name: String, mime: String, kind: String): PreparedMedia =
            PreparedMedia(file, name, mime, kind).also { transferred = file }
        try {
            val metadata=withContext(Dispatchers.IO) {
                val name=context.contentResolver.query(uri,arrayOf(OpenableColumns.DISPLAY_NAME),null,null,null)?.use {if(it.moveToFirst())it.getString(0) else null}?:"attachment"
                val mime=context.contentResolver.getType(uri)?:"application/octet-stream"
                preparingVideo = compress && mime.startsWith("video/")
                context.contentResolver.openInputStream(uri).use {input->
                    requireNotNull(input);raw.outputStream().use {out->
                        val buf=ByteArray(65536);var total=0L
                        while(true) {ensureActive();val n=input.read(buf);if(n<0)break;total+=n
                            require(total<=if(compress)512L*1024*1024 else ChatLimits.file.toLong());out.write(buf,0,n)}
                        require(total>0)
                    }
                }
                safeName(name) to mime
            }
            val (name,mime)=metadata
            if(!compress)return finish(raw,name,when(mime) {
                "application/pdf","application/zip","text/plain","image/jpeg","image/png","image/webp","video/mp4"->mime
                else->"application/octet-stream"
            },"file")
            if(mime.startsWith("image/")) {
                progress("Сжатие фотографии")
                withContext(Dispatchers.IO) {
                    val bitmap=ImageDecoder.decodeBitmap(ImageDecoder.createSource(raw)) {decoder,info,_->
                        val w=info.size.width;val h=info.size.height
                        require(w in 1..32768 && h in 1..32768 && w.toLong()*h<=64_000_000)
                        val scale=minOf(1.0,1600.0/maxOf(w,h))
                        decoder.setTargetSize(maxOf(1,(w*scale).toInt()),maxOf(1,(h*scale).toInt()))
                        decoder.allocator=ImageDecoder.ALLOCATOR_SOFTWARE
                        decoder.setTargetColorSpace(android.graphics.ColorSpace.get(android.graphics.ColorSpace.Named.SRGB))
                    }
                    try {output.outputStream().use {check(bitmap.compress(Bitmap.CompressFormat.JPEG,85,it))}}
                    finally {bitmap.recycle()}
                }
                require(output.length() in 1..ChatLimits.file.toLong())
                return finish(output,name.substringBeforeLast('.',name)+".jpg","image/jpeg","photo")
            }
            if (!preparingVideo) throw ChatFailure("MEDIA_UNSUPPORTED")
            val duration=withContext(Dispatchers.IO) {
                MediaMetadataRetriever().use {
                    it.setDataSource(raw.path)
                    require(it.extractMetadata(MediaMetadataRetriever.METADATA_KEY_HAS_VIDEO) == "yes")
                    requireNotNull(it.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)?.toLongOrNull())
                }
            }
            val bitrate = videoBitrate(duration)
            progress("Сжатие видео на устройстве")
            val caller = currentCoroutineContext()[ContinuationInterceptor] ?: Dispatchers.Main.immediate
            withVideoPreparationTimeout {
                onVideoLooper { looper ->
                    val done = CompletableDeferred<Unit>()
                    val encoder = DefaultEncoderFactory.Builder(context)
                        .setRequestedVideoEncoderSettings(VideoEncoderSettings.Builder().setBitrate(bitrate).build())
                        .setRequestedAudioEncoderSettings(AudioEncoderSettings.Builder().setBitrate(96_000).build()).build()
                    val transformer = Transformer.Builder(context).setLooper(looper).setEncoderFactory(encoder)
                        .setAssetLoaderFactory(DefaultAssetLoaderFactory(context,
                            DefaultDecoderFactory.Builder(context).setMediaCodecSelector(decoderSelector)
                                .setEnableDecoderFallback(true).build(), Clock.DEFAULT, null))
                        .setVideoMimeType(MimeTypes.VIDEO_H264).setAudioMimeType(MimeTypes.AUDIO_AAC)
                        .addListener(object : Transformer.Listener {
                            override fun onCompleted(composition: Composition, result: ExportResult) { done.complete(Unit) }
                            override fun onError(composition: Composition, result: ExportResult, error: ExportException) {
                                done.completeExceptionally(error)
                            }
                        }).build()
                    var failed = false
                    var exportStartedAt: Long? = null
                    var frameProgress = false
                    try {
                        val edited = EditedMediaItem.Builder(MediaItem.fromUri(Uri.fromFile(raw)))
                            .setEffects(Effects(emptyList(), listOf(BoundedVideoFrame(),
                                FrameDropEffect.createDefaultFrameDropEffect(30f)))).build()
                        ensureActive()
                        exportStartedAt = SystemClock.elapsedRealtime()
                        startExport(transformer, edited, output)
                        // Cancellation may have arrived during synchronous codec startup.
                        ensureActive()
                        withContext(caller) { progress("Сжатие видео: 0%") }
                        val holder = ProgressHolder()
                        var reported = 0
                        while (withTimeoutOrNull(250) { done.await() } == null) {
                            if (!done.isCompleted && transformer.getProgress(holder) == Transformer.PROGRESS_STATE_AVAILABLE &&
                                holder.progress in (reported + 1)..99) {
                                frameProgress = true
                                reported = holder.progress
                                withContext(caller) { progress("Сжатие видео: $reported%") }
                            }
                        }
                    } catch (failure: Exception) {
                        failed = true
                        throw failure
                    } finally {
                        // Cleanup must not mask cancellation or storage exhaustion.
                        exportStartedAt?.let { startedAt ->
                            try {
                                closeExport(done, !frameProgress && !currentCoroutineContext().isActive,
                                    duration, SystemClock.elapsedRealtime() - startedAt) {
                                    transformer.cancel()
                                }
                            } catch (cleanup: Exception) {
                                if (!failed) throw cleanup
                            }
                        }
                    }
                    require(output.length() in 1..ChatLimits.file.toLong())
                }
            }
            currentCoroutineContext().ensureActive()
            progress("Сжатие видео: 100%")
            currentCoroutineContext().ensureActive()
            return finish(output,name.substringBeforeLast('.',name)+".mp4","video/mp4","video")
        } catch (error: Exception) {
            if (!preparingVideo || error is CancellationException) throw error
            currentCoroutineContext().ensureActive()
            if (error is ChatFailure) throw error
            // Metadata, synchronous startup and asynchronous codec failures are local.
            // Keep storage exhaustion actionable and expose only fixed codes in release.
            val code = if (AttachmentProblem.from(error) == AttachmentProblem.STORAGE_FULL)
                "MEDIA_STORAGE_FULL" else "MEDIA_UNSUPPORTED"
            throw ChatFailure(code).apply {
                if (io.syn443.android.BuildConfig.DEBUG && error is ExportException) initCause(error)
            }
        } finally {
            if (raw != transferred) raw.delete()
            if (output != transferred) output.delete()
        }
    }
}
