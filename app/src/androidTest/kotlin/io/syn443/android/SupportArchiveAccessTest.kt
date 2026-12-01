package io.syn443.android

import android.os.Binder
import android.os.ParcelFileDescriptor
import io.syn443.android.vpn.SupportArchiveAccess
import io.syn443.identity.Identity
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.FutureTask
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class SupportArchiveAccessTest {
    @Test fun adapterCarriesOnlyActualManifestAndExactTokenThroughSeparateChoices() = SupportArchiveRequestTest.Fixture().use { f ->
        val screen = SupportArchiveRequestTest.Screen()
        val pipe = ParcelFileDescriptor.createPipe()
        val access = SupportArchiveAccess.testing(Executor { it.run() }) { _, _, _, owned, ready ->
            val request = f.request(accepted = null, accept = false, screen = screen, pipe = pipe).first
            owned(request); request.accept(f.offer()); ready(request); true
        }
        val id = "a".repeat(32)
        fun call(method: String, token: String? = null) = access.call("support-archive-$method", id, screen,
            if (method == "start") pipe[0] else null, token)
        assertEquals("offer", call("start").getString("state")); assertEquals(0, f.captures)
        assertEquals("preparing", call("prepare").getString("state")); f.collect.runNext()
        val preview = call("status")
        assertEquals("preview", preview.getString("state")); assertEquals("control_plane", preview.getString("recipient"))
        assertTrue(preview.getLong("archiveBytes") in 22..524_288)
        assertEquals(setOf("schemaVersion", "state", "recipient", "expiresAtMs", "remainingMs", "manifest", "archiveBytes", "previewToken"),
            preview.keys().asSequence().toSet())
        val token = preview.getString("previewToken")
        assertEquals(token, call("status").getString("previewToken")); assertEquals(1, f.captures)
        val confirmed = call("confirm", token)
        assertEquals("confirmed", confirmed.getString("state"))
        assertEquals(preview.getJSONObject("manifest").toString(), confirmed.getJSONObject("manifest").toString())
        assertEquals("confirmed", call("confirm", token).getString("state")); assertEquals(0, f.uploads)
        assertEquals("sending", call("send", token).getString("state"))
        assertEquals("sending", call("send", token).getString("state")); assertEquals(1, f.sends.size())
        f.sends.runNext()
        assertEquals("stored", call("status").getString("state")); assertEquals(1, f.uploads); assertEquals(1, f.captures)
        assertEquals("unavailable", call("cancel").getString("state")); assertFalse(pipe[0].fileDescriptor.valid())
    }

    @Test fun wrongOwnerAndPreviewCannotCaptureConfirmSendOrCloseAnotherWindow() = SupportArchiveRequestTest.Fixture().use { f ->
        val screen = SupportArchiveRequestTest.Screen(); val pipe = ParcelFileDescriptor.createPipe()
        val access = SupportArchiveAccess.testing(Executor { it.run() }) { _, _, _, owned, ready ->
            val request = f.request(accepted = null, accept = false, screen = screen, pipe = pipe).first
            owned(request); request.accept(f.offer()); ready(request); true
        }
        val id = "a".repeat(32)
        access.call("support-archive-start", id, screen, pipe[0])
        for (method in listOf("status", "prepare", "cancel"))
            assertEquals("unavailable", access.call("support-archive-$method", id, Binder()).getString("state"))
        assertEquals("offer", access.call("support-archive-status", id, screen).getString("state"))
        access.call("support-archive-prepare", id, screen); f.collect.runNext()
        assertEquals("unavailable", access.call("support-archive-confirm", id, screen,
            previewToken = Identity.hash("foreign-preview".toByteArray())).getString("state"))
        assertEquals(1, f.captures); assertEquals(0, f.uploads); assertEquals(0, f.sends.size())
        assertFalse(pipe[0].fileDescriptor.valid())
    }

    @Test fun cancelledPendingStartClosesLateOwnerWithoutPublishingAResult() = SupportArchiveRequestTest.Fixture().use { f ->
        val screen = SupportArchiveRequestTest.Screen(); val pipe = ParcelFileDescriptor.createPipe()
        val entered = CountDownLatch(1); val release = CountDownLatch(1)
        val access = SupportArchiveAccess.testing(Executor { it.run() }) { _, _, _, owned, ready ->
            val request = f.request(accepted = null, accept = false, screen = screen, pipe = pipe).first
            entered.countDown(); check(release.await(5, TimeUnit.SECONDS))
            owned(request); ready(request); true
        }
        val id = "a".repeat(32)
        val task = FutureTask { access.call("support-archive-start", id, screen, pipe[0]) }
        Thread(task, "synthetic-archive-access").start()
        try {
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            assertEquals("pending", access.call("support-archive-status", id, screen).getString("state"))
            access.call("support-archive-cancel", id, screen)
            assertFalse(pipe[0].fileDescriptor.valid())
        } finally { release.countDown() }
        assertEquals("unavailable", task.get(5, TimeUnit.SECONDS).getString("state"))
        assertNull(f.active); assertEquals(0, screen.listeners()); assertEquals(0, f.captures); assertEquals(0, f.uploads)
    }

    @Test fun malformedRejectedAndUnownedStartsCloseTheirReadDescriptorsWithoutCapture() {
        var starts = 0
        val closed = SupportArchiveAccess.testing(Executor { it.run() }) { _, _, _, _, _ -> starts++; false }
        val rejected = SupportArchiveAccess.testing(Executor { throw RejectedExecutionException() }) { _, _, _, _, _ -> error("not admitted") }
        for ((access, id) in listOf(closed to "invalid", rejected to "a".repeat(32), closed to "b".repeat(32))) {
            val pipe = ParcelFileDescriptor.createPipe()
            try {
                assertEquals("unavailable", access.call("support-archive-start", id, Binder(), pipe[0]).getString("state"))
                assertFalse(pipe[0].fileDescriptor.valid())
            } finally { pipe.forEach { runCatching { it.close() } } }
        }
        assertEquals(1, starts)
    }

    @Test fun cancelBeforeQueuedPrepareCannotCollectOrAddressReplacementWindow() = SupportArchiveRequestTest.Fixture().use { f ->
        val old = SupportArchiveRequestTest.Screen(); val fresh = SupportArchiveRequestTest.Screen()
        val firstPipe = ParcelFileDescriptor.createPipe(); val secondPipe = ParcelFileDescriptor.createPipe()
        val pause = java.util.concurrent.atomic.AtomicBoolean()
        val queued = AtomicReference<Runnable>()
        val entered = CountDownLatch(1)
        val access = SupportArchiveAccess.testing(Executor { task ->
            if (pause.compareAndSet(true, false)) { queued.set(task); entered.countDown() } else task.run()
        }) { _, owner, _, owned, ready ->
            val screen = owner as SupportArchiveRequestTest.Screen
            val request = f.request(accepted = null, accept = false, screen = screen,
                pipe = if (screen === old) firstPipe else secondPipe).first
            owned(request); request.accept(f.offer(if (screen === old) 0 else 1)); ready(request); true
        }
        val id = "a".repeat(32)
        access.call("support-archive-start", id, old, firstPipe[0])
        pause.set(true)
        val preparing = FutureTask { access.call("support-archive-prepare", id, old) }
        Thread(preparing, "synthetic-queued-prepare").start()
        try {
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            access.call("support-archive-cancel", id, old)
            assertEquals("offer", access.call("support-archive-start", id, fresh, secondPipe[0]).getString("state"))
        } finally { queued.get()?.run() }
        assertEquals("unavailable", preparing.get(5, TimeUnit.SECONDS).getString("state"))
        assertEquals(0, f.captures); assertEquals(0, f.collect.size()); assertEquals(0, f.uploads)
        assertEquals("unavailable", access.call("support-archive-confirm", id, old,
            previewToken = Identity.hash("old-preview".toByteArray())).getString("state"))
        assertEquals("offer", access.call("support-archive-status", id, fresh).getString("state"))
    }
}
