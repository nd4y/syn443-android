package io.syn443.android

import android.os.Binder
import android.os.ParcelFileDescriptor
import io.syn443.android.vpn.*
import io.syn443.identity.DeliveryException
import io.syn443.identity.LoginIntent
import io.syn443.identity.LoginPhase
import io.syn443.identity.SupportArchiveDelivery
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.net.InetAddress
import java.net.Socket

class SupportArchiveForegroundTest {
    private val login = LoginIntent(
        phase = LoginPhase.POLICY_CACHED, maybeRegistered = true, deviceId = "synthetic-device",
        keyAlias = "synthetic-key", sessionGeneration = 4L,
    )
    private val vpn = SupportStatusVpnIntent(12L, false)
    private val kind = ForegroundSupportKind.ARCHIVE
    private val id = "e".repeat(32)

    private fun attached(action: (SupportStatusForeground, Binder, ParcelFileDescriptor) -> Unit) {
        val owner = Binder()
        val (reader, writer) = ParcelFileDescriptor.createPipe()
        writer.use {
            SupportStatusForeground(id, owner, reader, login, vpn, 1, 100, 200, kind) {}.use { request ->
                request.attach()
                action(request, owner, writer)
            }
        }
    }

    @Test fun archiveOwnerCannotReuseStatusOrReconnectRights() = attached { request, owner, _ ->
        assertTrue(request.matches(id, owner, kind))
        assertFalse(request.matches(id, owner))
        assertFalse(request.matches(id, owner, ForegroundSupportKind.RECONNECT))
        assertFalse(request.matches(id, Binder(), kind))
        assertFalse(request.matches("0".repeat(32), owner, kind))
        assertEquals(setOf("schemaVersion", "state"), request.view().keys().asSequence().toSet())
        request.stage = SupportStatusStage.PREVIEW
        assertThrows(IllegalStateException::class.java) { request.view(500) }
        request.close()
        assertFalse(request.open())
    }

    @Test fun archivePreviewContainsOnlyDeclaredVersionAndHealthFields() {
        val input = JSONObject().put("desiredOn", true).put("engineActive", true)
            .put("phase", "Online").put("generation", 99999)
            .put("deviceId", "private-marker").put("reason", "private-marker")
            .put("config", JSONObject().put("server", "private-marker"))
        val fields = SupportArchiveReview.fields(input)
        assertEquals(setOf("versions.json", "health.json"), fields.keys().asSequence().toSet())
        val version = fields.getJSONObject("versions.json")
        assertEquals(setOf("schemaVersion", "versionName", "versionCode", "sdk"), version.keys().asSequence().toSet())
        assertEquals(BuildConfig.VERSION_CODE, version.getInt("versionCode"))
        assertEquals(BuildConfig.VERSION_NAME, version.getString("versionName"))
        assertEquals(android.os.Build.VERSION.SDK_INT, version.getInt("sdk"))
        val health = fields.getJSONObject("health.json")
        assertEquals(setOf("schemaVersion", "desiredOn", "engineActive", "resumeRequired", "phase", "reason"),
            health.keys().asSequence().toSet())
        assertEquals("Online", health.getString("phase"))
        assertEquals("unknown", health.getString("reason"))
        assertFalse(health.getBoolean("resumeRequired"))
        val archive = SupportArchiveReview.pack(fields)
        assertFalse(archive.archiveBytes().toString(Charsets.ISO_8859_1).contains("private-marker"))
        val again = SupportArchiveReview.pack(JSONObject(fields.toString()))
        assertEquals(archive.sha256, again.sha256)
        assertEquals(archive.size, again.size)
        health.put("unexpected", true)
        assertThrows(IllegalArgumentException::class.java) { SupportArchiveReview.pack(fields) }
        input.put("engineActive", JSONObject.NULL)
        val unknown = SupportArchiveReview.fields(input)
        assertFalse(unknown.getJSONObject("health.json").has("engineActive"))
        assertNotEquals(archive.sha256, SupportArchiveReview.pack(unknown).sha256)
        input.put("engineActive", "true")
        assertThrows(org.json.JSONException::class.java) { SupportArchiveReview.fields(input) }
    }

    @Test fun archiveDispatchRejectsPhysicalChangeOrLostOwner() = attached { request, _, writer ->
        val first = PhysicalSnapshot(1, true, true, true, "synthetic", unmetered = true)
        var network = first
        val source = object : PhysicalNetworks {
            override fun snapshots() = listOf(network)
            override fun resolve(handle: Long, host: String): List<InetAddress> = error("unexpected resolution")
            override fun bind(handle: Long, socket: Socket) = error("unexpected socket")
        }
        fun capture() = PhysicalIdentityRoute.capture(source, wifiOnly = true, unmeteredOnly = true)
        val route = capture()
        fun dispatch() = request.requireDispatch(1, { vpn }, { true }, route::check)
        dispatch()
        network = first.copy(unmetered = false)
        assertThrows(DeliveryException::class.java) { capture() }
        assertThrows(DeliveryException::class.java) { dispatch() }
        network = first.copy(handle = 2)
        assertThrows(DeliveryException::class.java) { dispatch() }
        network = first.copy(wifi = false, cellular = true)
        assertThrows(DeliveryException::class.java) { capture() }
        network = first
        assertThrows(IllegalArgumentException::class.java) { request.requireDispatch(1, { vpn }, { false }, route::check) }
        writer.close()
        assertThrows(IllegalArgumentException::class.java) { dispatch() }
    }

    @Test fun archiveBodyBudgetAppliesOnlyToItsExactPosts() {
        val upload = SupportArchiveDelivery.UPLOAD_PATH
        assertEquals(541720, LoginController.physicalRequestLimit("POST", upload))
        assertEquals(2, LoginController.physicalRequestLimit("POST", SupportArchiveDelivery.AUTHORITY_PATH))
        assertEquals(2, LoginController.physicalRequestLimit("POST", SupportArchiveDelivery.OFFER_PATH))
        assertEquals(8192, LoginController.physicalRequestLimit("GET", upload))
        assertEquals(8192, LoginController.physicalRequestLimit("POST", upload + "/other"))
    }
}
