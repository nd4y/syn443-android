package io.syn443.android

import android.content.Context
import io.syn443.android.vpn.BootstrapTrustStore
import io.syn443.identity.BootstrapTrust
import io.syn443.identity.Identity
import io.syn443.identity.ServiceFloor
import java.io.File
import java.net.URLEncoder
import java.util.Base64
import org.json.JSONObject

/** Test APK only. Uses the actual installed BuildConfig and production trust
 * journal, never testProfile/testAnchor. The host force-stops every app process
 * before each phase, so the controller cannot race this journal writer. */
internal object RootRotationFixture {
    fun run(context: Context, stage: String) {
        require(context.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0 &&
            android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
        // A test APK compiled before the A/B builds would inline the old Java
        // static-final constant. Reflect from the installed target class loader.
        val encoded = Class.forName("io.syn443.android.BuildConfig", true, context.classLoader)
            .getField("INSTALLATION_PROFILE").get(null) as String
        val profile = BootstrapTrust.installationProfile(encoded)
        val store = BootstrapTrustStore(context)
        val journal = File(context.noBackupFilesDir, "installation-trust-v1.bin")
        val witness = File(context.noBackupFilesDir, "test-apk-root-rotation.json")
        val version = context.packageManager.getPackageInfo(context.packageName, 0).longVersionCode
        fun digest() = Identity.hash(journal.readBytes())
        fun link(service: String): String {
            val code = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { 7 })
            return "syn443://enroll/v1?service=emulator&origin=https%3A%2F%2Fcontrol.example.invalid&code=$code&bootstrap=" +
                URLEncoder.encode(service, "UTF-8")
        }
        fun reject(raw: String) {
            val before = digest()
            check(runCatching { store.preview(raw) }.isFailure)
            check(digest() == before)
        }
        when (stage) {
            "seed" -> {
                check(!witness.exists() && !journal.exists())
                check(profile.schemaVersion == 1 && profile.anchor.id == "ci-root-old" && profile.anchor.epoch == 1L)
                check(store.defaultBootstrap().serviceId == "emulator")
                check(store.preview(link(profile.service)).floor.revision == 2L)
                val before = digest()
                store.defaultBootstrap()
                check(digest() == before)
                witness.writeText(JSONObject().put("profile", encoded)
                    .put("version", version).put("before", before).toString())
            }
            "migrate", "reopen" -> {
                check(witness.length() in 1..16_384)
                val prior = JSONObject(witness.readText())
                val old = BootstrapTrust.installationProfile(prior.getString("profile"))
                val upgrade = checkNotNull(profile.upgrade)
                check(profile.schemaVersion == 2 && profile.anchor.id == "ci-root-new" && profile.anchor.epoch == 2L)
                check(upgrade.previousAnchor == old.anchor && version == prior.getLong("version") + 1)
                // The rejected invitation was valid under the original root;
                // an expired or otherwise malformed old fixture is not proof.
                check(BootstrapTrust.authenticate(link(old.service), old.anchor, ServiceFloor(),
                    System.currentTimeMillis() / 1000).floor.revision == 2L)
                val bootstrap = store.defaultBootstrap()
                val migrated = digest()
                check(migrated != prior.getString("before"))
                if (stage == "reopen") check(migrated == prior.getString("after"))
                check(store.preview(link(profile.service)).let { it.floor.revision == 3L && it.bootstrap() == bootstrap })
                reject(link(old.service))
                val parts = profile.service.split('.').toMutableList()
                val signature = parts[2]
                parts[2] = (if (signature[0] == 'A') "B" else "A") + signature.substring(1)
                reject(link(parts.joinToString(".")))
                store.defaultBootstrap()
                check(digest() == migrated)
                if (stage == "migrate") witness.writeText(prior.put("after", migrated).toString())
            }
            else -> error("Unknown root fixture phase")
        }
    }
}
