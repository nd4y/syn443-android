package io.syn443.android

import android.app.Application
import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.os.Binder
import android.os.Build
import android.os.Bundle
import android.os.Process
import io.syn443.android.vpn.LifecycleAccess
import io.syn443.android.vpn.LocalRoutePlan
import io.syn443.android.vpn.LocalSubscriptionRefresh.Observation
import io.syn443.android.vpn.StateStore

/**
 * Disposable debug AVD only. Rotate one fixed synthetic slot under the real
 * controller lock. No caller-supplied address, payload, credential or URL.
 */
class LocalAddressFixtureProvider : ContentProvider() {
    override fun onCreate() = true

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle {
        val app = checkNotNull(context)
        val accepted = try {
            check(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish"))
            check(Application.getProcessName() == app.packageName + ":controller")
            check(Binder.getCallingUid() == Process.myUid() && method == "rotate" && extras == null)
            val store = StateStore.get(app)
            store.serialized {
                val snapshot = checkNotNull(store.subscriptionTarget())
                val plan = snapshot.plan
                check(plan.digest == arg && store.ownsSubscription(snapshot))
                check(LifecycleAccess.localRouteOwner(snapshot.generation) != null)
                check(plan.subscriptions.size == 2)
                val keys = plan.subscriptions.mapIndexed { i, source ->
                    check(source.isPanel && source.index == i)
                    check(source.panel.url == "https://panel.example.invalid/v1/local/addresses")
                    check(source.direct.url == "https://origin.example.invalid/source/$i")
                    source.expected.single().also { check(it == LocalRoutePlan.sha256("schedule-$i")) }
                }
                val rows = store.subscriptionStatus(plan, running = false)
                val now = System.currentTimeMillis()
                for (i in keys.indices) {
                    val row = rows.getJSONObject(i)
                    check(row.opt("result") == "ok" && row.getLong("updatedAt") in 1L until now)
                }
                for (i in keys.indices) {
                    val address = List(4) { if (i == 0) 1 else 9 }.joinToString(".")
                    store.storeSubscription(snapshot, i, Observation("ok", now,
                        patch = mapOf(keys[i] to address), evidenceTimeMs = now))
                }
            }
            true
        } catch (_: Exception) { false }
        return Bundle().apply { putBoolean("ok", accepted) }
    }

    override fun getType(uri: Uri): String? = null
    override fun query(uri: Uri, projection: Array<out String>?, selection: String?,
                       selectionArgs: Array<out String>?, sortOrder: String?): Cursor? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?) = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?) = 0
}
