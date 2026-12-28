package io.syn443.android.vpn

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.InetAddresses
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Looper
import android.system.OsConstants
import java.net.InetSocketAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Only numeric addresses from the original TUN tuple. A lookup must never issue DNS. */
internal object RouteOwnerLookup {
    fun find(
        protocol: Int, source: String, sourcePort: Int, destination: String, destinationPort: Int,
        lookup: (Int, InetSocketAddress, InetSocketAddress) -> Int,
    ): Int {
        if (protocol != OsConstants.IPPROTO_TCP && protocol != OsConstants.IPPROTO_UDP ||
            sourcePort !in 1..65535 || destinationPort !in 1..65535 ||
            source.length !in 1..45 || destination.length !in 1..45) return -1
        return try {
            val local = InetSocketAddress(InetAddresses.parseNumericAddress(source), sourcePort)
            val remote = InetSocketAddress(InetAddresses.parseNumericAddress(destination), destinationPort)
            lookup(protocol, local, remote).coerceAtLeast(-1)
        } catch (_: RuntimeException) {
            -1 // No owner, revoked VPN, or an Android implementation without this tuple.
        }
    }
}

/** A single callback registration owns one selected Wi-Fi network. No persistent identity. */
internal class RouteWifiSample(private val handle: Long) {
    private val first = CountDownLatch(1)
    @Volatile private var value = ""
    @Volatile private var retired = false

    @Synchronized fun update(observed: Long, raw: String?): Boolean {
        if (retired || observed != handle) return false
        // Android quotes UTF-8 SSIDs. Spaces, punctuation and case inside them are significant.
        val unknown = if (Build.VERSION.SDK_INT >= 30) WifiManager.UNKNOWN_SSID else "<unknown ssid>"
        val next = raw.orEmpty().removeSurrounding("\"")
            .takeUnless { it.equals(unknown, ignoreCase = true) }.orEmpty()
        val changed = next != value
        value = next
        first.countDown()
        return changed
    }

    fun current(waitMs: Long): String {
        if (first.count != 0L) first.await(waitMs, TimeUnit.MILLISECONDS)
        return if (retired) "" else value
    }

    @Synchronized fun retire() {
        retired = true
        value = ""
        first.countDown()
    }

    override fun toString() = "RouteWifiSample([redacted])"
}

/** Lives on the native worker. Only Android callbacks access the selected sample concurrently. */
internal class AndroidRoutingPlatform(
    private val context: Context,
    private val controller: IPlatform,
    private val session: String,
    private val changed: (AndroidRoutingPlatform) -> Unit,
) : AutoCloseable {
    private val connectivity = checkNotNull(context.getSystemService(ConnectivityManager::class.java))
    private val wifi = LocalRouteWifiObserver(context) { changed(this) }

    fun ownerUid(protocol: Int, source: String, sourcePort: Int, destination: String, destinationPort: Int): Int =
        try {
            controller.connectionOwnerUid(session, protocol, source, sourcePort, destination, destinationPort)
        } catch (_: Exception) {
            -1
        }

    fun networkState(name: String, index: Int, includeWifi: Boolean): String {
        val handle = controller.routeNetworkHandle(session, name, index)
        val network = Network.fromNetworkHandle(handle)
        val caps = checkNotNull(connectivity.getNetworkCapabilities(network))
        check(caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))
        val kind = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> "other"
        }
        val needName = includeWifi && kind == "wifi"
        if (!needName) wifi.close()
        // The observer drops its cached sample when access is unavailable.
        // The interface remains Wi-Fi, but no SSID exception can match it.
        val ssid = if (needName) wifi.current(network, 1_500).orEmpty() else ""
        // A handover can reuse the same interface name and index.
        check(controller.routeNetworkHandle(session, name, index) == handle)
        return if (ssid.isEmpty()) kind else kind + "\n" + ssid
    }

    override fun close() = wifi.close()
}

/** A change in location access invalidates the callback even if Android keeps the same network. */
internal class RouteWifiWatches(private val backgroundGranted: () -> Boolean) : AutoCloseable {
    private class Registration(
        val handle: Long, val background: Boolean, val sample: RouteWifiSample, val watch: AutoCloseable,
    )
    private var active: Registration? = null

    @Synchronized private fun select(handle: Long, register: (RouteWifiSample) -> AutoCloseable): Registration {
        val background = backgroundGranted()
        val old = active
        if (old != null && old.handle == handle && old.background == background) return old
        close()
        val sample = RouteWifiSample(handle)
        try {
            return Registration(handle, background, sample, register(sample)).also { active = it }
        } catch (failure: Exception) {
            sample.retire()
            throw failure
        }
    }

    fun current(handle: Long, waitMs: Long, register: (RouteWifiSample) -> AutoCloseable): String? {
        val selected = select(handle, register)
        // A close or a new selection must still be able to wake the waiting worker.
        val name = selected.sample.current(waitMs)
        return synchronized(this) {
            if (selected !== active) return null
            if (selected.background != backgroundGranted()) {
                close()
                return null
            }
            name.takeIf { it.isNotEmpty() }
        }
    }

    @Synchronized override fun close() {
        val old = active ?: return
        active = null
        old.sample.retire()
        runCatching { old.watch.close() }
    }
}

/** Reusable in either process. The controller never waits for a location
 * callback on the main thread. Null means the network has no verified name. */
internal class LocalRouteWifiObserver(
    context: Context,
    private val changed: () -> Unit = {},
) : AutoCloseable {
    // TunnelService may construct this observer before attachBaseContext.
    private val appContext by lazy { context.applicationContext }
    private val connectivity by lazy { checkNotNull(appContext.getSystemService(ConnectivityManager::class.java)) }
    // Foreground-only access can still produce a valid SSID. Check the grant lazily in both processes.
    private val watches = RouteWifiWatches {
        appContext.checkSelfPermission(Manifest.permission.ACCESS_BACKGROUND_LOCATION) == PackageManager.PERMISSION_GRANTED
    }

    fun current(network: Network, waitMs: Long = 0): String? {
        return try {
            val caps = connectivity.getNetworkCapabilities(network)
            if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
                appContext.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED ||
                appContext.checkSelfPermission(Manifest.permission.ACCESS_WIFI_STATE) != PackageManager.PERMISSION_GRANTED ||
                appContext.getSystemService(LocationManager::class.java)?.isLocationEnabled != true) {
                close()
                return null
            }
            val limit = if (Looper.myLooper() == Looper.getMainLooper()) 0L else waitMs.coerceIn(0L, 1_500L)
            watches.current(network.networkHandle, limit) { sample ->
                Watch(network, sample).also { it.register() }
            }
        } catch (_: Exception) {
            close()
            null
        }
    }

    private inner class Watch(val network: Network, val sample: RouteWifiSample) : AutoCloseable {
        private fun receive(observed: Network, raw: String?) {
            if (sample.update(observed.networkHandle, raw)) changed()
        }

        // Android 10/11 do not have FLAG_INCLUDE_LOCATION_INFO. Use the legacy
        // global value only when the physical Wi-Fi network is unambiguous.
        @Suppress("DEPRECATION")
        private fun legacyName(observed: Network): String? {
            if (observed != network) return null
            return runCatching {
                val wifi = connectivity.allNetworks.filter {
                    val caps = connectivity.getNetworkCapabilities(it) ?: return@filter false
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                }
                if (wifi.singleOrNull() != observed) return@runCatching null
                appContext.getSystemService(WifiManager::class.java)?.connectionInfo?.ssid
            }.getOrNull()
        }

        private val callback = if (Build.VERSION.SDK_INT >= 31) {
            object : ConnectivityManager.NetworkCallback(ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO) {
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    if (network == this@Watch.network) receive(network, (caps.transportInfo as? WifiInfo)?.ssid)
                }
                override fun onLost(network: Network) = receive(network, null)
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    receive(network, legacyName(network))
                }
                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                    receive(network, legacyName(network))
                }
                override fun onLost(network: Network) = receive(network, null)
            }
        }

        fun register() {
            val request = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            // The default connectivity callback thread can deliver the first
            // sample even while the native worker is constructing the engine.
            connectivity.registerNetworkCallback(request, callback)
        }

        override fun close() = connectivity.unregisterNetworkCallback(callback)
    }

    override fun close() = watches.close()
}
