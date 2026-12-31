package io.syn443.android

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.ConnectivityManager
import android.net.InetAddresses
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit.MILLISECONDS
import java.util.concurrent.atomic.AtomicBoolean

/** The local service retains this one descriptor across all three remote owners. */
internal class TrialFixtureTun private constructor(
    private val binding: Binding,
    val descriptor: ParcelFileDescriptor,
    val network: Network,
) : AutoCloseable {
    fun current(): Boolean = binding.current(descriptor, network)

    /** The platform callback, not this helper, owns the received socket duplicate. */
    fun protect(fd: Int): Boolean = runCatching {
        current() && binding.channel?.protectSocket(descriptor, fd) == true && current()
    }.getOrDefault(false)

    override fun close() = binding.close()

    companion object {
        fun open(context: Context): TrialFixtureTun {
            check(Looper.myLooper() != Looper.getMainLooper())
            val args = InstrumentationRegistry.getArguments()
            check(TrialFixtureVpnService.supported() && context.packageName == TrialFixtureVpnService.PACKAGE &&
                context.applicationInfo.uid == Process.myUid() &&
                args.getString("syn443CiTrialHost") == "disposable" &&
                args.getString("syn443CiFixtureWifi") == "api29-open")
            val binding = Binding(context.applicationContext)
            return try {
                binding.open()
            } catch (failure: Throwable) {
                try { binding.close() } catch (cleanup: Throwable) { failure.addSuppressed(cleanup) }
                throw failure
            }
        }

        private val ipv4 = InetAddresses.parseNumericAddress("192.0.2.1")
        private val ipv6 = InetAddresses.parseNumericAddress("fd00:443::1")
        private val destination = InetAddresses.parseNumericAddress(TrialFixtureVpnService.DESTINATION)

        private fun matches(link: LinkProperties) = !link.interfaceName.isNullOrBlank() &&
            link.linkAddresses.any { it.address == ipv4 && it.prefixLength == 30 } &&
            link.linkAddresses.any { it.address == ipv6 && it.prefixLength == 126 } &&
            link.routes.none { it.isDefaultRoute } &&
            link.routes.any { it.destination.address == destination && it.destination.prefixLength == 32 }
    }

    /** A split tunnel need not be the default network. Pin the observed handle
     * and interface and remember any intervening loss, even between assertions. */
    private class Binding(private val context: Context) :
        ConnectivityManager.NetworkCallback(), ServiceConnection, AutoCloseable {
        private val cm = checkNotNull(context.getSystemService(ConnectivityManager::class.java))
        private val component = ComponentName(context, TrialFixtureVpnService::class.java)
        private val action = TrialFixtureVpnService.ACTION_PREFIX + UUID.randomUUID().toString().replace("-", "")
        private val connected = CountDownLatch(1)
        private val ready = CountDownLatch(1)
        private val lost = CountDownLatch(1)
        private val failed = AtomicBoolean()
        private val closed = AtomicBoolean()
        private var bound = false
        private var observing = false
        private var established = false
        private var first: Network? = null // Serialized connectivity callbacks only.
        @Volatile var channel: TrialFixtureVpnService.Channel? = null
            private set
        @Volatile private var observed: Network? = null
        @Volatile private var device: String? = null

        private fun invalidate() {
            failed.set(true)
            connected.countDown()
            ready.countDown()
        }

        override fun onServiceConnected(name: ComponentName, service: IBinder) {
            val local = service as? TrialFixtureVpnService.Channel
            if (name != component || local == null || local.action != action || channel != null || closed.get()) {
                invalidate()
                return
            }
            channel = local
            connected.countDown()
        }

        override fun onNullBinding(name: ComponentName) = invalidate()
        override fun onBindingDied(name: ComponentName) = invalidate()
        override fun onServiceDisconnected(name: ComponentName) = invalidate()

        override fun onAvailable(network: Network) {
            if (first == null) first = network else if (first != network) invalidate()
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            if (observed == null) {
                if (!matches(linkProperties)) return
                device = linkProperties.interfaceName
                observed = network
                ready.countDown()
            } else if (network != observed || device != linkProperties.interfaceName || !matches(linkProperties)) {
                invalidate()
            }
        }

        override fun onLost(network: Network) {
            if (network == observed) lost.countDown()
            if (network == first) invalidate()
        }

        fun open(): TrialFixtureTun {
            val intent = Intent(action).setComponent(component)
                .putExtra("syn443CiTrialHost", "disposable").putExtra("syn443CiFixtureWifi", "api29-open")
            val accepted = context.bindService(intent, this, Context.BIND_AUTO_CREATE)
            bound = true // Release the registration even on a negative result.
            check(accepted && connected.await(5_000, MILLISECONDS) && !failed.get()) { "Trial VPN bind failed" }
            val local = checkNotNull(channel)
            cm.registerNetworkCallback(NetworkRequest.Builder()
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .addTransportType(NetworkCapabilities.TRANSPORT_VPN).build(), this)
            observing = true
            val fd = local.open()
            established = true
            check(ready.await(8_000, MILLISECONDS) && !failed.get()) { "Trial VPN did not appear" }
            val network = checkNotNull(observed)
            return TrialFixtureTun(this, fd, network).also { check(it.current()) { "Trial VPN changed" } }
        }

        fun current(fd: ParcelFileDescriptor, network: Network): Boolean =
            runCatching { matchesOwner(fd, network) }.getOrDefault(false).also { if (!it) invalidate() }

        private fun matchesOwner(fd: ParcelFileDescriptor, network: Network): Boolean {
            if (closed.get() || failed.get() || network != observed || channel?.current(fd) != true) return false
            val caps = cm.getNetworkCapabilities(network) ?: return false
            val link = cm.getLinkProperties(network) ?: return false
            return caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                (Build.VERSION.SDK_INT < 30 || caps.ownerUid == Process.myUid()) &&
                link.interfaceName == device && matches(link) && !closed.get() && !failed.get() &&
                channel?.current(fd) == true
        }

        override fun close() {
            if (!closed.compareAndSet(false, true)) return
            try {
                try { channel?.close() } finally { if (bound) context.unbindService(this) }
            } finally {
                if (observing) try {
                    // A remote duplicate can keep the interface alive. Never stop
                    // another VPN or accept disappearance of an unrelated handle.
                    if (established) observed?.let { network ->
                        val until = SystemClock.elapsedRealtime() + 8_000L
                        check(lost.await(8_000, MILLISECONDS)) { "Trial VPN still bound" }
                        while (cm.getNetworkCapabilities(network) != null || cm.getLinkProperties(network) != null) {
                            check(SystemClock.elapsedRealtime() < until) { "Trial VPN still present" }
                            SystemClock.sleep(25L)
                        }
                    }
                } finally {
                    cm.unregisterNetworkCallback(this)
                }
            }
        }
    }
}
