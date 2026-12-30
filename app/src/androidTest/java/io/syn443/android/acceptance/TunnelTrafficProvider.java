package io.syn443.android.acceptance;

import android.Manifest;
import android.app.KeyguardManager;
import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.hardware.display.DisplayManager;
import android.net.ConnectivityManager;
import android.net.InetAddresses;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.net.Uri;
import android.os.Binder;
import android.os.Build;
import android.os.Bundle;
import android.os.PowerManager;
import android.os.Process;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.view.Display;

import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;

/** Test APK only. A shell request starts fixed, unbound sockets from a different app UID. */
public final class TunnelTrafficProvider extends ContentProvider {
    private static final int TIMEOUT_MS = 1250;
    private static final String VPN_DNS = "192.0.2.2";

    @Override public boolean onCreate() { return true; }

    @SuppressWarnings("deprecation")
    @Override public Bundle call(String method, String arg, Bundle extras) {
        boolean datagram = "local-datagram".equals(method);
        if (datagram || "local-probe".equals(method)) {
            if (Binder.getCallingUid() != 2000 || (extras != null && !extras.isEmpty())
                    || !("ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE))) {
                throw new SecurityException();
            }
            long identity = Binder.clearCallingIdentity();
            try {
                Bundle reply = new Bundle();
                reply.putString("result", localProbe(getContext(), arg, datagram));
                return reply;
            } finally {
                Binder.restoreCallingIdentity(identity);
            }
        }
        boolean baseline = "handoverInitialPair".equals(method);
        boolean handover = baseline || "handoverChanged".equals(method);
        boolean split = "splitDns".equals(method);
        boolean xhttpDns = "xhttp-dns6".equals(method);
        boolean sshDns = "ssh-dns6".equals(method);
        boolean sshDenied = "ssh-denied-dns6".equals(method);
        boolean signedV6 = "signed-probe-v6".equals(method);
        boolean signed = signedV6 || "signed-probe".equals(method);
        boolean display = "enrollmentDisplay".equals(method);
        boolean cut = "switchCut".equals(method);
        boolean switching = cut || "switchRecovered".equals(method);
        if (Binder.getCallingUid() != 2000 || (!"sample".equals(method) && !"ready".equals(method) && !handover && !split && !signed && !xhttpDns && !sshDns && !sshDenied && !display && !switching)
                || (extras != null && !extras.isEmpty())
                || arg == null || !arg.matches(signed ? "[a-f0-9]{32}" : "[a-f0-9]{16}")
                || !("ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE))) {
            throw new SecurityException();
        }
        long deadline = signed ? SystemClock.elapsedRealtime() + 8_000L : 0L;
        long caller = Binder.clearCallingIdentity();
        Bundle result = new Bundle();
        DnsTrace trace = new DnsTrace(split ? 5 : handover && !baseline ? 1 : 2);
        ConnectivityManager connectivity = null;
        Network vpn = null;
        String stage = "uid";
        try {
            Context context = getContext();
            ApplicationInfo target = context.getPackageManager().getApplicationInfo("io.syn443.android", 0);
            if (!"io.syn443.android.test".equals(context.getPackageName()) || Process.myUid() == target.uid
                    || Process.myUid() < Process.FIRST_APPLICATION_UID
                    || (target.flags & ApplicationInfo.FLAG_DEBUGGABLE) == 0
                    || context.checkSelfPermission(Manifest.permission.DUMP) != PackageManager.PERMISSION_DENIED) {
                throw new SecurityException();
            }
            if (display) {
                // The test APK observes the default display without starting
                // the enrollment app or opening a network connection.
                stage = "display";
                PowerManager power = context.getSystemService(PowerManager.class);
                KeyguardManager lock = context.getSystemService(KeyguardManager.class);
                DisplayManager screens = context.getSystemService(DisplayManager.class);
                if (power == null || lock == null || screens == null) throw new IOException();
                Display primary = screens.getDisplay(Display.DEFAULT_DISPLAY);
                if (primary == null || !primary.isValid()) throw new IOException();
                String state;
                if (!power.isInteractive()) state = "asleep";
                else if (primary.getState() != Display.STATE_ON) state = "off";
                else if (lock.isKeyguardLocked() || lock.isDeviceLocked()) state = "locked";
                else state = "awake";
                result.putString("result", arg + "_" + state);
                return result;
            }
            connectivity = context.getSystemService(ConnectivityManager.class);
            stage = "before";
            vpn = requireTunnel(connectivity);
            if (switching) {
                AtomicReference<String> step = new AtomicReference<>("switch");
                try {
                    switchTraffic(arg, cut, step);
                } finally {
                    stage = step.get();
                }
                stage = "after";
                if (!vpn.equals(requireTunnel(connectivity))) throw new IOException();
                result.putString("result", arg + (cut ? "_cut" : "_recovered_udp6"));
                return result;
            }
            if (xhttpDns || sshDns || sshDenied) {
                stage = "dns_aaaa";
                String answer = dns(arg, 28, sshDenied ? Sample.SSH_DENIED : sshDns ? Sample.SSH : Sample.XHTTP, trace);
                stage = "after";
                if (!vpn.equals(requireTunnel(connectivity))) throw new IOException();
                result.putString("result", arg + "_aaaa_" + answer);
                return result;
            }
            if (signed) {
                if (SystemClock.elapsedRealtime() >= deadline) {
                    result.putString("result", "invalid_timeout_before");
                    return result;
                }
                stage = "connect";
                String answer = signedProbe(arg, deadline, signedV6);
                stage = "after";
                if (!vpn.equals(requireTunnel(connectivity))) throw new IOException();
                // A late post-check invalidates success, but must not replace an
                // earlier socket failure with an unrelated timeout.
                if (answer.equals(signedReceipt(arg, signedV6)) && SystemClock.elapsedRealtime() >= deadline) {
                    answer = "invalid_timeout_after";
                }
                result.putString("result", answer);
                return result;
            }
            if ("ready".equals(method)) {
                // Observe only this UID's link. Never send a warm-up packet or retry a sample.
                result.putString("result", arg + "_ready");
                return result;
            }
            stage = "dns_a";
            if (split) {
                // Bracket the failures with live public controls. All five requests
                // use fresh unbound sockets and fixed names, never the system resolver.
                String answer = dns(arg + ".outside", 1, Sample.NORMAL, trace);
                if ("timeout".equals(answer)) stage = "dns_a_timeout";
                if (!"ok".equals(answer)) throw new IOException();
                stage = "overlay_a";
                requireUnavailable(arg, 1, trace);
                if (!vpn.equals(requireTunnel(connectivity))) throw new IOException();
                stage = "inside_http";
                try {
                    answer = dns(arg + ".inside", 1, Sample.ASSIGNED_HTTP, trace);
                } catch (SocketTimeoutException timeout) {
                    // DNS receive timeouts are returned as a value by dns().
                    stage = "inside_http_timeout";
                    throw timeout;
                }
                if ("timeout".equals(answer)) stage = "inside_dns_timeout";
                if (!"ok".equals(answer)) throw new IOException();
                stage = "overlay_aaaa";
                requireUnavailable(arg, 28, trace);
                if (!vpn.equals(requireTunnel(connectivity))) throw new IOException();
                stage = "public_aaaa";
                answer = dns(arg + ".outside", 28, Sample.NORMAL, trace);
                if ("timeout".equals(answer)) stage = "public_aaaa_timeout";
                if (!"ok".equals(answer)) throw new IOException();
                stage = "after";
                if (!vpn.equals(requireTunnel(connectivity))) throw new IOException();
                result.putString("result", arg + "_split_ok");
                return result;
            }
            if (handover) {
                // One IPC, two independent unbound sockets. A failed initial
                // sample is terminal. Never turn the cache check into a retry.
                String answer = dns(arg, 1, baseline ? Sample.NORMAL : Sample.CHANGED, trace);
                if (baseline && "ok".equals(answer)) {
                    stage = "between";
                    if (!vpn.equals(requireTunnel(connectivity))) throw new IOException();
                    stage = "repeat";
                    answer = dns(arg, 1, Sample.NORMAL, trace);
                    if ("timeout".equals(answer)) answer = "repeat_timeout";
                }
                stage = "after";
                if (!vpn.equals(requireTunnel(connectivity))) throw new IOException();
                result.putString("result", arg + "_" + answer);
                return result;
            }
            String a = dns(arg, 1, Sample.NORMAL, trace);
            // Capture the first DNS timeout before the next probe can mask a
            // transient change in this UID's VPN. Never retry the timed-out send.
            if ("timeout".equals(a)) result.putString("udpOwner", failureLink(connectivity, vpn));
            stage = "dns_aaaa";
            String aaaa = dns(arg, 28, Sample.NORMAL, trace);
            if ("timeout".equals(aaaa) && !result.containsKey("udpOwner")) {
                result.putString("udpOwner", failureLink(connectivity, vpn));
            }
            stage = "ipv6";
            String outcomes = a + "_" + aaaa + "_" + ipv6(arg);
            stage = "after";
            if (!vpn.equals(requireTunnel(connectivity))) throw new IOException();
            result.putString("result", arg + "_" + outcomes);
        } catch (Exception failure) {
            // A setup, route, I/O or parsing failure cannot stand in for a timed-out probe.
            result.putString("result", "invalid_" + stage);
            if (split && vpn != null) result.putString("udpOwner", failureLink(connectivity, vpn));
        } finally {
            Binder.restoreCallingIdentity(caller);
            if (split || handover || "sample".equals(method)) trace.publish(result, split);
        }
        return result;
    }

    // The local profile is IPv4-only. Never relax the dual-stack checks used
    // by the other probes, or bind the socket to a specific network.
    private static Network localTunnel(ConnectivityManager connectivity, InetAddress client,
                                       InetAddress dns) {
        Network active = connectivity.getActiveNetwork();
        if (active == null) return null;
        NetworkCapabilities caps = connectivity.getNetworkCapabilities(active);
        LinkProperties link = connectivity.getLinkProperties(active);
        if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) || link == null
                || link.getLinkAddresses().size() != 1
                || !link.getLinkAddresses().stream().anyMatch(a ->
                    client.equals(a.getAddress()) && a.getPrefixLength() == 30)
                || link.getDnsServers().size() != 1 || !link.getDnsServers().contains(dns)
                || !link.getRoutes().stream().anyMatch(r ->
                    r.isDefaultRoute() && r.getDestination().getAddress() instanceof Inet4Address)
                || link.getRoutes().stream().anyMatch(r ->
                    r.isDefaultRoute() && r.getDestination().getAddress() instanceof Inet6Address)) {
            return null;
        }
        return active.equals(connectivity.getActiveNetwork()) ? active : null;
    }

    // UDP connect performs a route lookup for this UID without transmitting
    // a payload. A broken socket, denied permission or timeout is not proof.
    private static boolean localIPv6Blocked(ConnectivityManager connectivity, Network vpn) throws IOException {
        // Older SDKs only expose unicast routes. On recent Android require
        // the IPv6 prohibition itself in the route table.
        if (Build.VERSION.SDK_INT >= 33) {
            LinkProperties link = connectivity.getLinkProperties(vpn);
            if (link == null) return false;
            boolean blocked = false;
            for (RouteInfo route : link.getRoutes()) {
                if (!(route.getDestination().getAddress() instanceof Inet6Address)) continue;
                if (route.getType() != RouteInfo.RTN_UNREACHABLE) return false;
                if (route.getDestination().getPrefixLength() == 0) blocked = true;
            }
            if (!blocked) return false;
        }
        if (!vpn.equals(connectivity.getActiveNetwork())) return false;
        try {
            FileDescriptor fd = Os.socket(OsConstants.AF_INET6, OsConstants.SOCK_DGRAM, OsConstants.IPPROTO_UDP);
            try {
                Os.connect(fd, InetAddresses.parseNumericAddress("2001:db8::443"), 443);
                return false;
            } catch (ErrnoException error) {
                return error.errno == OsConstants.EHOSTUNREACH || error.errno == OsConstants.ENETUNREACH;
            } finally {
                Os.close(fd);
            }
        } catch (ErrnoException error) {
            throw new IOException(error);
        }
    }

    private static String localProbe(Context context, String argument, boolean datagram) {
        long deadline = SystemClock.elapsedRealtime() + (datagram ? 16_000L : 12_000L);
        String invalid = datagram ? "invalid_datagram_" : "invalid_local_";
        if (argument == null || argument.length() < 37 || argument.length() > 38
                || !argument.matches("[1-9][0-9]{3,4}-[a-f0-9]{32}")) return invalid + "argument";
        int separator = argument.indexOf('-');
        int port = Integer.parseInt(argument.substring(0, separator));
        if (port < 1024 || port > 65535) return invalid + "argument";
        String nonce = argument.substring(separator + 1);
        AtomicReference<String> stage = new AtomicReference<>("uid");
        // Bound the whole operation, including Binder observations and writes
        // which SO_TIMEOUT alone cannot interrupt. Closing aborts pending I/O.
        ExecutorService worker = Executors.newSingleThreadExecutor();
        try (Socket socket = new Socket();
             LocalDatagramProbe datagrams = datagram ? new LocalDatagramProbe() : null) {
            Future<String> reply = worker.submit(() ->
                    localExchange(context, socket, datagrams, port, nonce, deadline, stage));
            String failure = reply.get(signedRemaining(deadline), TimeUnit.MILLISECONDS);
            signedRemaining(deadline);
            if (failure != null) return invalid + failure;
            return nonce + (datagram ? "_v6_blocked_ok" : "_ok");
        } catch (SocketTimeoutException | TimeoutException timeout) {
            return invalid + "timeout_" + stage.get();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return invalid + stage.get();
        } catch (ExecutionException failure) {
            if (failure.getCause() instanceof SocketTimeoutException || SystemClock.elapsedRealtime() >= deadline) {
                return invalid + "timeout_" + stage.get();
            }
            return invalid + stage.get();
        } catch (IOException | RuntimeException failure) {
            return invalid + stage.get();
        } finally {
            worker.shutdownNow();
        }
    }

    @SuppressWarnings("deprecation")
    private static String localExchange(Context context, Socket socket, LocalDatagramProbe datagrams,
                                        int port, String nonce, long deadline, AtomicReference<String> stage)
            throws IOException, InterruptedException, PackageManager.NameNotFoundException {
        ApplicationInfo target = context.getPackageManager().getApplicationInfo("io.syn443.android", 0);
        ApplicationInfo self = context.getApplicationInfo();
        if (!"io.syn443.android.test".equals(context.getPackageName()) || self.uid != Process.myUid()
                || self.uid == target.uid || self.uid < Process.FIRST_APPLICATION_UID
                || (target.flags & self.flags & ApplicationInfo.FLAG_DEBUGGABLE) == 0
                || context.checkSelfPermission(Manifest.permission.DUMP) != PackageManager.PERMISSION_DENIED) {
            return "uid";
        }
        stage.set("permission");
        if (context.checkSelfPermission(Manifest.permission.INTERNET) != PackageManager.PERMISSION_GRANTED
                || context.checkSelfPermission(Manifest.permission.ACCESS_NETWORK_STATE) != PackageManager.PERMISSION_GRANTED
                || (Build.VERSION.SDK_INT >= 37 && context.checkSelfPermission(Manifest.permission.ACCESS_LOCAL_NETWORK)
                    != PackageManager.PERMISSION_GRANTED)) return "permission";
        stage.set("before");
        ConnectivityManager connectivity = context.getSystemService(ConnectivityManager.class);
        // LocalRoutePlanTest + LocalTun. The builder projects the input to /30.
        InetAddress client = InetAddress.getByAddress(new byte[]{10, (byte) 250, 0, 1});
        InetAddress dns = InetAddress.getByAddress(new byte[]{10, (byte) 250, 0, 2});
        long readyBy = Math.min(deadline, SystemClock.elapsedRealtime() + 2_000L);
        Network vpn;
        while ((vpn = localTunnel(connectivity, client, dns)) == null) {
            long wait = readyBy - SystemClock.elapsedRealtime();
            if (wait <= 0) return "before";
            Thread.sleep(Math.min(100L, wait));
        }

        InetAddress alias = InetAddress.getByAddress(new byte[]{10, 0, 2, 2});
        if (datagrams == null) {
            String failure = localStream(socket, client, alias, port, nonce, deadline, stage);
            if (failure != null) return failure;
        } else {
            stage.set("ipv6_before");
            if (!localIPv6Blocked(connectivity, vpn)) return stage.get();
            datagrams.exchange(socket, client, alias, dns, port, nonce, deadline, stage);
            stage.set("ipv6_after");
            if (!localIPv6Blocked(connectivity, vpn)) return stage.get();
        }
        stage.set("after");
        return vpn.equals(localTunnel(connectivity, client, dns)) ? null : "after";
    }

    private static String localStream(Socket socket, InetAddress client, InetAddress alias,
                                      int port, String nonce, long deadline, AtomicReference<String> stage)
            throws IOException {
        byte[] request = ("SYN443 request " + nonce + "\n").getBytes(StandardCharsets.US_ASCII);
        byte[] expected = ("SYN443 response " + nonce + "\n").getBytes(StandardCharsets.US_ASCII);
        stage.set("connect");
        socket.connect(new InetSocketAddress(alias, port), signedRemaining(deadline));
        if (!client.equals(socket.getLocalAddress())) return "connect";
        stage.set("write");
        signedRemaining(deadline);
        socket.getOutputStream().write(request);
        stage.set("read");
        InputStream input = socket.getInputStream();
        byte[] actual = new byte[expected.length];
        int offset = 0;
        while (offset < actual.length) {
            socket.setSoTimeout(signedRemaining(deadline));
            int count = input.read(actual, offset, actual.length - offset);
            if (count <= 0) return "read";
            offset += count;
        }
        if (!Arrays.equals(expected, actual)) return "reply";
        stage.set("eof");
        socket.setSoTimeout(signedRemaining(deadline));
        return input.read() == -1 ? null : "reply";
    }

    private static Network requireTunnel(ConnectivityManager connectivity) throws IOException {
        Network active = connectivity.getActiveNetwork();
        NetworkCapabilities caps = connectivity.getNetworkCapabilities(active);
        LinkProperties link = connectivity.getLinkProperties(active);
        if (active == null || caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) || link == null
                || !link.getDnsServers().contains(InetAddresses.parseNumericAddress(VPN_DNS)) || !hasTunnelRoutes(link)) {
            throw new IOException();
        }
        return active;
    }

    private static boolean hasTunnelRoutes(LinkProperties link) {
        return link.getLinkAddresses().stream().anyMatch(a ->
                a.getAddress().equals(InetAddresses.parseNumericAddress("fd00:443::1")))
                && link.getRoutes().stream().anyMatch(r -> r.isDefaultRoute() && r.getDestination().getAddress() instanceof Inet4Address)
                && link.getRoutes().stream().anyMatch(r -> r.isDefaultRoute() && r.getDestination().getAddress() instanceof Inet6Address);
    }

    // Failure-only snapshot in the sending UID. No network probe or retry. A
    // failed observation must never replace the original traffic failure.
    private static String failureLink(ConnectivityManager connectivity, Network expected) {
        try {
            Network active = connectivity.getActiveNetwork();
            if (active == null) return "no_vpn";
            if (!expected.equals(active)) return "changed";
            NetworkCapabilities caps = connectivity.getNetworkCapabilities(active);
            if (caps == null) return "unknown";
            if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return "no_vpn";
            LinkProperties link = connectivity.getLinkProperties(active);
            if (link == null) return "unknown";
            if (!link.getDnsServers().contains(InetAddresses.parseNumericAddress(VPN_DNS))) return "no_dns";
            return hasTunnelRoutes(link) ? "stable" : "no_routes";
        } catch (RuntimeException unavailable) {
            return "unknown";
        }
    }

    static int signedRemaining(long deadline) throws SocketTimeoutException {
        long remaining = deadline - SystemClock.elapsedRealtime();
        if (remaining <= 0) throw new SocketTimeoutException();
        return (int) remaining;
    }

    private static String signedReceipt(String token, boolean ipv6) {
        return token + (ipv6 ? "_v6_ok" : "_ok");
    }

    private static String signedProbe(String token, long deadline, boolean ipv6) {
        String destination = ipv6 ? "2001:db8::443" : "203.0.113.10";
        String start = ipv6 ? "GET /syn443-start-v6/" : "GET /syn443-start/";
        String header = ipv6 ? "X-Syn443-Start-V6: " : "X-Syn443-Start: ";
        byte[] request = (start + token + " HTTP/1.1\r\nHost: fixture.invalid\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII);
        byte[] expected = ("HTTP/1.1 204 No Content\r\n" + header + token + "\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII);
        String stage = "connect";
        // One ordinary socket from the test UID. No network binding or retries.
        try (Socket socket = new Socket()) {
            // SO_TIMEOUT covers reads only. Bound the write with the same deadline.
            ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor();
            try {
                timer.schedule(() -> {
                    try { socket.close(); } catch (IOException ignored) { }
                }, signedRemaining(deadline), TimeUnit.MILLISECONDS);
                socket.connect(new InetSocketAddress(InetAddresses.parseNumericAddress(destination), 80),
                        signedRemaining(deadline));
                if (ipv6 && !InetAddresses.parseNumericAddress("fd00:443::1").equals(socket.getLocalAddress())) {
                    throw new IOException();
                }
                signedRemaining(deadline);
                stage = "write";
                socket.getOutputStream().write(request);
                signedRemaining(deadline);
                stage = "read";
                InputStream input = socket.getInputStream();
                byte[] actual = new byte[expected.length];
                int offset = 0;
                while (offset < actual.length) {
                    socket.setSoTimeout(signedRemaining(deadline));
                    int count = input.read(actual, offset, actual.length - offset);
                    signedRemaining(deadline);
                    if (count <= 0) return "invalid_read";
                    offset += count;
                }
                if (!Arrays.equals(expected, actual)) return "invalid_reply";
                stage = "eof";
                socket.setSoTimeout(signedRemaining(deadline));
                int trailing = input.read();
                signedRemaining(deadline);
                if (trailing != -1) return "invalid_reply";
                return signedReceipt(token, ipv6);
            } finally {
                timer.shutdownNow();
            }
        } catch (SocketTimeoutException timeout) {
            return "invalid_timeout_" + stage;
        } catch (IOException failure) {
            // The deadline task closes the socket and can interrupt a blocking
            // operation with SocketException instead of SocketTimeoutException.
            if (SystemClock.elapsedRealtime() >= deadline) return "invalid_timeout_" + stage;
            return "invalid_" + stage;
        }
    }

    public static final int SWITCH_FRAMES = 8;
    public static final String SWITCH_V6_TARGET = "2001:db8::44";
    public static final int SWITCH_V6_TEST_PORT = 8443;
    public static final int SWITCH_V6_APP_PORT = 8444;

    // The TUN can still have a live UDP association after the app closes
    // its socket. Use three distinct source ports for the A-B-A sequence.
    private static int lastPort, earlierPort;

    private static synchronized DatagramSocket nextSwitchSocket() throws IOException {
        for (int i = 0; i < 8; i++) {
            DatagramSocket socket = new DatagramSocket();
            int port = socket.getLocalPort();
            if (port != lastPort && port != earlierPort) {
                earlierPort = lastPort;
                lastPort = port;
                return socket;
            }
            socket.close();
        }
        throw new IOException("Could not allocate a fresh UDP source port");
    }

    // Send both frames before either read. The two proxy handlers rendezvous
    // for every sequence, including the pair deliberately lost on a switch.
    private static void switchTraffic(String token, boolean cut, AtomicReference<String> stage) throws IOException {
        InetSocketAddress target = new InetSocketAddress(InetAddresses.parseNumericAddress("203.0.113.44"), 8443);
        long deadline = SystemClock.elapsedRealtime() + 25_000L;
        try (Socket tcp = new Socket(); DatagramSocket udp = nextSwitchSocket()) {
            ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor();
            try {
                timer.schedule(() -> {
                    udp.close();
                    try { tcp.close(); } catch (IOException ignored) { }
                }, signedRemaining(deadline), TimeUnit.MILLISECONDS);
                tcp.connect(target, signedRemaining(deadline));
                DataInputStream input = new DataInputStream(tcp.getInputStream());
                for (int seq = 0; seq < SWITCH_FRAMES; seq++) {
                    byte[] frame = (token + seq).getBytes(StandardCharsets.US_ASCII);
                    tcp.getOutputStream().write(frame);
                    udp.send(new DatagramPacket(frame, frame.length, target));
                    tcp.setSoTimeout(signedRemaining(deadline));
                    DatagramPacket reply = new DatagramPacket(new byte[frame.length + 1], frame.length + 1);
                    if (cut && seq == SWITCH_FRAMES - 1) {
                        try {
                            if (input.read() != -1) throw new IOException();
                        } catch (SocketException reset) {
                            if (tcp.isClosed()) throw reset;
                        }
                        udp.setSoTimeout(Math.min(TIMEOUT_MS, signedRemaining(deadline)));
                        try {
                            udp.receive(reply);
                            throw new IOException();
                        } catch (SocketTimeoutException expected) {
                            signedRemaining(deadline);
                            return;
                        }
                    }
                    byte[] echoed = new byte[frame.length];
                    input.readFully(echoed);
                    udp.setSoTimeout(signedRemaining(deadline));
                    udp.receive(reply);
                    if (!Arrays.equals(echoed, frame) || !target.equals(reply.getSocketAddress())
                            || reply.getLength() != frame.length
                            || !Arrays.equals(Arrays.copyOf(reply.getData(), reply.getLength()), frame)) {
                        throw new IOException();
                    }
                }
                if (!cut) switchUdp6(token, deadline, timer, stage);
                signedRemaining(deadline);
            } finally {
                timer.shutdownNow();
            }
        }
    }

    // Only on the recovered leg. Both connected sockets must use the VPN's IPv6 source.
    private static void switchUdp6(String token, long outerDeadline, ScheduledExecutorService timer,
                                   AtomicReference<String> stage) throws IOException {
        stage.set("udp6_source");
        long deadline = Math.min(outerDeadline, SystemClock.elapsedRealtime() + 4_000L);
        InetAddress address = InetAddresses.parseNumericAddress(SWITCH_V6_TARGET);
        try (DatagramSocket allowed = new DatagramSocket(); DatagramSocket blocked = new DatagramSocket()) {
            timer.schedule(() -> {
                allowed.close();
                blocked.close();
            }, signedRemaining(deadline), TimeUnit.MILLISECONDS);
            allowed.connect(new InetSocketAddress(address, SWITCH_V6_TEST_PORT));
            blocked.connect(new InetSocketAddress(address, SWITCH_V6_APP_PORT));
            InetAddress source = InetAddresses.parseNumericAddress("fd00:443::1");
            if (!source.equals(allowed.getLocalAddress()) || !source.equals(blocked.getLocalAddress())) {
                throw new IOException();
            }
            // A timeout on the other UID's port counts only between two successful exchanges.
            stage.set("udp6_first");
            switchUdp6Frame(allowed, token + "a", true, deadline);
            stage.set("udp6_deny");
            switchUdp6Frame(blocked, token + "x", false, deadline);
            stage.set("udp6_last");
            switchUdp6Frame(allowed, token + "b", true, deadline);
        }
    }

    private static void switchUdp6Frame(DatagramSocket socket, String value, boolean expectReply, long deadline)
            throws IOException {
        byte[] frame = value.getBytes(StandardCharsets.US_ASCII);
        signedRemaining(deadline);
        socket.send(new DatagramPacket(frame, frame.length, socket.getRemoteSocketAddress()));
        DatagramPacket reply = new DatagramPacket(new byte[frame.length + 1], frame.length + 1);
        int remaining = signedRemaining(deadline);
        if (!expectReply && remaining <= TIMEOUT_MS) throw new SocketTimeoutException();
        socket.setSoTimeout(expectReply ? remaining : TIMEOUT_MS);
        try {
            socket.receive(reply);
        } catch (SocketTimeoutException timeout) {
            if (expectReply) throw timeout;
            signedRemaining(deadline);
            return;
        }
        signedRemaining(deadline);
        if (!expectReply || !socket.getRemoteSocketAddress().equals(reply.getSocketAddress())
                || reply.getLength() != frame.length
                || !Arrays.equals(Arrays.copyOf(reply.getData(), reply.getLength()), frame)) {
            throw new IOException();
        }
    }

    private static String ipv6(String token) throws IOException {
        try (Socket socket = new Socket()) {
            socket.setSoTimeout(TIMEOUT_MS);
            try {
                socket.connect(new InetSocketAddress(InetAddresses.parseNumericAddress("2001:db8::443"), 80), TIMEOUT_MS);
            } catch (SocketTimeoutException expected) {
                return "timeout";
            }
            String get = "GET /ac21/" + token + " HTTP/1.1\r\nHost: fixture.invalid\r\nConnection: close\r\n\r\n";
            socket.getOutputStream().write(get.getBytes(StandardCharsets.US_ASCII));
            BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
            if (!"HTTP/1.1 204 No Content".equals(reader.readLine())) throw new IOException();
            return "ok";
        }
    }

    private static byte[] question(String token, int type) {
        ByteBuffer wire = ByteBuffer.allocate(64);
        wire.putShort((short) type).putShort((short) 0x0100).putShort((short) 1).position(12);
        for (String label : (token + ".example.invalid").split("[.]")) {
            wire.put((byte) label.length()).put(label.getBytes(StandardCharsets.US_ASCII));
        }
        wire.put((byte) 0).putShort((short) type).putShort((short) 1);
        return Arrays.copyOf(wire.array(), wire.position());
    }

    public static final int HANDOVER_TTL_SECONDS = 120;

    private static byte[] address(int type, boolean changed) {
        if (changed && type == 1) return InetAddresses.parseNumericAddress("192.0.2.20").getAddress();
        return InetAddresses.parseNumericAddress(type == 1 ? "192.0.2.19" : "2001:db8::19").getAddress();
    }

    /** Answer only the two fixture questions for this phase. Unknown requests stay unanswered. */
    public static int prepareReply(DatagramPacket packet, String token) {
        return prepareReply(packet, token, 0, false);
    }

    // The handover fixture uses the same question on both paths. Ordinary samples retain zero TTL.
    public static boolean prepareHandoverReply(DatagramPacket packet, String token, boolean changed) {
        return prepareReply(packet, token, HANDOVER_TTL_SECONDS, changed) == 1;
    }

    private static int prepareReply(DatagramPacket packet, String token, int ttl, boolean changed) {
        byte[] request = packet.getData();
        for (int type : new int[]{1, 28}) {
            byte[] query = question(token, type);
            if (packet.getLength() < query.length || request[4] != 0 || request[5] != 1
                    || !Arrays.equals(Arrays.copyOfRange(query, 12, query.length), Arrays.copyOfRange(request, 12, query.length))) continue;
            byte[] ip = address(type, changed);
            ByteBuffer answer = ByteBuffer.allocate(query.length + 12 + ip.length);
            answer.put(query).putShort(0, ByteBuffer.wrap(request).getShort());
            answer.putShort(2, (short) 0x8180).putShort(6, (short) 1);
            answer.putShort((short) 0xc00c).putShort((short) type).putShort((short) 1)
                    .putInt(ttl).putShort((short) ip.length).put(ip);
            packet.setData(answer.array());
            return type;
        }
        return 0;
    }

    // Compare only the synthetic QNAME and type before applying the stricter reply
    // checks. A malformed envelope can be observed without becoming answerable.
    public static int fixtureQuestion(DatagramPacket packet, String token) {
        byte[] expected = question(token, 1);
        int end = expected.length - 4;
        if (packet.getLength() < end + 2) return 0;
        byte[] wire = packet.getData();
        int offset = packet.getOffset();
        for (int i = 12; i < end; i++) {
            int b = wire[offset + i] & 0xff;
            if (b >= 'A' && b <= 'Z') b += 'a' - 'A';
            if (b != expected[i]) return 0;
        }
        int type = ((wire[offset + end] & 0xff) << 8) | (wire[offset + end + 1] & 0xff);
        return type == 1 || type == 28 ? type : 0;
    }

    // Per IPC only. Nothing that identifies a socket, device or query leaves this UID.
    // n = first use in this call, r = reuse, x = no successful send observed.
    private static final class DnsTrace {
        private final int[] seen;
        private final char[] sends;
        private final char[] overlay = {'x', 'x'};
        private int count;
        private boolean unknown;
        DnsTrace(int size) {
            seen = new int[size];
            sends = new char[size];
            Arrays.fill(sends, 'x');
        }
        void sent(int port) {
            if (port <= 0 || count >= seen.length) {
                unknown = true;
                return;
            }
            boolean reused = false;
            for (int i = 0; i < count; i++) reused |= seen[i] == port;
            seen[count] = port;
            sends[count++] = reused ? 'r' : 'n';
        }
        void publish(Bundle reply, boolean split) {
            reply.putString("udpSockets", unknown ? "unknown" : new String(sends));
            if (split) reply.putString("udpOverlay", new String(overlay));
        }
    }

    private enum Sample { NORMAL, CHANGED, UNAVAILABLE, ASSIGNED_HTTP, XHTTP, SSH, SSH_DENIED }

    private static void requireUnavailable(String token, int type, DnsTrace trace) throws IOException {
        String result = dns(token + ".overlay", type, Sample.UNAVAILABLE, trace);
        if (!"timeout".equals(result) && !"denied".equals(result)) throw new IOException();
        trace.overlay[type == 1 ? 0 : 1] = "timeout".equals(result) ? 't' : 'd';
    }

    private static String dns(String token, int type, Sample sample, DnsTrace trace) throws IOException {
        boolean changed = sample == Sample.CHANGED;
        byte[] query = question(token, type);
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.connect(InetAddresses.parseNumericAddress(VPN_DNS), 53);
            if ((sample == Sample.XHTTP || sample == Sample.SSH || sample == Sample.SSH_DENIED) && !socket.getLocalAddress().equals(
                    InetAddresses.parseNumericAddress("192.0.2.1"))) throw new IOException();
            // The first exchange also establishes SSH, TLS and h2 through the host peer.
            // Only the first successful SSH + TLS + h2 exchange owns the longer budget.
            if (sample == Sample.SSH) socket.setSoTimeout(5000);
            else socket.setSoTimeout(TIMEOUT_MS);
            socket.send(new DatagramPacket(query, query.length));
            trace.sent(socket.getLocalPort());
            byte[] bytes = new byte[512];
            DatagramPacket reply = new DatagramPacket(bytes, bytes.length);
            try {
                socket.receive(reply);
            } catch (SocketTimeoutException expected) {
                return "timeout";
            }
            ByteBuffer wire = ByteBuffer.wrap(bytes, 0, reply.getLength());
            if (wire.getShort(0) != type || (wire.getShort(2) & 0x8200) != 0x8000
                    || wire.getShort(4) != 1 || reply.getLength() < query.length
                    || !Arrays.equals(Arrays.copyOfRange(query, 12, query.length), Arrays.copyOfRange(bytes, 12, query.length))) throw new IOException();
            int code = wire.getShort(2) & 15;
            if (sample == Sample.SSH_DENIED) {
                // A failed dial may surface as SERVFAIL instead of silence. Never
                // accept an answer, an unrelated denial or an invalid envelope.
                if (code != 2 || wire.getShort(6) != 0 || wire.getShort(8) != 0 ||
                        wire.getShort(10) != 0 || reply.getLength() != query.length) throw new IOException();
                return "denied";
            }
            if (sample == Sample.UNAVAILABLE) {
                if (wire.getShort(6) != 0 || (code != 2 && code != 3 && code != 5)) throw new IOException();
                return "denied";
            }
            if (code != 0 || wire.getShort(6) != 1) throw new IOException();
            // The embedded router may re-encode the answer owner with or without compression.
            wire.position(query.length);
            if (wire.getShort(query.length) == (short) 0xc00c) wire.getShort();
            else {
                byte[] name = new byte[query.length - 16];
                wire.get(name);
                if (!Arrays.equals(name, Arrays.copyOfRange(query, 12, query.length - 4))) throw new IOException();
            }
            if (wire.getShort() != type || wire.getShort() != 1) throw new IOException();
            wire.getInt();
            byte[] ip = address(type, changed);
            if (wire.getShort() != ip.length) throw new IOException();
            byte[] received = new byte[ip.length];
            wire.get(received);
            // The complete question and answer shape have already been checked.
            // Signal a pre-handover answer separately without returning any bytes.
            if (changed && type == 1 && Arrays.equals(address(type, false), received)) return "stale";
            if (!Arrays.equals(ip, received)) throw new IOException();
            if (sample == Sample.ASSIGNED_HTTP) assignedHttp(token, received);
            return "ok";
        }
    }

    private static void assignedHttp(String name, byte[] answer) throws IOException {
        // Use the validated answer directly. No second lookup or proxy environment.
        String token = name.substring(0, name.indexOf('.'));
        try (Socket socket = new Socket()) {
            socket.setSoTimeout(TIMEOUT_MS);
            socket.connect(new InetSocketAddress(InetAddress.getByAddress(answer), 80), TIMEOUT_MS);
            String get = "GET /ac15/" + token + " HTTP/1.1\r\nHost: " + name + ".example.invalid\r\nConnection: close\r\n\r\n";
            socket.getOutputStream().write(get.getBytes(StandardCharsets.US_ASCII));
            byte[] expected = ("HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\n" + token)
                    .getBytes(StandardCharsets.US_ASCII);
            byte[] actual = new byte[expected.length];
            new DataInputStream(socket.getInputStream()).readFully(actual);
            if (!Arrays.equals(expected, actual)) throw new IOException();
        }
    }

    @Override public String getType(Uri uri) { return null; }
    @Override public Cursor query(Uri uri, String[] projection, String selection, String[] args, String sort) { return null; }
    @Override public Uri insert(Uri uri, ContentValues values) { throw new UnsupportedOperationException(); }
    @Override public int delete(Uri uri, String selection, String[] args) { throw new UnsupportedOperationException(); }
    @Override public int update(Uri uri, ContentValues values, String selection, String[] args) { throw new UnsupportedOperationException(); }
}
