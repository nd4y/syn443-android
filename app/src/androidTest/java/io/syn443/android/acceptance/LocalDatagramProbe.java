package io.syn443.android.acceptance;

import static io.syn443.android.acceptance.TunnelTrafficProvider.signedRemaining;

import java.io.IOException;
import java.io.InputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicReference;

/** Test APK only. One datagram and two DNS questions, without retries or system DNS. */
final class LocalDatagramProbe implements AutoCloseable {
    private static final int MAX_DNS = 512;
    private static final int A = 1;
    private static final int AAAA = 28;
    private DatagramSocket active;
    private boolean closed;

    // The provider owns the TCP socket and the absolute deadline. Also interrupt
    // UDP sends and receives if the caller runs out of time or is cancelled.
    @Override public synchronized void close() {
        closed = true;
        if (active != null) active.close();
    }

    void exchange(Socket tcp, InetAddress client, InetAddress alias, InetAddress dns, int port,
                  String nonce, long deadline, AtomicReference<String> stage) throws IOException {
        byte[] request = ("SYN443 datagram " + nonce + "\n").getBytes(StandardCharsets.US_ASCII);
        byte[] expected = ("SYN443 received " + nonce + "\n").getBytes(StandardCharsets.US_ASCII);
        byte[] echo = datagram(client, new InetSocketAddress(alias, port), request, expected.length,
                "udp", deadline, stage);
        require(Arrays.equals(expected, echo));

        InetSocketAddress resolver = new InetSocketAddress(dns, 53);
        int id = 1 + Integer.parseInt(nonce.substring(0, 4), 16) % 65535;
        Question ipv4 = new Question(id, nonce + "-u", A);
        ipv4.verify(datagram(client, resolver, ipv4.encode(), MAX_DNS, "dns_udp", deadline, stage));

        Question ipv6 = new Question(id == 65535 ? 1 : id + 1, nonce + "-t", AAAA);
        byte[] query = ipv6.encode();
        stage.set("dns_tcp_connect");
        tcp.connect(resolver, signedRemaining(deadline));
        require(client.equals(tcp.getLocalAddress()));
        stage.set("dns_tcp_write");
        signedRemaining(deadline);
        tcp.getOutputStream().write(ByteBuffer.allocate(query.length + 2)
                .putShort((short) query.length).put(query).array());

        // DNS over TCP is length-framed. A resolver may keep the socket open.
        stage.set("dns_tcp_read");
        int length = u16(ByteBuffer.wrap(read(tcp, 2, deadline)));
        stage.set("dns_tcp_reply");
        require(length >= 12 && length <= MAX_DNS);
        stage.set("dns_tcp_read");
        byte[] response = read(tcp, length, deadline);
        stage.set("dns_tcp_reply");
        ipv6.verify(response);
    }

    private byte[] datagram(InetAddress client, InetSocketAddress peer, byte[] request, int limit,
                            String prefix, long deadline, AtomicReference<String> stage) throws IOException {
        stage.set(prefix + "_connect");
        signedRemaining(deadline);
        try (DatagramSocket socket = new DatagramSocket()) {
            synchronized (this) {
                if (closed) throw new SocketTimeoutException();
                active = socket;
            }
            socket.connect(peer);
            require(client.equals(socket.getLocalAddress()));
            stage.set(prefix + "_send");
            signedRemaining(deadline);
            socket.send(new DatagramPacket(request, request.length, peer));
            stage.set(prefix + "_read");
            // An extra byte distinguishes an oversized datagram from an exact fit.
            DatagramPacket reply = new DatagramPacket(new byte[limit + 1], limit + 1);
            socket.setSoTimeout(signedRemaining(deadline));
            socket.receive(reply);
            signedRemaining(deadline);
            stage.set(prefix + "_reply");
            require(peer.equals(reply.getSocketAddress()) && reply.getLength() <= limit);
            return Arrays.copyOf(reply.getData(), reply.getLength());
        }
    }

    private static byte[] read(Socket socket, int length, long deadline) throws IOException {
        byte[] data = new byte[length];
        InputStream input = socket.getInputStream();
        int offset = 0;
        while (offset < length) {
            socket.setSoTimeout(signedRemaining(deadline));
            int count = input.read(data, offset, length - offset);
            require(count > 0);
            offset += count;
        }
        signedRemaining(deadline);
        return data;
    }

    private static void require(boolean condition) throws IOException {
        if (!condition) throw new IOException();
    }

    private static int u16(ByteBuffer data) throws IOException {
        require(data.remaining() >= 2);
        return data.getShort() & 0xffff;
    }

    private static final class Question {
        final int id;
        final int type;
        final String[] labels;

        Question(int id, String first, int type) {
            this.id = id;
            this.type = type;
            this.labels = new String[]{first, "example", "invalid"};
        }

        byte[] encode() {
            ByteBuffer data = ByteBuffer.allocate(MAX_DNS);
            data.putShort((short) id).putShort((short) 0x0100).putShort((short) 1);
            data.putShort((short) 0).putShort((short) 0).putShort((short) 0);
            for (String label : labels) {
                data.put((byte) label.length()).put(label.getBytes(StandardCharsets.US_ASCII));
            }
            data.put((byte) 0).putShort((short) type).putShort((short) 1);
            return Arrays.copyOf(data.array(), data.position());
        }

        void verify(byte[] packet) throws IOException {
            require(packet.length >= 12 && packet.length <= MAX_DNS);
            ByteBuffer data = ByteBuffer.wrap(packet);
            require(u16(data) == id);
            int flags = u16(data);
            // Standard response, no truncation, reserved Z bit clear, NOERROR.
            require((flags & (0x8000 | 0x7800 | 0x0200 | 0x0040 | 0x000f)) == 0x8000);
            require(u16(data) == 1 && u16(data) == (type == A ? 1 : 0));
            require(u16(data) == 0 && u16(data) == 0);

            int[] offsets = new int[labels.length + 1];
            name(data, offsets, true);
            require(u16(data) == type && u16(data) == 1);
            if (type == A) {
                name(data, offsets, false);
                require(u16(data) == A && u16(data) == 1 && data.remaining() == 10);
                data.getInt(); // TTL can be rewritten or age in the DNS cache.
                require(u16(data) == 4 && data.getInt() == 0xc000027b); // 192.0.2.123
            }
            require(!data.hasRemaining());
        }

        private void name(ByteBuffer data, int[] offsets, boolean question) throws IOException {
            for (int i = 0; i <= labels.length; i++) {
                require(data.hasRemaining());
                if (question) offsets[i] = data.position();
                int length = data.get() & 0xff;
                // The first name must be literal. The owner may terminate with
                // a pointer only to the same already validated question suffix.
                if ((length & 0xc0) == 0xc0) {
                    require(!question && data.hasRemaining());
                    int pointer = ((length & 0x3f) << 8) | (data.get() & 0xff);
                    require(pointer == offsets[i]);
                    return;
                }
                if (i == labels.length) {
                    require(length == 0);
                    return;
                }
                String label = labels[i];
                require(length == label.length() && data.remaining() >= length);
                for (int j = 0; j < length; j++) {
                    int c = data.get() & 0xff;
                    if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
                    require(c == label.charAt(j));
                }
            }
        }
    }
}
