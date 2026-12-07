package io.syn443.android

import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** Positive local events only. An absent callback is unobserved, not a TLS failure. */
internal class TelemetryTLSWitness {
    enum class Phase { UNOBSERVED, SOCKET_CREATED, HANDSHAKE_COMPLETED }
    private val phase = AtomicInteger()
    fun socketCreated() { phase.updateAndGet { maxOf(it, 1) } }
    fun handshakeCompleted() { phase.updateAndGet { maxOf(it, 2) } }
    fun snapshot(): Phase = Phase.entries[phase.get()]
}

/** Return the stock sockets unchanged. Never retain or inspect handshake event data. */
internal class TelemetryTLSWitnessFactory(private val delegate: SSLSocketFactory,
                                         private val witness: TelemetryTLSWitness,
                                         private val owns: (Socket?) -> Boolean,
                                         private val onOwnedSocketCreated: () -> Unit = {}) : SSLSocketFactory() {
    private fun observed(source: Socket?, result: Socket): Socket {
        if (result is SSLSocket) {
            if (owns(source)) {
                witness.socketCreated()
                onOwnedSocketCreated()
            }
            result.addHandshakeCompletedListener {
                if (owns(source)) witness.handshakeCompleted()
            }
        }
        return result
    }
    override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites
    override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites
    override fun createSocket(): Socket = observed(null, delegate.createSocket())
    override fun createSocket(source: Socket, host: String, port: Int, autoClose: Boolean): Socket =
        observed(source, delegate.createSocket(source, host, port, autoClose))
    override fun createSocket(host: String, port: Int): Socket = observed(null, delegate.createSocket(host, port))
    override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
        observed(null, delegate.createSocket(host, port, localHost, localPort))
    override fun createSocket(host: InetAddress, port: Int): Socket = observed(null, delegate.createSocket(host, port))
    override fun createSocket(host: InetAddress, port: Int, localHost: InetAddress, localPort: Int): Socket =
        observed(null, delegate.createSocket(host, port, localHost, localPort))
}

/** Pinned MockWebServer 5.5.1 HTTP/1 call sites, never accept-loop or listener threads. */
internal class TelemetryHttpWitness {
    enum class Phase { UNOBSERVED, WORKER_BOUND, HEADERS_PARSED, REQUEST_DISPATCHED }
    private var worker: Thread? = null
    private var phase = Phase.UNOBSERVED
    private var closed = false
    @Synchronized fun bind(thread: Thread) {
        if (closed || worker != null) return
        worker = thread; phase = Phase.WORKER_BOUND
    }
    @Synchronized fun headersParsed(thread: Thread) {
        if (!closed && worker === thread && phase.ordinal < Phase.HEADERS_PARSED.ordinal)
            phase = Phase.HEADERS_PARSED
    }
    @Synchronized fun requestDispatched(thread: Thread) {
        if (!closed && worker === thread) phase = Phase.REQUEST_DISPATCHED
    }
    @Synchronized fun snapshot(): Phase = phase
    @Synchronized fun invalidate() { closed = true; worker = null }
}
