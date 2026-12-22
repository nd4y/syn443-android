package io.syn443.health

import io.syn443.policy.Check
import java.io.EOFException
import java.io.IOException
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.security.cert.CertificateException
import java.security.cert.CertPathValidatorException
import java.security.cert.PKIXReason
import java.util.IdentityHashMap
import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException

enum class Outcome { PASS, FAIL, UNAVAILABLE, CANCELLED, DEADLINE }
enum class Failure { DNS, TLS, EOF, TIMEOUT, TRANSPORT, WORKER_REJECTED, WORKER_START_TIMEOUT }
enum class DnsResult { NXDOMAIN, SERVFAIL, REFUSED, NO_ADDRESSES, OTHER_RCODE, RESOLVER_ERROR }
/** Ordered so a specific inner certificate cause takes precedence over an I/O wrapper. */
enum class TlsFailureDetail { HANDSHAKE, TRANSPORT, EOF, CERTIFICATE, TRUST }
/** Only outcomes that admitted a second startHandshake attempt. */
enum class HandshakeFailure { EOF, TIMEOUT, TRANSPORT }
private val tlsDetailFailures = setOf(Failure.TLS, Failure.EOF, Failure.TRANSPORT)
class ProbeDnsException(val result:DnsResult): java.net.UnknownHostException()
/** Fixed vocabulary only: never contains an endpoint, exception message or response bytes. */
enum class Stage { QUEUED, RESOLVE, CONNECT, TLS, REQUEST, RESPONSE }
/** Positional result only. No check identifier, target, exception or response is retained. */
data class CheckObservation(val outcome: Outcome, val failure: Failure? = null, val stage: Stage? = null,
    val dnsResult: DnsResult? = null, val tlsDetail: TlsFailureDetail? = null, val transientTlsTransport: Boolean = false,
    val handshakeRetried: Boolean = false, val repeatedTlsEof: Boolean = false,
    val firstHandshakeFailure: HandshakeFailure? = null) {
    init {
        require(dnsResult == null || (outcome == Outcome.FAIL && failure == Failure.DNS && stage == Stage.RESOLVE))
        require(tlsDetail == null || (outcome == Outcome.FAIL && stage == Stage.TLS &&
            failure in tlsDetailFailures))
        require(!transientTlsTransport || tlsDetail == TlsFailureDetail.EOF || tlsDetail == TlsFailureDetail.TRANSPORT)
        require(!repeatedTlsEof || (outcome == Outcome.FAIL && stage == Stage.TLS && handshakeRetried &&
            transientTlsTransport && tlsDetail == TlsFailureDetail.EOF && (failure == Failure.EOF || failure == Failure.TLS)))
        require(firstHandshakeFailure == null || (outcome == Outcome.PASS && failure == null &&
            stage == Stage.RESPONSE && handshakeRetried))
    }
}
data class Batch(val outcomes: List<Outcome>, val observations: List<CheckObservation> = emptyList()) {
    init { require(observations.isEmpty() || observations.map { it.outcome } == outcomes) }
    val complete: Boolean get() = outcomes.all { it == Outcome.PASS || it == Outcome.FAIL }
    val incompleteOutcome: Outcome? get() = outcomes.firstOrNull { it != Outcome.PASS && it != Outcome.FAIL }
    fun values(): List<Boolean> { check(complete); return outcomes.map { it == Outcome.PASS } }
}

/** Owns only the raw socket, so TLS close-notify cannot delay cancellation. */
class ProbeScope internal constructor(private val deadlineMillis: Long, private val clockMillis: () -> Long) {
    constructor() : this(Long.MAX_VALUE, { System.nanoTime() / 1_000_000 })

    private val cancelled = CountDownLatch(1)
    private val socket = AtomicReference<Socket?>()
    @Volatile var stage: Stage = Stage.QUEUED
        private set
    // A single admission records both the spent retry and its typed cause.
    @Volatile internal var firstHandshakeFailure: HandshakeFailure? = null
        private set
    internal val handshakeRetried get() = firstHandshakeFailure != null
    @Volatile internal var secondHandshakeEof = false
        private set

    // Stage.TLS includes wrapping the socket, setting parameters and checking
    // the peer. Only the handshake itself can supply the second observation.
    internal fun recordHandshakeFailure(error: IOException) {
        secondHandshakeEof = stage == Stage.TLS && firstHandshakeFailure == HandshakeFailure.EOF &&
            transientTlsClosure(error) == HandshakeFailure.EOF
    }

    // A silent first ClientHello must leave time for a different address
    // family, but only if both handshakes have a useful budget left.
    internal fun dualStackHandshakeMillis(): Int? {
        val remaining = deadlineMillis - clockMillis()
        if (remaining < 2_000) return null
        return minOf(remaining / 2, 1_500L).toInt()
    }

    @Synchronized internal fun beforeFamilyFallback(error: SocketTimeoutException): Boolean {
        if (stage != Stage.TLS || handshakeRetried || cancelled.count == 0L ||
            error.javaClass != SocketTimeoutException::class.java || error.cause != null ||
            error.suppressed.isNotEmpty() || clockMillis() >= deadlineMillis) return false
        firstHandshakeFailure = HandshakeFailure.TIMEOUT
        return true
    }

    // The failed socket is already closed. Wait outside the admission lock so
    // cancel() can wake this worker even before its Future has been published.
    internal fun beforeHandshakeRetry(error: IOException,
        awaitCancellation: (CountDownLatch, Long) -> Unit = { signal, ms -> signal.await(ms, TimeUnit.MILLISECONDS) },
    ): Boolean {
        requireActive()
        check(stage == Stage.TLS && !handshakeRetried)
        val closure = transientTlsClosure(error) ?: return false
        if (closure == HandshakeFailure.EOF) {
            // A second immediate ClientHello can hit the same short outage.
            // If the delay cannot fit, preserve the original failure instead.
            val pauseMillis = 250L
            if (clockMillis() >= deadlineMillis - pauseMillis) return false
            awaitCancellation(cancelled, pauseMillis)
        }
        return synchronized(this) {
            if (cancelled.count == 0L || clockMillis() >= deadlineMillis) return false
            firstHandshakeFailure = closure
            true
        }
    }
    @Volatile internal var started = false
        private set
    /** Cancellation and the worker's first admission use the same lock. */
    @Synchronized internal fun begin() {
        requireActive()
        started = true
    }
    @Synchronized fun enter(value: Stage) { requireActive(); stage = value }
    fun attach(value: Socket) {
        check(socket.compareAndSet(null, value))
        if (cancelled.count == 0L) socket.getAndSet(null)?.let { runCatching { it.close() } }
    }
    /** Retire one failed connection before attaching its bounded alternative. */
    fun release(value: Socket) {
        if(socket.compareAndSet(value,null))runCatching {value.close()}
    }
    fun cancel() {
        synchronized(this) { cancelled.countDown() }
        socket.getAndSet(null)?.let { runCatching { it.close() } }
    }
    fun requireActive() { check(cancelled.count != 0L) }
}

fun interface Probe { fun run(check: Check, scope: ProbeScope): Boolean }

/** One process-wide pool: two workers and one waiting slot, including uninterruptible platform DNS. */
class ProbePool : AutoCloseable {
    internal val executor = ThreadPoolExecutor(2, 2, 30, TimeUnit.SECONDS, ArrayBlockingQueue(1),
        ThreadFactory { task -> Thread(task, "syn443-policy-probe").apply { isDaemon = true } },
        ThreadPoolExecutor.AbortPolicy()).apply { allowCoreThreadTimeOut(true) }
    /** Read-only capacity counters; never opens another worker or clears queued work. */
    fun counters(): Map<String, Long> = mapOf("workers" to executor.poolSize.toLong(), "active" to executor.activeCount.toLong(),
        "queued" to executor.queue.size.toLong(), "completed" to executor.completedTaskCount, "shutdown" to if(executor.isShutdown) 1L else 0L)
    override fun close() { executor.shutdownNow() }
}

/** Single-use batch, including scheduling, DNS, connect, TLS, headers and slow banner reads. */
class CheckJob(private val pool: ProbePool, private val probe: Probe,
    private val clockMillis: () -> Long = { System.nanoTime() / 1_000_000 },
    private val checkMillis: Long = 3_000, private val batchMillis: Long = 30_000) {
    private val used = AtomicBoolean()
    private val cancelled = AtomicBoolean()
    private val active = AtomicReference<ProbeScope?>()
    private val pending = AtomicReference<Future<Boolean>?>()
    @Volatile var failure: Failure? = null
        private set
    @Volatile var failureStage: Stage? = null
        private set
    init { require(checkMillis in 1..3_000 && batchMillis in 1..30_000) }
    fun cancel() {
        cancelled.set(true)
        active.get()?.cancel()
        pending.get()?.cancel(true)
    }
    fun run(checks: List<Check>): Batch {
        check(used.compareAndSet(false, true)); require(checks.size in 1..8)
        val deadline = clockMillis() + batchMillis
        val observations = checks.map { check ->
            when {
                cancelled.get() -> CheckObservation(Outcome.CANCELLED)
                clockMillis() >= deadline -> CheckObservation(Outcome.DEADLINE)
                else -> execute(check, minOf(checkMillis, deadline - clockMillis()), deadline)
            }
        }
        return Batch(observations.map { it.outcome }, observations)
    }
    private fun submit(check: Check, scope: ProbeScope, deadline: Long): Future<Boolean> {
        val task = Callable { scope.begin(); probe.run(check, scope) }
        return try {
            pool.executor.submit(task)
        } catch (first: RejectedExecutionException) {
            // A retiring task may release a slot immediately after rejection.
            // Retry only admission, before any probe has run, within this check's time.
            if (cancelled.get()) throw CancellationException()
            if (pool.executor.isShutdown || deadline - clockMillis() <= 50) throw first
            Thread.sleep(50)
            if (cancelled.get()) throw CancellationException()
            if (clockMillis() >= deadline) throw first
            pool.executor.submit(task)
        }
    }
    private fun execute(check: Check, waitMillis: Long, deadline: Long): CheckObservation {
        if (waitMillis <= 0) return CheckObservation(Outcome.DEADLINE)
        val checkDeadline = clockMillis() + waitMillis
        val scope = ProbeScope(minOf(checkDeadline, deadline), clockMillis); active.set(scope)
        if (cancelled.get()) { scope.cancel(); active.compareAndSet(scope, null); return CheckObservation(Outcome.CANCELLED) }
        var checkFailure: Failure? = null
        var dnsResult: DnsResult? = null
        var tlsDetail: TlsFailureDetail? = null
        var transientTlsTransport = false
        var repeatedTlsEof = false
        fun failed(value: Failure) { checkFailure = value; failure = value; failureStage = scope.stage }
        fun completed(result: () -> Outcome): Outcome {
            val now = clockMillis()
            return when {
                cancelled.get() -> Outcome.CANCELLED
                now >= deadline -> Outcome.DEADLINE
                now >= checkDeadline -> { failed(Failure.TIMEOUT); Outcome.FAIL }
                else -> result()
            }
        }
        var future: Future<Boolean>? = null
        val outcome = try {
            future = submit(check, scope, minOf(checkDeadline, deadline))
            pending.set(future)
            if (cancelled.get()) { scope.cancel(); future.cancel(true) }
            val value = future.get((minOf(checkDeadline, deadline) - clockMillis()).coerceAtLeast(0), TimeUnit.MILLISECONDS)
            completed { if (value) Outcome.PASS else Outcome.FAIL }
        } catch (_: RejectedExecutionException) {
            checkFailure = Failure.WORKER_REJECTED
            Outcome.UNAVAILABLE
        } catch (_: CancellationException) { Outcome.CANCELLED
        } catch (_: InterruptedException) { Thread.currentThread().interrupt(); cancel(); Outcome.CANCELLED
        } catch (_: TimeoutException) {
            // Freeze progress before attribution: a cancelled resolver may return later.
            scope.cancel()
            if (scope.started && !cancelled.get()) failed(Failure.TIMEOUT)
            if (cancelled.get()) Outcome.CANCELLED else if (clockMillis() >= deadline) Outcome.DEADLINE
            else if (!scope.started) {
                checkFailure = Failure.WORKER_START_TIMEOUT
                Outcome.UNAVAILABLE
            } else Outcome.FAIL
        } catch (error: ExecutionException) {
            val cause = error.cause
            val typedFailure = when (cause) {
                is java.net.UnknownHostException -> Failure.DNS
                is SSLException -> Failure.TLS
                is EOFException -> Failure.EOF
                is SocketTimeoutException -> Failure.TIMEOUT
                else -> Failure.TRANSPORT
            }
            completed {
                if (scope.stage == Stage.RESOLVE) dnsResult = (cause as? ProbeDnsException)?.result
                if (scope.stage == Stage.TLS && typedFailure in tlsDetailFailures) {
                    tlsDetail = classifyTlsFailure(cause)
                    transientTlsTransport = provesTransientTlsTransport(cause)
                    repeatedTlsEof = check.required && check.type == "https_204" && scope.secondHandshakeEof &&
                        transientTlsTransport && tlsDetail == TlsFailureDetail.EOF
                }
                failed(typedFailure)
                Outcome.FAIL
            }
        } finally {
            scope.cancel(); future?.cancel(true)
            (future as? Runnable)?.let { pool.executor.remove(it) }
            active.compareAndSet(scope, null); pending.compareAndSet(future, null)
        }
        return CheckObservation(outcome, checkFailure, if (scope.started) scope.stage else null,
            dnsResult.takeIf { outcome == Outcome.FAIL }, tlsDetail.takeIf { outcome == Outcome.FAIL },
            transientTlsTransport, scope.handshakeRetried, repeatedTlsEof,
            scope.firstHandshakeFailure?.takeIf {
                outcome == Outcome.PASS && check.type == "https_204" && scope.stage == Stage.RESPONSE
            })
    }
}

/** A closed transport-only cause is one input to the existing bounded confirmation. */
internal fun provesTransientTlsTransport(error: Throwable?): Boolean = transientTlsClosure(error) != null

private fun transientTlsClosure(error: Throwable?): HandshakeFailure? {
    var cause = error ?: return null
    val visited = IdentityHashMap<Throwable, Unit>(8)
    repeat(8) {
        if (visited.put(cause, Unit) != null || cause.suppressed.isNotEmpty()) return null
        when (cause.javaClass) {
            EOFException::class.java -> return HandshakeFailure.EOF.takeIf { cause.cause == null }
            SocketException::class.java -> return HandshakeFailure.TRANSPORT.takeIf { cause.cause == null }
            SSLException::class.java, SSLHandshakeException::class.java -> cause = cause.cause ?: return null
            else -> return null
        }
    }
    return null
}

private fun classifyTlsFailure(error: Throwable?): TlsFailureDetail {
    var next = error
    var detail = TlsFailureDetail.HANDSHAKE
    repeat(8) {
        val cause = next ?: return detail
        val typed = when (cause) {
            is CertPathValidatorException -> {
                if (cause.reason == PKIXReason.NO_TRUST_ANCHOR) return TlsFailureDetail.TRUST
                TlsFailureDetail.CERTIFICATE
            }
            is CertificateException, is SSLPeerUnverifiedException -> TlsFailureDetail.CERTIFICATE
            is EOFException -> TlsFailureDetail.EOF
            is SSLException -> TlsFailureDetail.HANDSHAKE
            is IOException -> TlsFailureDetail.TRANSPORT
            else -> TlsFailureDetail.HANDSHAKE
        }
        detail = maxOf(detail, typed)
        next = cause.cause
    }
    return detail
}
