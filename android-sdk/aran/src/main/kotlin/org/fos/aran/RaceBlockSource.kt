package org.fos.aran

import java.io.IOException
import java.io.InterruptedIOException
import java.net.SocketTimeoutException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Future
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Races [p2p] against [http] for every block (shared spec B): both start at once, the first
 * result that passes size and SHA-1 verification wins and the other side is cancelled by thread
 * interruption (and active [HttpBlockSource] connections are disconnected). One failed side waits
 * for the other; when both fail the error reads `P2P: <reason>; HTTP: <reason>`. Interrupting the
 * caller cancels both and throws [InterruptedIOException] with the interrupt flag kept. [stats]
 * counts race wins and HTTP blocks; a [P2pBlockSource] counts its own verified P2P blocks.
 */
class RaceBlockSource internal constructor(
    private val p2p: BlockSource,
    private val http: BlockSource,
    private val stats: P2pStats?,
    private val raceExecutor: ExecutorService,
) : BlockSource {
    @JvmOverloads constructor(
        p2p: BlockSource,
        http: BlockSource,
        stats: P2pStats? = null,
    ) : this(p2p, http, stats, workers)

    private class Outcome(val p2p: Boolean, val bytes: ByteArray?, val failure: IOException?)

    override fun fetch(hash: String, expectedSize: Int): ByteArray {
        val normalized = normalizedHash(hash)
        validateCiphertextSize(expectedSize)
        if (Thread.currentThread().isInterrupted) throw InterruptedIOException("Block fetch interrupted")
        val outcomes = LinkedBlockingQueue<Outcome>()
        val tasks = arrayOfNulls<Future<*>>(2)
        val cancellations = arrayOf(HttpCancellation(), HttpCancellation())
        try {
            tasks[0] = raceExecutor.submit { outcomes.offer(attempt(p2p, true, normalized, expectedSize, cancellations[0])) }
            tasks[1] = raceExecutor.submit { outcomes.offer(attempt(http, false, normalized, expectedSize, cancellations[1])) }
            var p2pFailure: IOException? = null
            var httpFailure: IOException? = null
            repeat(2) {
                val outcome = outcomes.take()
                val bytes = outcome.bytes
                if (bytes != null) {
                    val loser = if (outcome.p2p) 1 else 0
                    cancellations[loser].cancel()
                    tasks[loser]?.cancel(true)
                    stats?.recordRace(outcome.p2p)
                    if (!outcome.p2p) stats?.recordHttp(bytes.size)
                    return bytes
                }
                if (outcome.p2p) p2pFailure = outcome.failure else httpFailure = outcome.failure
            }
            val p2pError = p2pFailure ?: IOException("P2P fetch failed")
            val httpError = httpFailure ?: IOException("HTTP fetch failed")
            throw IOException("P2P: ${p2pError.message}; HTTP: ${httpError.message}", httpError).apply {
                addSuppressed(p2pError)
            }
        } catch (failure: InterruptedException) {
            cancellations.forEach { it.cancel() }
            tasks.forEach { it?.cancel(true) }
            Thread.currentThread().interrupt()
            throw InterruptedIOException("Block fetch interrupted").apply { initCause(failure) }
        } catch (_: RejectedExecutionException) {
            cancellations.forEach { it.cancel() }
            tasks.forEach { it?.cancel(true) }
            return fallbackFetch(normalized, expectedSize)
        }
    }

    private fun fallbackFetch(hash: String, expectedSize: Int): ByteArray {
        val httpOutcome = attempt(http, false, hash, expectedSize, HttpCancellation())
        httpOutcome.bytes?.let { bytes ->
            stats?.recordRace(false)
            stats?.recordHttp(bytes.size)
            return bytes
        }
        val httpError = httpOutcome.failure ?: IOException("HTTP fetch failed")
        if (httpError is InterruptedIOException && httpError !is SocketTimeoutException) {
            throw httpError
        }
        val p2pOutcome = attempt(p2p, true, hash, expectedSize, HttpCancellation())
        p2pOutcome.bytes?.let { bytes ->
            stats?.recordRace(true)
            return bytes
        }
        val p2pError = p2pOutcome.failure ?: IOException("P2P fetch failed")
        if (p2pError is InterruptedIOException && p2pError !is SocketTimeoutException) {
            throw p2pError
        }
        throw IOException("P2P: ${p2pError.message}; HTTP: ${httpError.message}", httpError).apply {
            addSuppressed(p2pError)
        }
    }

    private fun attempt(
        source: BlockSource,
        isP2p: Boolean,
        hash: String,
        size: Int,
        cancellation: HttpCancellation,
    ): Outcome {
        val previous = currentHttpCancellation.get()
        currentHttpCancellation.set(cancellation)
        return try {
            val bytes = source.fetch(hash, size)
            val verified = if (isSelfVerifying(source)) bytes else AranCrypto.verify(bytes, hash, size)
            Outcome(isP2p, verified, null)
        } catch (failure: IOException) {
            Outcome(isP2p, null, failure)
        } catch (failure: Throwable) {
            // Never leave the caller waiting: unexpected errors become this side's failure.
            Outcome(isP2p, null, IOException(failure.message ?: failure.javaClass.simpleName, failure))
        } finally {
            if (previous != null) currentHttpCancellation.set(previous) else currentHttpCancellation.remove()
        }
    }

    private companion object {
        private const val MAX_WORKERS = 32
        private val sequence = AtomicInteger()
        val workers: ExecutorService = ThreadPoolExecutor(
            0, MAX_WORKERS, 60L, TimeUnit.SECONDS, SynchronousQueue(),
            { runnable -> Thread(runnable, "aran-race-${sequence.incrementAndGet()}").apply { isDaemon = true } }
        )
    }
}
