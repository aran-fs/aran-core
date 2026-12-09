package org.fos.aran.internal.p2p

import java.io.IOException
import java.io.InterruptedIOException
import java.net.HttpURLConnection
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger

internal object DiscoveryWorkers {
    private val sequence = AtomicInteger()
    val executor = ThreadPoolExecutor(2, 2, 0, TimeUnit.SECONDS, SynchronousQueue(), { runnable ->
        Thread(runnable, "aran-p2p-discovery-shared-${sequence.incrementAndGet()}").apply { isDaemon = true }
    }, ThreadPoolExecutor.AbortPolicy())
}

internal class DiscoveryCall<Value>(timeoutMillis: Int) {
    val completion = CompletableFuture<Value>()
    private val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis.toLong())
    private val connectionLock = Any()
    private var cancelled = false
    private var activeConnection: HttpURLConnection? = null

    fun attach(connection: HttpURLConnection) {
        val disconnect = synchronized(connectionLock) {
            if (cancelled || completion.isCompletedExceptionally) true
            else {
                activeConnection = connection
                false
            }
        }
        if (disconnect) {
            connection.disconnect()
            throw IOException("Discovery operation cancelled")
        }
    }

    fun detach(connection: HttpURLConnection) {
        synchronized(connectionLock) {
            if (activeConnection === connection) activeConnection = null
        }
    }

    fun cancel(failure: IOException = IOException("Discovery operation cancelled")) {
        completion.completeExceptionally(failure)
        val connection = synchronized(connectionLock) {
            cancelled = true
            activeConnection.also { activeConnection = null }
        }
        connection?.disconnect()
    }

    fun expire() { cancel(IOException("Discovery operation deadline exceeded")) }

    fun checkActive() {
        if (completion.isCompletedExceptionally) throw IOException("Discovery operation cancelled")
        if (System.nanoTime() >= deadline) throw IOException("Discovery operation deadline exceeded")
    }

    fun await(): Value {
        try {
            return completion.get((deadline - System.nanoTime()).coerceAtLeast(0), TimeUnit.NANOSECONDS)
        } catch (_: TimeoutException) {
            val failure = IOException("Discovery operation deadline exceeded")
            cancel(failure)
            throw failure
        } catch (failure: InterruptedException) {
            Thread.currentThread().interrupt()
            val interrupted = InterruptedIOException("Discovery operation interrupted").apply { initCause(failure) }
            cancel(interrupted)
            throw interrupted
        } catch (failure: ExecutionException) {
            throw failure.cause as? IOException ?: IOException("Discovery operation failed", failure.cause)
        }
    }
}
