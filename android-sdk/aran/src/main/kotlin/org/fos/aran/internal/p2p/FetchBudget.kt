package org.fos.aran.internal.p2p

import java.io.IOException
import java.io.InterruptedIOException
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

import org.fos.aran.AranLimits

internal fun checkInterrupted() {
    if (Thread.currentThread().isInterrupted) throw InterruptedIOException("P2P operation interrupted")
}

internal class FetchBudget {
    private val lock = ReentrantLock()
    private val available = lock.newCondition()
    private var bytes = 0
    private var count = 0
    private var closed = false

    fun acquire(size: Int, deadline: Long) {
        checkInterrupted()
        try {
            lock.lockInterruptibly()
            try {
                while (!closed && (count == 4 || size > AranLimits.MAX_CIPHERTEXT_BYTES - bytes)) {
                    val remaining = deadline - System.nanoTime()
                    if (remaining <= 0) throw IOException("P2P capacity deadline exceeded")
                    available.await(remaining, TimeUnit.NANOSECONDS)
                }
                if (closed) throw IOException("P2P source closed")
                count++
                bytes += size
            } finally { lock.unlock() }
        } catch (failure: InterruptedException) {
            Thread.currentThread().interrupt()
            throw InterruptedIOException("P2P operation interrupted").apply { initCause(failure) }
        }
    }

    fun release(size: Int) = lock.withLock { count--; bytes -= size; available.signalAll() }
    fun close() = lock.withLock { closed = true; available.signalAll() }
}
