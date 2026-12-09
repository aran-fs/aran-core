package org.fos.aran

import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLConnection
import java.net.URLStreamHandler
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.fos.aran.internal.p2p.Discovery
import org.fos.aran.internal.p2p.DiscoveryWorkers
import org.junit.Assert.*
import org.junit.Test

class P2pDiscoverySaturationTest {
    @Test fun cancelledUncancellableOperationsRetainTwoSlotsUntilWorkersExit() {
        awaitIdle()
        val entered = Semaphore(0)
        val release = CountDownLatch(1)
        val opened = AtomicInteger()
        val handler = object : URLStreamHandler() {
            override fun openConnection(url: URL): URLConnection = object : HttpURLConnection(url) {
                override fun connect() { opened.incrementAndGet(); entered.release(); release.await() }
                override fun getResponseCode(): Int { connect(); return 200 }
                override fun getInputStream() = ByteArrayInputStream("""{"peers":[]}""".toByteArray())
                override fun disconnect() = Unit
                override fun usingProxy() = false
            }
        }
        val options = AranP2pOptions("test", URL(null, "http://uncancellable.test/", handler), discoveryTimeoutMillis = 200)
        val first = Discovery(options, "ab".repeat(16), 1234)
        val second = Discovery(options, "cd".repeat(16), 1235)
        try {
            val pending = listOf(first.beginRefresh(), second.beginRefresh())
            assertTrue(entered.tryAcquire(2, 2, TimeUnit.SECONDS))
            pending.forEach { assertThrows(IOException::class.java) { it.await() } }
            assertTrue(first.busy)
            assertThrows(IOException::class.java) { first.beginRefresh().await() }
            second.close()
            repeat(12) {
                Discovery(options, "ef".repeat(16), 1236).use { client ->
                    assertThrows(IOException::class.java) { client.beginRefresh().await() }
                }
            }
            assertEquals(2, opened.get())
            assertEquals(2, DiscoveryWorkers.executor.activeCount)
            assertEquals(2, DiscoveryWorkers.executor.poolSize)
            assertEquals(0, DiscoveryWorkers.executor.queue.size)
            release.countDown()
            awaitIdle()
            assertFalse(first.busy)
            assertTrue(first.beginRefresh().await().isEmpty())
            assertThrows(IOException::class.java) { second.beginRefresh().await() }
            Discovery(options, "12".repeat(16), 1237).use { assertTrue(it.beginRefresh().await().isEmpty()) }
        } finally { release.countDown(); first.close(); second.close(); awaitIdle() }
    }

    private fun awaitIdle() {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
        while (DiscoveryWorkers.executor.activeCount != 0 && System.nanoTime() < deadline) Thread.yield()
        assertEquals(0, DiscoveryWorkers.executor.activeCount)
    }
}
