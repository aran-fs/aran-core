package org.fos.aran

import java.io.IOException
import java.io.InterruptedIOException
import java.net.InetSocketAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import org.fos.aran.internal.p2p.Packet
import org.fos.aran.internal.p2p.Wire
import org.junit.Assert.*
import org.junit.Test

/** Shared spec B: P2P and HTTP race; the first verified block wins and the loser is cancelled. */
class P2pRaceTest {
    private val data = ByteArray(1400 * 200 - 3) { (it * 11).toByte() }
    private val hash = AranCrypto.hash(data)

    private fun interruptibleSleep(millis: Long, interrupted: CountDownLatch? = null) {
        try { Thread.sleep(millis) } catch (failure: InterruptedException) {
            interrupted?.countDown()
            throw InterruptedIOException("cancelled")
        }
    }

    @Test fun fasterHttpWinsAndP2pStopsSendingWithinOneTick() {
        val scheduler = Executors.newSingleThreadScheduledExecutor()
        try {
            P2pTestPeer { packet, remote ->
                // A slow holder: every fragment arrives 250 ms after its request.
                scheduler.schedule({ fragment(packet, remote, data, Wire.ushort(packet.payload, 40)) }, 250, TimeUnit.MILLISECONDS)
            }.use { peer ->
                val stats = P2pStats()
                P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(peer.address), timeoutMillis = 60000, stats = stats))
                    .start().use { p2p ->
                        val http = BlockSource { _, _ -> interruptibleSleep(100); data.copyOf() }
                        assertArrayEquals(data, RaceBlockSource(p2p, http, stats).fetch(hash, data.size))
                        assertEquals(1, stats.raceHttpWins)
                        assertEquals(0, stats.raceP2pWins)
                        assertEquals(1, stats.httpBlocks)
                        assertEquals(data.size.toLong(), stats.httpBytes)
                        assertTrue(peer.requests.isNotEmpty())
                        Thread.sleep(150)
                        val settled = peer.requests.size
                        Thread.sleep(400)
                        assertEquals(settled, peer.requests.size)
                        assertEquals(0, stats.p2pBlocks)
                        assertNull(stats.lastError)
                    }
            }
        } finally { scheduler.shutdownNow() }
    }

    @Test fun fasterP2pWinsAndHttpIsCancelled() {
        P2pTestPeer { packet, remote -> fragment(packet, remote, data, Wire.ushort(packet.payload, 40)) }.use { peer ->
            val stats = P2pStats()
            P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(peer.address), timeoutMillis = 60000, stats = stats))
                .start().use { p2p ->
                    val cancelled = CountDownLatch(1)
                    val http = BlockSource { _, _ -> interruptibleSleep(10_000, cancelled); data.copyOf() }
                    assertArrayEquals(data, RaceBlockSource(p2p, http, stats).fetch(hash, data.size))
                    assertTrue(cancelled.await(1, TimeUnit.SECONDS))
                    assertEquals(1, stats.raceP2pWins)
                    assertEquals(1, stats.p2pBlocks)
                    assertEquals(0, stats.httpBlocks)
                }
        }
    }

    @Test fun unverifiedBytesNeverWin() {
        val race = RaceBlockSource({ _, _ -> interruptibleSleep(100); data.copyOf() }, { _, _ -> ByteArray(data.size) })
        assertArrayEquals(data, race.fetch(hash, data.size))
    }

    @Test fun bothFailuresAreCombined() {
        P2pTestPeer { packet, remote -> send(Packet(5, packet.requestId, payload = hash.toByteArray()), remote) }.use { peer ->
            P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(peer.address))).start().use { p2p ->
                val failure = assertThrows(IOException::class.java) {
                    RaceBlockSource(p2p, { _, _ -> throw IOException("HTTP 404") }).fetch(hash, data.size)
                }
                assertEquals("P2P: Block absent from P2P peers; HTTP: HTTP 404", failure.message)
            }
        }
    }

    @Test fun interruptingTheCallerCancelsBothSides() {
        val cancelled = CountDownLatch(2)
        val race = RaceBlockSource({ _, _ -> interruptibleSleep(10_000, cancelled); data }, { _, _ -> interruptibleSleep(10_000, cancelled); data })
        val outcome = AtomicReference<Throwable>()
        val flag = AtomicReference<Boolean>()
        val caller = Thread {
            try { race.fetch(hash, data.size) } catch (failure: Throwable) { outcome.set(failure); flag.set(Thread.currentThread().isInterrupted) }
        }
        caller.start()
        Thread.sleep(100)
        caller.interrupt()
        caller.join(1000)
        assertTrue(outcome.get() is InterruptedIOException)
        assertEquals(true, flag.get())
        assertTrue(cancelled.await(1, TimeUnit.SECONDS))
    }

    @Test fun silentP2pDoesNotDelayHttp() {
        java.net.DatagramSocket(InetSocketAddress("127.0.0.1", 0)).use { silent ->
            P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(InetSocketAddress("127.0.0.1", silent.localPort)),
                timeoutMillis = 60000)).start().use { p2p ->
                val begin = System.nanoTime()
                assertArrayEquals(data, RaceBlockSource(p2p, { _, _ -> data.copyOf() }).fetch(hash, data.size))
                assertTrue(System.nanoTime() - begin < TimeUnit.MILLISECONDS.toNanos(500))
            }
        }
    }

    @Test fun cancelledHttpLoserStopsDownloadingTheBody() {
        val server = com.sun.net.httpserver.HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val aborted = CountDownLatch(1)
        val completed = java.util.concurrent.atomic.AtomicBoolean()
        server.createContext("/meta/") { exchange ->
            try {
                exchange.sendResponseHeaders(200, 0)
                val chunk = ByteArray(2048)
                var sent = 0
                while (sent < data.size) {
                    val size = minOf(chunk.size, data.size - sent)
                    exchange.responseBody.write(chunk, 0, size)
                    exchange.responseBody.flush()
                    sent += size
                    Thread.sleep(50)
                }
                completed.set(true)
            } catch (_: IOException) { aborted.countDown() }
            finally { try { exchange.close() } catch (_: IOException) { } }
        }
        server.executor = Executors.newCachedThreadPool()
        server.start()
        try {
            P2pTestPeer { packet, remote -> fragment(packet, remote, data, Wire.ushort(packet.payload, 40)) }.use { peer ->
                P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(peer.address), timeoutMillis = 60000)).start().use { p2p ->
                    val http = HttpBlockSource(java.net.URL("http://127.0.0.1:${server.address.port}/meta/"))
                    // Let the HTTP side get into the body before P2P can win.
                    val delayed = BlockSource { hash, size -> interruptibleSleep(300); p2p.fetch(hash, size) }
                    assertArrayEquals(data, RaceBlockSource(delayed, http).fetch(hash, data.size))
                    assertTrue("HTTP body kept downloading", aborted.await(3, TimeUnit.SECONDS))
                    assertFalse(completed.get())
                }
            }
        } finally { server.stop(0); (server.executor as java.util.concurrent.ExecutorService).shutdownNow() }
    }

    @Test fun saturatedExecutorFallsBackToCallingThread() {
        val saturated = java.util.concurrent.ThreadPoolExecutor(
            0, 1, 1L, TimeUnit.SECONDS, java.util.concurrent.SynchronousQueue()
        )
        saturated.shutdownNow()
        val stats = P2pStats()
        val callerThread = Thread.currentThread()
        val httpThread = AtomicReference<Thread>()
        val raceHttpWins = RaceBlockSource(
            p2p = { _, _ -> throw IOException("p2p unavailable") },
            http = { _, _ -> httpThread.set(Thread.currentThread()); data.copyOf() },
            stats = stats,
            raceExecutor = saturated,
        )
        assertArrayEquals(data, raceHttpWins.fetch(hash, data.size))
        assertSame(callerThread, httpThread.get())
        assertEquals(1, stats.raceHttpWins)
        assertEquals(1, stats.httpBlocks)

        // When HTTP fails (or returns corrupt bytes) during saturation, fallback tries P2P.
        val p2pThread = AtomicReference<Thread>()
        val raceP2pFallback = RaceBlockSource(
            p2p = { _, _ -> p2pThread.set(Thread.currentThread()); data.copyOf() },
            http = { _, _ -> ByteArray(data.size) }, // invalid SHA-1 -> rejected by verification
            stats = stats,
            raceExecutor = saturated,
        )
        assertArrayEquals(data, raceP2pFallback.fetch(hash, data.size))
        assertSame(callerThread, p2pThread.get())
        assertEquals(1, stats.raceP2pWins)
    }
}
