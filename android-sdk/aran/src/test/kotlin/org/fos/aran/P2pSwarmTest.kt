package org.fos.aran

import com.sun.net.httpserver.HttpServer
import java.io.IOException
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.URL
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import org.fos.aran.internal.p2p.Packet
import org.fos.aran.internal.p2p.Wire
import org.junit.Assert.*
import org.junit.Test

/** Shared spec A: per-peer grouping, single-fragment requests, AIMD windows and blame. */
class P2pSwarmTest {
    private fun block(fragments: Int, seed: Int = 7) = ByteArray(1400 * fragments - 17) { (it * seed + it / 1400).toByte() }

    private fun withDiscovery(body: String, test: (URL) -> Unit) {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { exchange -> exchange.use {
            val bytes = body.toByteArray()
            it.sendResponseHeaders(200, bytes.size.toLong()); it.responseBody.write(bytes)
        } }
        server.start()
        try { test(URL("http://127.0.0.1:${server.address.port}/")) } finally { server.stop(0) }
    }

    @Test fun absentIsDecidedPerPeerNotPerCandidate() {
        val data = block(3)
        val hash = AranCrypto.hash(data)
        val id = ByteArray(16) { 0x21 }
        DatagramSocket(InetSocketAddress("127.0.0.1", 0)).use { silent ->
            P2pTestPeer(id = id) { packet, remote -> send(Packet(5, packet.requestId, payload = hash.toByteArray()), remote) }.use { peer ->
                val cands = """[{"t":"host","a":"127.0.0.1:${silent.localPort}"},{"t":"host","a":"127.0.0.1:${peer.address.port}"}]"""
                withDiscovery("""{"peers":[{"id":"${id.toHexString()}","cands":$cands}]}""") { url ->
                    P2pBlockSource(AranP2pOptions("test", url)).start().use { source ->
                        assertEquals(1, source.peersKnown)
                        // Warm up class loading and JIT, then measure.
                        assertThrows(IOException::class.java) { source.fetch(hash, data.size) }
                        val begin = System.nanoTime()
                        val failure = assertThrows(IOException::class.java) { source.fetch(hash, data.size) }
                        val elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - begin)
                        assertEquals("Block absent from P2P peers", failure.message)
                        assertTrue("absent took $elapsed ms", elapsed < 150)
                        // Absent never triggers the quiet period.
                        assertEquals("Block absent from P2P peers",
                            assertThrows(IOException::class.java) { source.fetch(hash, data.size) }.message)
                    }
                }
            }
        }
    }

    @Test fun burstTailDropIsSurvivedWithSingleFragmentRequests() {
        val data = block(300)
        val hash = AranCrypto.hash(data)
        var burstStart = 0L
        var inBurst = 0
        P2pTestPeer { packet, remote ->
            // Like the measured peer: only the head of each burst gets through.
            val now = System.nanoTime()
            if (now - burstStart > 5_000_000L) { burstStart = now; inBurst = 0 }
            if (++inBurst <= 24) fragment(packet, remote, data, Wire.ushort(packet.payload, 40))
        }.use { peer ->
            P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(peer.address), timeoutMillis = 30000)).start().use { source ->
                assertArrayEquals(data, source.fetch(hash, data.size))
                assertFalse(peer.requests.contains(Wire.ALL))
                assertEquals(1, source.stats.p2pBlocks)
            }
        }
    }

    @Test fun throttledPeersAllContributeAndBeatOne() {
        val data = block(600)
        val hash = AranCrypto.hash(data)
        val peers = List(3) { ThrottledPeer(data, 1000) }
        try {
            val single = timeFetch(listOf(peers[0]), hash, data).first
            val (triple, stats) = timeFetch(peers, hash, data)
            val top = stats.topPeers()
            assertEquals(3, top.size)
            assertTrue(top.all { it.bytes > 0 })
            assertEquals(data.size.toLong(), top.sumOf { it.bytes })
            assertTrue("three peers took $triple ms, one took $single ms", triple < single * 0.75)
        } finally { peers.forEach { it.close() } }
    }

    private fun timeFetch(peers: List<ThrottledPeer>, hash: String, data: ByteArray): Pair<Long, P2pStats> {
        val stats = P2pStats()
        P2pBlockSource(AranP2pOptions("test", staticPeers = peers.map { it.peer.address }, timeoutMillis = 30000, stats = stats))
            .start().use { source ->
                val begin = System.nanoTime()
                assertArrayEquals(data, source.fetch(hash, data.size))
                return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - begin) to stats
            }
    }

    @Test fun corruptPeerIsBlamedAndBlockStillVerifies() {
        val data = block(60)
        val hash = AranCrypto.hash(data)
        val corrupted = data.copyOf().also { bytes -> for (i in bytes.indices) bytes[i] = (bytes[i] + 1).toByte() }
        P2pTestPeer { packet, remote -> fragment(packet, remote, data, Wire.ushort(packet.payload, 40)) }.use { good ->
            P2pTestPeer { packet, remote ->
                val index = Wire.ushort(packet.payload, 40)
                val payload = Wire.request(hash, index) + byteArrayOf(60, 0) +
                    corrupted.copyOfRange(index * 1400, minOf(data.size, (index + 1) * 1400))
                send(Packet(4, packet.requestId, payload = payload), remote)
            }.use { bad ->
                P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(bad.address, good.address), timeoutMillis = 20000)).start().use { source ->
                    assertArrayEquals(data, source.fetch(hash, data.size))
                    assertTrue(bad.requests.isNotEmpty())
                    val badPings = bad.pings.get()
                    val badRequests = bad.requests.size
                    assertArrayEquals(data, source.fetch(hash, data.size))
                    assertEquals(badPings, bad.pings.get())
                    assertEquals(badRequests, bad.requests.size)
                    assertEquals(listOf("127.0.0.1:${good.address.port}"), source.stats.topPeers().map { it.address }.distinct())
                }
            }
        }
    }

    @Test fun silentPeersFailFastAndQuietSkipsTheNextFetch() {
        val data = block(2)
        DatagramSocket(InetSocketAddress("127.0.0.1", 0)).use { silent ->
            P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(InetSocketAddress("127.0.0.1", silent.localPort)),
                timeoutMillis = 60000)).start().use { source ->
                val begin = System.nanoTime()
                assertEquals("No P2P peer answered",
                    assertThrows(IOException::class.java) { source.fetch(AranCrypto.hash(data), data.size) }.message)
                assertTrue(System.nanoTime() - begin < TimeUnit.MILLISECONDS.toNanos(1800))
                assertTrue(assertThrows(IOException::class.java) { source.fetch(AranCrypto.hash(data), data.size) }
                    .message!!.contains("skipped"))
                assertEquals("No P2P peer answered", source.stats.lastError)
            }
        }
    }

    @Test fun peerThatAnswersPingButNeverDataFailsAfterDataWindow() {
        val data = block(2)
        P2pTestPeer { _, _ -> }.use { peer ->
            P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(peer.address), timeoutMillis = 60000)).start().use { source ->
                val begin = System.nanoTime()
                assertEquals("No P2P peer sent data",
                    assertThrows(IOException::class.java) { source.fetch(AranCrypto.hash(data), data.size) }.message)
                assertTrue(System.nanoTime() - begin < TimeUnit.MILLISECONDS.toNanos(3500))
            }
        }
    }

    @Test fun concurrentFetchesStarvedOfProbeSlotsStillSucceedWithoutQuiet() {
        val data = block(20)
        val hash = AranCrypto.hash(data)
        val silent = List(12) { DatagramSocket(InetSocketAddress("127.0.0.1", 0)) }
        try {
            P2pTestPeer { packet, remote -> fragment(packet, remote, data, Wire.ushort(packet.payload, 40)) }.use { good ->
                val targets = silent.map { InetSocketAddress("127.0.0.1", it.localPort) } + good.address
                P2pBlockSource(AranP2pOptions("test", staticPeers = targets, timeoutMillis = 20000)).start().use { source ->
                    val executor = java.util.concurrent.Executors.newFixedThreadPool(4)
                    try {
                        val results = List(4) { executor.submit<ByteArray> { source.fetch(hash, data.size) } }
                        results.forEach { assertArrayEquals(data, it.get(15, TimeUnit.SECONDS)) }
                    } finally { executor.shutdownNow() }
                    assertArrayEquals(data, source.fetch(hash, data.size))
                }
            }
        } finally { silent.forEach { it.close() } }
    }

    /** Serves requested fragments at a fixed average rate (independent of timer granularity). */
    private class ThrottledPeer(data: ByteArray, perSecond: Int) : AutoCloseable {
        private val pending = LinkedBlockingQueue<Pair<Packet, InetSocketAddress>>()
        val peer = P2pTestPeer { packet, remote -> pending.add(packet to remote) }
        @Volatile private var running = true
        private val sender = Thread {
            val begin = System.nanoTime()
            var sent = 0L
            while (running) {
                val allowed = (System.nanoTime() - begin) * perSecond / 1_000_000_000L
                while (sent < allowed) {
                    val (packet, remote) = pending.poll() ?: break
                    peer.fragment(packet, remote, data, Wire.ushort(packet.payload, 40))
                    sent++
                }
                if (pending.isEmpty()) sent = maxOf(sent, allowed - perSecond / 100)
                Thread.sleep(1)
            }
        }.apply { isDaemon = true; start() }

        override fun close() { running = false; sender.join(1000); peer.close() }
    }
}
