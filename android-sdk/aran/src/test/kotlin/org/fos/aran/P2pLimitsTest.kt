package org.fos.aran

import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.fos.aran.internal.p2p.*
import org.junit.Assert.*
import org.junit.Test

class P2pLimitsTest {
    @Test fun capacityBoundsBytesAndConcurrentFetches() {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
        val budget = FetchBudget()
        budget.acquire(AranLimits.MAX_CIPHERTEXT_BYTES, deadline)
        assertThrows(IOException::class.java) { budget.acquire(1, System.nanoTime()) }
        budget.release(AranLimits.MAX_CIPHERTEXT_BYTES)
        repeat(4) { budget.acquire(1, deadline) }
        assertThrows(IOException::class.java) { budget.acquire(1, System.nanoTime()) }
        repeat(4) { budget.release(1) }
        budget.close()
    }

    @Test fun closeWakesCapacityWaiters() {
        val budget = FetchBudget()
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        budget.acquire(AranLimits.MAX_CIPHERTEXT_BYTES, deadline)
        val executor = Executors.newSingleThreadExecutor()
        try {
            val waiting = executor.submit { assertThrows(IOException::class.java) { budget.acquire(1, deadline) } }
            budget.close()
            waiting.get(1, TimeUnit.SECONDS)
        } finally { budget.release(AranLimits.MAX_CIPHERTEXT_BYTES); executor.shutdownNow() }
    }

    @Test fun probeStateHasGlobalCapAndReleaseReclaimsIt() {
        DatagramSocket(InetSocketAddress("127.0.0.1", 0)).use { sink ->
            val endpoint = PeerEndpoint(InetSocketAddress("127.0.0.1", sink.localPort))
            UdpTransport("test", ByteArray(16), 0).use { transport ->
                repeat(32) { assertTrue(transport.probe(endpoint, it + 1)) }
                assertFalse(transport.probe(endpoint, 33))
                transport.release(1)
                assertTrue(transport.probe(endpoint, 33))
            }
        }
    }

    @Test fun discoveredPeerIdentityMustMatchPong() {
        P2pTestPeer { _, _ -> fail("No block request expected") }.use { peer ->
            UdpTransport("test", ByteArray(16), 0).use { transport ->
                val incoming = ArrayBlockingQueue<Incoming>(1)
                transport.register(1, incoming)
                transport.probe(PeerEndpoint(peer.address, "00".repeat(16)), 1)
                assertNull(incoming.poll(100, TimeUnit.MILLISECONDS))
                transport.probe(PeerEndpoint(peer.address, peer.id.toHexString()), 1)
                assertTrue(incoming.poll(1, TimeUnit.SECONDS) is Incoming.Validated)
                transport.release(1)
            }
        }
    }

    @Test fun readOnlyPeerRejectsForeignGroupAndNeverServesBlocks() {
        DatagramSocket(InetSocketAddress("127.0.0.1", 0)).use { client ->
            P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(InetSocketAddress("127.0.0.1", client.localPort)))).start().use { source ->
                val target = InetSocketAddress("127.0.0.1", source.localPort)
                client.soTimeout = 100
                for (packet in listOf(Packet(1, 1, "foreign", ByteArray(16)), Packet(16, 1, "test", "{}".toByteArray()))) {
                    val bytes = Wire.encode(packet)
                    client.send(DatagramPacket(bytes, bytes.size, target))
                    assertThrows(SocketTimeoutException::class.java) { client.receive(DatagramPacket(ByteArray(1500), 1500)) }
                }
                val request = Wire.encode(Packet(3, 2, payload = Wire.request("A".repeat(40), Wire.ALL)))
                client.send(DatagramPacket(request, request.size, target))
                val response = DatagramPacket(ByteArray(1500), 1500)
                client.soTimeout = 1000
                client.receive(response)
                assertEquals(5, Wire.decode(response.data.copyOf(response.length))?.type)
            }
        }
    }

    @Test fun configurationAndFetchRejectResourceViolationsBeforeNetworking() {
        assertThrows(IllegalArgumentException::class.java) { AranP2pOptions("test") }
        assertThrows(IllegalArgumentException::class.java) { AranP2pOptions("test", staticPeers = listOf(InetSocketAddress.createUnresolved("example.org", 5))) }
        val endpoint = InetSocketAddress("127.0.0.1", 9)
        assertThrows(IllegalArgumentException::class.java) { AranP2pOptions("test", staticPeers = List(1001) { endpoint }) }
        val source = P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(endpoint)))
        assertEquals(0, source.localPort)
        for (size in listOf(0, -1, AranLimits.MAX_CIPHERTEXT_BYTES + 1)) {
            assertThrows(IllegalArgumentException::class.java) { source.fetch("A".repeat(40), size) }
        }
        source.close()
        source.close()
        assertThrows(IllegalStateException::class.java) { source.start() }
    }
}
