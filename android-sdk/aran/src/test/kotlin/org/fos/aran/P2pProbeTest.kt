package org.fos.aran

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.fos.aran.internal.p2p.*
import org.junit.Assert.*
import org.junit.Test

class P2pProbeTest {
    @Test fun lostInitialPingIsRetriedWithinFetchBudget() {
        val data = byteArrayOf(42)
        P2pTestPeer(dropInitialPings = 1) { packet, remote -> fragment(packet, remote, data, 0) }.use { peer ->
            P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(peer.address))).start().use {
                assertArrayEquals(data, it.fetch(AranCrypto.hash(data), data.size))
                assertTrue(peer.pings.get() >= 2)
            }
        }
    }

    @Test fun pongSlowerThanRetransmitIntervalStillValidates() {
        DatagramSocket(InetSocketAddress("127.0.0.1", 0)).use { peer ->
            UdpTransport("test", ByteArray(16), 0).use { transport ->
                val incoming = ArrayBlockingQueue<Incoming>(1)
                val scheduler = Executors.newSingleThreadScheduledExecutor()
                transport.register(1, incoming)
                try {
                    transport.probe(PeerEndpoint(InetSocketAddress("127.0.0.1", peer.localPort)), 1)
                    peer.soTimeout = 1000
                    val datagram = DatagramPacket(ByteArray(1500), 1500)
                    peer.receive(datagram)
                    val ping = requireNotNull(Wire.decode(datagram.data.copyOf(datagram.length)))
                    val delayed = scheduler.schedule({
                        val bytes = Wire.encode(Packet(2, ping.requestId, "test", ByteArray(16)))
                        peer.send(DatagramPacket(bytes, bytes.size, datagram.socketAddress))
                    }, 750, TimeUnit.MILLISECONDS)
                    assertTrue(incoming.poll(2, TimeUnit.SECONDS) is Incoming.Validated)
                    delayed.get(1, TimeUnit.SECONDS)
                } finally { transport.release(1); scheduler.shutdownNow() }
            }
        }
    }
}
