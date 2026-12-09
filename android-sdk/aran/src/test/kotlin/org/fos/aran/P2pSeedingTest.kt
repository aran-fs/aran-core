package org.fos.aran

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import org.fos.aran.internal.p2p.Packet
import org.fos.aran.internal.p2p.Wire
import org.fos.aran.internal.p2p.isLanAddress
import org.junit.Assert.*
import org.junit.Test

/** Shared spec D: LAN/WAN classification, WAN verification, pacing and runtime policy. */
class P2pSeedingTest {
    private val data = ByteArray(1400 * 3 + 5) { (it * 13).toByte() }
    private val hash = AranCrypto.hash(data)
    private val store = P2pBlockStore { requested -> if (requested == hash) data.copyOf() else null }

    private fun source(seeding: P2pSeeding = P2pSeeding(), stats: P2pStats = P2pStats(), lan: Boolean = true,
                       blocks: P2pBlockStore = store): P2pBlockSource {
        val source = P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(InetSocketAddress("127.0.0.1", 9)),
            stats = stats, blockStore = blocks, seeding = seeding))
        source.addressClassifier = { lan }
        return source.start()
    }

    private fun DatagramSocket.request(source: P2pBlockSource, index: Int, block: String = hash, id: Int = 77) {
        val bytes = Wire.encode(Packet(3, id, payload = Wire.request(block, index)))
        send(DatagramPacket(bytes, bytes.size, InetSocketAddress("127.0.0.1", source.localPort)))
    }

    private fun DatagramSocket.next(): Packet? = try {
        val datagram = DatagramPacket(ByteArray(2048), 2048)
        receive(datagram)
        Wire.decode(datagram.data.copyOf(datagram.length))
    } catch (_: SocketTimeoutException) { null }

    @Test fun classificationFollowsTheSharedSpec() {
        for (lan in listOf("10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.9.9", "127.0.0.1",
            "::1", "fc00::1", "fd12::1", "fe80::1", "::ffff:10.0.0.1", "::ffff:192.168.0.2")) {
            assertTrue(lan, isLanAddress(InetAddress.getByName(lan)))
        }
        for (wan in listOf("8.8.8.8", "172.32.0.1", "100.64.0.1", "192.169.0.1", "2001:db8::1", "::ffff:8.8.8.8", "fec0::1")) {
            assertFalse(wan, isLanAddress(InetAddress.getByName(wan)))
        }
    }

    private fun awaitUploadBytes(expected: Long, actual: () -> Long) {
        val deadline = System.nanoTime() + 1_000_000_000L
        while (actual() != expected && System.nanoTime() < deadline) Thread.yield()
        assertEquals(expected, actual())
    }

    @Test fun lanRequestsAreServedAndUnknownBlocksAreAbsent() {
        val stats = P2pStats()
        DatagramSocket(InetSocketAddress("127.0.0.1", 0)).use { client ->
            client.soTimeout = 1000
            source(stats = stats).use { source ->
                client.request(source, 3)
                val fragment = requireNotNull(client.next())
                assertEquals(4, fragment.type)
                assertEquals(77, fragment.requestId)
                assertEquals(3, Wire.ushort(fragment.payload, 40))
                assertEquals(4, Wire.ushort(fragment.payload, 42))
                assertArrayEquals(data.copyOfRange(4200, data.size), fragment.payload.copyOfRange(44, fragment.payload.size))
                awaitUploadBytes(5L) { stats.uploadedLanBytes }
                assertEquals(0L, stats.uploadedWanBytes)
                client.request(source, 0, "B".repeat(40))
                assertEquals(5, client.next()?.type)
                source.seeding = P2pSeeding(enabled = false)
                client.request(source, 0)
                assertEquals(5, client.next()?.type)
            }
        }
    }

    @Test fun wanIsDeniedByDefaultAndServedOnlyAfterEnablingAndVerifying() {
        val stats = P2pStats()
        DatagramSocket(InetSocketAddress("127.0.0.1", 0)).use { client ->
            client.soTimeout = 1000
            source(stats = stats, lan = false).use { source ->
                client.request(source, 0)
                assertEquals(5, client.next()?.type)
                source.seeding = P2pSeeding(enabled = true, wan = true, wanLimitBytesPerSecond = 0)
                client.request(source, 0)
                // Unverified: no data, a ping that must be answered first.
                val ping = requireNotNull(client.next())
                assertEquals(1, ping.type)
                val pong = Wire.encode(Packet(2, ping.requestId, "test", ByteArray(16)))
                client.send(DatagramPacket(pong, pong.size, InetSocketAddress("127.0.0.1", source.localPort)))
                Thread.sleep(50)
                client.request(source, 0)
                val fragment = requireNotNull(client.next())
                assertEquals(4, fragment.type)
                awaitUploadBytes(1400L) { stats.uploadedWanBytes }
            }
        }
    }

    @Test fun wanUploadsArePacedToTheConfiguredRate() {
        val big = ByteArray(1024 * 1024) { (it * 31 + it / 977).toByte() }
        val bigHash = AranCrypto.hash(big)
        val limit = 512L * 1024
        DatagramSocket(InetSocketAddress("127.0.0.1", 0)).use { client ->
            client.receiveBufferSize = 4 * 1024 * 1024
            client.soTimeout = 1000
            source(P2pSeeding(true, true, limit), lan = false, blocks = { if (it == bigHash) big else null }).use { source ->
                client.request(source, 0, bigHash)
                val ping = requireNotNull(client.next())
                val pong = Wire.encode(Packet(2, ping.requestId, "test", ByteArray(16)))
                client.send(DatagramPacket(pong, pong.size, InetSocketAddress("127.0.0.1", source.localPort)))
                Thread.sleep(50)
                client.request(source, Wire.ALL, bigHash)
                var bytes = 0L
                var first = 0L
                var last = 0L
                while (true) {
                    val packet = client.next() ?: break
                    if (packet.type != 4) continue
                    val now = System.nanoTime()
                    if (first == 0L) first = now else bytes += packet.payload.size - 44
                    last = now
                }
                val rate = bytes * 1e9 / (last - first)
                assertTrue("received ${bytes} bytes at $rate B/s", bytes > big.size * 0.95)
                assertTrue("rate $rate B/s vs limit $limit", rate in limit * 0.7..limit * 1.3)
            }
        }
    }
}
