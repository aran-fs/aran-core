package org.fos.aran

import java.io.IOException
import java.io.InterruptedIOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.fos.aran.internal.p2p.Packet
import org.fos.aran.internal.p2p.Wire
import org.junit.Assert.*
import org.junit.Test

class P2pAdversarialTest {
    private val data = ByteArray(2901) { (it * 7).toByte() }
    private val hash = AranCrypto.hash(data)

    @Test fun stalledOwnerFailsOverToHolderDespiteFastNegativePeer() {
        val ownerRequested = CountDownLatch(1)
        P2pTestPeer { packet, remote ->
            fragment(packet, remote, data, 0)
            ownerRequested.countDown()
        }.use { stalled ->
            P2pTestPeer { packet, remote ->
                assertTrue(ownerRequested.await(2, TimeUnit.SECONDS))
                val index = Wire.ushort(packet.payload, 40)
                if (index == Wire.ALL) fragment(packet, remote, data, 0)
                else fragment(packet, remote, data, index)
            }.use { holder ->
                P2pTestPeer { packet, remote -> send(Packet(5, packet.requestId, payload = hash.toByteArray()), remote) }.use { empty ->
                    P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(empty.address, stalled.address, holder.address))).start().use {
                        assertArrayEquals(data, it.fetch(hash, data.size))
                        assertTrue(holder.requests.any { index -> index != Wire.ALL })
                    }
                }
            }
        }
    }

    @Test fun malformedGeometryAndUnrelatedPacketsCannotClaimOwnerOrFinishFetch() {
        P2pTestPeer { packet, remote ->
            val wrongHash = "F".repeat(40).toByteArray()
            repeat(5) { send(Packet(5, packet.requestId, payload = wrongHash), remote) }
            send(Packet(5, packet.requestId + 1, payload = hash.toByteArray()), remote)
            send(Packet(4, packet.requestId, payload = Wire.request(hash, 0) + byteArrayOf(-1, -1, 1)), remote)
            send(Packet(4, packet.requestId, payload = Wire.request(hash, 0) + byteArrayOf(3, 0, 1)), remote)
            DatagramSocket().use { spoof ->
                val bytes = Wire.encode(Packet(5, packet.requestId, payload = hash.toByteArray()))
                spoof.send(DatagramPacket(bytes, bytes.size, remote))
            }
            (2 downTo 0).forEach { fragment(packet, remote, data, it) }
        }.use { peer ->
            P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(peer.address))).start().use {
                assertArrayEquals(data, it.fetch(hash, data.size))
            }
        }
    }

    @Test fun duplicateNegativeRepliesDoNotHideAnotherHolder() {
        val negativesSent = CountDownLatch(1)
        P2pTestPeer { packet, remote ->
            repeat(8) { send(Packet(5, packet.requestId, payload = hash.toByteArray()), remote) }
            negativesSent.countDown()
        }.use { empty ->
            P2pTestPeer { packet, remote ->
                assertTrue(negativesSent.await(2, TimeUnit.SECONDS))
                (0..2).forEach { fragment(packet, remote, data, it) }
            }.use { holder ->
                P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(empty.address, holder.address))).start().use {
                    assertArrayEquals(data, it.fetch(hash, data.size))
                }
            }
        }
    }

    @Test fun spoofedPongFromOtherSocketCannotAuthorizeRequest() {
        DatagramSocket(InetSocketAddress("127.0.0.1", 0)).use { silent ->
            val executor = Executors.newSingleThreadExecutor()
            try {
                val reply = executor.submit {
                    val packet = DatagramPacket(ByteArray(1500), 1500)
                    silent.receive(packet)
                    val ping = requireNotNull(Wire.decode(packet.data.copyOf(packet.length)))
                    DatagramSocket().use { spoof ->
                        val bytes = Wire.encode(Packet(2, ping.requestId, "test", ByteArray(16)))
                        spoof.send(DatagramPacket(bytes, bytes.size, packet.socketAddress))
                    }
                }
                P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(InetSocketAddress("127.0.0.1", silent.localPort)), timeoutMillis = 150)).start().use {
                    assertThrows(IOException::class.java) { it.fetch(hash, data.size) }
                }
                reply.get(1, TimeUnit.SECONDS)
                // Probes may keep arriving until the fetch ends, but never a block request.
                silent.soTimeout = 100
                try {
                    while (true) {
                        val packet = DatagramPacket(ByteArray(1500), 1500)
                        silent.receive(packet)
                        assertEquals(1, Wire.decode(packet.data.copyOf(packet.length))?.type)
                    }
                } catch (_: java.net.SocketTimeoutException) { }
            } finally { executor.shutdownNow() }
        }
    }

    @Test fun interruptedFetchReleasesAggregateCapacity() {
        val requested = CountDownLatch(1)
        P2pTestPeer { _, _ -> requested.countDown() }.use { peer ->
            P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(peer.address), timeoutMillis = 500)).start().use { source ->
                val finished = CountDownLatch(1)
                val interrupted = java.util.concurrent.atomic.AtomicBoolean()
                val worker = Thread {
                    try { source.fetch(hash, 64 * 1024 * 1024) }
                    catch (_: InterruptedIOException) { interrupted.set(Thread.currentThread().isInterrupted) }
                    finally { finished.countDown() }
                }
                worker.start()
                assertTrue(requested.await(1, TimeUnit.SECONDS))
                worker.interrupt()
                assertTrue(finished.await(1, TimeUnit.SECONDS))
                assertTrue(interrupted.get())
                assertThrows(IOException::class.java) { source.fetch(hash, 1) }
                assertTrue(peer.requests.size >= 2)
            }
        }
    }

    @Test fun ciphertextHashMismatchNeverEscapes() {
        P2pTestPeer { packet, remote ->
            for (index in 0..2) {
                val payload = Wire.request(hash, index) + byteArrayOf(3, 0) + ByteArray(if (index == 2) 101 else 1400)
                send(Packet(4, packet.requestId, payload = payload), remote)
            }
        }.use { peer ->
            P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(peer.address), timeoutMillis = 200)).start().use {
                assertThrows(IOException::class.java) { it.fetch(hash, data.size) }
            }
        }
    }
}
