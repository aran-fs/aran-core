package org.fos.aran

import java.io.IOException
import java.io.InterruptedIOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.fos.aran.internal.p2p.Wire
import org.junit.Assert.*
import org.junit.Test

class P2pFetchTest {
    private val data = ByteArray(2901) { it.toByte() }

    @Test fun reordersAndDeduplicatesFragments() {
        P2pTestPeer { packet, remote ->
            for (index in listOf(2, 0, 0, 1)) fragment(packet, remote, data, index)
        }.use { peer ->
            P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(peer.address))).start().use { source ->
                assertArrayEquals(data, source.fetch(AranCrypto.hash(data).lowercase(), data.size))
            }
        }
    }

    @Test fun retriesInitiallyLostRequestAndSelectivelyRequestsMissingFragments() {
        P2pTestPeer { packet, remote ->
            if (requests.size > 1) {
                val index = Wire.ushort(packet.payload, 40)
                fragment(packet, remote, data, if (index == Wire.ALL) 0 else index)
            }
        }.use { peer ->
            P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(peer.address))).start().use { source ->
                assertArrayEquals(data, source.fetch(AranCrypto.hash(data), data.size))
                assertTrue(peer.requests.containsAll(listOf(0, 1, 2)))
                assertFalse(peer.requests.contains(Wire.ALL))
            }
        }
    }

    @Test fun simultaneousSameHashRequestsRemainIndependent() {
        P2pTestPeer { packet, remote -> (0..2).forEach { fragment(packet, remote, data, it) } }.use { peer ->
            P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(peer.address))).start().use { source ->
                val executor = Executors.newFixedThreadPool(4)
                try {
                    val results = (0..3).map { executor.submit<ByteArray> { source.fetch(AranCrypto.hash(data), data.size) } }
                    results.forEach { assertArrayEquals(data, it.get(6, TimeUnit.SECONDS)) }
                } finally { executor.shutdownNow() }
            }
        }
    }

    @Test fun closeWakesFetchAndCannotRestart() {
        val requested = CountDownLatch(1)
        P2pTestPeer { _, _ -> requested.countDown() }.use { peer ->
            val source = P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(peer.address))).start()
            assertSame(source, source.start())
            val executor = Executors.newSingleThreadExecutor()
            try {
                val result = executor.submit { assertThrows(IOException::class.java) { source.fetch(AranCrypto.hash(data), data.size) } }
                assertTrue(requested.await(2, TimeUnit.SECONDS))
                source.close()
                result.get(1, TimeUnit.SECONDS)
                source.close()
                assertThrows(IllegalStateException::class.java) { source.start() }
            } finally { source.close(); executor.shutdownNow() }
        }
    }

    @Test fun timeoutIsAnIoFailureAndInterruptionStaysInterrupted() {
        P2pTestPeer { _, _ -> }.use { peer ->
            P2pBlockSource(AranP2pOptions("test", staticPeers = listOf(peer.address), timeoutMillis = 100)).start().use { source ->
                assertThrows(IOException::class.java) { source.fetch(AranCrypto.hash(data), data.size) }
                Thread.currentThread().interrupt()
                try {
                    assertThrows(InterruptedIOException::class.java) { source.fetch(AranCrypto.hash(data), data.size) }
                    assertTrue(Thread.currentThread().isInterrupted)
                } finally { Thread.interrupted() }
            }
        }
    }
}
