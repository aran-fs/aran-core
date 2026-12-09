package org.fos.aran

import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class P2pSmokeTest {
    @Test fun nativeUdpFetchAndReadOnlyMissOnAndroid() {
        val data = ByteArray(2901) { it.toByte() }
        val hash = MessageDigest.getInstance("SHA-1").digest(data).joinToString("") { "%02X".format(it) }
        DatagramSocket(InetSocketAddress("127.0.0.1", 0)).use { peer ->
            peer.soTimeout = 4000
            val worker = Executors.newSingleThreadExecutor()
            val exchange = worker.submit {
                val ping = DatagramPacket(ByteArray(1500), 1500)
                peer.receive(ping)
                val pong = ping.data.copyOf(ping.length).apply { this[3] = 2 }
                peer.send(DatagramPacket(pong, pong.size, ping.socketAddress))
                val request = DatagramPacket(ByteArray(1500), 1500)
                peer.receive(request)
                val requestId = ByteBuffer.wrap(request.data, 4, 4).order(ByteOrder.LITTLE_ENDIAN).int
                for (index in 2 downTo 0) {
                    val fragment = data.copyOfRange(index * 1400, minOf(data.size, (index + 1) * 1400))
                    val packet = ByteBuffer.allocate(56 + fragment.size).order(ByteOrder.LITTLE_ENDIAN)
                        .put(0xad.toByte()).put(0xad.toByte()).put(1).put(4).putInt(requestId)
                        .putInt(44 + fragment.size).put(hash.toByteArray()).putShort(index.toShort())
                        .putShort(3).put(fragment).array()
                    peer.send(DatagramPacket(packet, packet.size, request.socketAddress))
                }
            }
            try {
                P2pBlockSource(AranP2pOptions("device", staticPeers = listOf(InetSocketAddress("127.0.0.1", peer.localPort)))).start().use {
                    assertArrayEquals(data, it.fetch(hash, data.size))
                    exchange.get(5, TimeUnit.SECONDS)
                    P2pBlockSource(AranP2pOptions("device", staticPeers = listOf(InetSocketAddress("127.0.0.1", it.localPort)))).start().use { consumer ->
                        assertThrows(IOException::class.java) { consumer.fetch(hash, data.size) }
                    }
                }
            } finally { worker.shutdownNow() }
        }
    }
}
