package org.fos.aran

import java.io.Closeable
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.SocketException
import java.util.concurrent.CopyOnWriteArrayList
import org.fos.aran.internal.p2p.Packet
import org.fos.aran.internal.p2p.Wire

internal class P2pTestPeer(private val dropInitialPings: Int = 0, val id: ByteArray = ByteArray(16) { 7 }, private val onRequest: P2pTestPeer.(Packet, InetSocketAddress) -> Unit) : Closeable {
    val socket = DatagramSocket(InetSocketAddress("127.0.0.1", 0))
    val address = InetSocketAddress("127.0.0.1", socket.localPort)
    val requests = CopyOnWriteArrayList<Int>()
    val pings = java.util.concurrent.atomic.AtomicInteger()
    private val thread = Thread({
        try {
            while (!socket.isClosed) {
                val datagram = DatagramPacket(ByteArray(65536), 65536)
                socket.receive(datagram)
                val packet = Wire.decode(datagram.data.copyOf(datagram.length)) ?: continue
                val remote = InetSocketAddress(datagram.address, datagram.port)
                when (packet.type) {
                    1 -> if (pings.incrementAndGet() > dropInitialPings) send(Packet(2, packet.requestId, packet.group, id), remote)
                    3 -> { requests.add(Wire.ushort(packet.payload, 40)); onRequest(packet, remote) }
                }
            }
        } catch (failure: SocketException) {
            if (!socket.isClosed) throw failure
        }
    }, "p2p-test-peer").apply { isDaemon = true; start() }

    fun send(packet: Packet, target: InetSocketAddress) {
        val bytes = Wire.encode(packet)
        socket.send(DatagramPacket(bytes, bytes.size, target))
    }

    fun fragment(packet: Packet, target: InetSocketAddress, data: ByteArray, index: Int) {
        val total = (data.size + 1399) / 1400
        val payload = Wire.request(AranCrypto.hash(data), index) +
            byteArrayOf(total.toByte(), (total ushr 8).toByte()) +
            data.copyOfRange(index * 1400, minOf(data.size, (index + 1) * 1400))
        send(Packet(4, packet.requestId, payload = payload), target)
    }

    override fun close() { socket.close(); thread.join(2000); check(!thread.isAlive) }
}
