package org.fos.aran

import org.fos.aran.internal.p2p.Packet
import org.fos.aran.internal.p2p.Wire
import org.junit.Assert.*
import org.junit.Test

class P2pWireTest {
    @Test fun pingMatchesPythonGolden() {
        val packet = Packet(1, 0x04030201, "home", byteArrayOf(0xaa.toByte(), 0xbb.toByte()))
        val encoded = Wire.encode(packet)
        assertEquals("adad01010102030404686f6d6502000000aabb", encoded.toHexString())
    }

    @Test fun requestOmitsGroup() {
        val packet = Packet(3, 1, "ignored", "XY".toByteArray())
        assertEquals("adad010301000000020000005859", Wire.encode(packet).toHexString())
    }

    @Test fun stunMatchesPythonGolden() {
        val rawId = "00112233445566778899aabbccddeeff".hexToByteArray()
        assertEquals("adad0206016703746f6b1000112233445566778899aabbccddeeff",
            Wire.stun("g", "tok", rawId).toHexString())
    }

    @Test fun malformedFramesAreRejected() {
        val valid = Wire.encode(Packet(1, 5, "home", ByteArray(16)))
        val malformed = (0 until valid.size).map { valid.copyOf(it) } + listOf(
            valid + byteArrayOf(0), valid.copyOf().apply { this[0] = 0 },
            valid.copyOf().apply { this[2] = 2 }, ByteArray(2000))
        malformed.forEach { assertNull(Wire.decode(it)) }
        assertEquals(5, Wire.decode(valid)?.requestId)
    }

    @Test fun absentReplyWithoutHandlerUppercasesLowercaseHash() {
        val lowerHash = "aabbccddeeff00112233445566778899aabbccdd"
        val upperHash = lowerHash.uppercase(java.util.Locale.ROOT)
        org.fos.aran.internal.p2p.UdpTransport("home", ByteArray(16) { 1 }, 0).use { transport ->
            java.net.DatagramSocket(java.net.InetSocketAddress("127.0.0.1", 0)).use { client ->
                client.soTimeout = 2000
                val req = Wire.encodeRequest(42, lowerHash.toByteArray(Charsets.US_ASCII), Wire.ALL)
                client.send(java.net.DatagramPacket(req, req.size, java.net.InetSocketAddress("127.0.0.1", transport.localPort)))
                val buf = ByteArray(Wire.MAX_DATAGRAM)
                val datagram = java.net.DatagramPacket(buf, buf.size)
                client.receive(datagram)
                val reply = Wire.decode(buf, datagram.length)
                assertNotNull(reply)
                assertEquals(5, reply!!.type)
                assertEquals(42, reply.requestId)
                assertEquals(upperHash, String(reply.payload, Charsets.US_ASCII))
            }
        }
    }
}
