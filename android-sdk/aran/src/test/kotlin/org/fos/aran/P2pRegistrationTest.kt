package org.fos.aran

import com.sun.net.httpserver.HttpServer
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.SocketException
import java.net.URL
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.*
import org.junit.Test

/** Shared spec C: MEMBER registration, heartbeat, peer refresh, STUN, mesh and unregister. */
class P2pRegistrationTest {
    private val fast = NodeTiming(peersMillis = 100, heartbeatMillis = 150, stunMillis = 100, meshMillis = 100,
        retryMinMillis = 100, retryMaxMillis = 400)

    private fun waitUntil(what: String, condition: () -> Boolean) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (!condition()) {
            assertTrue("timed out waiting for $what", System.nanoTime() < deadline)
            Thread.sleep(10)
        }
    }

    /** Answers STUN_REQ with a fixed server-reflexive address and records the requests. */
    private class FakeStun : AutoCloseable {
        val socket = DatagramSocket(InetSocketAddress("127.0.0.1", 0))
        val requests = CopyOnWriteArrayList<ByteArray>()
        private val thread = Thread {
            try {
                while (true) {
                    val datagram = DatagramPacket(ByteArray(1500), 1500)
                    socket.receive(datagram)
                    requests.add(datagram.data.copyOf(datagram.length))
                    val observed = "203.0.113.5:4242".toByteArray()
                    val reply = byteArrayOf(0xad.toByte(), 0xad.toByte(), 2, 7, observed.size.toByte()) + observed
                    socket.send(DatagramPacket(reply, reply.size, datagram.socketAddress))
                }
            } catch (_: SocketException) { }
        }.apply { isDaemon = true; start() }

        override fun close() { socket.close(); thread.join(1000) }
    }

    @Test fun memberRegistersHeartbeatsRefreshesPunchesAndUnregisters() {
        val paths = CopyOnWriteArrayList<String>()
        val bodies = CopyOnWriteArrayList<String>()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        P2pTestPeer(id = ByteArray(16) { 0x42 }) { _, _ -> }.use { meshPeer ->
            FakeStun().use { stun ->
                server.createContext("/") { exchange -> exchange.use {
                    paths.add(it.requestMethod + " " + it.requestURI.path)
                    if (it.requestMethod == "POST") bodies.add(it.requestBody.bufferedReader().readText())
                    val body = when (it.requestURI.path) {
                        "/peers" -> """{"peers":[{"id":"${meshPeer.id.toHexString()}","cands":[{"t":"host","a":"127.0.0.1:${meshPeer.address.port}"}]}]}"""
                        "/register" -> """{"ok":true,"id":"x","public_ip":"203.0.113.5","udp_addr":"127.0.0.1:${stun.socket.localPort}"}"""
                        else -> """{"ok":true}"""
                    }.toByteArray()
                    it.sendResponseHeaders(200, body.size.toLong()); it.responseBody.write(body)
                } }
                server.start()
                try {
                    val source = P2pBlockSource(AranP2pOptions("grp", URL("http://127.0.0.1:${server.address.port}"),
                        P2pDiscoveryMode.MEMBER, token = "s3cret", staticPeers = emptyList()))
                    source.timing = fast
                    source.start()
                    try {
                        assertTrue(source.registered)
                        assertEquals(listOf("POST /register", "GET /peers"), paths.take(2))
                        val register = Json.parseToJsonElement(bodies.first()).jsonObject
                        assertEquals("grp", register["group"]!!.jsonPrimitive.content)
                        assertEquals("s3cret", register["token"]!!.jsonPrimitive.content)
                        assertEquals(source.peerId, register["id"]!!.jsonPrimitive.content)
                        assertEquals(source.localPort, register["port"]!!.jsonPrimitive.int)
                        assertTrue(register["cands"]!!.jsonArray.size <= 8)
                        waitUntil("heartbeat") { paths.contains("POST /heartbeat") }
                        waitUntil("peer refresh") { paths.count { it == "GET /peers" } >= 3 }
                        waitUntil("repeated STUN") { stun.requests.size >= 2 }
                        waitUntil("srflx") { source.serverReflexiveAddress == "203.0.113.5:4242" }
                        waitUntil("mesh pings") { meshPeer.pings.get() >= 2 }
                        waitUntil("reachable peer") { source.peersReachable == 1 }
                        assertEquals(1, source.peersKnown)
                        val request = stun.requests.first()
                        val expectedPrefix = byteArrayOf(0xad.toByte(), 0xad.toByte(), 2, 6, 3) + "grp".toByteArray() +
                            byteArrayOf(6) + "s3cret".toByteArray() + byteArrayOf(16)
                        assertArrayEquals(expectedPrefix, request.copyOf(expectedPrefix.size))
                        assertEquals(source.peerId, request.copyOfRange(request.size - 16, request.size).toHexString())
                        assertTrue(meshPeer.requests.isEmpty())
                    } finally { source.close() }
                    waitUntil("unregister") { paths.contains("DELETE /unregister") }
                    assertFalse(source.registered)
                } finally { server.stop(0) }
            }
        }
    }

    @Test fun memberStartSurvivesRegistrationFailureAndRetriesWithBackoff() {
        val attempts = AtomicInteger()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { exchange -> exchange.use {
            if (it.requestURI.path == "/register" && attempts.incrementAndGet() <= 2) {
                it.sendResponseHeaders(503, -1)
                return@use
            }
            val body = (if (it.requestURI.path == "/peers") """{"peers":[]}""" else """{"ok":true}""").toByteArray()
            it.sendResponseHeaders(200, body.size.toLong()); it.responseBody.write(body)
        } }
        server.start()
        try {
            val stats = P2pStats()
            val source = P2pBlockSource(AranP2pOptions("grp", URL("http://127.0.0.1:${server.address.port}"),
                P2pDiscoveryMode.MEMBER, token = "tok", stats = stats))
            source.timing = fast
            source.start().use {
                assertFalse(it.registered)
                assertEquals("P2P discovery registration failed", stats.lastError)
                assertFalse(stats.lastError!!.contains("tok"))
                waitUntil("registration retry") { it.registered }
                assertEquals(3, attempts.get())
            }
        } finally { server.stop(0) }
    }
}
