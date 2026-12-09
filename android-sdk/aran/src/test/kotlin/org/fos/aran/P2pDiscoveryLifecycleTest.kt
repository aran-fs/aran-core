package org.fos.aran

import com.sun.net.httpserver.HttpServer
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.URL
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test

class P2pDiscoveryLifecycleTest {
    @Test fun hostnameDiscoveryAndHostnameStunUseOriginalAddresses() {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        DatagramSocket(InetSocketAddress("127.0.0.1", 0)).use { stun ->
            server.createContext("/") { exchange -> exchange.use {
                assertEquals("localhost:${server.address.port}", it.requestHeaders.getFirst("Host"))
                val bytes = if (it.requestURI.path == "/peers") """{"peers":[]}""".toByteArray()
                    else """{"ok":true,"udp_addr":"localhost:${stun.localPort}"}""".toByteArray()
                it.sendResponseHeaders(200, bytes.size.toLong()); it.responseBody.write(bytes)
            } }
            server.start()
            try {
                P2pBlockSource(AranP2pOptions("test", URL("http://localhost:${server.address.port}"), P2pDiscoveryMode.REGISTERED)).start().use {
                    stun.soTimeout = 2000
                    val datagram = DatagramPacket(ByteArray(1500), 1500)
                    stun.receive(datagram)
                    assertEquals(it.localPort, datagram.port)
                }
            } finally { server.stop(0) }
        }
    }

    @Test fun malformedUtf8AndDeepJsonFailBeforeParsingPeerList() {
        val bodies = listOf(
            """{"peers":[],"ignored":"""".toByteArray() + byteArrayOf(0xc3.toByte(), 0x28) + "\"}".toByteArray(),
            ("""{"peers":[],"ignored":""" + "[".repeat(100) + "0" + "]".repeat(100) + "}").toByteArray(),
        )
        for (body in bodies) {
            val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
            server.createContext("/") { exchange -> exchange.use {
                it.sendResponseHeaders(200, body.size.toLong()); it.responseBody.write(body)
            } }
            server.start()
            try {
                val source = P2pBlockSource(AranP2pOptions("test", URL("http://127.0.0.1:${server.address.port}")))
                source.use { assertThrows(IOException::class.java) { it.start() } }
                DatagramSocket(source.localPort).use { assertTrue(it.isBound) }
            } finally { server.stop(0) }
        }
    }

    @Test fun closeDuringStartupReturnsWithoutWaitingForHttp() = closeDuringOperation(false)

    @Test fun closeDuringRefreshWakesCallerAndPreventsLatePublication() = closeDuringOperation(true)

    private fun closeDuringOperation(refresh: Boolean) {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val responded = CountDownLatch(1)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        var requests = 0
        server.createContext("/") { exchange -> exchange.use {
            requests++
            if (!refresh || requests > 1) { entered.countDown(); release.await(5, TimeUnit.SECONDS) }
            val body = """{"peers":[]}""".toByteArray()
            try {
                it.sendResponseHeaders(200, body.size.toLong()); it.responseBody.write(body)
            } catch (_: IOException) {
                // Client disconnected the cancelled discovery request before the late response.
            } finally {
                if (!refresh || requests > 1) responded.countDown()
            }
        } }
        server.start()
        val source = P2pBlockSource(AranP2pOptions("test", URL("http://127.0.0.1:${server.address.port}"), discoveryTimeoutMillis = 5000))
        val executor = Executors.newFixedThreadPool(2)
        try {
            if (refresh) source.start()
            val operation = executor.submit {
                assertThrows(IOException::class.java) { if (refresh) source.refreshPeers() else source.start() }
            }
            assertTrue(entered.await(2, TimeUnit.SECONDS))
            executor.submit { source.close() }.get(1, TimeUnit.SECONDS)
            operation.get(1, TimeUnit.SECONDS)
            release.countDown()
            assertTrue(responded.await(2, TimeUnit.SECONDS))
            assertThrows(IOException::class.java) { source.fetch("A".repeat(40), 1) }
            assertThrows(IllegalStateException::class.java) { source.start() }
            DatagramSocket(source.localPort).use { assertTrue(it.isBound) }
        } finally { release.countDown(); source.close(); executor.shutdownNow(); server.stop(0) }
    }
}
