package org.fos.aran

import com.sun.net.httpserver.HttpServer
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.URL
import java.net.URLDecoder
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.fos.aran.internal.p2p.Discovery
import org.junit.Assert.*
import org.junit.Test

class P2pDiscoveryTest {
    private fun withDiscovery(test: (HttpServer, URL) -> Unit) {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.start()
        try { test(server, URL("http://127.0.0.1:${server.address.port}/")) }
        finally { server.stop(0) }
    }

    @Test fun lookupOnlyDoesNotRegisterAndRetainsPeersAfterRefreshFailure() = withDiscovery { server, url ->
        val requests = CopyOnWriteArrayList<String>()
        val status = AtomicInteger(200)
        val data = byteArrayOf(42)
        P2pTestPeer { packet, remote -> fragment(packet, remote, data, 0) }.use { peer ->
            server.createContext("/") { exchange -> exchange.use {
                requests.add(it.requestMethod + " " + it.requestURI.path)
                val query = URLDecoder.decode(it.requestURI.rawQuery, "UTF-8")
                assertTrue(query.contains("group=g &+/#"))
                assertTrue(query.contains("token=t&self=other"))
                val bytes = """{"peers":[{"id":"${peer.id.toHexString()}","cands":[{"t":"host","a":"127.0.0.1:${peer.address.port}"}]}]}""".toByteArray()
                it.sendResponseHeaders(status.get(), bytes.size.toLong()); it.responseBody.write(bytes)
            } }
            P2pBlockSource(AranP2pOptions("g &+/#", url, token = "t&self=other")).start().use { source ->
                status.set(503)
                assertThrows(IOException::class.java) { source.refreshPeers() }
                assertNotNull(source.lastDiscoveryError)
                assertArrayEquals(data, source.fetch(AranCrypto.hash(data), 1))
            }
            assertEquals(listOf("GET /peers", "GET /peers"), requests)
        }
    }

    @Test fun registrationFailureClosesBoundSocket() = withDiscovery { server, url ->
        server.createContext("/") { exchange -> exchange.use { it.sendResponseHeaders(403, -1) } }
        val source = P2pBlockSource(AranP2pOptions("test", url, P2pDiscoveryMode.REGISTERED, token = "wrong"))
        assertEquals(0, source.localPort)
        assertThrows(IOException::class.java) { source.start() }
        DatagramSocket(source.localPort).use { assertTrue(it.isBound) }
        source.close()
        assertThrows(IllegalStateException::class.java) { source.start() }
    }

    @Test fun registeredModeUsesSameSocketForStunAndUnregisters() = withDiscovery { server, url ->
        val paths = CopyOnWriteArrayList<String>()
        val unregistered = java.util.concurrent.CountDownLatch(1)
        DatagramSocket(InetSocketAddress("127.0.0.1", 0)).use { stun ->
            server.createContext("/") { exchange -> exchange.use {
                paths.add(it.requestMethod + " " + it.requestURI.path)
                val body = if (it.requestURI.path == "/peers") """{"peers":[]}"""
                    else """{"ok":true,"udp_addr":"127.0.0.1:${stun.localPort}"}"""
                val bytes = body.toByteArray()
                it.sendResponseHeaders(200, bytes.size.toLong()); it.responseBody.write(bytes)
                if (it.requestURI.path == "/unregister") unregistered.countDown()
            } }
            val source = P2pBlockSource(AranP2pOptions("test", url, P2pDiscoveryMode.REGISTERED, "tok")).start()
            try {
                stun.soTimeout = 1000
                val datagram = DatagramPacket(ByteArray(1500), 1500)
                stun.receive(datagram)
                assertEquals(source.localPort, datagram.port)
                assertEquals(source.peerId, datagram.data.copyOfRange(datagram.length - 16, datagram.length).toHexString())
                val observed = "127.0.0.1:${datagram.port}"
                val bytes = byteArrayOf(0xad.toByte(), 0xad.toByte(), 2, 7, observed.length.toByte()) + observed.toByteArray()
                stun.send(DatagramPacket(bytes, bytes.size, datagram.socketAddress))
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(1)
                while (source.serverReflexiveAddress == null && System.nanoTime() < deadline) Thread.yield()
                assertEquals(observed, source.serverReflexiveAddress)
            } finally { source.close() }
            assertTrue(unregistered.await(2, TimeUnit.SECONDS))
            assertEquals(listOf("POST /register", "GET /peers", "DELETE /unregister"), paths)
            assertTrue(Thread.getAllStackTraces().keys.none { it.isAlive &&
                (it.name == "aran-p2p-udp-${source.localPort}" || it.name == "aran-p2p-maintenance-${source.localPort}") })
        }
    }

    @Test fun heartbeatCarriesIdentityAndToken() = withDiscovery { server, url ->
        val bodies = CopyOnWriteArrayList<String>()
        server.createContext("/heartbeat") { exchange -> exchange.use {
            bodies.add(it.requestBody.bufferedReader().readText())
            it.sendResponseHeaders(200, 11); it.responseBody.write("{\"ok\":true}".toByteArray())
        } }
        Discovery(AranP2pOptions("test", url, token = "secret"), "ab".repeat(16), 54321).use { it.heartbeat() }
        val json = kotlinx.serialization.json.Json.parseToJsonElement(bodies.single()).toString()
        assertTrue(json.contains("\"token\":\"secret\""))
        assertTrue(json.contains("\"port\":54321"))
    }

    @Test fun discoveryBodiesAndPeerCountsAreBounded() = withDiscovery { server, url ->
        val responses = listOf("x".repeat(1024 * 1024 + 1), """{"peers":[${List(1001) { "{}" }.joinToString(",")}]}""")
        val count = AtomicInteger()
        server.createContext("/") { exchange -> exchange.use {
            val body = responses[count.getAndIncrement()].toByteArray()
            it.sendResponseHeaders(200, body.size.toLong()); it.responseBody.write(body)
        } }
        repeat(2) { P2pBlockSource(AranP2pOptions("test", url)).use { source -> assertThrows(IOException::class.java) { source.start() } } }
    }

    @Test fun slowDiscoveryIsCancelledWithinLifecycleBudget() = withDiscovery { server, url ->
        val release = java.util.concurrent.CountDownLatch(1)
        server.createContext("/") { exchange -> exchange.use { release.await(2, TimeUnit.SECONDS) } }
        try {
            val begin = System.nanoTime()
            P2pBlockSource(AranP2pOptions("test", url, discoveryTimeoutMillis = 100)).use {
                assertThrows(IOException::class.java) { it.start() }
            }
            assertTrue(System.nanoTime() - begin < TimeUnit.SECONDS.toNanos(1))
        } finally { release.countDown() }
    }
}
