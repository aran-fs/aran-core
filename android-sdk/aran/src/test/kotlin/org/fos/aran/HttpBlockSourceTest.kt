package org.fos.aran

import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.net.URL
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.*
import org.junit.Test

class HttpBlockSourceTest {
    private fun withServer(test: (HttpServer, String) -> Unit) {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.start()
        try { test(server, "http://127.0.0.1:${server.address.port}") } finally { server.stop(0) }
    }

    @Test fun remoteManifestUsesRootMetaAndNeverSendsCredentials() = withServer { server, base ->
        val plaintext = ByteArray(32) { it.toByte() }
        val ciphertext = AranCrypto.encrypt(plaintext, "private".toByteArray())
        val hash = AranCrypto.hash(ciphertext)
        val manifest = """{"block_list":["$hash,32"],"block_size":32}""".toByteArray()
        val paths = mutableListOf<String>()
        server.createContext("/") { exchange ->
            exchange.use {
                paths.add(it.requestURI.toString())
                val body = if (it.requestURI.path == "/folder/file.Aran") manifest else ciphertext
                it.sendResponseHeaders(200, body.size.toLong())
                it.responseBody.write(body)
            }
        }
        val reader = AranReader.openHttp(URL("$base/folder/file.Aran"), AranCredentials("private".toByteArray(), "secret"))
        assertArrayEquals(plaintext, reader.readRange(0, 32))
        assertEquals(listOf("/folder/file.Aran", "/meta/$hash"), paths)
    }

    @Test fun transientStatusRetriesBut404DoesNot() = withServer { server, base ->
        val data = ByteArray(16) { 3 }
        val hash = AranCrypto.hash(data)
        val attempts = AtomicInteger()
        server.createContext("/blocks/") { exchange ->
            exchange.use {
                if (attempts.incrementAndGet() < 3) it.sendResponseHeaders(503, -1)
                else { it.sendResponseHeaders(200, 16); it.responseBody.write(data) }
            }
        }
        val source = HttpBlockSource(URL("$base/blocks"))
        assertArrayEquals(data, source.fetch(hash, 16))
        assertEquals(3, attempts.get())
        server.removeContext("/blocks/")
        attempts.set(0)
        server.createContext("/blocks/") { exchange -> exchange.use { attempts.incrementAndGet(); it.sendResponseHeaders(404, -1) } }
        assertThrows(AranHttpException::class.java) { source.fetch(hash, 16) }
        assertEquals(1, attempts.get())
    }

    @Test fun redirectsAreNotFollowed() = withServer { server, base ->
        val reached = AtomicInteger()
        server.createContext("/redirect/") { exchange -> exchange.use {
            it.responseHeaders.add("Location", "$base/destination")
            it.sendResponseHeaders(302, -1)
        } }
        server.createContext("/destination") { exchange -> exchange.use { reached.incrementAndGet(); it.sendResponseHeaders(200, -1) } }
        assertThrows(AranHttpException::class.java) { HttpBlockSource(URL("$base/redirect/")).fetch("A".repeat(40), 16) }
        assertEquals(0, reached.get())
    }

    @Test fun hashMismatchIsRetriedAndBounded() = withServer { server, base ->
        val attempts = AtomicInteger()
        server.createContext("/") { exchange -> exchange.use {
            attempts.incrementAndGet(); it.sendResponseHeaders(200, 16); it.responseBody.write(ByteArray(16))
        } }
        assertThrows(AranIntegrityException::class.java) { HttpBlockSource(URL(base)).fetch("A".repeat(40), 16) }
        assertEquals(3, attempts.get())
    }

    @Test fun oversizedChunkedAndDeclaredBodiesAreRejectedWithoutRetry() = withServer { server, base ->
        val attempts = AtomicInteger()
        for (declared in listOf(0L, 17L)) {
            server.createContext("/size$declared/") { exchange -> exchange.use {
                attempts.incrementAndGet(); it.sendResponseHeaders(200, declared); it.responseBody.write(ByteArray(17))
            } }
            assertThrows(AranLimitException::class.java) { HttpBlockSource(URL("$base/size$declared/")).fetch("A".repeat(40), 16) }
        }
        assertEquals(2, attempts.get())
    }

    @Test fun shortBodiesAreRejectedAndRetried() = withServer { server, base ->
        val attempts = AtomicInteger()
        server.createContext("/") { exchange -> exchange.use {
            attempts.incrementAndGet(); it.sendResponseHeaders(200, 15); it.responseBody.write(ByteArray(15))
        } }
        assertThrows(AranIntegrityException::class.java) { HttpBlockSource(URL(base)).fetch("A".repeat(40), 16) }
        assertEquals(3, attempts.get())
    }

    @Test fun secretBearingAndNonHttpUrlsAreRejectedBeforeConnecting() {
        for (url in listOf("http://example.org/a?key=secret", "http://user:secret@example.org/a", "http://example.org/a#secret", "file:/tmp/a")) {
            assertThrows(IllegalArgumentException::class.java) { HttpBlockSource(URL(url)) }
            assertThrows(IllegalArgumentException::class.java) { AranReader.openHttp(URL(url)) }
        }
    }

    @Test fun finiteReadTimeoutIsApplied() = withServer { server, base ->
        val release = java.util.concurrent.CountDownLatch(1)
        server.createContext("/") { exchange -> exchange.use { release.await(2, java.util.concurrent.TimeUnit.SECONDS) } }
        try {
            val source = HttpBlockSource(URL(base), AranHttpOptions(readTimeoutMillis = 50, maxAttempts = 1))
            assertThrows(java.net.SocketTimeoutException::class.java) { source.fetch("A".repeat(40), 16) }
        } finally { release.countDown() }
    }

    @Test fun permanentServerStatusIsNotRetried() = withServer { server, base ->
        val attempts = AtomicInteger()
        server.createContext("/") { exchange -> exchange.use { attempts.incrementAndGet(); it.sendResponseHeaders(501, -1) } }
        assertThrows(AranHttpException::class.java) { HttpBlockSource(URL(base)).fetch("A".repeat(40), 16) }
        assertEquals(1, attempts.get())
    }

    @Test fun interruptedCallerDoesNotStartRequest() {
        Thread.currentThread().interrupt()
        try {
            assertThrows(java.io.InterruptedIOException::class.java) {
                HttpBlockSource(URL("http://127.0.0.1:1/")).fetch("A".repeat(40), 16)
            }
            assertTrue(Thread.currentThread().isInterrupted)
        } finally { Thread.interrupted() }
    }

    @Test fun everyCipherStreamsFromHttpWhenExplicitlyAllowed() = withServer { server, base ->
        val directory = java.nio.file.Files.createTempDirectory("aran-cipher-http-").toFile()
        try {
            val store = LocalBlockStore(java.io.File(directory, "meta"))
            for (method in AranMethod.entries) {
                val data = ByteArray(113) { it.toByte() }
                val file = java.io.File(directory, "$method.Aran")
                val blockSize = when (method) {
                    AranMethod.AES -> 48
                    AranMethod.AES_GCM -> 37
                    AranMethod.AES_GCM_DET -> 41
                    AranMethod.BLOWFISH -> 24
                    AranMethod.SM4 -> 17
                    AranMethod.RSA -> 54
                    AranMethod.NONE -> 3
                }
                val manifest = AranWriter(store, options = AranEncodingOptions(method, blockSize)).write(data.inputStream(), file)
                server.createContext("/$method.Aran") { exchange -> exchange.use {
                    val body = manifest.toJson().toByteArray()
                    it.sendResponseHeaders(200, body.size.toLong()); it.responseBody.write(body)
                } }
                for (entry in manifest.entries) server.createContext("/meta/${entry.hash}") { exchange -> exchange.use {
                    val body = java.io.File(store.directory, entry.hash).readBytes()
                    it.sendResponseHeaders(200, body.size.toLong()); it.responseBody.write(body)
                } }
                val reader = AranReader.openHttp(URL("$base/$method.Aran"), readOptions = AranReadOptions(setOf(method)))
                assertArrayEquals(data, reader.readRange(0, data.size))
                assertArrayEquals(data.copyOfRange(43, 99), reader.readRange(43, 56))
            }
        } finally { directory.deleteRecursively() }
    }

    @Test fun singleOriginRetriesUseConfiguredBackoffAndRounds() = withServer { server, base ->
        val data = ByteArray(16) { 5 }
        val hash = AranCrypto.hash(data)
        val attempts = AtomicInteger()
        server.createContext("/blocks/") { exchange ->
            exchange.use {
                if (attempts.incrementAndGet() < 3) it.sendResponseHeaders(554, -1)
                else { it.sendResponseHeaders(200, data.size.toLong()); it.responseBody.write(data) }
            }
        }
        val options = AranHttpOptions(500, 500, 5, retryBaseDelayMillis = 300, retryMaxDelayMillis = 300)
        val started = System.nanoTime()
        assertArrayEquals(data, HttpBlockSource(URL("$base/blocks/"), options).fetch(hash, data.size))
        val elapsedMs = (System.nanoTime() - started) / 1_000_000
        assertEquals(3, attempts.get())
        // Configured: 300 + 300 ms. The old fixed schedule slept only 100 + 200 ms.
        assertTrue("elapsed $elapsedMs ms", elapsedMs >= 580)
        attempts.set(-10)
        assertThrows(AranHttpException::class.java) {
            HttpBlockSource(URL("$base/blocks/"), AranHttpOptions(500, 500, 4, 0, 0)).fetch(hash, data.size)
        }
        assertEquals(-6, attempts.get())
    }
}
