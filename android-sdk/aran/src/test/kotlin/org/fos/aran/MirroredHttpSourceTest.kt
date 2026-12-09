package org.fos.aran

import com.sun.net.httpserver.HttpServer
import java.io.InterruptedIOException
import java.net.InetSocketAddress
import java.net.URL
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.*
import org.junit.Test

class MirroredHttpSourceTest {
    private val bytes = ByteArray(16) { 7 }
    private val hash = AranCrypto.hash(bytes)

    private class Origin : AutoCloseable {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val calls = AtomicInteger()
        val methods = java.util.concurrent.CopyOnWriteArrayList<String>()
        @Volatile var reply: (Int) -> Pair<Int, ByteArray> = { 554 to byteArrayOf() }
        val url get() = URL("http://127.0.0.1:${server.address.port}/nested/video.Aran")

        init {
            server.createContext("/") { exchange ->
                exchange.use {
                    methods.add(it.requestMethod)
                    val (status, body) = reply(calls.incrementAndGet())
                    if (it.requestMethod == "HEAD") it.sendResponseHeaders(status, -1)
                    else if (status == 200) {
                        it.sendResponseHeaders(status, body.size.toLong())
                        it.responseBody.write(body)
                    } else it.sendResponseHeaders(status, -1)
                }
            }
            server.start()
        }
        override fun close() = server.stop(0)
    }

    private fun source(vararg origins: Origin) = MirroredHttpSource(
        origins.map { it.url }, AranHttpOptions(500, 500, 3))

    @Test fun gateway554SwitchesImmediatelyAndKeepsHealthyMirror() {
        Origin().use { primary -> Origin().use { backup ->
            backup.reply = { 200 to bytes }
            val source = source(primary, backup)
            assertArrayEquals(bytes, source.fetch(hash, bytes.size))
            assertArrayEquals(bytes, source.fetch(hash, bytes.size))
            assertEquals(1, primary.calls.get())
            assertEquals(2, backup.calls.get())
            backup.reply = { 554 to byteArrayOf() }
            primary.reply = { 200 to bytes }
            assertArrayEquals(bytes, source.fetch(hash, bytes.size))
            assertEquals(2, primary.calls.get())
            assertEquals(3, backup.calls.get())
        } }
    }

    @Test fun transientFailuresRetryAfterBothSourcesWereTried() {
        Origin().use { primary -> Origin().use { backup ->
            primary.reply = { if (it == 2) 200 to bytes else 554 to byteArrayOf() }
            assertArrayEquals(bytes, source(primary, backup).fetch(hash, bytes.size))
            assertEquals(2, primary.calls.get())
            assertEquals(1, backup.calls.get())
        } }
    }

    @Test fun totalAttemptsAreBoundedWithoutNestedHttpRetries() {
        Origin().use { primary -> Origin().use { backup ->
            val error = assertThrows(AranHttpException::class.java) { source(primary, backup).fetch(hash, bytes.size) }
            assertEquals(554, error.statusCode)
            assertEquals(3, primary.calls.get())
            assertEquals(3, backup.calls.get())
        } }
    }

    @Test fun permanentFailuresTryBackupOnceWithoutRepeatingPrimary() {
        Origin().use { primary -> Origin().use { backup ->
            primary.reply = { 403 to byteArrayOf() }
            backup.reply = { 404 to byteArrayOf() }
            assertThrows(AranHttpException::class.java) { source(primary, backup).fetch(hash, bytes.size) }
            assertEquals(1, primary.calls.get())
            assertEquals(1, backup.calls.get())
        } }
    }

    @Test fun corruptAndOversizedMirrorsCannotSupplyUnverifiedBlocks() {
        for (invalid in listOf(ByteArray(16), ByteArray(17))) {
            Origin().use { primary -> Origin().use { backup ->
                primary.reply = { 200 to invalid }
                backup.reply = { 200 to bytes }
                assertArrayEquals(bytes, source(primary, backup).fetch(hash, bytes.size))
                assertEquals(1, primary.calls.get())
                assertEquals(1, backup.calls.get())
            } }
        }
    }

    @Test fun manifestsAlsoFailOverAndUseTheOriginalPath() {
        Origin().use { primary -> Origin().use { backup ->
            val manifest = """{"block_list":["$hash,16"],"block_size":16}""".toByteArray()
            backup.server.removeContext("/")
            backup.server.createContext("/nested/video.Aran") { exchange -> exchange.use {
                it.sendResponseHeaders(200, manifest.size.toLong())
                it.responseBody.write(manifest)
            } }
            assertEquals(16L, source(primary, backup).readManifest().size)
            assertEquals(1, primary.calls.get())
        } }
    }

    @Test fun interruptedCallerDoesNotFetchOrRetry() {
        Origin().use { primary -> Origin().use { backup ->
            Thread.currentThread().interrupt()
            try {
                assertThrows(InterruptedIOException::class.java) { source(primary, backup).fetch(hash, bytes.size) }
                assertTrue(Thread.currentThread().isInterrupted)
                assertEquals(0, primary.calls.get())
                assertEquals(0, backup.calls.get())
            } finally { Thread.interrupted() }
        } }
    }

    @Test fun directHttpSourceRetries554() {
        Origin().use { primary ->
            primary.reply = { if (it == 2) 200 to bytes else 554 to byteArrayOf() }
            val http = HttpBlockSource.fromManifestUrl(primary.url)
            assertArrayEquals(bytes, http.fetch(hash, bytes.size))
            assertEquals(2, primary.calls.get())
        }
    }

    private fun fast(attempts: Int) = AranHttpOptions(500, 500, attempts, retryBaseDelayMillis = 1, retryMaxDelayMillis = 2)

    @Test fun moreRoundsRecoverAColdOriginThatThreeRoundsCannot() {
        Origin().use { origin ->
            origin.reply = { if (it >= 5) 200 to bytes else 554 to byteArrayOf() }
            assertArrayEquals(bytes, MirroredHttpSource(listOf(origin.url), fast(5)).fetch(hash, bytes.size))
            assertEquals(5, origin.calls.get())
        }
        Origin().use { origin ->
            origin.reply = { if (it >= 5) 200 to bytes else 554 to byteArrayOf() }
            assertThrows(AranHttpException::class.java) {
                MirroredHttpSource(listOf(origin.url), fast(4)).fetch(hash, bytes.size)
            }
            assertEquals(4, origin.calls.get())
        }
    }

    @Test fun warmSendsHeadWithRetriesAndMirrorFallback() {
        Origin().use { primary -> Origin().use { backup ->
            primary.reply = { if (it >= 3) 200 to byteArrayOf() else 554 to byteArrayOf() }
            backup.reply = { 554 to byteArrayOf() }
            MirroredHttpSource(listOf(primary.url, backup.url), fast(5)).warm(hash.lowercase())
            assertEquals(3, primary.calls.get())
            assertEquals(2, backup.calls.get())
            assertTrue((primary.methods + backup.methods).all { it == "HEAD" })
        } }
    }

    @Test fun warmStopsOnPermanentFailure() {
        Origin().use { origin ->
            origin.reply = { 404 to byteArrayOf() }
            val error = assertThrows(AranHttpException::class.java) {
                MirroredHttpSource(listOf(origin.url), fast(8)).warm(hash)
            }
            assertEquals(404, error.statusCode)
            assertEquals(1, origin.calls.get())
        }
    }

    @Test fun retryOptionsAreBoundedAndBackOffWithACap() {
        val defaults = AranHttpOptions()
        assertEquals(3, defaults.maxAttempts)
        assertEquals(250L, defaults.retryBaseDelayMillis)
        assertEquals(8_000L, defaults.retryMaxDelayMillis)
        assertEquals(listOf(250L, 500L, 1_000L, 2_000L, 4_000L, 8_000L, 8_000L, 8_000L),
            (1..8).map { defaults.retryDelayMillis(it) })
        assertEquals(8_000L, defaults.retryDelayMillis(1_000))
        AranHttpOptions(maxAttempts = AranHttpOptions.MAX_ATTEMPTS)
        for (bad in listOf(0, 11)) {
            assertThrows(IllegalArgumentException::class.java) { AranHttpOptions(maxAttempts = bad) }
        }
        assertThrows(IllegalArgumentException::class.java) {
            AranHttpOptions(retryBaseDelayMillis = 500, retryMaxDelayMillis = 100)
        }
    }
}
