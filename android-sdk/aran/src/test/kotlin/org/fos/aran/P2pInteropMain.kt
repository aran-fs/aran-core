package org.fos.aran

import java.io.File
import java.io.IOException
import java.net.InetSocketAddress
import java.net.URL
import java.util.concurrent.TimeUnit
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.fos.aran.internal.p2p.Packet
import org.fos.aran.internal.p2p.Wire
import org.fos.aran.internal.p2p.Discovery

object P2pInteropMain {
    @JvmStatic fun main(args: Array<String>) {
        require(args.size == 7) { "group discovery token go-port python-port http-base fixture-directory" }
        val group = args[0]
        val discovery = URL(args[1])
        val token = args[2]
        val directory = File(args[6])
        val goData = File(directory, "go.bin").readBytes()
        val pythonData = File(directory, "python.bin").readBytes()
        val httpData = File(directory, "http.bin").readBytes()
        val timings = linkedMapOf<String, Long>()
        for ((name, port, bytes) in listOf(Triple("go", args[3].toInt(), goData), Triple("python", args[4].toInt(), pythonData))) {
            P2pBlockSource(AranP2pOptions(group, staticPeers = listOf(InetSocketAddress("127.0.0.1", port)))).start().use {
                timings["${name}_static_ms"] = verifyFetch(it, bytes)
            }
        }
        val lookup = P2pBlockSource(AranP2pOptions(group, discovery, token = token)).start()
        lookup.use {
            timings["go_discovery_ms"] = verifyFetch(it, goData)
            timings["python_discovery_ms"] = verifyFetch(it, pythonData)
            val store = LocalBlockStore(File(directory, "local-pool"))
            val localData = byteArrayOf(9, 8, 7)
            val localHash = store.put(localData)
            var p2pCalls = 0
            val counted = BlockSource { hash, size -> p2pCalls++; it.fetch(hash, size) }
            val source = FallbackBlockSource(listOf(store, counted, HttpBlockSource(URL(args[5]))))
            check(source.fetch(localHash, localData.size).contentEquals(localData))
            check(p2pCalls == 0)
            timings["go_fallback_ms"] = verifyFetch(source, goData)
            check(p2pCalls == 1)
            timings["http_fallback_ms"] = verifyFetch(source, httpData)
            check(p2pCalls == 2)
        }
        val registered = P2pBlockSource(AranP2pOptions(group, discovery, P2pDiscoveryMode.REGISTERED, token)).start()
        val observed: String
        registered.use {
            timings["python_registered_ms"] = verifyFetch(it, pythonData)
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
            while (it.serverReflexiveAddress == null && System.nanoTime() < deadline) Thread.yield()
            observed = requireNotNull(it.serverReflexiveAddress)
            check(observed.endsWith(":${it.localPort}"))
        }
        var denied = false
        P2pBlockSource(AranP2pOptions(group, discovery, P2pDiscoveryMode.REGISTERED, "wrong-token")).use {
            try { it.start() } catch (_: IOException) { denied = true }
        }
        check(denied)
        val retirementDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        Discovery(AranP2pOptions(group, discovery, token = token), lookup.peerId, 1).use { observer ->
            var retired = false
            var failure: IOException? = null
            while (!retired && System.nanoTime() < retirementDeadline) {
                try { retired = observer.beginRefresh().await().none { it.peerId == registered.peerId } }
                catch (problem: IOException) { failure = problem }
                if (!retired) java.util.concurrent.locks.LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(20))
            }
            check(retired) { "Registered fixture did not leave discovery: $failure" }
        }
        println(buildJsonObject {
            put("lookup_id", lookup.peerId); put("registered_id", registered.peerId)
            put("srflx", observed)
            put("golden", Wire.encode(Packet(1, 0x04030201, "home", byteArrayOf(0xaa.toByte(), 0xbb.toByte()))).toHexString())
            put("result", "PASS")
            timings.forEach { (name, elapsed) -> put(name, elapsed.toString()) }
        })
    }

    private fun verifyFetch(source: BlockSource, expected: ByteArray): Long {
        val hash = AranCrypto.hash(expected)
        val started = System.nanoTime()
        val actual = source.fetch(hash, expected.size)
        val elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
        check(actual.contentEquals(expected))
        return elapsed
    }
}
