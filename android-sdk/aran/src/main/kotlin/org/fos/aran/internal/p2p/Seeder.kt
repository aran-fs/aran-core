package org.fos.aran.internal.p2p

import java.io.Closeable
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import org.fos.aran.AranCrypto
import org.fos.aran.AranLimits
import org.fos.aran.P2pBlockStore
import org.fos.aran.P2pSeeding
import org.fos.aran.P2pStats

internal const val SEED_QUEUE = 4096
private const val RECENT_BLOCKS = 4
private const val RECENT_BYTES = 32L * 1024 * 1024
private const val MAX_BLOCK = AranLimits.MAX_CIPHERTEXT_BYTES

/**
 * Serves blocks from a [P2pBlockStore] (shared spec D). Authorization runs on the receive thread
 * (cheap flag and map checks); block lookups and sending run on one worker. LAN fragments are
 * sent as soon as they are queued; WAN fragments drain through a token bucket. At most
 * [SEED_QUEUE] requests wait and LAN/WAN fragment queues each hold up to [SEED_QUEUE] fragments
 * independently so WAN bursts cannot starve LAN; excess is dropped (the peer retransmits).
 */
internal class Seeder(
    private val transport: UdpTransport,
    private val store: P2pBlockStore,
    private val stats: P2pStats,
    private val policy: () -> P2pSeeding,
    private val isLan: (InetAddress) -> Boolean,
) : RequestHandler, Closeable {
    private class Job(val requestId: Int, val hash: String, val index: Int, val to: InetSocketAddress, val lan: Boolean)
    private class Fragment(
        val requestId: Int,
        val hashBytes: ByteArray,
        val payload: ByteArray,
        val index: Int,
        val total: Int,
        val to: InetSocketAddress,
    )
    private val jobs = ArrayBlockingQueue<Job>(SEED_QUEUE)
    private val lanQueue = ArrayDeque<Fragment>()
    private val wanQueue = ArrayDeque<Fragment>()
    private val recent = LinkedHashMap<String, ByteArray>(8, 0.75f, true)
    private var recentBytes = 0L
    private var tokens = 0.0
    private var refilled = System.nanoTime()
    @Volatile private var closed = false
    private val worker = Thread(::run, "aran-p2p-seed-${transport.localPort}").apply { isDaemon = true; start() }

    override fun onRequest(requestId: Int, hash: String, index: Int, from: InetSocketAddress) {
        val seeding = policy()
        if (!seeding.enabled) return absent(requestId, hash, from)
        val lan = isLan(from.address)
        if (!lan) {
            if (!seeding.wan) return absent(requestId, hash, from)
            if (!transport.answeredWithin(from, VERIFIED_TTL)) {
                // Verify the source address first; the requester retransmits after our ping.
                transport.ping(PeerEndpoint(from))
                return
            }
        }
        jobs.offer(Job(requestId, hash, index, from, lan))
    }

    override fun onPing(from: InetSocketAddress) {
        val seeding = policy()
        if (seeding.enabled && seeding.wan && !isLan(from.address) && !transport.answeredWithin(from, VERIFIED_TTL)) {
            transport.ping(PeerEndpoint(from))
        }
    }

    private fun absent(requestId: Int, hash: String, to: InetSocketAddress) {
        transport.send(Wire.encodeAbsent(requestId, hash.toByteArray(Charsets.US_ASCII)), to)
    }

    private fun run() {
        val batch = ArrayList<Job>(64)
        try {
            while (!closed) {
                val wait = when {
                    lanQueue.isNotEmpty() -> 0L
                    wanQueue.isNotEmpty() -> nanosUntilToken()
                    else -> 100_000_000L
                }
                val first = if (wait <= 0) jobs.poll() else jobs.poll(wait, TimeUnit.NANOSECONDS)
                if (first != null) {
                    resolve(first)
                    batch.clear()
                    jobs.drainTo(batch, 63)
                    batch.forEach(::resolve)
                }
                while (lanQueue.isNotEmpty() && !closed) sendFragment(lanQueue.removeFirst(), true)
                drainWan()
            }
        } catch (_: InterruptedException) {
            // Closing.
        }
    }

    private fun drainWan() {
        if (wanQueue.isEmpty()) return
        val seeding = policy()
        if (!seeding.enabled || !seeding.wan) { wanQueue.clear(); return }
        val rate = seeding.wanLimitBytesPerSecond
        if (rate == 0L) {
            while (wanQueue.isNotEmpty() && !closed) sendFragment(wanQueue.removeFirst(), false)
            return
        }
        refill(rate)
        while (wanQueue.isNotEmpty() && !closed) {
            val next = wanQueue.first()
            val size = next.payload.size
            if (tokens < size) break
            tokens -= size
            sendFragment(wanQueue.removeFirst(), false)
        }
    }

    private fun refill(rate: Long) {
        val now = System.nanoTime()
        val burst = maxOf(4.0 * Wire.FRAGMENT_BYTES, rate / 10.0)
        tokens = minOf(burst, tokens + rate * (now - refilled) / 1e9)
        refilled = now
    }

    private fun nanosUntilToken(): Long {
        val seeding = policy()
        val rate = seeding.wanLimitBytesPerSecond
        if (rate == 0L || !seeding.wan || !seeding.enabled) return 0
        refill(rate)
        val next = wanQueue.first()
        val missing = next.payload.size - tokens
        return if (missing <= 0) 0 else (missing / rate * 1e9).toLong().coerceIn(1_000_000L, 100_000_000L)
    }

    private fun resolve(job: Job) {
        val block = lookup(job.hash) ?: return absent(job.requestId, job.hash, job.to)
        val total = (block.size + Wire.FRAGMENT_BYTES - 1) / Wire.FRAGMENT_BYTES
        val indices = if (job.index == Wire.ALL) 0 until total else if (job.index < total) job.index..job.index else return
        val queue = if (job.lan) lanQueue else wanQueue
        val hashBytes = job.hash.toByteArray(Charsets.US_ASCII)
        for (index in indices) {
            if (queue.size >= SEED_QUEUE) break
            val offset = index * Wire.FRAGMENT_BYTES
            val length = fragmentLength(block.size, index)
            val payload = block.copyOfRange(offset, offset + length)
            queue.addLast(Fragment(job.requestId, hashBytes, payload, index, total, job.to))
        }
    }

    private fun lookup(hash: String): ByteArray? {
        recent[hash]?.let { return it }
        val bytes = try { store.get(hash) } catch (_: Exception) { null } ?: return null
        if (bytes.isEmpty() || bytes.size > MAX_BLOCK || AranCrypto.hash(bytes) != hash) return null
        if (bytes.size <= RECENT_BYTES) {
            recent[hash] = bytes
            recentBytes += bytes.size
            val iterator = recent.entries.iterator()
            while ((recent.size > RECENT_BLOCKS || recentBytes > RECENT_BYTES) && iterator.hasNext()) {
                val eldest = iterator.next()
                if (eldest.key == hash) continue
                recentBytes -= eldest.value.size
                iterator.remove()
            }
        }
        return bytes
    }

    private fun sendFragment(fragment: Fragment, lan: Boolean) {
        val datagram = Wire.encodeFragment(
            fragment.requestId,
            fragment.hashBytes,
            fragment.index,
            fragment.total,
            fragment.payload,
            0,
            fragment.payload.size
        )
        if (transport.send(datagram, fragment.to)) stats.recordUpload(fragment.payload.size, lan)
    }

    private fun fragmentLength(size: Int, index: Int) = minOf(Wire.FRAGMENT_BYTES, size - index * Wire.FRAGMENT_BYTES)

    override fun close() {
        closed = true
        worker.interrupt()
        if (Thread.currentThread() != worker) {
            try { worker.join(1000) } catch (_: InterruptedException) { Thread.currentThread().interrupt() }
        }
    }
}
