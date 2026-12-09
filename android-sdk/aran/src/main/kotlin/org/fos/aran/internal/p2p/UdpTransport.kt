package org.fos.aran.internal.p2p

import java.io.Closeable
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.security.SecureRandom
import java.util.concurrent.BlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

internal sealed interface Incoming {
    data class Reply(val packet: Packet, val address: InetSocketAddress) : Incoming
    data class Validated(val endpoint: PeerEndpoint, val rttNanos: Long = 0) : Incoming
}

/** Receives BLOCK_REQUESTs; must not block (the UDP receive thread calls it). */
internal interface RequestHandler {
    fun onRequest(requestId: Int, hash: String, index: Int, from: InetSocketAddress)
    fun onPing(from: InetSocketAddress)
}

internal const val FETCH_PROBE_LIMIT = 32
private const val PING_LIMIT = 512
private const val PROBE_TTL = 3_000_000_000L
private const val VERIFIED_LIMIT = 4096
internal const val VERIFIED_TTL = 600_000_000_000L

internal class UdpTransport(private val group: String, private val rawId: ByteArray, port: Int) : Closeable {
    private val socket = DatagramSocket(null)
    private val counter = AtomicInteger(SecureRandom().nextInt())
    private val requests = ConcurrentHashMap<Int, BlockingQueue<Incoming>>()
    /** [request] is the fetch that started it, or 0 for mesh and address-verification pings. */
    private class Probe(val endpoint: PeerEndpoint, val request: Int, val expires: Long, val sentAt: Long)
    private val probes = mutableMapOf<Int, Probe>()
    /** Addresses that answered one of our pings: nanoTime of the last matching pong and its RTT. */
    private class Answer(val at: Long, val rttNanos: Long)
    private val answers = ConcurrentHashMap<InetSocketAddress, Answer>()
    @Volatile var stunEndpoint: InetSocketAddress? = null
    @Volatile var serverReflexiveAddress: String? = null
        private set
    @Volatile var lastError: IOException? = null
        private set
    @Volatile var handler: RequestHandler? = null
    val localPort: Int get() = socket.localPort
    val closed: Boolean get() = socket.isClosed
    private val receiver: Thread

    init {
        try {
            socket.receiveBufferSize = 2 * 1024 * 1024
            socket.bind(InetSocketAddress(port))
        } catch (failure: IOException) { socket.close(); throw failure }
        receiver = Thread(::receive, "aran-p2p-udp-$localPort").apply { isDaemon = true; start() }
    }

    fun nextId(): Int = counter.incrementAndGet().let { if (it == 0) counter.incrementAndGet() else it }

    fun register(requestId: Int, queue: BlockingQueue<Incoming>) { requests[requestId] = queue }

    fun release(requestId: Int) {
        requests.remove(requestId)
        synchronized(probes) { probes.entries.removeAll { it.value.request == requestId } }
    }

    /** Fetch probe: at most [FETCH_PROBE_LIMIT] live across the node; resends reuse the live probe. */
    fun probe(endpoint: PeerEndpoint, requestId: Int): Boolean = sendPing(endpoint, requestId)

    /** Mesh or verification ping; never takes fetch probe slots. */
    fun ping(endpoint: PeerEndpoint): Boolean = sendPing(endpoint, 0)

    private fun sendPing(endpoint: PeerEndpoint, requestId: Int): Boolean {
        val id = synchronized(probes) {
            val now = System.nanoTime()
            probes.entries.removeAll { it.value.expires <= now }
            if (closed) return false
            val existing = probes.entries.firstOrNull { it.value.request == requestId && it.value.endpoint == endpoint }
            if (existing != null) existing.key else {
                val count = probes.values.count { (it.request != 0) == (requestId != 0) }
                if (count >= if (requestId != 0) FETCH_PROBE_LIMIT else PING_LIMIT) return false
                nextId().also { probes[it] = Probe(endpoint, requestId, now + PROBE_TTL, now) }
            }
        }
        if (!send(Wire.encode(Packet(1, id, group, rawId)), endpoint.address)) {
            synchronized(probes) { probes.remove(id) }
        }
        return true
    }

    /** Stops probing these candidates for one fetch (its peer was validated on another one). */
    fun dropProbes(requestId: Int, addresses: Collection<InetSocketAddress>) {
        synchronized(probes) { probes.entries.removeAll { it.value.request == requestId && it.value.endpoint.address in addresses } }
    }

    /** True when [address] answered one of our pings within [windowNanos]. */
    fun answeredWithin(address: InetSocketAddress, windowNanos: Long): Boolean {
        val answer = answers[address] ?: return false
        return System.nanoTime() - answer.at < windowNanos
    }

    /** RTT of the last pong from [address] within [windowNanos], or null. */
    fun recentRtt(address: InetSocketAddress, windowNanos: Long): Long? {
        val answer = answers[address] ?: return null
        return if (System.nanoTime() - answer.at < windowNanos) answer.rttNanos else null
    }

    /** Non-boxing RTT lookup using a caller-supplied [now] timestamp; returns [Long.MAX_VALUE] when absent or stale. */
    fun recentRttAt(address: InetSocketAddress, now: Long, windowNanos: Long): Long {
        val answer = answers[address] ?: return Long.MAX_VALUE
        return if (now - answer.at < windowNanos) answer.rttNanos else Long.MAX_VALUE
    }

    fun request(address: InetSocketAddress, packet: Packet): Boolean = send(Wire.encode(packet), address)

    fun send(bytes: ByteArray, address: InetSocketAddress): Boolean = try {
        socket.send(DatagramPacket(bytes, bytes.size, address))
        true
    } catch (failure: IOException) {
        if (!closed) lastError = failure
        false
    } catch (_: IllegalArgumentException) {
        false
    } catch (_: SecurityException) {
        false
    }

    private fun receive() {
        val storage = ByteArray(Wire.MAX_DATAGRAM + 1)
        val datagram = DatagramPacket(storage, storage.size)
        try {
            while (!closed) {
                datagram.setLength(storage.size)
                socket.receive(datagram)
                val length = datagram.length
                if (length > Wire.MAX_DATAGRAM) continue
                val address = InetSocketAddress(datagram.address, datagram.port)
                if (address == stunEndpoint) {
                    val observed = Wire.stunAddress(storage, length)
                    if (observed != null && numericEndpoint(observed) != null) serverReflexiveAddress = observed
                    continue
                }
                val packet = Wire.decode(storage, length) ?: continue
                when (packet.type) {
                    1 -> if (packet.group == group && packet.payload.size == 16) {
                        request(address, Packet(2, packet.requestId, group, rawId))
                        handler?.onPing(address)
                    }
                    2 -> pong(packet, address)
                    3 -> if (packet.payload.size == 42 && Wire.isAsciiHex40(packet.payload)) {
                        val serving = handler
                        val hash = String(packet.payload, 0, 40, Charsets.US_ASCII).uppercase(java.util.Locale.ROOT)
                        if (serving == null) send(Wire.encodeAbsent(packet.requestId, hash.toByteArray(Charsets.US_ASCII)), address)
                        else serving.onRequest(
                            packet.requestId,
                            hash,
                            Wire.ushort(packet.payload, 40),
                            address
                        )
                    }
                    4, 5 -> requests[packet.requestId]?.offer(Incoming.Reply(packet, address))
                }
            }
        } catch (failure: IOException) {
            if (!closed) { lastError = failure; socket.close() }
        }
    }

    private fun pong(packet: Packet, address: InetSocketAddress) {
        if (packet.group != group || packet.payload.size != 16) return
        val now = System.nanoTime()
        val probe = synchronized(probes) {
            val found = probes[packet.requestId] ?: return
            if (found.endpoint.address != address || found.expires <= now ||
                (found.endpoint.peerId != null && found.endpoint.peerId != packet.payload.toHexString())) return
            probes.remove(packet.requestId)
            found
        }
        val rtt = now - probe.sentAt
        answers[address] = Answer(now, rtt)
        if (answers.size > VERIFIED_LIMIT) {
            answers.entries.removeAll { now - it.value.at >= VERIFIED_TTL }
            if (answers.size > VERIFIED_LIMIT) answers.entries.minByOrNull { it.value.at }?.let { answers.remove(it.key) }
        }
        if (probe.request != 0) requests[probe.request]?.offer(Incoming.Validated(probe.endpoint, rtt))
    }

    override fun close() {
        socket.close()
        requests.clear()
        synchronized(probes) { probes.clear() }
        if (Thread.currentThread() != receiver) {
            try { receiver.join(1000) }
            catch (_: InterruptedException) { Thread.currentThread().interrupt() }
        }
    }
}
