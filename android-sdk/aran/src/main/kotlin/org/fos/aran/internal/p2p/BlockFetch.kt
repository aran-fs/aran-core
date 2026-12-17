package org.fos.aran.internal.p2p

import java.io.IOException
import java.io.InterruptedIOException
import java.net.InetSocketAddress
import java.util.BitSet
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import org.fos.aran.AranCrypto

internal data class FetchSpec(val hash: String, val size: Int, val deadline: Long)

/** One target: a discovered peer id with all its candidates, or one static address (no id). */
internal class PeerGroup(val key: String, val id: String?, val candidates: List<InetSocketAddress>)

/** Node-level state shared by fetches. */
internal interface FetchHost {
    fun isBad(key: String): Boolean
    fun markBad(key: String)
    fun recordContribution(key: String, address: InetSocketAddress, bytes: Long, rttMillis: Int?)
}

/** A fetch failure; [quiet] failures make the node skip P2P for a while (shared spec A.10). */
internal class P2pFetchException(message: String, val quiet: Boolean = false) : IOException(message)

/** Shared spec A constants; keep identical across the Rust, Kotlin and Go clients. */
internal object FetchLimits {
    const val TICK = 100_000_000L
    const val PROBE_WINDOW = 1_000_000_000L
    const val DATA_WINDOW = 2_000_000_000L
    const val STALL = 3_000_000_000L
    const val INITIAL_RTO = 1_000_000_000L
    const val MIN_RTO = 200_000_000L
    const val MAX_RTO = 2_000_000_000L
    const val INITIAL_CWND = 16.0
    const val INITIAL_SSTHRESH = 256.0
    const val MAX_CWND = 512.0
    const val HAVE_ATTEMPTS = 3
    const val HOLDER_TIMEOUTS = 8
    const val HOLDER_IDLE = 2_000_000_000L
    const val QUEUE = 2048
    const val DRAIN = 512

    const val NO_PEERS = "No P2P peers available"
    const val NO_ANSWER = "No P2P peer answered"
    const val NO_DATA = "No P2P peer sent data"
    const val ABSENT = "Block absent from P2P peers"
    const val STALLED = "P2P stalled"
    const val BAD_DATA = "P2P peers sent bad data"
}

/**
 * Fetches one block over UDP (shared spec A): probe every peer, keep one validated candidate per
 * peer, ask each a single-fragment "have?" question, then pull single fragments from every holder
 * through its own AIMD window. Never sends ALL. Interruption cancels immediately.
 */
internal class BlockFetch(
    private val transport: UdpTransport,
    groups: List<PeerGroup>,
    private val spec: FetchSpec,
    private val host: FetchHost,
) {
    private enum class State { PROBING, HAVE, HOLDER, ABSENT, SILENT, BAD }

    private class Peer(val group: PeerGroup) {
        var state = State.PROBING
        var address: InetSocketAddress? = null
        var haveIndex = 0
        var haveSentAt = 0L
        var haveAttempts = 0
        var cwnd = FetchLimits.INITIAL_CWND
        var ssthresh = FetchLimits.INITIAL_SSTHRESH
        var srtt = -1L
        var rttvar = 0L
        var rto = FetchLimits.INITIAL_RTO
        var inflight = 0
        var lastDecrease = 0L
        var decreased = false
        var timeouts = 0
        var lastDelivery = 0L
        var deliveredThisTick = 0
        var rate = 0.0
        var contributedBytes = 0L
    }

    private class Flight(val peer: Peer, val sentAt: Long, val retransmit: Boolean)

    private val requestId = transport.nextId()
    private val hashBytes = spec.hash.toByteArray(Charsets.US_ASCII)
    private val queue = ArrayBlockingQueue<Incoming>(FetchLimits.QUEUE)
    private val peers: List<Peer>
    private val holderScratch = ArrayList<Peer>()
    private val byCandidate = HashMap<InetSocketAddress, Peer>()
    private val bySelected = HashMap<InetSocketAddress, Peer>()
    private val total = (spec.size + Wire.FRAGMENT_BYTES - 1) / Wire.FRAGMENT_BYTES
    private var buffer: ByteArray? = null
    private val received = BitSet(total)
    private var receivedCount = 0
    private val contributor = arrayOfNulls<Peer>(total)
    private val pool = ArrayDeque<Int>()
    private val queued = BitSet(total)
    private val retried = BitSet(total)
    private val duplicated = BitSet(total)
    private val flights = HashMap<Int, MutableList<Flight>>()
    private var start = 0L
    private var firstPong = -1L
    private var firstFragment = -1L
    private var lastProgress = 0L
    private var probeCursor = 0
    /** Candidates pinged at least once; the probe window only starts once all have been. */
    private val probed = HashSet<InetSocketAddress>()
    private var allProbedAt = -1L
    private var blame: ArrayDeque<Peer>? = null
    private var blamed: Peer? = null
    private var sawBadData = false
    private var failedFragmentDigests: LongArray? = null
    private var failedContributors: Array<Peer?>? = null

    init {
        val seen = HashSet<InetSocketAddress>()
        peers = groups.filterNot { host.isBad(it.key) }.mapNotNull { group ->
            val unique = group.candidates.filter { seen.add(it) }
            if (unique.isEmpty()) null else Peer(PeerGroup(group.key, group.id, unique))
        }
        peers.forEach { peer -> peer.group.candidates.forEach { byCandidate[it] = peer } }
    }

    fun run(): ByteArray {
        if (peers.isEmpty()) throw P2pFetchException(FetchLimits.NO_PEERS)
        checkInterrupted()
        transport.register(requestId, queue)
        try {
            start = System.nanoTime()
            lastProgress = start
            refillPool()
            var nextTick = start
            while (true) {
                checkInterrupted()
                if (transport.closed) throw IOException("P2P socket closed", transport.lastError)
                val now = System.nanoTime()
                if (now >= spec.deadline) throw IOException("P2P fetch deadline exceeded")
                if (now >= nextTick) { tick(now); nextTick = now + FetchLimits.TICK }
                schedule(System.nanoTime())
                checkOutcome(System.nanoTime())
                val wait = (minOf(nextTick, spec.deadline) - System.nanoTime()).coerceAtLeast(1)
                var event = queue.poll(wait, TimeUnit.NANOSECONDS)
                var drained = 0
                while (event != null) {
                    handle(event, System.nanoTime())?.let { return it }
                    if (++drained >= FetchLimits.DRAIN) break
                    event = queue.poll()
                }
            }
        } catch (failure: InterruptedException) {
            Thread.currentThread().interrupt()
            throw InterruptedIOException("P2P operation interrupted").apply { initCause(failure) }
        } finally { transport.release(requestId) }
    }

    // ---- periodic work --------------------------------------------------------------------

    private fun tick(now: Long) {
        probe(now)
        retryHave(now)
        expire(now)
        for (peer in peers) {
            peer.rate = 0.7 * peer.rate + 0.3 * peer.deliveredThisTick * 1e9 / FetchLimits.TICK
            peer.deliveredThisTick = 0
        }
    }

    private fun probe(now: Long) {
        val fresh = ArrayList<Pair<Peer, InetSocketAddress>>()
        val again = ArrayList<Pair<Peer, InetSocketAddress>>()
        for (peer in peers) if (peer.state == State.PROBING) peer.group.candidates.forEach {
            (if (it in probed) again else fresh).add(peer to it)
        }
        // Never-probed candidates first: probe slots are shared by concurrent fetches.
        val pairs = fresh + if (again.isEmpty()) again else again.indices.map { again[(probeCursor + it) % again.size] }
        probeCursor++
        for ((peer, candidate) in pairs) {
            if (!transport.probe(PeerEndpoint(candidate, peer.group.id), requestId)) break
            probed.add(candidate)
        }
        if (allProbedAt < 0 && peers.all { peer -> peer.state != State.PROBING || peer.group.candidates.all { it in probed } }) {
            allProbedAt = now
        }
    }

    private fun retryHave(now: Long) {
        for (peer in peers) {
            if (peer.state != State.HAVE || now - peer.haveSentAt < peer.rto) continue
            if (peer.haveAttempts >= FetchLimits.HAVE_ATTEMPTS) peer.state = State.SILENT else sendHave(peer, now)
        }
    }

    private fun expire(now: Long) {
        val iterator = flights.entries.iterator()
        val requeue = ArrayList<Int>()
        while (iterator.hasNext()) {
            val (index, list) = iterator.next()
            list.removeAll { flight ->
                val peer = flight.peer
                if (now - flight.sentAt < peer.rto) false else {
                    peer.inflight--
                    peer.timeouts++
                    loss(peer, now)
                    true
                }
            }
            if (list.isEmpty()) { iterator.remove(); if (!received[index]) requeue.add(index) }
        }
        requeue.sortDescending()
        requeue.forEach { requeueFront(it) }
        for (peer in peers) {
            if (peer.state == State.HOLDER && peer.timeouts >= FetchLimits.HOLDER_TIMEOUTS &&
                now - peer.lastDelivery >= FetchLimits.HOLDER_IDLE) {
                peer.state = State.SILENT
                dropFlights(peer)
            }
        }
    }

    private fun loss(peer: Peer, now: Long) {
        val interval = if (peer.srtt > 0) peer.srtt else peer.rto
        if (peer.decreased && now - peer.lastDecrease < interval) return
        peer.ssthresh = maxOf(peer.cwnd / 2, 4.0)
        peer.cwnd = peer.ssthresh
        peer.lastDecrease = now
        peer.decreased = true
    }

    // ---- scheduling -----------------------------------------------------------------------

    private fun schedule(now: Long) {
        val holders = activeHolders()
        if (holders.isEmpty()) return
        for (peer in holders) {
            while (peer.inflight < peer.cwnd.toInt()) {
                val index = nextIndex() ?: break
                send(peer, index, now, retried[index])
            }
        }
        if (pool.isNotEmpty() || flights.isEmpty() || holders.size < 2) return
        // Endgame: duplicate the oldest outstanding fragments to other holders (once per fragment).
        for (peer in holders) {
            if (peer.inflight >= peer.cwnd.toInt()) continue
            var oldestIndex = -1
            var oldestAt = Long.MAX_VALUE
            for ((index, list) in flights) {
                if (duplicated[index] || list.size != 1) continue
                val flight = list[0]
                if (flight.peer === peer || flight.sentAt >= oldestAt) continue
                oldestIndex = index
                oldestAt = flight.sentAt
            }
            if (oldestIndex < 0) break
            duplicated.set(oldestIndex)
            retried.set(oldestIndex)
            send(peer, oldestIndex, now, true)
        }
    }

    private fun activeHolders(): List<Peer> {
        holderScratch.clear()
        if (blame != null) {
            blamed?.takeIf { it.state == State.HOLDER }?.let { holderScratch.add(it) }
            return holderScratch
        }
        for (peer in peers) {
            if (peer.state == State.HOLDER) holderScratch.add(peer)
        }
        if (holderScratch.size > 1) holderScratch.sortWith(HOLDER_ORDER)
        return holderScratch
    }

    private fun nextIndex(): Int? {
        while (pool.isNotEmpty()) {
            val index = pool.removeFirst()
            queued.clear(index)
            if (!received[index] && flights[index].isNullOrEmpty()) return index
        }
        return null
    }

    private fun requeueFront(index: Int) {
        retried.set(index)
        if (queued[index]) pool.remove(index)
        queued.set(index)
        pool.addFirst(index)
    }

    private fun refillPool() {
        pool.clear()
        queued.clear()
        for (index in 0 until total) { pool.addLast(index); queued.set(index) }
    }

    private fun send(peer: Peer, index: Int, now: Long, retransmit: Boolean) {
        val address = peer.address ?: return
        transport.send(Wire.encodeRequest(requestId, hashBytes, index), address)
        flights.getOrPut(index) { ArrayList(2) }.add(Flight(peer, now, retransmit))
        peer.inflight++
    }

    private fun sendHave(peer: Peer, now: Long) {
        val address = peer.address ?: return
        peer.haveIndex = received.nextClearBit(0).coerceAtMost(total - 1)
        peer.haveSentAt = now
        peer.haveAttempts++
        transport.send(Wire.encodeRequest(requestId, hashBytes, peer.haveIndex), address)
    }

    private fun dropFlights(peer: Peer) {
        val requeue = ArrayList<Int>()
        val iterator = flights.entries.iterator()
        while (iterator.hasNext()) {
            val (index, list) = iterator.next()
            if (list.removeAll { it.peer === peer } && list.isEmpty()) {
                iterator.remove()
                if (!received[index]) requeue.add(index)
            }
        }
        peer.inflight = 0
        requeue.sortDescending()
        requeue.forEach { requeueFront(it) }
    }

    // ---- packets --------------------------------------------------------------------------

    private fun handle(event: Incoming, now: Long): ByteArray? {
        when (event) {
            is Incoming.Validated -> validated(event, now)
            is Incoming.Reply -> return reply(event, now)
        }
        return null
    }

    private fun validated(event: Incoming.Validated, now: Long) {
        val address = event.endpoint.address
        val peer = byCandidate[address] ?: return
        if (peer.state != State.PROBING || bySelected.containsKey(address)) return
        peer.address = address
        bySelected[address] = peer
        peer.state = State.HAVE
        if (firstPong < 0) firstPong = now
        transport.dropProbes(requestId, peer.group.candidates)
        sendHave(peer, now)
    }

    private fun matchesHash(payload: ByteArray): Boolean {
        if (payload.size < 40) return false
        for (i in 0 until 40) {
            if (payload[i] != hashBytes[i]) return false
        }
        return true
    }

    private fun reply(event: Incoming.Reply, now: Long): ByteArray? {
        val peer = bySelected[event.address] ?: return null
        if (peer.state == State.BAD) return null
        val packet = event.packet
        val payload = packet.payload
        if (!matchesHash(payload)) return null
        if (packet.type == 5) {
            if (payload.size != 40) return null
            if (peer.state == State.HOLDER) dropFlights(peer)
            peer.state = State.ABSENT
            return null
        }
        if (packet.type != 4 || payload.size < 44) return null
        val index = Wire.ushort(payload, 40)
        if (Wire.ushort(payload, 42) != total || index >= total) return null
        val length = minOf(Wire.FRAGMENT_BYTES, spec.size - index * Wire.FRAGMENT_BYTES)
        if (payload.size != 44 + length) return null
        if (peer.state != State.HOLDER) {
            if (peer.state == State.HAVE && peer.haveAttempts == 1 && index == peer.haveIndex) sample(peer, now - peer.haveSentAt)
            peer.state = State.HOLDER
            peer.lastDelivery = now
        }
        if (blame != null && blamed !== peer) return null
        var matched = false
        flights.remove(index)?.forEach { flight ->
            val owner = flight.peer
            owner.inflight--
            if (owner === peer) {
                matched = true
                if (!flight.retransmit && !retried[index]) sample(peer, now - flight.sentAt)
            }
        }
        if (received[index]) return null
        val bytes = buffer ?: ByteArray(spec.size).also { buffer = it }
        payload.copyInto(bytes, index * Wire.FRAGMENT_BYTES, 44)
        received.set(index)
        receivedCount++
        contributor[index] = peer
        peer.contributedBytes += length
        peer.lastDelivery = now
        peer.timeouts = 0
        peer.deliveredThisTick++
        lastProgress = now
        if (firstFragment < 0) firstFragment = now
        if (matched) {
            peer.cwnd = minOf(FetchLimits.MAX_CWND, peer.cwnd + if (peer.cwnd < peer.ssthresh) 1.0 else 1.0 / peer.cwnd)
        }
        return if (receivedCount == total) complete(bytes, now) else null
    }

    private fun sample(peer: Peer, rtt: Long) {
        if (rtt <= 0) return
        if (peer.srtt < 0) {
            peer.srtt = rtt
            peer.rttvar = rtt / 2
        } else {
            peer.rttvar = (3 * peer.rttvar + Math.abs(peer.srtt - rtt)) / 4
            peer.srtt = (7 * peer.srtt + rtt) / 8
        }
        peer.rto = (peer.srtt + 4 * peer.rttvar).coerceIn(FetchLimits.MIN_RTO, FetchLimits.MAX_RTO)
    }

    private fun fragmentDigest(digest: java.security.MessageDigest, bytes: ByteArray, index: Int): Long {
        val start = index * Wire.FRAGMENT_BYTES
        val len = minOf(Wire.FRAGMENT_BYTES, bytes.size - start)
        digest.reset()
        digest.update(bytes, start, len)
        val out = digest.digest()
        var acc = 0L
        for (i in 0 until 8) acc = (acc shl 8) or (out[i].toLong() and 0xffL)
        return acc
    }

    private fun complete(bytes: ByteArray, now: Long): ByteArray? {
        val actual = AranCrypto.hash(bytes)
        checkInterrupted()
        if (actual == spec.hash) {
            val failedDigests = failedFragmentDigests
            val failedOwners = failedContributors
            if (failedDigests != null && failedOwners != null) {
                val digest = AranCrypto.sha1Digest()
                for (i in 0 until total) {
                    val owner = failedOwners[i] ?: continue
                    if (owner.state == State.BAD) continue
                    if (fragmentDigest(digest, bytes, i) != failedDigests[i]) {
                        markBad(owner)
                    }
                }
                failedFragmentDigests = null
                failedContributors = null
            }
            for (peer in peers) {
                val address = peer.address ?: continue
                if (peer.contributedBytes > 0) {
                    host.recordContribution(peer.group.key, address, peer.contributedBytes,
                        if (peer.srtt > 0) (peer.srtt / 1_000_000L).toInt() else null)
                }
            }
            return bytes
        }
        sawBadData = true
        val current = blame
        if (current != null) {
            blamed?.let(::markBad)
            blamed = nextBlamed(current)
        } else {
            val contributors = contributor.filterNotNull().distinct()
            if (contributors.size == 1) markBad(contributors[0])
            else {
                if (failedFragmentDigests == null) {
                    val digest = AranCrypto.sha1Digest()
                    failedFragmentDigests = LongArray(total) { fragmentDigest(digest, bytes, it) }
                    failedContributors = contributor.copyOf()
                }
                val queue = ArrayDeque(contributors.sortedByDescending { it.contributedBytes })
                blame = queue
                blamed = nextBlamed(queue)
            }
        }
        reset(now)
        return null
    }

    private fun nextBlamed(queue: ArrayDeque<Peer>): Peer? {
        while (queue.isNotEmpty()) {
            val next = queue.removeFirst()
            if (next.state == State.HOLDER) return next
        }
        blame = null
        return null
    }

    private fun markBad(peer: Peer) {
        peer.state = State.BAD
        host.markBad(peer.group.key)
        dropFlights(peer)
    }

    private fun reset(now: Long) {
        received.clear()
        receivedCount = 0
        contributor.fill(null)
        for (list in flights.values) for (flight in list) flight.peer.inflight--
        flights.clear()
        retried.clear()
        duplicated.clear()
        peers.forEach { it.contributedBytes = 0 }
        refillPool()
        lastProgress = now
    }

    // ---- outcome --------------------------------------------------------------------------

    private fun checkOutcome(now: Long) {
        blame?.let { queue -> if (blamed?.state != State.HOLDER) blamed = nextBlamed(queue) }
        if (firstFragment < 0) {
            var validatedCount = 0
            var badCount = 0
            var probingCount = 0
            var answeringCount = 0
            var absentCount = 0
            for (peer in peers) {
                if (peer.state == State.BAD) {
                    badCount++
                    continue
                }
                if (peer.state == State.PROBING) probingCount++
                if (peer.address != null) {
                    validatedCount++
                    if (peer.state != State.SILENT) {
                        answeringCount++
                        if (peer.state == State.ABSENT) absentCount++
                    }
                }
            }
            if (validatedCount == 0) {
                if (badCount == peers.size) throw P2pFetchException(FetchLimits.BAD_DATA)
                // Measured from when every candidate got a ping (normally the first tick), so a
                // fetch starved of probe slots by concurrent fetches waits instead of failing.
                if (allProbedAt >= 0 && now - allProbedAt >= FetchLimits.PROBE_WINDOW) {
                    throw P2pFetchException(FetchLimits.NO_ANSWER, quiet = true)
                }
                return
            }
            if (answeringCount > 0 && absentCount == answeringCount &&
                (probingCount == 0 || now - start >= FetchLimits.PROBE_WINDOW)) {
                throw P2pFetchException(FetchLimits.ABSENT)
            }
            if (now - firstPong >= FetchLimits.DATA_WINDOW) throw P2pFetchException(FetchLimits.NO_DATA, quiet = true)
            return
        }
        var holders = 0
        var hasHave = false
        for (peer in peers) {
            if (peer.state == State.HOLDER) holders++
            else if (peer.state == State.HAVE) hasHave = true
        }
        if (holders == 0 && !hasHave) {
            throw P2pFetchException(if (sawBadData) FetchLimits.BAD_DATA else FetchLimits.STALLED)
        }
        if (now - lastProgress >= FetchLimits.STALL) {
            throw P2pFetchException(if (sawBadData && holders == 0) FetchLimits.BAD_DATA else FetchLimits.STALLED)
        }
    }

    private companion object {
        val HOLDER_ORDER: Comparator<Peer> =
            compareByDescending<Peer> { it.rate }.thenBy { if (it.srtt > 0) it.srtt else Long.MAX_VALUE }
    }
}
