package org.fos.aran

import java.io.Closeable
import java.io.IOException
import java.io.InterruptedIOException
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import org.fos.aran.internal.p2p.*

/** Maintenance intervals in milliseconds (shared spec C); tests shorten them. */
internal class NodeTiming(
    val peersMillis: Long = 30_000,
    val heartbeatMillis: Long = 60_000,
    val stunMillis: Long = 25_000,
    val meshMillis: Long = 20_000,
    val retryMinMillis: Long = 30_000,
    val retryMaxMillis: Long = 300_000,
)

private const val QUIET_NANOS = 30_000_000_000L
private const val BAD_PEER_NANOS = 600_000_000_000L
private const val REACHABLE_NANOS = 60_000_000_000L
private const val MESH_PEERS = 32

/**
 * Native UDP P2P node: block consumer and, with [AranP2pOptions.blockStore], seeder. Call
 * start/fetch/refreshPeers/close off the Android main thread; status getters never block.
 * Repeated start while running is idempotent; closed or failed sources cannot be restarted.
 * Owns one UDP receiver, a nonblocking maintenance scheduler and (when seeding) one seeding worker
 * until close. Discovery uses two shared daemon workers; platform DNS/HTTP may outlive a timed-out
 * or cancelled caller wait. close cancels waiters immediately; unregister is best effort (2 s).
 * Compose with [RaceBlockSource] (P2P against HTTP); it does not cache blocks.
 * Fetch budgets include capacity/probe/retry waits: at most four fetches and 64 MiB aggregate
 * reassembly, 32 active probes, 1000 peers with 10 candidates each, and 1 MiB discovery responses.
 * expectedSize is exact ciphertext length (1..64 MiB), not AES size.
 * After `No P2P peer answered` / `No P2P peer sent data` fetches fail fast for 30 s (until discovery
 * returns a different peer list); a peer that sent bad data is skipped for 10 minutes.
 */
class P2pBlockSource(private val options: AranP2pOptions) : BlockSource, Closeable {
    private val rawId = ByteArray(16).also { SecureRandom().nextBytes(it) }
    val peerId: String = rawId.toHexString()
    val group: String get() = options.group
    val stats: P2pStats get() = options.stats
    /** Seeding policy, applied to the next request (also to WAN fragments already queued). */
    @Volatile var seeding: P2pSeeding = options.seeding
    @Volatile var localPort: Int = 0
        private set
    @Volatile private var lastFailure: IOException? = null
    val lastDiscoveryError: IOException? get() = lastFailure ?: discovery?.lastError
    val lastTransportError: IOException? get() = transport?.lastError
    val serverReflexiveAddress: String? get() = transport?.serverReflexiveAddress
    /** Registered with discovery (REGISTERED / MEMBER modes). */
    @Volatile var registered: Boolean = false
        private set
    /** Distinct peers from discovery plus static peers. */
    val peersKnown: Int get() {
        val snapshot = peers
        if (snapshot.isEmpty()) return options.staticPeers.size
        val seen = HashSet<String>(snapshot.size)
        for (peer in snapshot) seen.add(peer.peerId ?: display(peer.address))
        return seen.size + options.staticPeers.size
    }
    /** Peers with a candidate that answered a ping in the last minute. */
    val peersReachable: Int get() {
        val udp = transport ?: return 0
        var count = 0
        val snapshot = peers
        if (snapshot.isNotEmpty()) {
            val seen = HashMap<String, Boolean>(snapshot.size)
            for (peer in snapshot) {
                val key = peer.peerId ?: display(peer.address)
                if (seen[key] != true && udp.answeredWithin(peer.address, REACHABLE_NANOS)) {
                    seen[key] = true
                    count++
                } else if (!seen.containsKey(key)) {
                    seen[key] = false
                }
            }
        }
        for (staticPeer in options.staticPeers) {
            if (udp.answeredWithin(staticPeer, REACHABLE_NANOS)) count++
        }
        return count
    }
    internal var addressClassifier: (InetAddress) -> Boolean = ::isLanAddress
    internal var timing = NodeTiming()
    @Volatile private var transport: UdpTransport? = null
    @Volatile private var discovery: Discovery? = null
    @Volatile private var seeder: Seeder? = null
    @Volatile private var peers = emptyList<PeerEndpoint>()
    private enum class State { NEW, STARTING, RUNNING, CLOSED }
    private val lifecycle = Any()
    @Volatile private var state = State.NEW
    private var maintenance: ScheduledThreadPoolExecutor? = null
    private val budget = FetchBudget()
    private val registering = options.mode != P2pDiscoveryMode.LOOKUP_ONLY
    private var nextHeartbeat = 0L
    private var nextRegister = 0L
    private var registerBackoff = 0L
    private val bad = ConcurrentHashMap<String, Long>()
    @Volatile private var quietUntil = 0L
    @Volatile private var quiet = false

    private val host = object : FetchHost {
        override fun isBad(key: String): Boolean = bad[key]?.let { System.nanoTime() - it < 0 } == true

        override fun markBad(key: String) {
            val now = System.nanoTime()
            bad[key] = now + BAD_PEER_NANOS
            if (bad.size > 1024) bad.entries.removeIf { now - it.value >= 0 }
        }

        override fun recordContribution(key: String, address: InetSocketAddress, bytes: Long, rttMillis: Int?) =
            options.stats.recordPeer(key, display(address), bytes, rttMillis)
    }

    fun start(): P2pBlockSource {
        checkInterrupted()
        synchronized(lifecycle) {
            when (state) {
                State.RUNNING -> return this
                State.CLOSED -> error("P2P source is closed; create a new source")
                State.STARTING -> error("P2P source is already starting")
                State.NEW -> state = State.STARTING
            }
        }
        try {
            val udp = UdpTransport(options.group, rawId, options.bindPort)
            val accepted = synchronized(lifecycle) {
                if (state == State.CLOSED) false else {
                    transport = udp
                    localPort = udp.localPort
                    if (options.discoveryUrl != null) discovery = Discovery(options, peerId, localPort)
                    options.blockStore?.let { store ->
                        Seeder(udp, store, options.stats, { seeding }, { addressClassifier(it) }).also {
                            seeder = it
                            udp.handler = it
                        }
                    }
                    true
                }
            }
            if (!accepted) { udp.close(); throw IOException("P2P source closed during startup") }
            val client = discovery
            val snapshot = when {
                client == null -> null
                options.mode != P2pDiscoveryMode.MEMBER -> client.beginStartup().await()
                else -> try {
                    client.beginStartup().await()
                } catch (failure: IOException) {
                    if (failure is InterruptedIOException) throw failure
                    lastFailure = failure
                    options.stats.lastError = "P2P discovery registration failed"
                    null
                }
            }
            synchronized(lifecycle) {
                if (state != State.STARTING) throw IOException("P2P source closed during startup")
                val now = System.nanoTime()
                if (snapshot != null) {
                    peers = snapshot.peers
                    udp.stunEndpoint = snapshot.stun
                    registered = registering
                    registerBackoff = TimeUnit.MILLISECONDS.toNanos(timing.retryMinMillis)
                } else if (client != null) backOff(now)
                state = State.RUNNING
                if (client != null) scheduleMaintenance(client, udp)
            }
            if (registered) { sendStun(udp); mesh(udp) }
            return this
        } catch (failure: IOException) {
            lastFailure = failure
            close()
            throw failure
        } catch (failure: RuntimeException) {
            close()
            throw failure
        }
    }

    fun refreshPeers() {
        checkInterrupted()
        if (state != State.RUNNING) throw IOException("P2P source is not running")
        val client = discovery ?: return
        try {
            val updated = client.beginRefresh().await()
            synchronized(lifecycle) {
                if (state != State.RUNNING) throw IOException("P2P source closed during refresh")
                publishPeers(updated)
                lastFailure = null
            }
        } catch (failure: IOException) { lastFailure = failure; throw failure }
    }

    override fun fetch(hash: String, expectedSize: Int): ByteArray {
        checkInterrupted()
        val normalized = normalizedHash(hash)
        require(expectedSize in 1..AranLimits.MAX_CIPHERTEXT_BYTES) {
            "Expected ciphertext size must be 1..${AranLimits.MAX_CIPHERTEXT_BYTES}"
        }
        val begin = System.nanoTime()
        val deadline = begin + TimeUnit.MILLISECONDS.toNanos(options.timeoutMillis.toLong())
        if (state != State.RUNNING) throw IOException("P2P source is not running")
        if (quiet && begin - quietUntil < 0) throw IOException("P2P skipped: no peer answered recently")
        val udp = transport ?: throw IOException("P2P socket unavailable")
        budget.acquire(expectedSize, deadline)
        try {
            val bytes = BlockFetch(udp, groups(), FetchSpec(normalized, expectedSize, deadline), host).run()
            if (!Thread.currentThread().isInterrupted) options.stats.recordP2p(bytes.size)
            quiet = false
            return bytes
        } catch (failure: InterruptedIOException) {
            throw failure
        } catch (failure: IOException) {
            if (failure is P2pFetchException && failure.quiet) {
                quietUntil = System.nanoTime() + QUIET_NANOS
                quiet = true
            }
            if (!Thread.currentThread().isInterrupted) options.stats.lastError = failure.message
            throw failure
        } finally { budget.release(expectedSize) }
    }

    /** Discovery peers grouped by id, then static peers; recently reachable peers and candidates first. */
    private fun groups(): List<PeerGroup> {
        val snapshot = peers
        val byId = LinkedHashMap<String, MutableList<InetSocketAddress>>()
        for (peer in snapshot) byId.getOrPut(peer.peerId ?: display(peer.address)) { ArrayList() }.add(peer.address)
        val result = ArrayList<PeerGroup>(byId.size + options.staticPeers.size)
        byId.forEach { (id, candidates) -> result.add(PeerGroup(id, id, candidates)) }
        options.staticPeers.forEach { result.add(PeerGroup(display(it), null, listOf(it))) }
        val udp = transport ?: return result
        val now = System.nanoTime()
        class Ranked(val group: PeerGroup, val bestRtt: Long)
        val ranked = ArrayList<Ranked>(result.size)
        for (group in result) {
            val candidates = group.candidates
            if (candidates.size <= 1) {
                val best = if (candidates.isEmpty()) Long.MAX_VALUE else udp.recentRttAt(candidates[0], now, REACHABLE_NANOS)
                ranked.add(Ranked(group, best))
            } else {
                val rtts = LongArray(candidates.size) { udp.recentRttAt(candidates[it], now, REACHABLE_NANOS) }
                val order = Array(candidates.size) { it }
                order.sortBy { rtts[it] }
                val sorted = ArrayList<InetSocketAddress>(candidates.size)
                for (idx in order) sorted.add(candidates[idx])
                ranked.add(Ranked(PeerGroup(group.key, group.id, sorted), rtts[order[0]]))
            }
        }
        ranked.sortBy { it.bestRtt }
        return List(ranked.size) { ranked[it].group }
    }

    private fun publishPeers(updated: List<PeerEndpoint>) {
        if (updated != peers) quiet = false
        peers = updated
    }

    private fun backOff(now: Long) {
        val min = TimeUnit.MILLISECONDS.toNanos(timing.retryMinMillis)
        val max = TimeUnit.MILLISECONDS.toNanos(timing.retryMaxMillis)
        val delay = if (registerBackoff <= 0) min else registerBackoff
        nextRegister = now + delay
        registerBackoff = minOf(delay * 2, max)
    }

    private fun scheduleMaintenance(client: Discovery, udp: UdpTransport) {
        val scheduler = ScheduledThreadPoolExecutor(1) { runnable ->
            Thread(runnable, "aran-p2p-maintenance-$localPort").apply { isDaemon = true }
        }.apply { removeOnCancelPolicy = true }
        maintenance = scheduler
        nextHeartbeat = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timing.heartbeatMillis)
        scheduler.scheduleWithFixedDelay({ maintain(client, udp, scheduler) }, timing.peersMillis, timing.peersMillis, TimeUnit.MILLISECONDS)
        if (registering) {
            scheduler.scheduleWithFixedDelay({ if (registered) sendStun(udp) }, timing.stunMillis, timing.stunMillis, TimeUnit.MILLISECONDS)
            scheduler.scheduleWithFixedDelay({ mesh(udp) }, timing.meshMillis, timing.meshMillis, TimeUnit.MILLISECONDS)
        }
    }

    private fun maintain(client: Discovery, udp: UdpTransport, scheduler: ScheduledThreadPoolExecutor) {
        val now = System.nanoTime()
        var doRegister = false
        var heartbeat = false
        synchronized(lifecycle) {
            if (state != State.RUNNING || discovery !== client) return
            if (registering && !registered && now - nextRegister >= 0) {
                doRegister = true
            } else {
                heartbeat = registering && registered && now - nextHeartbeat >= 0
            }
        }
        if (doRegister) {
            val call = client.tryBeginStartup() ?: return
            if (!expireLater(call, scheduler)) return
            call.completion.whenComplete { snapshot, failure ->
                synchronized(lifecycle) {
                    if (state != State.RUNNING || discovery !== client) return@whenComplete
                    if (failure == null) {
                        publishPeers(snapshot.peers)
                        udp.stunEndpoint = snapshot.stun
                        registered = true
                        registerBackoff = TimeUnit.MILLISECONDS.toNanos(timing.retryMinMillis)
                        nextHeartbeat = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timing.heartbeatMillis)
                        lastFailure = null
                    } else {
                        lastFailure = failure as? IOException ?: IOException("Discovery registration failed", failure)
                        options.stats.lastError = "P2P discovery registration failed"
                        backOff(System.nanoTime())
                    }
                }
                if (failure == null) { sendStun(udp); mesh(udp) }
            }
            return
        }
        val call = client.tryBeginRefresh(heartbeat) ?: return
        if (!expireLater(call, scheduler)) return
        if (heartbeat) {
            synchronized(lifecycle) {
                if (state == State.RUNNING && discovery === client) {
                    nextHeartbeat = now + TimeUnit.MILLISECONDS.toNanos(timing.heartbeatMillis)
                }
            }
        }
        call.completion.whenComplete { updated, failure ->
            synchronized(lifecycle) {
                if (state == State.RUNNING && discovery === client) {
                    if (failure == null) { publishPeers(requireNotNull(updated)); lastFailure = null }
                    else {
                        lastFailure = failure as? IOException ?: IOException("Discovery refresh failed", failure)
                        options.stats.lastError = if (heartbeat) "P2P discovery heartbeat failed" else "P2P discovery refresh failed"
                        // Re-register on the next round: the server may have forgotten this node.
                        if (heartbeat && options.mode == P2pDiscoveryMode.MEMBER) { registered = false; nextRegister = System.nanoTime() }
                    }
                }
            }
        }
    }

    private fun expireLater(call: DiscoveryCall<*>, scheduler: ScheduledThreadPoolExecutor): Boolean {
        val expiry = try {
            scheduler.schedule({ call.expire() }, options.discoveryTimeoutMillis.toLong(), TimeUnit.MILLISECONDS)
        } catch (_: RejectedExecutionException) {
            call.cancel()
            return false
        }
        call.completion.whenComplete { _, _ -> expiry.cancel(false) }
        return true
    }

    private fun sendStun(udp: UdpTransport) {
        udp.stunEndpoint?.let { udp.send(Wire.stun(options.group, options.token, rawId), it) }
    }

    /** Hole punching: ping every candidate of the first [MESH_PEERS] discovered peers. */
    private fun mesh(udp: UdpTransport) {
        if (state != State.RUNNING) return
        peers.groupBy { it.peerId }.values.take(MESH_PEERS).flatten().forEach { udp.ping(it) }
    }

    override fun close() {
        synchronized(lifecycle) {
            if (state == State.CLOSED) return
            state = State.CLOSED
            peers = emptyList()
            registered = false
        }
        budget.close()
        discovery?.close()
        maintenance?.shutdownNow()
        seeder?.close()
        transport?.close()
        try { maintenance?.awaitTermination(1500, TimeUnit.MILLISECONDS) }
        catch (_: InterruptedException) { Thread.currentThread().interrupt() }
    }

    private companion object {
        fun display(address: InetSocketAddress): String {
            val host = address.address?.let { normalizedAddress(it).hostAddress } ?: address.hostString
            return if (address.address is Inet6Address && ':' in host) "[$host]:${address.port}" else "$host:${address.port}"
        }
    }
}
