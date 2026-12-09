package org.fos.aran

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/** One peer's share of verified P2P downloads. [id8] is the first 8 characters of its id or static address. */
class P2pPeerStat(val id8: String, val address: String, val bytes: Long, val rttMs: Int?)

/**
 * Thread-safe P2P counters. Pass one instance to every [AranP2pOptions] and [RaceBlockSource] of a
 * process to aggregate across sessions; sources never reset it. [lastError] only ever holds the
 * SDK's own fixed failure strings, never discovery URLs or tokens.
 */
class P2pStats {
    private val p2pBlockCount = AtomicLong()
    private val p2pByteCount = AtomicLong()
    private val httpBlockCount = AtomicLong()
    private val httpByteCount = AtomicLong()
    private val raceP2p = AtomicLong()
    private val raceHttp = AtomicLong()
    private val uploadedLan = AtomicLong()
    private val uploadedWan = AtomicLong()
    private class Peer(val id8: String) {
        @Volatile var address = ""
        val bytes = AtomicLong()
        @Volatile var rttMs: Int? = null
    }
    private val peers = ConcurrentHashMap<String, Peer>()

    val p2pBlocks: Long get() = p2pBlockCount.get()
    val p2pBytes: Long get() = p2pByteCount.get()
    val httpBlocks: Long get() = httpBlockCount.get()
    val httpBytes: Long get() = httpByteCount.get()
    val raceP2pWins: Long get() = raceP2p.get()
    val raceHttpWins: Long get() = raceHttp.get()
    val uploadedLanBytes: Long get() = uploadedLan.get()
    val uploadedWanBytes: Long get() = uploadedWan.get()
    @Volatile var lastError: String? = null
        internal set

    /** Counts one verified block fetched over HTTP outside a [RaceBlockSource] (which counts its own). */
    fun recordHttp(bytes: Int) {
        httpBlockCount.incrementAndGet()
        httpByteCount.addAndGet(bytes.toLong())
    }

    internal fun recordP2p(bytes: Int) {
        p2pBlockCount.incrementAndGet()
        p2pByteCount.addAndGet(bytes.toLong())
    }

    internal fun recordRace(p2pWon: Boolean) {
        (if (p2pWon) raceP2p else raceHttp).incrementAndGet()
    }

    internal fun recordUpload(bytes: Int, lan: Boolean) {
        (if (lan) uploadedLan else uploadedWan).addAndGet(bytes.toLong())
    }

    internal fun recordPeer(key: String, address: String, bytes: Long, rttMs: Int?) {
        val peer = peers.computeIfAbsent(key) { Peer(it.take(8)) }
        peer.address = address
        peer.bytes.addAndGet(bytes)
        if (rttMs != null) peer.rttMs = rttMs
        if (peers.size > MAX_PEERS) {
            peers.entries.filter { it.key != key }.minByOrNull { it.value.bytes.get() }?.let { peers.remove(it.key, it.value) }
        }
    }

    /** Peers by downloaded bytes, largest first. */
    @JvmOverloads
    fun topPeers(limit: Int = 5): List<P2pPeerStat> = peers.values
        .map { P2pPeerStat(it.id8, it.address, it.bytes.get(), it.rttMs) }
        .sortedByDescending { it.bytes }
        .take(limit)

    private companion object { const val MAX_PEERS = 256 }
}
