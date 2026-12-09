package org.fos.aran

import java.io.IOException
import java.net.InetSocketAddress
import java.net.URL

/**
 * - [LOOKUP_ONLY]: read peers, never register (metastore groups).
 * - [REGISTERED]: register, heartbeat, STUN and mesh pings; start fails when registration fails.
 * - [MEMBER]: like [REGISTERED], but start never fails on discovery: registration is retried with
 *   30 s .. 5 min backoff while static peers and HTTP keep working.
 */
enum class P2pDiscoveryMode { LOOKUP_ONLY, REGISTERED, MEMBER }

/**
 * Seeding policy. Nothing is served without a [P2pBlockStore]. LAN requesters are served while
 * [enabled]; WAN requesters only when [wan] is also on and their address answered one of our pings
 * in the last 10 minutes. [wanLimitBytesPerSecond] paces WAN uploads (0 = unlimited).
 */
class P2pSeeding @JvmOverloads constructor(
    val enabled: Boolean = true,
    val wan: Boolean = false,
    val wanLimitBytesPerSecond: Long = DEFAULT_WAN_LIMIT,
) {
    init { require(wanLimitBytesPerSecond >= 0) { "WAN upload limit must not be negative" } }

    companion object { const val DEFAULT_WAN_LIMIT = 1024L * 1024 }
}

/**
 * Verified ciphertext blocks this node may serve. Called on a seeding worker, never on the UDP
 * receive thread; return null when the block is not held. Returned bytes are re-verified.
 */
fun interface P2pBlockStore {
    @Throws(IOException::class)
    fun get(hash: String): ByteArray?
}

/**
 * Blocking native UDP consumer configuration. No discovery server is contacted implicitly.
 * Group and token are separate values; tokens protect discovery, not UDP transport. Registered
 * STUN transmits the token in plaintext. UDP peers are not authenticated; NAT reachability varies.
 * LOOKUP_ONLY must be used for metastore groups: registration changes their placement membership.
 * Static UDP peers must already be resolved; discovered peer candidates remain numeric. Discovery
 * and STUN server hostnames resolve only on two process-shared daemon workers, never during fetch.
 * DNS/HTTP may outlive a cancelled wait; occupied workers are not replaced and excess work fails.
 * HTTPS retains normal hostname/certificate verification. Reopen after an Android network change.
 * [timeoutMillis] bounds one block fetch (the shared spec's MAX_FETCH is 60 s); [stats] may be
 * shared between sources; [blockStore] enables seeding under [seeding] (changeable at runtime).
 */
class AranP2pOptions @JvmOverloads constructor(
    val group: String,
    val discoveryUrl: URL? = null,
    val mode: P2pDiscoveryMode = P2pDiscoveryMode.LOOKUP_ONLY,
    val token: String = "",
    staticPeers: List<InetSocketAddress> = emptyList(),
    val bindPort: Int = 0,
    val timeoutMillis: Int = 5000,
    val discoveryTimeoutMillis: Int = 5000,
    val stats: P2pStats = P2pStats(),
    val blockStore: P2pBlockStore? = null,
    val seeding: P2pSeeding = P2pSeeding(),
) {
    val staticPeers: List<InetSocketAddress> = staticPeers.toList()

    init {
        require(group.toByteArray(Charsets.UTF_8).size in 1..255) { "Group must contain 1..255 UTF-8 bytes" }
        require(token.toByteArray(Charsets.UTF_8).size <= 255) { "Token exceeds wire limit" }
        require(bindPort in 0..65535)
        require(timeoutMillis in 1..120000 && discoveryTimeoutMillis in 1..10000)
        require(staticPeers.size <= 1000)
        require(staticPeers.all { !it.isUnresolved && it.port in 1..65535 &&
            !it.address.isAnyLocalAddress && !it.address.isMulticastAddress })
        require(discoveryUrl != null || staticPeers.isNotEmpty()) { "Configure discovery or static peers" }
        discoveryUrl?.let(::validateHttpUrl)
    }
}
