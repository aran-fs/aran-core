package org.fos.aran.internal.p2p

import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress

/** IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are treated as their IPv4 form. */
internal fun normalizedAddress(address: InetAddress): InetAddress {
    if (address is Inet6Address) {
        val bytes = address.address
        if ((0 until 10).all { bytes[it] == 0.toByte() } && bytes[10] == 0xff.toByte() && bytes[11] == 0xff.toByte()) {
            return InetAddress.getByAddress(bytes.copyOfRange(12, 16))
        }
    }
    return address
}

/**
 * Seeding classification (shared spec D): 10/8, 172.16/12, 192.168/16, 169.254/16, fc00::/7,
 * fe80::/10 and loopback are LAN; everything else, including 100.64/10, is WAN.
 */
internal fun isLanAddress(address: InetAddress): Boolean {
    val normalized = normalizedAddress(address)
    val bytes = normalized.address
    fun octet(index: Int) = bytes[index].toInt() and 255
    return if (normalized is Inet4Address) {
        octet(0) == 10 || (octet(0) == 172 && octet(1) in 16..31) || (octet(0) == 192 && octet(1) == 168) ||
            (octet(0) == 169 && octet(1) == 254) || octet(0) == 127
    } else {
        (octet(0) and 0xfe) == 0xfc || (octet(0) == 0xfe && (octet(1) and 0xc0) == 0x80) || normalized.isLoopbackAddress
    }
}

/**
 * Host candidates without sending packets: connecting a UDP socket only selects the route,
 * and the bound local address is the interface the OS would use towards the public internet.
 */
internal fun hostCandidates(port: Int): List<String> {
    val probes = listOf(InetSocketAddress("8.8.8.8", 80), InetSocketAddress("2001:4860:4860::8888", 80))
    val found = linkedSetOf<String>()
    for (target in probes) {
        if (target.isUnresolved) continue
        try {
            DatagramSocket().use { socket ->
                socket.connect(target)
                val local = socket.localAddress ?: return@use
                if (local.isLoopbackAddress || local.isAnyLocalAddress || local.isMulticastAddress) return@use
                val host = normalizedAddress(local).hostAddress ?: return@use
                if ('%' in host) return@use
                found.add(if (':' in host) "[$host]:$port" else "$host:$port")
            }
        } catch (_: Exception) {
            // No route for this family.
        }
    }
    return found.take(8)
}
