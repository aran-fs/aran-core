package org.fos.aran.internal.p2p

import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.UnknownHostException

internal data class PeerEndpoint(val address: InetSocketAddress, val peerId: String? = null)

internal fun numericAddress(host: String): InetAddress? {
    if (host.length > 64) return null
    val ipv4 = host.split('.')
    if (ipv4.size == 4 && ipv4.all { part -> part.isNotEmpty() && part.length <= 3 &&
            part.all { it in '0'..'9' } && part.toInt() in 0..255 }) {
        return InetAddress.getByAddress(ipv4.map { it.toInt().toByte() }.toByteArray())
    }
    if (':' !in host || host.any { it !in "0123456789abcdefABCDEF:." }) return null
    return try { InetAddress.getByName(host) } catch (_: UnknownHostException) { null }
}

internal fun numericEndpoint(text: String): InetSocketAddress? {
    if (text.length > 72) return null
    val separator = text.lastIndexOf(':')
    if (separator < 1) return null
    val port = text.substring(separator + 1).toIntOrNull() ?: return null
    if (port !in 1..65535) return null
    val host = text.substring(0, separator)
    if (':' in host && !(host.startsWith('[') && host.endsWith(']'))) return null
    val address = numericAddress(host.removeSurrounding("[", "]")) ?: return null
    if (address.isAnyLocalAddress || address.isMulticastAddress) return null
    return InetSocketAddress(address, port)
}
