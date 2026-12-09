package org.fos.aran.internal.p2p

internal data class Packet(val type: Int, val requestId: Int, val group: String = "", val payload: ByteArray)

internal object Wire {
    const val FRAGMENT_BYTES = 1400
    const val MAX_DATAGRAM = 1456
    const val ALL = 65535
    private fun grouped(type: Int) = type == 1 || type == 2 || type == 16

    fun encode(packet: Packet): ByteArray {
        val isGrouped = grouped(packet.type)
        val group = if (isGrouped) packet.group.toByteArray(Charsets.UTF_8) else null
        if (group != null) require(group.size <= 255)
        val size = 12 + packet.payload.size + if (group != null) 1 + group.size else 0
        val out = ByteArray(size)
        out[0] = 0xad.toByte()
        out[1] = 0xad.toByte()
        out[2] = 1
        out[3] = packet.type.toByte()
        putIntLE(out, 4, packet.requestId)
        var pos = 8
        if (group != null) {
            out[pos++] = group.size.toByte()
            group.copyInto(out, pos)
            pos += group.size
        }
        putIntLE(out, pos, packet.payload.size)
        pos += 4
        packet.payload.copyInto(out, pos)
        return out
    }

    /** Single-buffer type 3 (BLOCK_REQUEST) encoder: 12-byte header + 40-byte ASCII hash + 2-byte LE index. */
    fun encodeRequest(requestId: Int, hashBytes: ByteArray, index: Int): ByteArray {
        val out = ByteArray(54)
        out[0] = 0xad.toByte()
        out[1] = 0xad.toByte()
        out[2] = 1
        out[3] = 3
        putIntLE(out, 4, requestId)
        putIntLE(out, 8, 42)
        hashBytes.copyInto(out, 12, 0, 40)
        putShortLE(out, 52, index)
        return out
    }

    /** Single-buffer type 4 (BLOCK_FRAGMENT) encoder: 12-byte header + 40-byte hash + index + total + fragment data. */
    fun encodeFragment(
        requestId: Int,
        hashBytes: ByteArray,
        index: Int,
        total: Int,
        block: ByteArray,
        blockOffset: Int,
        length: Int,
    ): ByteArray {
        val out = ByteArray(56 + length)
        out[0] = 0xad.toByte()
        out[1] = 0xad.toByte()
        out[2] = 1
        out[3] = 4
        putIntLE(out, 4, requestId)
        putIntLE(out, 8, 44 + length)
        hashBytes.copyInto(out, 12, 0, 40)
        putShortLE(out, 52, index)
        putShortLE(out, 54, total)
        block.copyInto(out, 56, blockOffset, blockOffset + length)
        return out
    }

    /** Single-buffer type 5 (BLOCK_ABSENT) encoder: 12-byte header + 40-byte ASCII hash. */
    fun encodeAbsent(requestId: Int, hashBytes: ByteArray, offset: Int = 0): ByteArray {
        val out = ByteArray(52)
        out[0] = 0xad.toByte()
        out[1] = 0xad.toByte()
        out[2] = 1
        out[3] = 5
        putIntLE(out, 4, requestId)
        putIntLE(out, 8, 40)
        hashBytes.copyInto(out, 12, offset, offset + 40)
        return out
    }

    fun decode(bytes: ByteArray, length: Int = bytes.size): Packet? {
        if (length !in 12..MAX_DATAGRAM || bytes[0] != 0xad.toByte() ||
            bytes[1] != 0xad.toByte() || bytes[2] != 1.toByte()) return null
        val type = bytes[3].toInt() and 255
        when (type) {
            1, 2, 3, 4, 5, 16 -> Unit
            else -> return null
        }
        val requestId = intLE(bytes, 4)
        var pos = 8
        var group = ""
        if (grouped(type)) {
            if (pos >= length) return null
            val groupLen = bytes[pos++].toInt() and 255
            if (length - pos < groupLen + 4) return null
            val raw = bytes.copyOfRange(pos, pos + groupLen)
            pos += groupLen
            group = raw.toString(Charsets.UTF_8)
            if (!group.toByteArray(Charsets.UTF_8).contentEquals(raw)) return null
        }
        if (length - pos < 4) return null
        val size = intLE(bytes, pos)
        pos += 4
        if (size != length - pos) return null
        return Packet(type, requestId, group, bytes.copyOfRange(pos, pos + size))
    }

    fun isAsciiHex40(bytes: ByteArray, offset: Int = 0): Boolean {
        if (bytes.size - offset < 40) return false
        for (i in offset until offset + 40) {
            val b = bytes[i].toInt()
            val hex = (b in '0'.code..'9'.code) || (b in 'A'.code..'F'.code) || (b in 'a'.code..'f'.code)
            if (!hex) return false
        }
        return true
    }

    fun request(hash: String, index: Int): ByteArray {
        val out = ByteArray(42)
        hash.toByteArray(Charsets.US_ASCII).copyInto(out, 0, 0, 40)
        putShortLE(out, 40, index)
        return out
    }

    fun ushort(bytes: ByteArray, offset: Int): Int =
        (bytes[offset].toInt() and 255) or ((bytes[offset + 1].toInt() and 255) shl 8)

    fun stun(group: String, token: String, peerId: ByteArray): ByteArray {
        val groupBytes = group.toByteArray(Charsets.UTF_8)
        val tokenBytes = token.toByteArray(Charsets.UTF_8)
        return byteArrayOf(0xad.toByte(), 0xad.toByte(), 2, 6, groupBytes.size.toByte()) +
            groupBytes + byteArrayOf(tokenBytes.size.toByte()) + tokenBytes + byteArrayOf(16) + peerId
    }

    fun stunAddress(bytes: ByteArray, length: Int = bytes.size): String? {
        if (length < 5 || bytes[0] != 0xad.toByte() || bytes[1] != 0xad.toByte() ||
            bytes[2] != 2.toByte() || bytes[3] != 7.toByte()) return null
        val addrLen = bytes[4].toInt() and 255
        if (length != 5 + addrLen) return null
        return String(bytes, 5, addrLen, Charsets.US_ASCII)
    }

    private fun intLE(bytes: ByteArray, offset: Int): Int =
        (bytes[offset].toInt() and 255) or
            ((bytes[offset + 1].toInt() and 255) shl 8) or
            ((bytes[offset + 2].toInt() and 255) shl 16) or
            ((bytes[offset + 3].toInt() and 255) shl 24)

    private fun putIntLE(bytes: ByteArray, offset: Int, value: Int) {
        bytes[offset] = value.toByte()
        bytes[offset + 1] = (value ushr 8).toByte()
        bytes[offset + 2] = (value ushr 16).toByte()
        bytes[offset + 3] = (value ushr 24).toByte()
    }

    private fun putShortLE(bytes: ByteArray, offset: Int, value: Int) {
        bytes[offset] = value.toByte()
        bytes[offset + 1] = (value ushr 8).toByte()
    }
}
