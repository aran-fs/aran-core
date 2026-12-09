package org.fos.aran

import java.util.Collections
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

class AranManifest internal constructor(
    entries: List<AranBlockEntry>,
    val blockSize: Int,
    val size: Long,
    internal val embeddedKey: String? = null,
    internal val keyWrap: AranKeyWrap? = null,
    val method: String
) {
    internal constructor(
        entries: List<AranBlockEntry>, blockSize: Int, size: Long,
        embeddedKey: String? = null, keyWrap: AranKeyWrap? = null
    ) : this(entries, blockSize, size, embeddedKey, keyWrap, "AES")

    val entries: List<AranBlockEntry> = Collections.unmodifiableList(ArrayList(entries))
    private val entryStarts: LongArray
    private val uniform: Boolean

    init {
        validatePlaintextSize(blockSize, parseMethod(method))
        formatCheck(entries.isNotEmpty() && entries.size <= AranLimits.MAX_ENTRIES, "Empty or excessive block_list")
        formatCheck(embeddedKey == null || keyWrap == null, "key and key_wrap are mutually exclusive")
        formatCheck(embeddedKey == null || encodeUtf8(embeddedKey).size <= AranLimits.MAX_KEY_BYTES, "Embedded key exceeds limit")
        val minDataSize = if (entries.size == 1) 0 else 1
        var allUniform = true
        val starts = LongArray(entries.size)
        var acc = 0L
        for ((index, entry) in entries.withIndex()) {
            normalizedHash(entry.hash)
            formatCheck(entry.offset in 0..blockSize, "Invalid entry offset")
            formatCheck(entry.dataSize in minDataSize..(blockSize - entry.offset), "Invalid data_size")
            formatCheck(!(entry.dataSize == 0 && entry.offset != 0), "Zero-data entry cannot have non-zero offset")
            if (index != entries.lastIndex && entry.dataSize != blockSize) {
                formatCheck(entry.offset > 0, "Short middle block")
                allUniform = false
            }
            starts[index] = acc
            acc += entry.dataSize.toLong()
        }
        entryStarts = starts
        uniform = allUniform
        formatCheck(size in 0..acc, "size exceeds available plaintext or is negative")
    }

    internal fun blockStart(index: Int): Long = entryStarts[index]

    internal fun locate(position: Long): Int {
        if (position <= 0L) return 0
        if (uniform) return minOf((position / blockSize).toInt(), entries.lastIndex)
        var lo = 0
        var hi = entryStarts.lastIndex
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            if (entryStarts[mid] <= position) lo = mid + 1 else hi = mid - 1
        }
        return hi.coerceAtLeast(0)
    }

    fun toJson(): String = buildJsonObject {
        put("block_list", JsonArray(entries.map {
            if (it.offset > 0) JsonPrimitive("${it.hash},${it.dataSize}@${it.offset}")
            else JsonPrimitive("${it.hash},${it.dataSize}")
        }))
        put("block_size", blockSize)
        put("method", method)
        put("size", size)
        embeddedKey?.let { put("key", it) }
        keyWrap?.let { put("key_wrap", it.toJson()) }
    }.toString()

    internal fun resolveKey(credentials: AranCredentials): ByteArray =
        credentials.key() ?: embeddedKey?.toByteArray(Charsets.UTF_8) ?: keyWrap?.unwrap(credentials) ?: AranCrypto.defaultKey()

    companion object {
        fun parse(json: String): AranManifest = parse(json, AranReadOptions())

        fun parse(json: String, readOptions: AranReadOptions): AranManifest {
            checkJsonBound(json)
            val root = try {
                Json.parseToJsonElement(json).objectValue("manifest")
            } catch (failure: SerializationException) {
                throw AranFormatException("Invalid manifest JSON", failure)
            }
            val method = readOptions.accept(root.string("method", "AES"))
            val blockSize = root.integer("block_size", AranLimits.DEFAULT_BLOCK_SIZE.toLong())
            formatCheck(blockSize in 1..AranLimits.MAX_BLOCK_BYTES.toLong(), "Invalid block_size")
            val records = root["block_list"] as? JsonArray ?: throw AranFormatException("Missing block_list array")
            formatCheck(records.isNotEmpty() && records.size <= AranLimits.MAX_ENTRIES, "Empty or excessive block_list")
            val entries = records.map { record ->
                if (record !is JsonPrimitive || !record.isString) throw AranFormatException("Invalid block record")
                val parts = record.content.split(',', limit = 2)
                formatCheck(parts.size == 2, "Invalid block record")
                val atParts = parts[1].trim().split('@')
                formatCheck(atParts.size <= 2, "Invalid block size@offset")
                formatCheck(atParts[0].isNotEmpty() && atParts[0].all { it in '0'..'9' }, "Invalid data_size")
                val dataSize = atParts[0].toIntOrNull() ?: throw AranFormatException("data_size exceeds limit")
                val offset = if (atParts.size == 2) {
                    formatCheck(atParts[1].isNotEmpty() && atParts[1].all { it in '0'..'9' }, "Invalid offset")
                    atParts[1].toIntOrNull() ?: throw AranFormatException("offset exceeds limit")
                } else 0
                AranBlockEntry(normalizedHash(parts[0]), dataSize, offset)
            }
            formatCheck(!(root.containsKey("key") && root.containsKey("key_wrap")), "key and key_wrap are mutually exclusive")
            return AranManifest(
                entries, blockSize.toInt(), root.integer("size", entries.sumOf { it.dataSize.toLong() }),
                if (root.containsKey("key")) root.string("key") else null,
                root["key_wrap"]?.let { AranKeyWrap.parse(it.objectValue("key_wrap")) }, method.wireName
            )
        }
    }
}
