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

    init {
        validatePlaintextSize(blockSize, parseMethod(method))
        formatCheck(entries.isNotEmpty() && entries.size <= AranLimits.MAX_ENTRIES, "Empty or excessive block_list")
        formatCheck(embeddedKey == null || keyWrap == null, "key and key_wrap are mutually exclusive")
        formatCheck(embeddedKey == null || encodeUtf8(embeddedKey).size <= AranLimits.MAX_KEY_BYTES, "Embedded key exceeds limit")
        val minDataSize = if (entries.size == 1) 0 else 1
        for ((index, entry) in entries.withIndex()) {
            normalizedHash(entry.hash)
            formatCheck(entry.dataSize in minDataSize..blockSize, "Invalid data_size")
            formatCheck(index == entries.lastIndex || entry.dataSize == blockSize, "Short middle block")
        }
        val available = entries.sumOf { it.dataSize.toLong() }
        formatCheck(size in 0..available, "size exceeds available plaintext or is negative")
    }

    fun toJson(): String = buildJsonObject {
        put("block_list", JsonArray(entries.map { JsonPrimitive("${it.hash},${it.dataSize}") }))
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
                formatCheck(parts[1].isNotEmpty() && parts[1].all { it in '0'..'9' }, "Invalid data_size")
                val dataSize = parts[1].toIntOrNull() ?: throw AranFormatException("data_size exceeds limit")
                AranBlockEntry(normalizedHash(parts[0]), dataSize)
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
