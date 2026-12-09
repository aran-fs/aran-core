package org.fos.aran

import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

private val INTEGER_REGEX = Regex("-?(0|[1-9][0-9]*)")

internal fun JsonObject.string(name: String, default: String? = null): String {
    val value = this[name] ?: return default ?: throw AranFormatException("Missing $name")
    if (value !is JsonPrimitive || !value.isString) throw AranFormatException("Invalid string $name")
    return value.content
}

internal fun JsonObject.integer(name: String, default: Long? = null): Long {
    val value = this[name] ?: return default ?: throw AranFormatException("Missing $name")
    if (value !is JsonPrimitive || value.isString || !INTEGER_REGEX.matches(value.content)) {
        throw AranFormatException("Invalid integer $name")
    }
    return value.content.toLongOrNull() ?: throw AranFormatException("Integer out of range: $name")
}

internal fun JsonElement.objectValue(name: String): JsonObject =
    this as? JsonObject ?: throw AranFormatException("Invalid object $name")

internal fun decodeUtf8(bytes: ByteArray): String = try {
    Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
} catch (failure: java.nio.charset.CharacterCodingException) {
    throw AranFormatException("Invalid UTF-8", failure)
}

internal fun encodeUtf8(text: String): ByteArray = try {
    val encoded = Charsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(text))
    ByteArray(encoded.remaining()).also { encoded.get(it) }
} catch (failure: java.nio.charset.CharacterCodingException) {
    throw AranFormatException("Invalid UTF-16 text", failure)
}

internal fun checkJsonBound(json: String) {
    val len = json.length
    formatCheck(len <= AranLimits.MAX_MANIFEST_BYTES, "Manifest exceeds byte limit")
    var utf8Bytes = 0
    var depth = 0
    var quoted = false
    var escaped = false
    var tokens = 0
    var i = 0
    while (i < len) {
        val character = json[i]
        val code = character.code
        when {
            code < 0x80 -> utf8Bytes += 1
            code < 0x800 -> utf8Bytes += 2
            code in 0xD800..0xDBFF && i + 1 < len && json[i + 1].code in 0xDC00..0xDFFF -> {
                utf8Bytes += 4
                // Low surrogate cannot be a JSON syntax delimiter; skip it after counting the pair.
                if (quoted && escaped) escaped = false
                i++
            }
            else -> utf8Bytes += 3
        }
        formatCheck(utf8Bytes <= AranLimits.MAX_MANIFEST_BYTES, "Manifest exceeds byte limit")
        if (quoted) {
            when {
                escaped -> escaped = false
                character == '\\' -> escaped = true
                character == '"' -> quoted = false
            }
        } else {
            when (character) {
                '"' -> { quoted = true; tokens++ }
                '{', '[' -> {
                    depth++
                    tokens++
                    formatCheck(depth <= 32, "Manifest nesting exceeds limit")
                }
                '}', ']' -> depth--
                ',' -> tokens++
            }
            formatCheck(tokens <= 450_000, "Manifest token count exceeds limit")
        }
        i++
    }
}
