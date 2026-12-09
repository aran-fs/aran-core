package org.fos.aran

import java.io.File
import kotlin.system.exitProcess

object InteropMain {
    private val usage = """
        read manifest pool output keyHexOrDash passwordOrDash [allowedMethodsCsv]
        write input manifest pool blockSize keyHexOrDash embeddingMode passwordOrDash [method]
        method defaults to AES; allowedMethodsCsv defaults to AES.
        embeddingMode: none|plain|wrapped; '-' means absent; empty arguments remain empty.
    """.trimIndent()

    @JvmStatic fun main(arguments: Array<String>) {
        if (arguments.contentEquals(arrayOf("--help"))) {
            println(usage)
            return
        }
        try {
            when (arguments.firstOrNull()) {
                "read" -> {
                    require(arguments.size in 6..7) { usage }
                    val credentials = AranCredentials(key(arguments[4]), optional(arguments[5]))
                    val policy = arguments.getOrNull(6)?.let { csv ->
                        AranReadOptions(csv.split(',').map { parseMethod(it) }.toSet())
                    } ?: AranReadOptions()
                    val reader = AranReader.openLocal(File(arguments[1]), LocalBlockStore(File(arguments[2])), credentials, policy)
                    File(arguments[3]).outputStream().use { reader.copyTo(it) }
                    println("read ${reader.manifest.size} bytes")
                }
                "write" -> {
                    require(arguments.size in 8..9) { usage }
                    val embedding = when (arguments[6]) {
                        "none" -> KeyEmbedding.NONE
                        "plain" -> KeyEmbedding.PLAIN
                        "wrapped" -> KeyEmbedding.WRAPPED
                        else -> throw IllegalArgumentException("Invalid embeddingMode")
                    }
                    val writer = AranWriter(LocalBlockStore(File(arguments[3])),
                        AranCredentials(key(arguments[5]), optional(arguments[7])),
                        AranEncodingOptions(arguments.getOrNull(8)?.let { parseMethod(it) } ?: AranMethod.AES,
                            arguments[4].toInt(), embedding))
                    val manifest = File(arguments[1]).inputStream().use { writer.write(it, File(arguments[2])) }
                    println("wrote ${manifest.size} bytes in ${manifest.entries.size} blocks")
                }
                else -> throw IllegalArgumentException(usage)
            }
        } catch (failure: Exception) {
            System.err.println("${failure.javaClass.simpleName}: ${failure.message}")
            exitProcess(1)
        }
    }

    private fun optional(value: String): String? = value.takeUnless { it == "-" }
    private fun key(value: String): ByteArray? {
        if (value == "-") return null
        require(value.length % 2 == 0 && value.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) { "Invalid hex key" }
        return value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    }
}
