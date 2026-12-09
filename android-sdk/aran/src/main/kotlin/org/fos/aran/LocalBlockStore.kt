package org.fos.aran

import java.io.File
import java.io.IOException
import java.nio.file.Files

class LocalBlockStore(val directory: File) : BlockSource {
    init { Files.createDirectories(directory.toPath()) }

    override fun fetch(hash: String, expectedSize: Int): ByteArray {
        val normalized = normalizedHash(hash)
        validateCiphertextSize(expectedSize)
        val path = File(directory, normalized).toPath()
        val fileSize = Files.size(path)
        if (fileSize > expectedSize) throw AranLimitException("Input exceeds byte limit")
        val bytes = Files.newInputStream(path).use { readBounded(it, expectedSize, fileSize.toInt()) }
        return AranCrypto.verify(bytes, normalized, expectedSize)
    }

    fun put(ciphertext: ByteArray): String {
        validateCiphertextSize(ciphertext.size)
        return putOwned(ciphertext.copyOf())
    }

    internal fun putOwned(ciphertext: ByteArray): String {
        validateCiphertextSize(ciphertext.size)
        val hash = AranCrypto.hash(ciphertext)
        val target = File(directory, hash)
        if (!hasValidBlock(target, hash, ciphertext.size)) atomicPublish(target, ciphertext)
        return hash
    }

    private fun hasValidBlock(file: File, hash: String, expectedSize: Int): Boolean {
        val path = file.toPath()
        val size = try {
            if (!Files.isRegularFile(path)) return false
            Files.size(path)
        } catch (_: IOException) {
            return false
        }
        if (size != expectedSize.toLong()) return false
        return try {
            val digest = AranCrypto.sha1Digest()
            val buffer = ByteArray(minOf(expectedSize, 8192))
            var total = 0L
            Files.newInputStream(path).use { input ->
                while (true) {
                    val count = input.read(buffer)
                    if (count == -1) break
                    total += count
                    if (total > expectedSize) return false
                    digest.update(buffer, 0, count)
                }
            }
            total == expectedSize.toLong() && AranCrypto.hexOf(digest.digest()) == hash
        } catch (_: IOException) {
            false
        }
    }
}
