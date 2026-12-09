package org.fos.aran

import java.io.File
import java.io.IOException
import java.io.InterruptedIOException
import java.io.OutputStream
import java.net.SocketTimeoutException
import java.net.URL
import java.nio.file.Files

class AranReader(
    val manifest: AranManifest,
    private val source: BlockSource,
    credentials: AranCredentials = AranCredentials(),
    readOptions: AranReadOptions
) {
    constructor(manifest: AranManifest, source: BlockSource, credentials: AranCredentials = AranCredentials()) :
        this(manifest, source, credentials, AranReadOptions())

    private val method = readOptions.accept(manifest.method)
    private val key = manifest.resolveKey(credentials)
    private val cipher = AranCipher(method, key, false)
    private val ciphertextSizes = cipher.ciphertextSizes(manifest.blockSize)
    private val maxCachedBlocks = if (manifest.blockSize <= MAX_CACHED_BYTES) {
        minOf(MAX_CACHED_BLOCKS, MAX_CACHED_BYTES / manifest.blockSize)
    } else 0
    private val cacheLock = Any()
    private val blockCache = if (maxCachedBlocks > 0) {
        object : LinkedHashMap<String, ByteArray>(maxCachedBlocks + 1, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, ByteArray>): Boolean =
                size > maxCachedBlocks
        }
    } else null

    fun readRange(offset: Long, length: Int): ByteArray {
        require(offset >= 0) { "Negative offset" }
        require(length in 0..AranLimits.MAX_RANGE_BYTES) { "Range length outside SDK limit" }
        if (offset >= manifest.size || length == 0) return byteArrayOf()
        val count = minOf(length.toLong(), manifest.size - offset).toInt()
        val output = ByteArray(count)
        var position = offset
        var copied = 0
        var index = manifest.locate(position)
        while (copied < count && index < manifest.entries.size) {
            val entry = manifest.entries[index]
            val start = manifest.blockStart(index)
            val within = (position - start).toInt()
            val avail = minOf(entry.dataSize.toLong(), manifest.size - start).toInt()
            if (within < avail) {
                val plaintext = cachedPlaintext(index)
                if (entry.offset + avail > plaintext.size) {
                    throw AranFormatException("Decrypted block length smaller than packed extent")
                }
                val take = minOf(count - copied, avail - within)
                plaintext.copyInto(output, copied, entry.offset + within, entry.offset + within + take)
                copied += take
                position += take.toLong()
            }
            index++
        }
        return output
    }

    fun copyTo(output: OutputStream): Long {
        var copied = 0L
        for ((index, entry) in manifest.entries.withIndex()) {
            if (copied == manifest.size) break
            val count = minOf(entry.dataSize.toLong(), manifest.size - copied).toInt()
            if (count > 0) {
                val plaintext = plaintext(index)
                if (entry.offset + count > plaintext.size) {
                    throw AranFormatException("Decrypted block length smaller than packed extent")
                }
                output.write(plaintext, entry.offset, count)
                copied += count.toLong()
            }
        }
        return copied
    }

    /**
     * Fetches and verifies block [index] through the source without decrypting it,
     * so a caching [BlockSource] can be filled ahead of playback. Thread-safe as
     * long as the source is.
     */
    @Throws(IOException::class)
    fun prefetch(index: Int) {
        require(index in manifest.entries.indices) { "Block index outside manifest" }
        ciphertext(index)
    }

    private fun cachedPlaintext(index: Int): ByteArray {
        val cache = blockCache ?: return plaintext(index)
        val hash = manifest.entries[index].hash
        synchronized(cacheLock) { cache[hash] }?.let { return it }
        val decrypted = plaintext(index)
        synchronized(cacheLock) { cache[hash] = decrypted }
        return decrypted
    }

    private fun plaintext(index: Int): ByteArray = cipher.decrypt(ciphertext(index), manifest.blockSize)

    private fun ciphertext(index: Int): ByteArray {
        val entry = manifest.entries[index]
        var lastFailure: IOException? = null
        for (expectedSize in ciphertextSizes) {
            try {
                if (Thread.currentThread().isInterrupted) throw InterruptedIOException("Block fetch interrupted")
                val bytes = source.fetch(entry.hash, expectedSize)
                return if (isSelfVerifying(source)) bytes else AranCrypto.verify(bytes, entry.hash, expectedSize)
            } catch (failure: IOException) {
                if (failure is InterruptedIOException && failure !is SocketTimeoutException) throw failure
                lastFailure = failure
            }
        }
        throw checkNotNull(lastFailure)
    }

    companion object {
        private const val MAX_CACHED_BLOCKS = 4
        private const val MAX_CACHED_BYTES = 16 * 1024 * 1024

        fun openLocal(file: File, source: BlockSource, credentials: AranCredentials = AranCredentials()): AranReader =
            openLocal(file, source, credentials, AranReadOptions())

        fun openLocal(
            file: File, source: BlockSource, credentials: AranCredentials = AranCredentials(), readOptions: AranReadOptions
        ): AranReader {
            val path = file.toPath()
            val fileSize = Files.size(path)
            if (fileSize > AranLimits.MAX_MANIFEST_BYTES) throw AranLimitException("Input exceeds byte limit")
            val bytes = Files.newInputStream(path).use {
                readBounded(it, AranLimits.MAX_MANIFEST_BYTES, fileSize.toInt())
            }
            return AranReader(AranManifest.parse(decodeUtf8(bytes), readOptions), source, credentials, readOptions)
        }

        fun openHttp(
            url: URL,
            credentials: AranCredentials = AranCredentials(),
            options: AranHttpOptions = AranHttpOptions()
        ): AranReader = openHttp(url, credentials, options, AranReadOptions())

        fun openHttp(
            url: URL,
            credentials: AranCredentials = AranCredentials(),
            options: AranHttpOptions = AranHttpOptions(),
            readOptions: AranReadOptions
        ): AranReader {
            validateHttpUrl(url)
            val bytes = remoteAttempts(options) { httpGet(url, AranLimits.MAX_MANIFEST_BYTES, options) }
            return AranReader(AranManifest.parse(decodeUtf8(bytes), readOptions),
                HttpBlockSource.fromManifestUrl(url, options), credentials, readOptions)
        }
    }
}
