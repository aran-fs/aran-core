package org.fos.aran

import java.io.IOException
import java.io.InterruptedIOException
import java.net.SocketTimeoutException

fun interface BlockSource {
    /** Declared so Java implementations (for example app-side caches) may throw [IOException]. */
    @Throws(IOException::class)
    fun fetch(hash: String, expectedSize: Int): ByteArray
}

/**
 * True for built-in final [BlockSource] implementations that always validate exact ciphertext
 * size and SHA-1 before returning bytes. External [BlockSource] implementations are always
 * verified by callers.
 */
internal fun isSelfVerifying(source: BlockSource): Boolean = when (source) {
    is HttpBlockSource,
    is LocalBlockStore,
    is MirroredHttpSource,
    is P2pBlockSource,
    is RaceBlockSource,
    is FallbackBlockSource -> true
    else -> false
}

class FallbackBlockSource(sources: List<BlockSource>) : BlockSource {
    private val sources = sources.toList()
    init { require(sources.isNotEmpty()) { "At least one block source is required" } }

    override fun fetch(hash: String, expectedSize: Int): ByteArray {
        val normalized = normalizedHash(hash)
        validateCiphertextSize(expectedSize)
        var lastFailure: IOException? = null
        for (source in sources) {
            if (Thread.currentThread().isInterrupted) throw InterruptedIOException("Block fetch interrupted")
            try {
                val bytes = source.fetch(normalized, expectedSize)
                return if (isSelfVerifying(source)) bytes else AranCrypto.verify(bytes, normalized, expectedSize)
            } catch (failure: IOException) {
                if (failure is InterruptedIOException && failure !is SocketTimeoutException) throw failure
                lastFailure = failure
            }
        }
        throw checkNotNull(lastFailure)
    }
}
