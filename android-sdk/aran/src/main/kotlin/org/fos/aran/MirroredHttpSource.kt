package org.fos.aran

import java.io.IOException
import java.io.InterruptedIOException
import java.net.SocketTimeoutException
import java.net.URL

/** Tries each mirror before backing off, retaining the working mirror for subsequent blocks. */
class MirroredHttpSource(manifestUrls: List<URL>, private val options: AranHttpOptions) : BlockSource {
    private val urls = manifestUrls.toList()
    private val singleAttempt = options.copy(maxAttempts = 1)
    private val sources: List<HttpBlockSource>
    @Volatile private var preferred = 0

    init {
        require(urls.size in 1..4) { "One to four manifest mirrors are required" }
        urls.forEach(::validateHttpUrl)
        sources = urls.map { HttpBlockSource.fromManifestUrl(it, singleAttempt) }
    }

    fun readManifest(): AranManifest = attempt { index ->
        AranManifest.parse(decodeUtf8(httpGet(urls[index], AranLimits.MAX_MANIFEST_BYTES, singleAttempt)))
    }

    override fun fetch(hash: String, expectedSize: Int): ByteArray {
        val normalized = normalizedHash(hash)
        validateCiphertextSize(expectedSize)
        return attempt { index -> sources[index].fetch(normalized, expectedSize) }
    }

    /**
     * Prewarms caches along the path: HEAD `/meta/<SHA1>` with the same mirror
     * order and retry budget as [fetch]. Reads no body; throws when every round fails.
     */
    fun warm(hash: String) {
        val normalized = normalizedHash(hash)
        attempt { index -> sources[index].head(normalized) }
    }

    private fun <T> attempt(operation: (Int) -> T): T {
        val start = preferred
        val enabled = BooleanArray(urls.size) { true }
        var failure: IOException? = null
        for (round in 1..options.maxAttempts) {
            for (offset in urls.indices) {
                if (Thread.currentThread().isInterrupted) throw InterruptedIOException("Mirror fetch interrupted")
                val index = (start + offset) % urls.size
                if (!enabled[index]) continue
                try {
                    val result = operation(index)
                    preferred = index
                    return result
                } catch (error: IOException) {
                    if (error is InterruptedIOException && error !is SocketTimeoutException) throw error
                    failure = error
                    enabled[index] = retryableHttpFailure(error)
                }
            }
            if (round == options.maxAttempts || enabled.none { it }) break
            try {
                Thread.sleep(options.retryDelayMillis(round))
            } catch (error: InterruptedException) {
                Thread.currentThread().interrupt()
                throw InterruptedIOException("Mirror retry interrupted").apply { initCause(error) }
            }
        }
        throw checkNotNull(failure)
    }
}
