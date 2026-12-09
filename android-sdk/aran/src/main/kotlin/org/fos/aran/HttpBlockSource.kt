package org.fos.aran

import java.io.IOException
import java.io.InterruptedIOException
import java.net.HttpURLConnection
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.URL

class HttpBlockSource(blockBase: URL, private val options: AranHttpOptions = AranHttpOptions()) : BlockSource {
    private val base: URL
    init {
        validateHttpUrl(blockBase)
        base = URL(blockBase.toExternalForm().trimEnd('/') + "/")
    }

    override fun fetch(hash: String, expectedSize: Int): ByteArray {
        val normalized = normalizedHash(hash)
        validateCiphertextSize(expectedSize)
        return remoteAttempts(options) {
            val bytes = httpGet(URL(base, normalized), expectedSize, options, MAX_BLOCK_INITIAL_CAPACITY)
            AranCrypto.verify(bytes, normalized, expectedSize)
        }
    }

    /** HEAD the block once (no retries, no body); non-200 throws [AranHttpException]. */
    internal fun head(hash: String) {
        httpHead(URL(base, normalizedHash(hash)), options)
    }

    companion object {
        fun fromManifestUrl(url: URL, options: AranHttpOptions = AranHttpOptions()): HttpBlockSource {
            validateHttpUrl(url)
            return HttpBlockSource(URL(url, "/meta/"), options)
        }
    }
}

internal class HttpCancellation {
    private val lock = Any()
    private var cancelled = false
    private var active: HttpURLConnection? = null

    fun attach(connection: HttpURLConnection) {
        val disconnect = synchronized(lock) {
            if (cancelled) true else { active = connection; false }
        }
        if (disconnect) {
            connection.disconnect()
            throw InterruptedIOException("HTTP operation cancelled")
        }
    }

    fun detach(connection: HttpURLConnection) {
        synchronized(lock) { if (active === connection) active = null }
    }

    fun cancel() {
        val connection = synchronized(lock) {
            cancelled = true
            active.also { active = null }
        }
        connection?.disconnect()
    }
}

internal val currentHttpCancellation = ThreadLocal<HttpCancellation?>()

private const val MAX_ERROR_DRAIN_BYTES = 8192

internal fun drainErrorStream(connection: HttpURLConnection): Boolean {
    val error = try { connection.errorStream } catch (_: Exception) { return false } ?: return true
    return try {
        error.use { stream ->
            val buffer = ByteArray(1024)
            var remaining = MAX_ERROR_DRAIN_BYTES
            while (remaining > 0) {
                val read = stream.read(buffer, 0, minOf(buffer.size, remaining))
                if (read == -1) return true
                remaining -= read
            }
            stream.read() == -1
        }
    } catch (_: IOException) {
        false
    }
}

internal fun validateHttpUrl(url: URL) {
    require(url.protocol == "http" || url.protocol == "https") { "Only HTTP(S) URLs are supported" }
    require(url.host.isNotEmpty() && url.userInfo == null && url.query == null && url.ref == null) {
        "HTTP URLs must have a host and no credentials, query or fragment; supply secrets only through AranCredentials"
    }
}

internal fun httpGet(
    url: URL,
    limit: Int,
    options: AranHttpOptions,
    maxInitialCapacity: Int = MAX_UNTRUSTED_INITIAL_CAPACITY,
): ByteArray {
    val connection = url.openConnection() as HttpURLConnection
    val cancellation = currentHttpCancellation.get()
    cancellation?.attach(connection)
    var keepAlive = false
    try {
        connection.instanceFollowRedirects = false
        connection.connectTimeout = options.connectTimeoutMillis
        connection.readTimeout = options.readTimeoutMillis
        connection.useCaches = false
        connection.setRequestProperty("Accept-Encoding", "identity")
        val status = connection.responseCode
        if (status != HttpURLConnection.HTTP_OK) {
            keepAlive = drainErrorStream(connection)
            throw AranHttpException(status)
        }
        val contentLength = connection.contentLengthLong
        if (contentLength > limit) throw AranLimitException("HTTP body exceeds byte limit")
        val hint = if (contentLength in 1..limit) minOf(contentLength.toInt(), maxInitialCapacity) else -1
        val bytes = connection.inputStream.use { readBounded(it, limit, hint, maxInitialCapacity) }
        keepAlive = true
        return bytes
    } finally {
        cancellation?.detach(connection)
        if (!keepAlive) connection.disconnect()
    }
}

internal fun httpHead(url: URL, options: AranHttpOptions) {
    val connection = url.openConnection() as HttpURLConnection
    val cancellation = currentHttpCancellation.get()
    cancellation?.attach(connection)
    var keepAlive = false
    try {
        connection.instanceFollowRedirects = false
        connection.connectTimeout = options.connectTimeoutMillis
        connection.readTimeout = options.readTimeoutMillis
        connection.useCaches = false
        connection.requestMethod = "HEAD"
        connection.setRequestProperty("Accept-Encoding", "identity")
        val status = connection.responseCode
        if (status != HttpURLConnection.HTTP_OK) {
            keepAlive = drainErrorStream(connection)
            throw AranHttpException(status)
        }
        try { connection.inputStream?.close() } catch (_: IOException) {}
        keepAlive = true
    } finally {
        cancellation?.detach(connection)
        if (!keepAlive) connection.disconnect()
    }
}

internal fun <Result> remoteAttempts(options: AranHttpOptions, operation: () -> Result): Result {
    for (attempt in 1..options.maxAttempts) {
        if (Thread.currentThread().isInterrupted) throw InterruptedIOException("HTTP operation interrupted")
        try {
            return operation()
        } catch (failure: IOException) {
            if (!retryableHttpFailure(failure) || attempt == options.maxAttempts) throw failure
            try {
                Thread.sleep(options.retryDelayMillis(attempt))
            } catch (interrupted: InterruptedException) {
                Thread.currentThread().interrupt()
                throw InterruptedIOException("HTTP retry interrupted").apply { initCause(interrupted) }
            }
        }
    }
    error("Validated maxAttempts must be positive")
}

internal fun retryableHttpFailure(failure: IOException): Boolean = when (failure) {
    // Some CDN block gateways return 554 for temporary upstream failures.
    is AranHttpException -> when (failure.statusCode) {
        408, 429, 500, 502, 503, 504, 520, 521, 522, 523, 524, 554 -> true
        else -> false
    }
    is AranIntegrityException, is SocketTimeoutException, is SocketException,
    is java.net.UnknownHostException, is java.io.EOFException -> true
    else -> false
}
