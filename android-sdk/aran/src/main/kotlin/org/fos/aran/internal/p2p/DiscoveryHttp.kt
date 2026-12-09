package org.fos.aran.internal.p2p

import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import org.fos.aran.AranP2pOptions
import org.fos.aran.MAX_UNTRUSTED_INITIAL_CAPACITY
import org.fos.aran.checkJsonBound
import org.fos.aran.decodeUtf8
import org.fos.aran.drainErrorStream
import org.fos.aran.readBounded

internal data class DiscoveryRequest(val method: String, val path: String, val body: JsonObject? = null)

private const val MAX_DISCOVERY_BYTES = 1024 * 1024

internal class DiscoveryHttp(private val options: AranP2pOptions) {
    private val base = requireNotNull(options.discoveryUrl).let { URL(it, it.toExternalForm().trimEnd('/') + "/") }

    fun request(call: DiscoveryCall<*>, request: DiscoveryRequest): JsonObject {
        call.checkActive()
        val connection = URL(base, request.path.removePrefix("/")).openConnection() as HttpURLConnection
        call.attach(connection)
        var keepAlive = false
        try {
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.connectTimeout = options.discoveryTimeoutMillis
            connection.readTimeout = options.discoveryTimeoutMillis
            connection.requestMethod = request.method
            connection.setRequestProperty("Accept-Encoding", "identity")
            request.body?.let {
                val bytes = it.toString().toByteArray(Charsets.UTF_8)
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/json")
                connection.setFixedLengthStreamingMode(bytes.size)
                connection.outputStream.use { output -> output.write(bytes) }
            }
            val status = connection.responseCode
            if (status != 200) {
                keepAlive = drainErrorStream(connection)
                throw IOException("Discovery HTTP $status")
            }
            val contentLength = connection.contentLengthLong
            if (contentLength > MAX_DISCOVERY_BYTES) throw IOException("Discovery response exceeds byte limit")
            val hint = if (contentLength in 1..MAX_DISCOVERY_BYTES) {
                minOf(contentLength.toInt(), MAX_UNTRUSTED_INITIAL_CAPACITY)
            } else -1
            val bytes = connection.inputStream.use {
                readBounded(it, MAX_DISCOVERY_BYTES, hint, MAX_UNTRUSTED_INITIAL_CAPACITY)
            }
            keepAlive = true
            val text = decodeUtf8(bytes)
            checkJsonBound(text)
            val parsed = try { Json.parseToJsonElement(text) }
            catch (failure: SerializationException) { throw IOException("Invalid discovery JSON", failure) }
            return parsed as? JsonObject ?: throw IOException("Discovery response is not an object")
        } finally {
            call.detach(connection)
            if (!keepAlive) connection.disconnect()
        }
    }
}
