package org.fos.aran.internal.p2p

import java.io.Closeable
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URLEncoder
import java.util.concurrent.RejectedExecutionException
import kotlinx.serialization.json.*
import org.fos.aran.AranP2pOptions
import org.fos.aran.P2pDiscoveryMode

private val PEER_ID_REGEX = Regex("[0-9a-f]{32}")

internal data class DiscoverySnapshot(val peers: List<PeerEndpoint>, val stun: InetSocketAddress?)

internal class Discovery(private val options: AranP2pOptions, private val peerId: String, private val port: Int) : Closeable {
    private val http = DiscoveryHttp(options)
    private val lifecycle = Any()
    private var active: DiscoveryCall<*>? = null
    private var closed = false
    private var registered = false
    private var retirementAttempted = false
    @Volatile var lastError: IOException? = null
        private set
    val busy: Boolean get() = synchronized(lifecycle) { active != null }

    fun beginStartup(): DiscoveryCall<DiscoverySnapshot> = submit(::runStartup)

    fun tryBeginStartup(): DiscoveryCall<DiscoverySnapshot>? = trySubmit(::runStartup)

    fun beginRefresh(heartbeat: Boolean = false): DiscoveryCall<List<PeerEndpoint>> = submit { runRefresh(it, heartbeat) }

    fun tryBeginRefresh(heartbeat: Boolean = false): DiscoveryCall<List<PeerEndpoint>>? = trySubmit { runRefresh(it, heartbeat) }

    fun heartbeat() { submit { call -> requireOk(http.request(call, DiscoveryRequest("POST", "/heartbeat", identity()))) }.await() }

    private fun runStartup(call: DiscoveryCall<DiscoverySnapshot>): DiscoverySnapshot {
        val stun = when (options.mode) {
            P2pDiscoveryMode.LOOKUP_ONLY -> null
            P2pDiscoveryMode.REGISTERED, P2pDiscoveryMode.MEMBER -> {
                val result = http.request(call, DiscoveryRequest("POST", "/register", identity()))
                requireOk(result)
                synchronized(lifecycle) { registered = true }
                call.checkActive()
                val address = result["udp_addr"]
                when (address) {
                    null, JsonNull -> null
                    else -> {
                        if (address !is JsonPrimitive || !address.isString) throw IOException("Invalid STUN address")
                        if (address.content.isEmpty()) null else resolveStun(address.content)
                    }
                }
            }
        }
        return DiscoverySnapshot(readPeers(call), stun)
    }

    private fun runRefresh(call: DiscoveryCall<List<PeerEndpoint>>, heartbeat: Boolean): List<PeerEndpoint> {
        if (heartbeat) requireOk(http.request(call, DiscoveryRequest("POST", "/heartbeat", identity())))
        return readPeers(call)
    }

    private fun <Value> submit(action: (DiscoveryCall<Value>) -> Value): DiscoveryCall<Value> {
        val call = DiscoveryCall<Value>(options.discoveryTimeoutMillis)
        synchronized(lifecycle) {
            if (closed || active != null) {
                lastError = IOException("Discovery client closed or operation already active")
                call.cancel(requireNotNull(lastError))
                return call
            }
            active = call
        }
        dispatch(call, action)
        return call
    }

    private fun <Value> trySubmit(action: (DiscoveryCall<Value>) -> Value): DiscoveryCall<Value>? {
        val call = DiscoveryCall<Value>(options.discoveryTimeoutMillis)
        synchronized(lifecycle) {
            if (closed || active != null) return null
            active = call
        }
        dispatch(call, action)
        return call
    }

    private fun <Value> dispatch(call: DiscoveryCall<Value>, action: (DiscoveryCall<Value>) -> Value) {
        try {
            DiscoveryWorkers.executor.execute {
                var inlineRetire: DiscoveryCall<Unit>? = null
                val outcome = try {
                    call.checkActive()
                    val value = action(call)
                    call.checkActive()
                    Result.success(value)
                } catch (failure: IOException) { Result.failure(failure) }
                catch (failure: RuntimeException) { Result.failure(IOException("Discovery operation failed", failure)) }
                finally {
                    inlineRetire = synchronized(lifecycle) {
                        if (active === call) active = null
                        if (closed && registered && !retirementAttempted && active == null) {
                            retirementAttempted = true
                            DiscoveryCall<Unit>(2000).also { active = it }
                        } else {
                            null
                        }
                    }
                }
                outcome.fold({ value ->
                    if (call.completion.complete(value)) lastError = null
                }, { failure ->
                    val error = failure as? IOException ?: IOException("Discovery operation failed", failure)
                    lastError = error
                    call.cancel(error)
                })
                inlineRetire?.let(::runUnregister)
            }
        } catch (failure: RejectedExecutionException) {
            synchronized(lifecycle) { if (active === call) active = null }
            val error = IOException("Shared discovery workers are saturated", failure)
            lastError = error
            call.cancel(error)
        }
    }

    private fun runUnregister(call: DiscoveryCall<Unit>) {
        val outcome = try {
            val value = requireOk(http.request(call, DiscoveryRequest("DELETE", "/unregister", buildJsonObject {
                put("group", options.group); put("token", options.token); put("id", peerId)
            })))
            Result.success(value)
        } catch (failure: IOException) { Result.failure(failure) }
        catch (failure: RuntimeException) { Result.failure(IOException("Discovery operation failed", failure)) }
        finally { synchronized(lifecycle) { if (active === call) active = null } }
        outcome.fold({ value ->
            if (call.completion.complete(value)) lastError = null
        }, { failure ->
            val error = failure as? IOException ?: IOException("Discovery operation failed", failure)
            lastError = error
            call.cancel(error)
        })
    }

    private fun retireAsync() {
        val call = synchronized(lifecycle) {
            if (!closed || !registered || retirementAttempted || active != null) return
            retirementAttempted = true
            DiscoveryCall<Unit>(2000).also { active = it }
        }
        try {
            DiscoveryWorkers.executor.execute { runUnregister(call) }
        } catch (failure: RejectedExecutionException) {
            synchronized(lifecycle) {
                if (active === call) active = null
                retirementAttempted = false
            }
            val error = IOException("Shared discovery workers are saturated", failure)
            lastError = error
            call.cancel(error)
        }
    }

    override fun close() {
        val pending = synchronized(lifecycle) {
            if (closed) return
            closed = true
            active
        }
        pending?.cancel()
        retireAsync()
    }

    private fun readPeers(call: DiscoveryCall<*>): List<PeerEndpoint> {
        fun escaped(value: String) = URLEncoder.encode(value, "UTF-8")
        val path = "/peers?group=${escaped(options.group)}&self=$peerId&token=${escaped(options.token)}"
        val peers = http.request(call, DiscoveryRequest("GET", path))["peers"]
        if (peers == JsonNull) return emptyList()
        if (peers !is JsonArray || peers.size + options.staticPeers.size > 1000) throw IOException("Invalid discovery peer list")
        return peers.flatMap { element ->
            val peer = element as? JsonObject ?: throw IOException("Invalid discovery peer")
            val id = peer.string("id")
            if (!PEER_ID_REGEX.matches(id)) throw IOException("Invalid discovery peer ID")
            val candidates = peer["cands"] as? JsonArray ?: throw IOException("Invalid candidate list")
            if (candidates.size > 10) throw IOException("Discovery candidate limit exceeded")
            candidates.mapNotNull { entry ->
                val candidate = entry as? JsonObject ?: throw IOException("Invalid candidate")
                val type = candidate.string("t")
                val address = numericEndpoint(candidate.string("a"))
                val allowedType = when (type) {
                    "host", "srflx", "public" -> true
                    else -> false
                }
                if (allowedType && address != null && id != peerId) PeerEndpoint(address, id) else null
            }
        }.distinct()
    }

    private fun resolveStun(text: String): InetSocketAddress {
        if (text.length > 320) throw IOException("STUN address exceeds limit")
        val separator = text.lastIndexOf(':')
        if (separator < 1) throw IOException("Invalid STUN address")
        val port = text.substring(separator + 1).toIntOrNull() ?: throw IOException("Invalid STUN port")
        if (port !in 1..65535) throw IOException("Invalid STUN port")
        val rawHost = text.substring(0, separator)
        if (':' in rawHost && !(rawHost.startsWith('[') && rawHost.endsWith(']'))) throw IOException("Invalid STUN host")
        val host = rawHost.removeSurrounding("[", "]")
        if (host.isEmpty() || host.length > 253 || host.any { it.isWhitespace() || it in "/?#@%" }) throw IOException("Invalid STUN host")
        val address = InetAddress.getAllByName(host).firstOrNull { !it.isAnyLocalAddress && !it.isMulticastAddress }
            ?: throw IOException("No unicast STUN address")
        return InetSocketAddress(address, port)
    }

    private fun identity(): JsonObject = buildJsonObject {
        put("group", options.group); put("token", options.token); put("id", peerId); put("port", port)
        putJsonArray("cands") { hostCandidates(port).forEach { add(it) } }
    }

    private fun requireOk(result: JsonObject) {
        if ((result["ok"] as? JsonPrimitive)?.booleanOrNull != true) throw IOException("Discovery operation rejected")
    }

    private fun JsonObject.string(name: String): String {
        val value = this[name] as? JsonPrimitive ?: throw IOException("Missing discovery field $name")
        if (!value.isString) throw IOException("Invalid discovery field $name")
        return value.content
    }
}
