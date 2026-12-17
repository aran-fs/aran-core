package org.fos.aran

import java.io.IOException

object AranLimits {
    const val MAX_MANIFEST_BYTES = 16 * 1024 * 1024
    const val MAX_BLOCK_BYTES = 64 * 1024 * 1024
    const val MAX_CIPHERTEXT_BYTES = MAX_BLOCK_BYTES + 28 // 64 MiB plaintext + 12-byte GCM nonce + 16-byte tag
    internal const val MAX_SM4_CIPHERTEXT_BYTES = MAX_BLOCK_BYTES + 16
    const val MAX_RANGE_BYTES = 64 * 1024 * 1024
    const val MAX_ENTRIES = 200_000
    const val MAX_KEY_BYTES = 4096
    const val MAX_PASSWORD_BYTES = 4096
    const val MAX_PBKDF2_ITERATIONS = 2_000_000
    const val DEFAULT_BLOCK_SIZE = 4_194_304
}

class AranFormatException(message: String, cause: Throwable? = null) : IOException(message, cause)
class AranIntegrityException(val hash: String) : IOException("Block size or SHA-1 mismatch: $hash")
class AranLimitException(message: String) : IOException(message)
class AranPasswordException(message: String, cause: Throwable? = null) : IOException(message, cause)
class AranHttpException(val statusCode: Int) : IOException("HTTP status $statusCode")

class AranCredentials(key: ByteArray? = null, internal val password: String? = null) {
    private val explicitKey = key?.copyOf()
    private var explicitKemPublicKey: ByteArray? = null
    private var explicitKemPrivateKey: ByteArray? = null
    internal var kemAlgorithm: AranMlKemAlgorithm = AranMlKemAlgorithm.ML_KEM_768
        private set

    init {
        require(key == null || key.size <= AranLimits.MAX_KEY_BYTES) { "Key exceeds SDK limit" }
        require(password == null || password.length <= AranLimits.MAX_PASSWORD_BYTES) { "Password exceeds SDK limit" }
        require(password == null || encodeUtf8(password).size <= AranLimits.MAX_PASSWORD_BYTES) { "Password exceeds SDK limit" }
    }

    internal fun key(): ByteArray? = explicitKey?.copyOf()
    internal fun kemPublicKey(): ByteArray? = explicitKemPublicKey?.copyOf()
    internal fun kemPrivateKey(): ByteArray? = explicitKemPrivateKey?.copyOf()

    companion object {
        @JvmStatic
        @JvmOverloads
        fun forMlKemWrap(
            kemPublicKey: ByteArray,
            key: ByteArray? = null,
            algorithm: AranMlKemAlgorithm = AranMlKemAlgorithm.ML_KEM_768
        ): AranCredentials {
            require(kemPublicKey.size == algorithm.encapsulationKeySize) {
                "ML-KEM encapsulation key length mismatch for ${algorithm.wireName}"
            }
            return AranCredentials(key = key).apply {
                explicitKemPublicKey = kemPublicKey.copyOf()
                kemAlgorithm = algorithm
            }
        }

        @JvmStatic
        fun forMlKemUnwrap(kemPrivateKey: ByteArray): AranCredentials {
            require(kemPrivateKey.size == AranMlKem.SEED_SIZE) {
                "ML-KEM decapsulation seed must be ${AranMlKem.SEED_SIZE} bytes"
            }
            return AranCredentials().apply {
                explicitKemPrivateKey = kemPrivateKey.copyOf()
            }
        }
    }
}

enum class KeyEmbedding { NONE, PLAIN, WRAPPED }

data class AranWriteOptions(
    val blockSize: Int = AranLimits.DEFAULT_BLOCK_SIZE,
    val embedding: KeyEmbedding = KeyEmbedding.NONE
) {
    init { validateBlockSize(blockSize) }
}

/**
 * HTTP timeouts and retry budget. [maxAttempts] counts rounds over all mirrors
 * (see [MirroredHttpSource]); between rounds the delay doubles from
 * [retryBaseDelayMillis] and is capped at [retryMaxDelayMillis].
 */
data class AranHttpOptions @JvmOverloads constructor(
    val connectTimeoutMillis: Int = 5_000,
    val readTimeoutMillis: Int = 5_000,
    val maxAttempts: Int = 3,
    val retryBaseDelayMillis: Long = 250,
    val retryMaxDelayMillis: Long = 8_000
) {
    init {
        require(connectTimeoutMillis in 1..120_000)
        require(readTimeoutMillis in 1..120_000)
        require(maxAttempts in 1..MAX_ATTEMPTS)
        require(retryBaseDelayMillis in 0..60_000)
        require(retryMaxDelayMillis in retryBaseDelayMillis..120_000)
    }

    /** Delay after a failed [round] (1-based) before the next one. */
    fun retryDelayMillis(round: Int): Long {
        require(round >= 1)
        var delay = retryBaseDelayMillis
        repeat(minOf(round - 1, 30)) { delay = minOf(delay * 2, retryMaxDelayMillis) }
        return minOf(delay, retryMaxDelayMillis)
    }

    companion object {
        /** Upper bound so a misconfigured caller cannot wait on one block indefinitely. */
        const val MAX_ATTEMPTS = 10
    }
}

data class AranBlockEntry @JvmOverloads constructor(val hash: String, val dataSize: Int, val offset: Int = 0)

internal fun formatCheck(valid: Boolean, message: String) {
    if (!valid) throw AranFormatException(message)
}

internal fun validateBlockSize(size: Int) {
    formatCheck(size in 16..AranLimits.MAX_BLOCK_BYTES && size % 16 == 0, "Invalid AES block_size")
}

internal fun normalizedHash(hash: String): String {
    formatCheck(hash.length == 40 && hash.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }, "Invalid block hash")
    return hash.uppercase(java.util.Locale.ROOT)
}
