package org.fos.aran

import java.util.Base64
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters

enum class AranMlKemAlgorithm(
    val wireName: String,
    internal val bcParams: MLKEMParameters,
    val encapsulationKeySize: Int,
    val ciphertextSize: Int
) {
    ML_KEM_768("ml-kem-768", MLKEMParameters.ml_kem_768, 1184, 1088),
    ML_KEM_1024("ml-kem-1024", MLKEMParameters.ml_kem_1024, 1568, 1568);

    companion object {
        fun parse(name: String): AranMlKemAlgorithm =
            entries.firstOrNull { it.wireName.equals(name, ignoreCase = true) }
                ?: throw AranFormatException("Unsupported ML-KEM parameter set: $name")
    }
}

class AranMlKemKeyPair(
    val algorithm: AranMlKemAlgorithm,
    encapsulationKey: ByteArray,
    decapsulationSeed: ByteArray
) {
    private val ek = encapsulationKey.copyOf()
    private val dkSeed = decapsulationSeed.copyOf()

    fun encapsulationKey(): ByteArray = ek.copyOf()
    fun decapsulationSeed(): ByteArray = dkSeed.copyOf()
    fun encapsulationKeyBase64(): String = Base64.getEncoder().encodeToString(ek)
    fun decapsulationSeedBase64(): String = Base64.getEncoder().encodeToString(dkSeed)
}

object AranMlKem {
    const val SEED_SIZE = 64
    private const val MLKEM_Q = 3329

    fun generateKeyPair(algorithm: AranMlKemAlgorithm = AranMlKemAlgorithm.ML_KEM_768): AranMlKemKeyPair {
        val generator = MLKEMKeyPairGenerator()
        generator.init(MLKEMKeyGenerationParameters(AranCrypto.random, algorithm.bcParams))
        val pair = generator.generateKeyPair()
        val pub = pair.public as MLKEMPublicKeyParameters
        val priv = pair.private as MLKEMPrivateKeyParameters
        return AranMlKemKeyPair(algorithm, pub.encoded, priv.seed)
    }

    fun keyPairFromSeed(seed: ByteArray, algorithm: AranMlKemAlgorithm = AranMlKemAlgorithm.ML_KEM_768): AranMlKemKeyPair {
        require(seed.size == SEED_SIZE) { "ML-KEM decapsulation seed must be $SEED_SIZE bytes" }
        val priv = MLKEMPrivateKeyParameters(algorithm.bcParams, seed)
        return AranMlKemKeyPair(algorithm, priv.publicKey, priv.seed)
    }

    internal fun validateEncapsulationKey(ek: ByteArray, algorithm: AranMlKemAlgorithm) {
        formatCheck(ek.size == algorithm.encapsulationKeySize, "Invalid ${algorithm.wireName} encapsulation key length")
        val polyBytes = algorithm.encapsulationKeySize - 32
        var off = 0
        while (off < polyBytes) {
            val b0 = ek[off].toInt() and 0xFF
            val b1 = ek[off + 1].toInt() and 0xFF
            val b2 = ek[off + 2].toInt() and 0xFF
            val c0 = b0 or ((b1 and 0x0F) shl 8)
            val c1 = (b1 ushr 4) or (b2 shl 4)
            formatCheck(c0 < MLKEM_Q && c1 < MLKEM_Q, "Invalid ML-KEM encapsulation key modulus")
            off += 3
        }
    }

    internal fun encapsulate(ek: ByteArray, algorithm: AranMlKemAlgorithm): Pair<ByteArray, ByteArray> {
        validateEncapsulationKey(ek, algorithm)
        val pub = MLKEMPublicKeyParameters(algorithm.bcParams, ek)
        val result = MLKEMGenerator(AranCrypto.random).generateEncapsulated(pub)
        return result.secret to result.encapsulation
    }

    internal fun decapsulate(seed: ByteArray, ciphertext: ByteArray, algorithm: AranMlKemAlgorithm): ByteArray {
        formatCheck(seed.size == SEED_SIZE, "Invalid ML-KEM decapsulation seed length")
        formatCheck(ciphertext.size == algorithm.ciphertextSize, "Invalid ${algorithm.wireName} ciphertext length")
        val priv = MLKEMPrivateKeyParameters(algorithm.bcParams, seed)
        return MLKEMExtractor(priv).extractSecret(ciphertext)
    }

    internal fun decodeSeedFromString(text: String): ByteArray {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) throw AranPasswordException("ML-KEM decapsulation key required")
        val norm = trimmed.replace('-', '+').replace('_', '/')
        val pad = (4 - norm.length % 4) % 4
        val decoded = try {
            Base64.getDecoder().decode(norm + "=".repeat(pad))
        } catch (failure: IllegalArgumentException) {
            throw AranPasswordException("Invalid base64 ML-KEM decapsulation seed", failure)
        }
        if (decoded.size != SEED_SIZE) {
            throw AranPasswordException("Invalid ML-KEM decapsulation seed length: ${decoded.size}")
        }
        return decoded
    }
}
