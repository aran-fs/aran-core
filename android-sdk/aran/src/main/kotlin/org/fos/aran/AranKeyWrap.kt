package org.fos.aran

import java.util.Base64
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

internal class AranKeyWrap private constructor(
    private val kem: AranMlKemAlgorithm?,
    private val kemCiphertext: ByteArray?,
    private val salt: ByteArray,
    private val nonce: ByteArray,
    private val wrapped: ByteArray,
    private val iterations: Int
) {
    fun unwrap(credentials: AranCredentials): ByteArray {
        if (kem != null) {
            val seed = credentials.kemPrivateKey()
                ?: credentials.password?.let { AranMlKem.decodeSeedFromString(it) }
                ?: throw AranPasswordException("ML-KEM decapsulation key required for key_wrap")
            return unwrapMlKem(seed)
        }
        return unwrap(credentials.password ?: throw AranPasswordException("Password required for key_wrap"))
    }

    fun unwrap(password: String): ByteArray {
        if (kem != null) {
            return unwrapMlKem(AranMlKem.decodeSeedFromString(password))
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(derive(password, salt, iterations), "AES"), GCMParameterSpec(128, nonce))
        return try {
            cipher.doFinal(wrapped)
        } catch (failure: AEADBadTagException) {
            throw AranPasswordException("key_wrap authentication failed", failure)
        }
    }

    fun unwrapMlKem(decapsulationSeed: ByteArray): ByteArray {
        val alg = kem ?: throw AranFormatException("key_wrap is not ML-KEM wrapped")
        val ct = kemCiphertext ?: throw AranFormatException("Missing ML-KEM ciphertext")
        val ss = AranMlKem.decapsulate(decapsulationSeed, ct, alg)
        val kek = deriveMlKemKek(ss, salt, ct, alg)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(kek, "AES"), GCMParameterSpec(128, nonce))
        return try {
            cipher.doFinal(wrapped)
        } catch (failure: AEADBadTagException) {
            throw AranPasswordException("ML-KEM key_wrap authentication failed", failure)
        }
    }

    fun toJson(): JsonObject = buildJsonObject {
        if (kem != null) {
            put("kem", kem.wireName)
            put("kdf", "hkdf-sha256")
            put("cipher", "aes-256-gcm")
            put("ct", Base64.getEncoder().encodeToString(checkNotNull(kemCiphertext)))
            put("salt", Base64.getEncoder().encodeToString(salt))
            put("nonce", Base64.getEncoder().encodeToString(nonce))
            put("wrapped", Base64.getEncoder().encodeToString(wrapped))
        } else {
            put("kdf", "pbkdf2-sha256")
            put("cipher", "aes-256-gcm")
            put("iter", iterations)
            put("salt", Base64.getEncoder().encodeToString(salt))
            put("nonce", Base64.getEncoder().encodeToString(nonce))
            put("wrapped", Base64.getEncoder().encodeToString(wrapped))
        }
    }

    companion object {
        fun wrap(key: ByteArray, password: String): AranKeyWrap {
            val salt = AranCrypto.randomBytes(16)
            val nonce = AranCrypto.randomBytes(12)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(derive(password, salt, 200_000), "AES"), GCMParameterSpec(128, nonce))
            return AranKeyWrap(null, null, salt, nonce, cipher.doFinal(key), 200_000)
        }

        fun wrapMlKem(
            key: ByteArray,
            encapsulationKey: ByteArray,
            algorithm: AranMlKemAlgorithm = AranMlKemAlgorithm.ML_KEM_768
        ): AranKeyWrap {
            val (ss, ct) = AranMlKem.encapsulate(encapsulationKey, algorithm)
            val salt = AranCrypto.randomBytes(16)
            val nonce = AranCrypto.randomBytes(12)
            val kek = deriveMlKemKek(ss, salt, ct, algorithm)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(kek, "AES"), GCMParameterSpec(128, nonce))
            return AranKeyWrap(algorithm, ct, salt, nonce, cipher.doFinal(key), 0)
        }

        fun parse(json: JsonObject): AranKeyWrap {
            val kemName = if (json.containsKey("kem")) json.string("kem") else ""
            if (kemName.isNotEmpty()) {
                val alg = AranMlKemAlgorithm.parse(kemName)
                formatCheck(json.string("kdf", "hkdf-sha256") == "hkdf-sha256", "Unsupported ML-KEM key_wrap KDF")
                formatCheck(json.string("cipher", "aes-256-gcm") == "aes-256-gcm", "Unsupported key_wrap cipher")
                val ct = decode(json.string("ct"), alg.ciphertextSize)
                val salt = decode(json.string("salt"), 16)
                val nonce = decode(json.string("nonce"), 12)
                val wrapped = decode(json.string("wrapped"), AranLimits.MAX_KEY_BYTES + 16)
                formatCheck(ct.size == alg.ciphertextSize, "Invalid ${alg.wireName} ciphertext length")
                formatCheck(salt.size == 16 && nonce.size == 12, "Invalid key_wrap salt or nonce length")
                formatCheck(wrapped.size in 16..AranLimits.MAX_KEY_BYTES + 16, "Invalid wrapped key length")
                return AranKeyWrap(alg, ct, salt, nonce, wrapped, 0)
            }
            formatCheck(json.string("kdf", "pbkdf2-sha256") == "pbkdf2-sha256", "Unsupported key_wrap KDF")
            formatCheck(json.string("cipher", "aes-256-gcm") == "aes-256-gcm", "Unsupported key_wrap cipher")
            val iterations = json.integer("iter", 200_000)
            formatCheck(iterations in 1..AranLimits.MAX_PBKDF2_ITERATIONS.toLong(), "PBKDF2 work exceeds limit")
            val salt = decode(json.string("salt"), 16)
            val nonce = decode(json.string("nonce"), 12)
            val wrapped = decode(json.string("wrapped"), AranLimits.MAX_KEY_BYTES + 16)
            formatCheck(salt.size == 16 && nonce.size == 12, "Invalid key_wrap salt or nonce length")
            formatCheck(wrapped.size in 16..AranLimits.MAX_KEY_BYTES + 16, "Invalid wrapped key length")
            return AranKeyWrap(null, null, salt, nonce, wrapped, iterations.toInt())
        }

        private fun deriveMlKemKek(ss: ByteArray, salt: ByteArray, ct: ByteArray, alg: AranMlKemAlgorithm): ByteArray {
            val prefix = "aran-key-wrap-${alg.wireName}-v1".toByteArray(Charsets.US_ASCII)
            val ctHash = AranCrypto.sha256(ct)
            val info = ByteArray(prefix.size + ctHash.size)
            prefix.copyInto(info, 0)
            ctHash.copyInto(info, prefix.size)
            return AranCrypto.hkdfSha256(ss, salt, info, 32)
        }

        private fun decode(text: String, maxDecodedBytes: Int): ByteArray {
            formatCheck(text.length <= (maxDecodedBytes + 2) / 3 * 4, "Base64 exceeds limit")
            return try {
                Base64.getDecoder().decode(text)
            } catch (failure: IllegalArgumentException) {
                throw AranFormatException("Invalid key_wrap base64", failure)
            }
        }

        private fun derive(password: String, salt: ByteArray, iterations: Int): ByteArray {
            require(iterations in 1..AranLimits.MAX_PBKDF2_ITERATIONS) { "PBKDF2 work exceeds limit" }
            val bytes = password.toByteArray(Charsets.UTF_8)
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(if (bytes.isEmpty()) byteArrayOf(0) else bytes, "HmacSHA256"))
            mac.update(salt)
            mac.update(0)
            mac.update(0)
            mac.update(0)
            mac.update(1)
            val round = ByteArray(32)
            mac.doFinal(round, 0)
            val result = round.copyOf()
            for (i in 1 until iterations) {
                mac.update(round)
                mac.doFinal(round, 0)
                for (index in 0 until 32) {
                    result[index] = (result[index].toInt() xor round[index].toInt()).toByte()
                }
            }
            return result
        }
    }
}
