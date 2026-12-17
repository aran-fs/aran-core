package org.fos.aran

import org.bouncycastle.crypto.BlockCipher
import org.bouncycastle.crypto.engines.BlowfishEngine
import org.bouncycastle.crypto.engines.SM4Engine
import org.bouncycastle.crypto.params.KeyParameter

internal class AranCipher(private val method: AranMethod, key: ByteArray, private val encrypting: Boolean) {
    private val key = if (key.isEmpty()) AranCrypto.defaultKey() else key.copyOf()
    private val rsa = if (method == AranMethod.RSA) AranRsa(this.key, encrypting) else null
    private val aesKeySpec = if (method == AranMethod.AES) AranCrypto.aesKeySpec(this.key) else null
    private val aesGcmKeySpec = when (method) {
        AranMethod.AES_GCM -> AranCrypto.aesGcmKeySpec(this.key, false)
        AranMethod.AES_GCM_DET -> AranCrypto.aesGcmKeySpec(this.key, true)
        else -> null
    }
    private val aesGcmNonceKey = if (method == AranMethod.AES_GCM_DET && encrypting) {
        AranCrypto.aesGcmNonceKey(this.key)
    } else null
    private val ecbKeyParam = when (method) {
        AranMethod.BLOWFISH -> {
            val length = if (this.key.size < 4) 56 else minOf(this.key.size, 56)
            KeyParameter(ByteArray(length) { this.key[it % this.key.size] })
        }
        AranMethod.SM4 -> KeyParameter(ByteArray(16) { this.key[it % this.key.size] })
        else -> null
    }

    fun ciphertextSizes(blockSize: Int): List<Int> {
        validatePlaintextSize(blockSize, method)
        return when (method) {
            AranMethod.AES, AranMethod.BLOWFISH, AranMethod.NONE -> listOf(blockSize)
            AranMethod.AES_GCM, AranMethod.AES_GCM_DET -> {
                val framed = blockSize.toLong() + AranCrypto.AES_GCM_OVERHEAD
                if (framed > AranLimits.MAX_CIPHERTEXT_BYTES) throw AranLimitException("AES-GCM ciphertext exceeds SDK limit")
                listOf(framed.toInt())
            }
            AranMethod.RSA -> listOf(checkNotNull(rsa).ciphertextSize(blockSize))
            AranMethod.SM4 -> {
                val padded = (blockSize.toLong() / 16 + 1) * 16
                if (encrypting) {
                    if (padded > AranLimits.MAX_SM4_CIPHERTEXT_BYTES) throw AranLimitException("SM4 ciphertext exceeds SDK limit")
                    listOf(padded.toInt())
                } else buildList {
                    if (padded <= AranLimits.MAX_SM4_CIPHERTEXT_BYTES) add(padded.toInt())
                    if (blockSize % 16 == 0) add(blockSize)
                }
            }
        }
    }

    fun encrypt(frame: ByteArray): ByteArray {
        check(encrypting)
        return when (method) {
            AranMethod.AES -> AranCrypto.encrypt(frame, checkNotNull(aesKeySpec))
            AranMethod.AES_GCM -> AranCrypto.encryptAesGcm(frame, checkNotNull(aesGcmKeySpec), null)
            AranMethod.AES_GCM_DET -> AranCrypto.encryptAesGcm(frame, checkNotNull(aesGcmKeySpec), checkNotNull(aesGcmNonceKey))
            AranMethod.BLOWFISH -> ecb(frame, BlowfishEngine())
            AranMethod.SM4 -> {
                val padding = 16 - frame.size % 16
                val padded = ByteArray(frame.size + padding) { padding.toByte() }
                frame.copyInto(padded)
                ecb(padded, SM4Engine())
            }
            AranMethod.RSA -> checkNotNull(rsa).transform(frame, frame.size)
            AranMethod.NONE -> frame.copyOf()
        }
    }

    fun decrypt(ciphertext: ByteArray, blockSize: Int): ByteArray {
        check(!encrypting)
        formatCheck(ciphertext.size in ciphertextSizes(blockSize), "Invalid ciphertext frame length")
        val plaintext = when (method) {
            AranMethod.AES -> AranCrypto.decrypt(ciphertext, checkNotNull(aesKeySpec))
            AranMethod.AES_GCM, AranMethod.AES_GCM_DET -> AranCrypto.decryptAesGcm(ciphertext, checkNotNull(aesGcmKeySpec))
            AranMethod.BLOWFISH -> ecb(ciphertext, BlowfishEngine())
            AranMethod.SM4 -> {
                val raw = ecb(ciphertext, SM4Engine())
                if (ciphertext.size == blockSize) raw else {
                    val padding = raw.last().toInt() and 255
                    formatCheck(padding in 1..16 && raw.size - padding == blockSize, "Invalid SM4 PKCS#7 padding length")
                    formatCheck((raw.size - padding until raw.size).all { raw[it].toInt() and 255 == padding },
                        "Invalid SM4 PKCS#7 padding bytes")
                    raw.copyOf(blockSize)
                }
            }
            AranMethod.RSA -> checkNotNull(rsa).transform(ciphertext, blockSize)
            AranMethod.NONE -> ciphertext.copyOf()
        }
        formatCheck(plaintext.size == blockSize, "Invalid recovered plaintext frame length")
        return plaintext
    }

    private fun ecb(input: ByteArray, engine: BlockCipher): ByteArray {
        engine.init(encrypting, checkNotNull(ecbKeyParam))
        return ByteArray(input.size).also { output ->
            for (offset in input.indices step engine.blockSize) engine.processBlock(input, offset, output, offset)
        }
    }
}
