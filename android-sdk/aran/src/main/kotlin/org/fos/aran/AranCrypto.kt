package org.fos.aran

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

internal object AranCrypto {
    private val default = "Yes,We_Loving_U.".toByteArray(Charsets.US_ASCII)
    private val defaultIv = IvParameterSpec(default)
    private val aesGcmInfo = "aran-block-aes-gcm-v1".toByteArray(Charsets.US_ASCII)
    private val aesGcmDetEncInfo = "aran-block-aes-gcm-det-enc-v1".toByteArray(Charsets.US_ASCII)
    private val aesGcmDetNonceInfo = "aran-block-aes-gcm-det-nonce-v1".toByteArray(Charsets.US_ASCII)
    internal const val AES_GCM_NONCE_SIZE = 12
    internal const val AES_GCM_TAG_SIZE = 16
    internal const val AES_GCM_OVERHEAD = AES_GCM_NONCE_SIZE + AES_GCM_TAG_SIZE
    internal val random = SecureRandom()
    private val sha1 = ThreadLocal.withInitial { MessageDigest.getInstance("SHA-1") }
    private val sha256Local = ThreadLocal.withInitial { MessageDigest.getInstance("SHA-256") }
    private val aesCbc = ThreadLocal.withInitial { Cipher.getInstance("AES/CBC/NoPadding") }
    private const val HEX = "0123456789ABCDEF"

    fun defaultKey(): ByteArray = default.copyOf()
    fun randomBytes(size: Int): ByteArray = ByteArray(size).also { random.nextBytes(it) }
    fun sha1Digest(): MessageDigest = sha1.get()!!.apply { reset() }
    fun sha256(data: ByteArray): ByteArray = sha256Local.get()!!.apply { reset() }.digest(data)

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(if (key.isEmpty()) byteArrayOf(0) else key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int = 32): ByteArray {
        require(length in 1..(255 * 32)) { "Invalid HKDF length" }
        val effectiveSalt = if (salt.isEmpty()) ByteArray(32) else salt
        val prk = hmacSha256(effectiveSalt, ikm)
        val okm = ByteArray(length)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(prk, "HmacSHA256"))
        var previous = byteArrayOf()
        var offset = 0
        var counter = 1
        while (offset < length) {
            mac.reset()
            mac.update(previous)
            mac.update(info)
            mac.update(counter.toByte())
            previous = mac.doFinal()
            val take = minOf(previous.size, length - offset)
            previous.copyInto(okm, offset, 0, take)
            offset += take
            counter++
        }
        return okm
    }

    internal fun aesGcmKeySpec(key: ByteArray, deterministic: Boolean): SecretKeySpec {
        val effective = if (key.isEmpty()) default else key
        val info = if (deterministic) aesGcmDetEncInfo else aesGcmInfo
        return SecretKeySpec(hkdfSha256(effective, byteArrayOf(), info, 32), "AES")
    }

    internal fun aesGcmNonceKey(key: ByteArray): ByteArray {
        val effective = if (key.isEmpty()) default else key
        return hkdfSha256(effective, byteArrayOf(), aesGcmDetNonceInfo, 32)
    }

    internal fun encryptAesGcm(plaintext: ByteArray, keySpec: SecretKeySpec, nonceKey: ByteArray?): ByteArray {
        val nonce = if (nonceKey != null) {
            hmacSha256(nonceKey, plaintext).copyOf(AES_GCM_NONCE_SIZE)
        } else {
            randomBytes(AES_GCM_NONCE_SIZE)
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(128, nonce))
        val sealed = cipher.doFinal(plaintext)
        val output = ByteArray(AES_GCM_NONCE_SIZE + sealed.size)
        nonce.copyInto(output, 0)
        sealed.copyInto(output, AES_GCM_NONCE_SIZE)
        return output
    }

    internal fun decryptAesGcm(ciphertext: ByteArray, keySpec: SecretKeySpec): ByteArray {
        formatCheck(ciphertext.size >= AES_GCM_OVERHEAD + 1, "Invalid AES-GCM ciphertext length")
        val nonce = ciphertext.copyOfRange(0, AES_GCM_NONCE_SIZE)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(128, nonce))
        return try {
            cipher.doFinal(ciphertext, AES_GCM_NONCE_SIZE, ciphertext.size - AES_GCM_NONCE_SIZE)
        } catch (failure: AEADBadTagException) {
            throw AranFormatException("AES-GCM authentication failed", failure)
        }
    }

    fun encrypt(plaintext: ByteArray, key: ByteArray): ByteArray = encrypt(plaintext, aesKeySpec(key))
    fun decrypt(ciphertext: ByteArray, key: ByteArray): ByteArray = decrypt(ciphertext, aesKeySpec(key))

    internal fun aesKeySpec(key: ByteArray): SecretKeySpec {
        val effective = if (key.isEmpty()) default else key
        val derived = ByteArray(32) { effective[it % effective.size] }
        return SecretKeySpec(derived, "AES")
    }

    internal fun encrypt(plaintext: ByteArray, keySpec: SecretKeySpec): ByteArray =
        aesCbc.get()!!.apply { init(Cipher.ENCRYPT_MODE, keySpec, defaultIv) }.doFinal(plaintext)

    internal fun decrypt(ciphertext: ByteArray, keySpec: SecretKeySpec): ByteArray =
        aesCbc.get()!!.apply { init(Cipher.DECRYPT_MODE, keySpec, defaultIv) }.doFinal(ciphertext)

    fun hash(ciphertext: ByteArray): String = hexOf(sha1Digest().digest(ciphertext))

    internal fun hexOf(digest: ByteArray): String {
        val chars = CharArray(40)
        for (i in 0 until 20) {
            val value = digest[i].toInt() and 255
            chars[i * 2] = HEX[value ushr 4]
            chars[i * 2 + 1] = HEX[value and 15]
        }
        return String(chars)
    }

    fun verify(bytes: ByteArray, hash: String, size: Int): ByteArray {
        if (bytes.size != size || hash(bytes) != normalizedHash(hash)) throw AranIntegrityException(hash)
        return bytes
    }
}
