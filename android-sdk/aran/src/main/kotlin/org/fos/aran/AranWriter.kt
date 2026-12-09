package org.fos.aran

import java.io.File
import java.io.InputStream

class AranWriter(
    private val store: LocalBlockStore,
    credentials: AranCredentials = AranCredentials(),
    private val options: AranEncodingOptions
) {
    constructor(
        store: LocalBlockStore,
        credentials: AranCredentials = AranCredentials(),
        options: AranWriteOptions = AranWriteOptions()
    ) : this(store, credentials, AranEncodingOptions(AranMethod.AES, options.blockSize, options.embedding))

    private val key = credentials.key() ?: if (options.embedding == KeyEmbedding.WRAPPED && options.method != AranMethod.RSA) {
        AranCrypto.randomBytes(32)
    } else {
        AranCrypto.defaultKey()
    }
    private val cipher = AranCipher(options.method, key, true)
    private val password = credentials.password
    private val kemPublicKey = credentials.kemPublicKey()
    private val kemAlgorithm = credentials.kemAlgorithm
    private val embeddedKey = if (options.embedding == KeyEmbedding.PLAIN) decodeUtf8(key) else null

    init {
        cipher.ciphertextSizes(options.blockSize)
        if (options.method == AranMethod.RSA && options.embedding == KeyEmbedding.WRAPPED && credentials.key() == null) {
            throw AranFormatException("Explicit RSA private key is required for wrapped RSA embedding")
        }
        if (options.method == AranMethod.RSA && options.embedding != KeyEmbedding.NONE) AranRsa.validateEmbedding(key)
        if (options.embedding == KeyEmbedding.WRAPPED && kemPublicKey == null && password == null) {
            throw AranPasswordException("Password or ML-KEM public key required for wrapped embedding")
        }
    }

    fun write(input: InputStream, manifestFile: File): AranManifest {
        val entries = ArrayList<AranBlockEntry>()
        var size = 0L
        val buffer = ByteArray(options.blockSize)
        while (true) {
            val count = fill(input, buffer)
            if (count == 0) break
            if (entries.size == AranLimits.MAX_ENTRIES) throw AranLimitException("Block count exceeds SDK limit")
            if (count < buffer.size) AranCrypto.randomBytes(buffer.size - count).copyInto(buffer, count)
            val hash = store.putOwned(cipher.encrypt(buffer))
            entries.add(AranBlockEntry(hash, count))
            size += count.toLong()
            if (count < buffer.size) break
        }
        if (entries.isEmpty()) {
            AranCrypto.randomBytes(options.blockSize).copyInto(buffer)
            val hash = store.putOwned(cipher.encrypt(buffer))
            entries.add(AranBlockEntry(hash, 0))
            size = 0L
        }
        val wrapped = if (options.embedding == KeyEmbedding.WRAPPED) {
            if (kemPublicKey != null) AranKeyWrap.wrapMlKem(key, kemPublicKey, kemAlgorithm)
            else AranKeyWrap.wrap(key, checkNotNull(password))
        } else null
        val manifest = AranManifest(entries, options.blockSize, size, embeddedKey, wrapped, options.method.wireName)
        val bytes = manifest.toJson().toByteArray(Charsets.UTF_8)
        if (bytes.size > AranLimits.MAX_MANIFEST_BYTES) throw AranLimitException("Manifest exceeds SDK byte limit")
        atomicPublish(manifestFile, bytes)
        return manifest
    }

    private fun fill(input: InputStream, buffer: ByteArray): Int {
        var count = 0
        while (count < buffer.size) {
            val read = input.read(buffer, count, buffer.size - count)
            if (read == -1) break
            if (read == 0) {
                val value = input.read()
                if (value == -1) break
                buffer[count++] = value.toByte()
            } else count += read
        }
        return count
    }
}
