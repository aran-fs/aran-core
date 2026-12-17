package org.fos.aran

import java.util.Collections

enum class AranMethod(val wireName: String) {
    AES("AES"),
    AES_GCM("AES-GCM"),
    AES_GCM_DET("AES-GCM-DET"),
    BLOWFISH("BLOWFISH"),
    SM4("SM4"),
    RSA("RSA"),
    NONE("NONE")
}

data class AranEncodingOptions(
    val method: AranMethod = AranMethod.AES,
    val blockSize: Int = AranLimits.DEFAULT_BLOCK_SIZE,
    val embedding: KeyEmbedding = KeyEmbedding.NONE
) {
    init { validatePlaintextSize(blockSize, method) }
}

class AranReadOptions(
    allowedMethods: Set<AranMethod> = setOf(AranMethod.AES, AranMethod.AES_GCM, AranMethod.AES_GCM_DET)
) {
    val allowedMethods: Set<AranMethod> = Collections.unmodifiableSet(HashSet(allowedMethods))

    internal fun accept(method: String): AranMethod {
        val parsed = parseMethod(method)
        formatCheck(parsed in allowedMethods, "Cipher $method is not allowed by read policy")
        return parsed
    }
}

internal fun parseMethod(method: String): AranMethod =
    AranMethod.entries.firstOrNull { it.wireName == method } ?: throw AranFormatException("Unsupported cipher: $method")

internal fun validateCiphertextSize(size: Int) {
    formatCheck(size in 1..AranLimits.MAX_CIPHERTEXT_BYTES, "Ciphertext size outside SDK limit")
}

internal fun validatePlaintextSize(size: Int, method: AranMethod) {
    formatCheck(size in 1..AranLimits.MAX_BLOCK_BYTES, "Plaintext block_size outside SDK limit")
    val alignment = when (method) {
        AranMethod.AES -> 16
        AranMethod.BLOWFISH -> 8
        AranMethod.AES_GCM, AranMethod.AES_GCM_DET, AranMethod.SM4, AranMethod.RSA, AranMethod.NONE -> 1
    }
    formatCheck(size % alignment == 0, "Invalid $method block_size")
}
