package org.fos.aran

import java.io.IOException
import java.util.Base64
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.pkcs.RSAPrivateKey
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.encodings.PKCS1Encoding
import org.bouncycastle.crypto.engines.RSABlindedEngine
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.params.RSAKeyParameters
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters

internal class AranRsa(key: ByteArray, private val encrypting: Boolean) {
    private val parameters = parse(key, encrypting)
    val modulusBytes = (parameters.modulus.bitLength() + 7) / 8
    val chunkSize = modulusBytes - 11

    init { formatCheck(chunkSize > 0, "RSA modulus too small") }

    fun transform(input: ByteArray, frameSize: Int): ByteArray {
        val cipher = PKCS1Encoding(RSABlindedEngine())
        cipher.init(encrypting, ParametersWithRandom(parameters, AranCrypto.random))
        val output = ByteArray(if (encrypting) ciphertextSize(frameSize) else frameSize)
        val stride = if (encrypting) chunkSize else modulusBytes
        var written = 0
        try {
            for (offset in input.indices step stride) {
                val recovered = cipher.processBlock(input, offset, minOf(stride, input.size - offset))
                val expected = if (encrypting) modulusBytes else minOf(chunkSize, frameSize - written)
                formatCheck(recovered.size == expected, "Invalid RSA plaintext chunk length")
                recovered.copyInto(output, written)
                written += recovered.size
            }
        } catch (failure: InvalidCipherTextException) {
            throw AranFormatException("Invalid RSA PKCS#1 v1.5 ciphertext", failure)
        } catch (failure: org.bouncycastle.crypto.DataLengthException) {
            throw AranFormatException("Invalid RSA ciphertext length", failure)
        }
        formatCheck(written == output.size, "Invalid RSA plaintext frame length")
        return output
    }

    fun ciphertextSize(frameSize: Int): Int {
        val size = ((frameSize.toLong() + chunkSize - 1) / chunkSize) * modulusBytes
        if (size > AranLimits.MAX_BLOCK_BYTES) throw AranLimitException("RSA ciphertext exceeds SDK limit")
        return size.toInt()
    }

    companion object {
        internal val samplePublic = """
            -----BEGIN RSA PUBLIC KEY-----
            MEgCQQCSPKoXDppbQj7c9RsmUc15NLSkVqNzCdjU+sy8BjOJyHhz3mG5iX1Qpfse
            gFvn7xhCGeAgX+2veKHAnn2tQo3/AgMBAAE=
            -----END RSA PUBLIC KEY-----
        """.trimIndent() + "\n"
        internal val samplePrivate = """
            -----BEGIN RSA PRIVATE KEY-----
            MIIBPAIBAAJBAJI8qhcOmltCPtz1GyZRzXk0tKRWo3MJ2NT6zLwGM4nIeHPeYbmJ
            fVCl+x6AW+fvGEIZ4CBf7a94ocCefa1Cjf8CAwEAAQJAYSkLPYyHQ/DswXPcmQYq
            xcgd6T5jFLDLLx5/XsGjgxVZQUtwXu1NmvCXfmyJkj32CaNsQFz2pAaDHqw92O9F
            IQIjAMXGllAAqNEY+7T1cNvL51QPngZ6eBLgX7OJJ3roGZKKoY8CHwC9SdjL9fB6
            m3IM35ZKxaX5vF/G7Dp+4KD/VO9UNJECIwCYsXe/kKLFvQoobg6SQ9z3047n5Ynq
            2PxKOqwWgjesIggVAh4YcAlCQ805NwphaRhRLPVBqbU/zE29Bakjbca8O1ECIimC
            wmcx8tnSh75d2jlMUF7dRfvWil3cnqZ4/7YEyKvMqqo=
            -----END RSA PRIVATE KEY-----
        """.trimIndent() + "\n"

        fun validateEmbedding(key: ByteArray) {
            if (key.isEmpty() || key.contentEquals(AranCrypto.defaultKey())) return
            parse(key, false)
        }

        private fun parse(key: ByteArray, encrypting: Boolean): RSAKeyParameters {
            val text = if (key.isEmpty() || key.contentEquals(AranCrypto.defaultKey())) {
                if (encrypting) samplePublic else samplePrivate
            } else decodeUtf8(key)
            val pem = text.trim()
            val privateKey = pem.startsWith("-----BEGIN RSA PRIVATE KEY-----")
            val label = if (privateKey) "RSA PRIVATE KEY" else "RSA PUBLIC KEY"
            val header = "-----BEGIN $label-----"
            val footer = "-----END $label-----"
            formatCheck(pem.startsWith(header) && pem.endsWith(footer), "Expected PKCS#1 RSA PEM")
            formatCheck(encrypting || privateKey, "RSA decryption or embedding requires a private PKCS#1 PEM key")
            try {
                val body = pem.substring(header.length, pem.length - footer.length).filterNot { it.isWhitespace() }
                val sequence = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(Base64.getDecoder().decode(body)))
                if (privateKey) {
                    formatCheck(sequence.size() == 9, "Expected two-prime RSA private key")
                    val parsed = RSAPrivateKey.getInstance(sequence)
                    formatCheck(parsed.version.signum() == 0, "Unsupported RSA key version")
                    return if (encrypting) RSAKeyParameters(false, parsed.modulus, parsed.publicExponent)
                    else RSAPrivateCrtKeyParameters(parsed.modulus, parsed.publicExponent, parsed.privateExponent,
                        parsed.prime1, parsed.prime2, parsed.exponent1, parsed.exponent2, parsed.coefficient)
                }
                formatCheck(sequence.size() == 2, "Invalid RSA public key")
                val parsed = RSAPublicKey.getInstance(sequence)
                return RSAKeyParameters(false, parsed.modulus, parsed.publicExponent)
            } catch (failure: IllegalArgumentException) {
                throw AranFormatException("Invalid PKCS#1 RSA key", failure)
            } catch (failure: IOException) {
                throw AranFormatException("Invalid PKCS#1 RSA key", failure)
            }
        }
    }
}
