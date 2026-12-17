package org.fos.aran

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InterruptedIOException
import java.net.SocketTimeoutException
import org.bouncycastle.crypto.engines.SM4Engine
import org.bouncycastle.crypto.params.KeyParameter
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class CipherTest {
    @get:Rule val temporary = TemporaryFolder()
    private val allMethods = AranReadOptions(AranMethod.entries.toSet())

    @Test fun roundTripAndRangesWhenEachMethodIsOptedIn() {
        for (method in AranMethod.entries) {
            val store = LocalBlockStore(temporary.newFolder())
            val file = temporary.newFile()
            val data = ByteArray(113) { it.toByte() }
            val writer = AranWriter(store, options = AranEncodingOptions(method, 48))
            val manifest = writer.write(data.inputStream(), file)
            val reader = AranReader.openLocal(file, store, readOptions = allMethods)
            val output = ByteArrayOutputStream()
            assertEquals(113L, reader.copyTo(output))
            assertArrayEquals(data, output.toByteArray())
            assertArrayEquals(data.copyOfRange(43, 99), reader.readRange(43, 56))
            assertEquals(method.wireName, manifest.method)
            assertArrayEquals(data, AranReader(AranManifest.parse(manifest.toJson(), allMethods),
                store, readOptions = allMethods).readRange(0, data.size))
        }
    }

    @Test fun nonAesPolicyCannotBeBypassedWhenManifestAlreadyParsed() {
        val defaultAllowed = setOf(AranMethod.AES, AranMethod.AES_GCM, AranMethod.AES_GCM_DET)
        for (method in AranMethod.entries.filter { it !in defaultAllowed }) {
            val json = """{"method":"${method.wireName}","block_size":16,"block_list":["${"A".repeat(40)},16"]}"""
            assertThrows(AranFormatException::class.java) { AranManifest.parse(json) }
            val manifest = AranManifest.parse(json, allMethods)
            assertThrows(AranFormatException::class.java) {
                AranReader(manifest, BlockSource { _, _ -> error("Must not fetch") })
            }
        }
    }

    @Test fun unknownMethodFailsWhenAllKnownMethodsAreAllowed() {
        assertThrows(AranFormatException::class.java) {
            AranManifest.parse("""{"method":"unknown","block_list":["${"A".repeat(40)},1"]}""", allMethods)
        }
    }

    @Test fun rawStoreAcceptsUnalignedCiphertextWhenWithinBounds() {
        val store = LocalBlockStore(temporary.newFolder())
        val bytes = byteArrayOf(1, 2, 3)
        val hash = store.put(bytes)
        assertArrayEquals(bytes, store.fetch(hash, 3))
        assertThrows(AranFormatException::class.java) { store.put(byteArrayOf()) }
    }

    @Test fun cancellationPropagatesWhenFallbackReceivesInterruption() {
        val failure = InterruptedIOException("cancelled")
        val source = FallbackBlockSource(listOf(BlockSource { _, _ -> throw failure },
            BlockSource { _, _ -> error("Must not fetch after cancellation") }))
        assertSame(failure, assertThrows(InterruptedIOException::class.java) { source.fetch("A".repeat(40), 16) })
    }

    @Test fun timeoutFallsThroughWhenFallbackHasAnotherSource() {
        val bytes = byteArrayOf(1)
        val source = FallbackBlockSource(listOf(BlockSource { _, _ -> throw SocketTimeoutException() },
            BlockSource { _, _ -> bytes }))
        assertArrayEquals(bytes, source.fetch(AranCrypto.hash(bytes), 1))
    }

    @Test fun rawSm4PreservesPaddingLikeEndingsWhenExactSizeMatchesGoFrame() {
        for (padding in 0..16) {
            val data = ByteArray(32) { if (it >= 16) padding.toByte() else it.toByte() }
            val engine = SM4Engine().apply { init(true, KeyParameter(AranCrypto.defaultKey())) }
            val ciphertext = ByteArray(32)
            for (offset in data.indices step 16) engine.processBlock(data, offset, ciphertext, offset)
            val store = LocalBlockStore(temporary.newFolder())
            val hash = store.put(ciphertext)
            val manifest = AranManifest.parse(
                """{"method":"SM4","block_size":32,"block_list":["$hash,32"]}""", allMethods)
            val sizes = mutableListOf<Int>()
            val source = BlockSource { address, size -> sizes.add(size); store.fetch(address, size) }
            assertArrayEquals(data, AranReader(manifest, source, readOptions = allMethods).readRange(0, 32))
            assertEquals(listOf(48, 32), sizes)
        }
    }

    @Test fun paddedSm4DoesNotRetryRawWhenHashValidPaddingIsMalformed() {
        for (ending in listOf(0, 1, 15, 16, 17)) {
            val frame = ByteArray(48) { 16 }.apply { this[47] = ending.toByte() }
            if (ending == 16) frame[32] = 0
            val engine = SM4Engine().apply { init(true, KeyParameter(AranCrypto.defaultKey())) }
            val ciphertext = ByteArray(48)
            for (offset in frame.indices step 16) engine.processBlock(frame, offset, ciphertext, offset)
            val hash = AranCrypto.hash(ciphertext)
            val manifest = AranManifest.parse(
                """{"method":"SM4","block_size":32,"block_list":["$hash,32"]}""", allMethods)
            val sizes = mutableListOf<Int>()
            val source = BlockSource { _, size -> sizes.add(size); ciphertext }
            assertThrows(AranFormatException::class.java) {
                AranReader(manifest, source, readOptions = allMethods).readRange(0, 32)
            }
            assertEquals(listOf(48), sizes)
        }
    }

    @Test fun ciphertextExpansionFailsBeforeInputOrPublicationWhenLimitExceeded() {
        val store = LocalBlockStore(temporary.newFolder())
        val file = temporary.newFile().apply { writeText("previous") }
        val input = object : java.io.InputStream() { override fun read(): Int = error("Must not read") }
        assertThrows(AranLimitException::class.java) {
            AranWriter(store, options = AranEncodingOptions(AranMethod.RSA, AranLimits.MAX_BLOCK_BYTES)).write(input, file)
        }
        assertEquals("previous", file.readText())
        assertEquals(0, store.directory.listFiles()!!.size)
    }

    @Test fun methodAlignmentIsEnforcedWhenEncodingOptionsCreated() {
        for (size in listOf(0, -1, Int.MAX_VALUE)) {
            for (method in AranMethod.entries) assertThrows(AranFormatException::class.java) { AranEncodingOptions(method, size) }
        }
        assertThrows(AranFormatException::class.java) { AranEncodingOptions(AranMethod.AES, 8) }
        assertThrows(AranFormatException::class.java) { AranEncodingOptions(AranMethod.BLOWFISH, 7) }
        for (method in listOf(AranMethod.AES_GCM, AranMethod.AES_GCM_DET, AranMethod.SM4, AranMethod.RSA, AranMethod.NONE)) {
            val store = LocalBlockStore(temporary.newFolder())
            val data = byteArrayOf(1, 2, 3, 4)
            val manifest = AranWriter(store, options = AranEncodingOptions(method, 3)).write(data.inputStream(), temporary.newFile())
            assertArrayEquals(data, AranReader(manifest, store, readOptions = allMethods).readRange(0, 4))
        }
    }

    @Test fun rsaFrameLengthIsCheckedWhenChunkBoundaryChanges() {
        for (size in listOf(1, 52, 53, 54, 105, 106, 107)) {
            val data = ByteArray(size) { it.toByte() }
            val ciphertext = AranCipher(AranMethod.RSA, byteArrayOf(), true).encrypt(data)
            assertEquals(((size + 52) / 53) * 64, ciphertext.size)
            assertArrayEquals(data, AranCipher(AranMethod.RSA, byteArrayOf(), false).decrypt(ciphertext, size))
            assertThrows(AranFormatException::class.java) {
                AranCipher(AranMethod.RSA, byteArrayOf(), false).decrypt(ciphertext.copyOf(ciphertext.size - 1), size)
            }
            assertThrows(AranFormatException::class.java) {
                AranCipher(AranMethod.RSA, byteArrayOf(), false).decrypt(ciphertext, size + 1)
            }
        }
    }

    @Test fun rsaPaddingIsCheckedWhenHashValidCiphertextIsInvalid() {
        val ciphertext = ByteArray(64)
        val hash = AranCrypto.hash(ciphertext)
        val manifest = AranManifest.parse("""{"method":"RSA","block_size":53,"block_list":["$hash,53"]}""", allMethods)
        assertThrows(AranFormatException::class.java) {
            AranReader(manifest, BlockSource { _, _ -> ciphertext }, readOptions = allMethods).readRange(0, 53)
        }
    }

    @Test fun rsaEmbeddingRequiresPrivateKeyWhenCustomKeyIsUsed() {
        for (embedding in listOf(KeyEmbedding.PLAIN, KeyEmbedding.WRAPPED)) {
            val store = LocalBlockStore(temporary.newFolder())
            assertThrows(AranFormatException::class.java) {
                AranWriter(store, AranCredentials(AranRsa.samplePublic.toByteArray(), "pw"), AranEncodingOptions(AranMethod.RSA, 54, embedding))
            }
            val data = ByteArray(57) { it.toByte() }
            val manifest = AranWriter(store, AranCredentials(AranRsa.samplePrivate.toByteArray(), "pw"),
                AranEncodingOptions(AranMethod.RSA, 54, embedding)).write(data.inputStream(), temporary.newFile())
            assertArrayEquals(data, AranReader(manifest, store, AranCredentials(password = "pw"), allMethods).readRange(0, 57))
        }
    }

    @Test fun defaultRsaEmbeddingKeepsPlaceholderWhenNoCustomKeySupplied() {
        val store = LocalBlockStore(temporary.newFolder())
        val manifest = AranWriter(store, options = AranEncodingOptions(AranMethod.RSA, 1, KeyEmbedding.PLAIN))
            .write(byteArrayOf(7).inputStream(), temporary.newFile())
        assertEquals("Yes,We_Loving_U.", manifest.embeddedKey)
        assertArrayEquals(byteArrayOf(7), AranReader(manifest, store, readOptions = allMethods).readRange(0, 1))
    }

    @Test fun wrongPemFailsBeforeFetchingWhenRsaReaderCreated() {
        val manifest = AranManifest.parse("""{"method":"RSA","block_size":1,"block_list":["${"A".repeat(40)},1"]}""", allMethods)
        for (pem in listOf("not PEM", AranRsa.samplePublic, AranRsa.samplePrivate.replace("MIIB", "!!!!"),
            AranRsa.samplePrivate.replace("RSA PRIVATE", "PRIVATE"))) {
            assertThrows(AranFormatException::class.java) {
                AranReader(manifest, BlockSource { _, _ -> error("Must not fetch") }, AranCredentials(pem.toByteArray()), allMethods)
            }
        }
    }

    @Test fun policySnapshotsCallerSetWhenCallerMutatesOriginal() {
        val allowed = mutableSetOf(AranMethod.AES)
        val policy = AranReadOptions(allowed)
        allowed.add(AranMethod.NONE)
        assertEquals(setOf(AranMethod.AES), policy.allowedMethods)
    }

    @Test fun exactCiphertextLimitIsAcceptedWhenExpansionFits() {
        val maximum = AranLimits.MAX_BLOCK_BYTES
        for (method in listOf(AranMethod.AES_GCM, AranMethod.AES_GCM_DET)) {
            assertEquals(listOf(maximum + 28), AranCipher(method, "max-key".toByteArray(), true).ciphertextSizes(maximum))
            assertEquals(listOf(maximum + 28), AranCipher(method, "max-key".toByteArray(), false).ciphertextSizes(maximum))
        }
        assertEquals(listOf(maximum), AranCipher(AranMethod.AES, byteArrayOf(), true).ciphertextSizes(maximum))
        assertEquals(listOf(maximum), AranCipher(AranMethod.SM4, byteArrayOf(), true).ciphertextSizes(maximum - 1))
        assertEquals(listOf(maximum + 16), AranCipher(AranMethod.SM4, byteArrayOf(), true).ciphertextSizes(maximum))
        assertEquals(listOf(maximum + 16, maximum), AranCipher(AranMethod.SM4, byteArrayOf(), false).ciphertextSizes(maximum))
        val rsa = AranCipher(AranMethod.RSA, byteArrayOf(), true)
        val largestFrame = maximum / 64 * 53
        assertEquals(listOf(maximum), rsa.ciphertextSizes(largestFrame))
        assertThrows(AranLimitException::class.java) { rsa.ciphertextSizes(largestFrame + 1) }
        val manifest = AranManifest.parse(
            """{"method":"RSA","block_size":$maximum,"block_list":["${"A".repeat(40)},1"]}""", allMethods)
        assertThrows(AranLimitException::class.java) {
            AranReader(manifest, BlockSource { _, _ -> error("Must preflight before fetch") }, readOptions = allMethods)
        }
    }
}
