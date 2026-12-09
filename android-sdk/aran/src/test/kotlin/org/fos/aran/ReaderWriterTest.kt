package org.fos.aran

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ReaderWriterTest {
    @get:Rule val temporary = TemporaryFolder()
    private fun store() = LocalBlockStore(temporary.newFolder())

    @Test fun rangesCrossBlocksAndTruncateAtEof() {
        val store = store()
        val data = ByteArray(81) { it.toByte() }
        val file = temporary.newFile()
        AranWriter(store, options = AranWriteOptions(32)).write(data.inputStream(), file)
        val reader = AranReader.openLocal(file, store)
        assertArrayEquals(data.copyOfRange(27, 74), reader.readRange(27, 47))
        assertArrayEquals(data.copyOfRange(70, 81), reader.readRange(70, 50))
        assertArrayEquals(byteArrayOf(), reader.readRange(Long.MAX_VALUE, 10))
        assertArrayEquals(byteArrayOf(), reader.readRange(81, 10))
        assertArrayEquals(byteArrayOf(), reader.readRange(0, 0))
        assertThrows(IllegalArgumentException::class.java) { reader.readRange(-1, 1) }
        assertThrows(IllegalArgumentException::class.java) { reader.readRange(0, -1) }
        assertThrows(IllegalArgumentException::class.java) { reader.readRange(0, Int.MAX_VALUE) }
    }

    @Test fun rangeBeyondTwoGiBUsesLongArithmetic() {
        val blockSize = 65536
        val ciphertext = AranCrypto.encrypt(ByteArray(blockSize) { (it % 239).toByte() }, byteArrayOf())
        val hash = AranCrypto.hash(ciphertext)
        val records = List(32770) { "\"$hash,$blockSize\"" }.joinToString(",")
        val manifest = AranManifest.parse("""{"block_list":[$records],"block_size":$blockSize}""")
        var fetches = 0
        val reader = AranReader(manifest, BlockSource { _, _ -> fetches++; ciphertext })
        val result = reader.readRange(2_147_483_648L + 5, 7)
        assertArrayEquals(ByteArray(7) { (it + 5).toByte() }, result)
        assertEquals(1, fetches)
    }

    @Test fun customSourceCannotBypassIntegrityChecks() {
        val manifest = AranManifest.parse("""{"block_list":["${"A".repeat(40)},16"],"block_size":16}""")
        val reader = AranReader(manifest, BlockSource { _, _ -> ByteArray(16) })
        assertThrows(AranIntegrityException::class.java) { reader.readRange(0, 1) }
    }

    @Test fun copyHonorsExplicitSizeWithoutClosingCallerOutput() {
        val store = store()
        val file = temporary.newFile()
        val data = ByteArray(50) { it.toByte() }
        val manifest = AranWriter(store, options = AranWriteOptions(16)).write(data.inputStream(), file)
        val shorter = AranManifest.parse(manifest.toJson().replace("\"size\":50", "\"size\":19"))
        var closed = false
        val output = object : ByteArrayOutputStream() { override fun close() { closed = true } }
        val count = AranReader(shorter, store).copyTo(output)
        assertEquals(19L, count)
        assertArrayEquals(data.copyOf(19), output.toByteArray())
        assertFalse(closed)
    }

    @Test fun writerFillsPartialReadsWithoutClosingInput() {
        val data = ByteArray(47) { it.toByte() }
        var closed = false
        val input = object : ByteArrayInputStream(data) {
            override fun read(bytes: ByteArray, offset: Int, length: Int): Int = super.read(bytes, offset, minOf(length, 3))
            override fun close() { closed = true }
        }
        val store = store()
        val manifest = AranWriter(store, options = AranWriteOptions(16)).write(input, temporary.newFile())
        assertEquals(listOf(16, 16, 15), manifest.entries.map { it.dataSize })
        assertArrayEquals(data, AranReader(manifest, store).readRange(0, 47))
        assertFalse(closed)
    }

    @Test fun randomTailsButFullBlocksDeduplicate() {
        val store = store()
        val writer = AranWriter(store, options = AranWriteOptions(16))
        val data = ByteArray(33) { 7 }
        val first = writer.write(data.inputStream(), temporary.newFile())
        val second = writer.write(data.inputStream(), temporary.newFile())
        assertEquals(first.entries[0].hash, first.entries[1].hash)
        assertEquals(first.entries[0].hash, second.entries[0].hash)
        assertNotEquals(first.entries.last().hash, second.entries.last().hash)
        assertEquals(3, store.directory.listFiles()!!.size)
    }

    @Test fun corruptedLocalBlockFallsBackWithoutDeletionOrCaching() {
        val store = store()
        val data = ByteArray(16) { 42 }
        val hash = AranCrypto.hash(data)
        val local = File(store.directory, hash).apply { writeBytes(ByteArray(16)) }
        val source = FallbackBlockSource(listOf(store, BlockSource { _, _ -> data }))
        assertArrayEquals(data, source.fetch(hash, 16))
        assertArrayEquals(ByteArray(16), local.readBytes())
    }

    @Test fun localPublicationRepairsCorruptionAndPreservesValidBlocks() {
        val store = store()
        val data = ByteArray(16) { 42 }
        val hash = AranCrypto.hash(data)
        val local = File(store.directory, hash).apply { writeBytes(ByteArray(16)) }
        assertEquals(hash, store.put(data))
        assertArrayEquals(data, store.fetch(hash.lowercase(), 16))
        assertTrue(local.setLastModified(1_000_000L))
        store.put(data)
        assertEquals(1_000_000L, local.lastModified())
    }

    @Test fun failedInputPreservesPreviousManifest() {
        val store = store()
        val file = temporary.newFile().apply { writeText("previous manifest") }
        val input = object : InputStream() {
            var calls = 0
            override fun read(): Int = if (calls++ < 16) 1 else throw IOException("fixture failure")
        }
        assertThrows(IOException::class.java) { AranWriter(store, options = AranWriteOptions(16)).write(input, file) }
        assertEquals("previous manifest", file.readText())
    }

    @Test fun emptyWriteProducesZeroByteSentinelManifest() {
        val store = store()
        val file = temporary.newFile().apply { writeText("previous") }
        val manifest = AranWriter(store, options = AranWriteOptions(16)).write(byteArrayOf().inputStream(), file)
        assertEquals(0L, manifest.size)
        assertEquals(1, manifest.entries.size)
        assertEquals(0, manifest.entries.single().dataSize)
        val reader = AranReader.openLocal(file, store)
        assertArrayEquals(byteArrayOf(), reader.readRange(0, 16))
        assertEquals(0L, reader.copyTo(ByteArrayOutputStream()))
    }

    @Test fun failedManifestPublicationRetainsDestinationAndCleansTemporary() {
        val directory = temporary.newFolder()
        val target = File(directory, "manifest").apply { mkdir(); resolve("child").writeText("keep") }
        assertThrows(IOException::class.java) {
            AranWriter(store(), options = AranWriteOptions(16)).write(ByteArray(16).inputStream(), target)
        }
        assertEquals(listOf("manifest"), directory.list()!!.toList())
        assertEquals("keep", target.resolve("child").readText())
    }

    @Test fun plaintextEmbeddingRejectsNonUtf8BeforePublication() {
        val file = temporary.newFile().apply { writeText("previous") }
        assertThrows(AranFormatException::class.java) {
            AranWriter(store(), AranCredentials(byteArrayOf(0xFF.toByte())), AranWriteOptions(16, KeyEmbedding.PLAIN))
                .write(ByteArray(16).inputStream(), file)
        }
        assertEquals("previous", file.readText())
    }

    @Test fun failedBlockPublicationPreservesPreviousManifest() {
        val store = store()
        val data = ByteArray(16)
        val hash = AranCrypto.hash(AranCrypto.encrypt(data, byteArrayOf()))
        File(store.directory, hash).apply { mkdir(); resolve("child").writeText("keep") }
        val file = temporary.newFile().apply { writeText("previous") }
        assertThrows(IOException::class.java) {
            AranWriter(store, options = AranWriteOptions(16)).write(data.inputStream(), file)
        }
        assertEquals("previous", file.readText())
    }

    @Test fun localOversizedBlockIsBoundedAndCanBeRepaired() {
        val store = store()
        val data = ByteArray(16)
        val hash = AranCrypto.hash(data)
        val block = File(store.directory, hash).apply { writeBytes(ByteArray(17)) }
        assertThrows(AranLimitException::class.java) { store.fetch(hash, 16) }
        assertEquals(17L, block.length())
        store.put(data)
        assertArrayEquals(data, store.fetch(hash, 16))
    }

    @Test fun manifestInputRejectsMalformedUtf8AndOversize() {
        val source = BlockSource { _, _ -> fail("Parsing must finish before fetching"); byteArrayOf() }
        val file = temporary.newFile().apply { writeBytes(byteArrayOf(255.toByte())) }
        assertThrows(AranFormatException::class.java) { AranReader.openLocal(file, source) }
        java.io.RandomAccessFile(file, "rw").use { it.setLength(AranLimits.MAX_MANIFEST_BYTES.toLong() + 1) }
        assertThrows(AranLimitException::class.java) { AranReader.openLocal(file, source) }
    }

    @Test fun sourceHashIsValidatedBeforeFilesystemAccess() {
        val store = store()
        assertThrows(AranFormatException::class.java) { store.fetch("../outside", 16) }
        assertThrows(AranFormatException::class.java) { store.fetch("A".repeat(40), Int.MAX_VALUE) }
    }

    @Test fun prefetchFetchesOneVerifiedBlockWithoutDecrypting() {
        val blockSize = 16
        val blocks = List(3) { n -> AranCrypto.encrypt(ByteArray(blockSize) { (n * 16 + it).toByte() }, byteArrayOf()) }
        val hashes = blocks.map { AranCrypto.hash(it) }
        val records = hashes.joinToString(",") { "\"$it,$blockSize\"" }
        val manifest = AranManifest.parse("""{"block_list":[$records],"block_size":$blockSize}""")
        val fetched = mutableListOf<String>()
        val reader = AranReader(manifest, BlockSource { hash, _ -> fetched += hash; blocks[hashes.indexOf(hash)] })
        reader.prefetch(1)
        assertEquals(listOf(hashes[1]), fetched)
        assertThrows(IllegalArgumentException::class.java) { reader.prefetch(3) }
        assertThrows(IllegalArgumentException::class.java) { reader.prefetch(-1) }
        val corrupt = AranReader(manifest, BlockSource { _, _ -> ByteArray(blockSize) })
        assertThrows(AranIntegrityException::class.java) { corrupt.prefetch(0) }
    }
}
