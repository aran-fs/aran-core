package org.fos.aran

import org.junit.Assert.*
import org.junit.Test

class FormatTest {
    private val hash = "A".repeat(40)

    @Test fun pythonCipherVector() {
        val plaintext = ByteArray(48) { it.toByte() }
        val expected = hex("042e92ba99e00f77f834ffea2aff555ecb9223fa38fc4c0ab0d31855ec9bc81a5195fdff72194c644e763de52b417bf6")
        val ciphertext = AranCrypto.encrypt(plaintext, byteArrayOf())
        assertArrayEquals(expected, ciphertext)
        assertArrayEquals(plaintext, AranCrypto.decrypt(ciphertext, byteArrayOf()))
    }

    @Test fun canonicalWrappedKey() {
        val manifest = AranManifest.parse(wrappedManifest())
        val key = manifest.resolveKey(AranCredentials(password = "hunter2"))
        assertArrayEquals("my-block-key".toByteArray(), key)
    }

    @Test fun wrongAndMissingPasswordFail() {
        val manifest = AranManifest.parse(wrappedManifest())
        assertThrows(AranPasswordException::class.java) { manifest.resolveKey(AranCredentials(password = "wrong")) }
        assertThrows(AranPasswordException::class.java) { manifest.resolveKey(AranCredentials()) }
    }

    @Test fun explicitEmptyKeyOverridesWrappedKey() {
        val manifest = AranManifest.parse(wrappedManifest())
        assertArrayEquals(byteArrayOf(), manifest.resolveKey(AranCredentials(byteArrayOf())))
    }

    @Test fun defaultsUnknownFieldsAndCaseNormalization() {
        val manifest = AranManifest.parse("""{"block_list":["${hash.lowercase()},7"],"future":{"value":true}}""")
        assertEquals(4_194_304, manifest.blockSize)
        assertEquals("AES", manifest.method)
        assertEquals(7L, manifest.size)
        assertEquals(hash, manifest.entries.single().hash)
        assertArrayEquals("Yes,We_Loving_U.".toByteArray(), manifest.resolveKey(AranCredentials()))
    }

    @Test fun explicitSizeCanTruncateAvailablePlaintext() {
        val manifest = AranManifest.parse("""{"block_list":["$hash,16","$hash,3"],"block_size":16,"size":5}""")
        assertEquals(5L, manifest.size)
    }

    @Test fun embeddedKeyAndExplicitPrecedence() {
        val manifest = AranManifest.parse("""{"block_list":["$hash,7"],"key":"embedded"}""")
        assertArrayEquals("embedded".toByteArray(), manifest.resolveKey(AranCredentials()))
        assertArrayEquals("explicit".toByteArray(), manifest.resolveKey(AranCredentials("explicit".toByteArray())))
    }

    @Test fun malformedManifestsAreRejected() {
        val invalid = listOf(
            "{}", "[]", "{\"block_list\":[]}",
            """{"block_list":["../escape,1"]}""",
            """{"block_list":["$hash,17"],"block_size":16}""",
            """{"block_list":["$hash,1","$hash,1"],"block_size":16}""",
            """{"block_list":["$hash,16","$hash,0"],"block_size":16}""",
            """{"block_list":["$hash,0","$hash,16"],"block_size":16}""",
            """{"block_list":["$hash,0"],"size":1}""",
            """{"block_list":["$hash,1"],"block_size":17}""",
            """{"block_list":["$hash,1"],"block_size":67108880}""",
            """{"block_list":["$hash,1"],"size":2}""",
            """{"block_list":["$hash,1"],"size":-1}""",
            """{"block_list":["$hash,1"],"size":9223372036854775808}""",
            """{"block_list":["$hash,1"],"size":"1"}""",
            """{"block_list":["$hash,1"],"method":"NONE"}""",
            """{"block_list":["$hash,1"],"key":null}""",
            wrappedManifest().replace("200000", "2000001"),
            wrappedManifest().replace("200000", "0"),
            wrappedManifest().replace("\"key_wrap\"", "\"key\":\"x\",\"key_wrap\"")
        )
        for (json in invalid) assertThrows(json, AranFormatException::class.java) { AranManifest.parse(json) }
    }

    @Test fun deeplyNestedUnknownFieldIsBounded() {
        val nested = "[".repeat(1000) + "0" + "]".repeat(1000)
        assertThrows(AranFormatException::class.java) {
            AranManifest.parse("""{"block_list":["$hash,1"],"unknown":$nested}""")
        }
    }

    @Test fun entryCollectionCannotBeMutated() {
        val manifest = AranManifest.parse("""{"block_list":["$hash,1"]}""")
        assertThrows(UnsupportedOperationException::class.java) {
            (manifest.entries as MutableList<AranBlockEntry>).clear()
        }
    }

    @Test fun explicitZeroSizeIsNotTreatedAsAbsent() {
        val manifest = AranManifest.parse("""{"block_list":["$hash,1"],"size":0}""")
        assertEquals(0L, manifest.size)
        val reader = AranReader(manifest, BlockSource { _, _ -> fail("No block should be fetched"); byteArrayOf() })
        assertArrayEquals(byteArrayOf(), reader.readRange(0, 16))
        assertEquals(0L, reader.copyTo(java.io.ByteArrayOutputStream()))
    }

    @Test fun singleZeroByteSentinelManifestParsesAndReadsEmpty() {
        val manifest = AranManifest.parse("""{"block_list":["$hash,0"],"block_size":16,"method":"AES-GCM","size":0}""")
        assertEquals(0L, manifest.size)
        assertEquals(1, manifest.entries.size)
        assertEquals(0, manifest.entries.single().dataSize)
        val reader = AranReader(manifest, BlockSource { _, _ -> fail("No block should be fetched"); byteArrayOf() })
        assertArrayEquals(byteArrayOf(), reader.readRange(0, 16))
        assertEquals(0L, reader.copyTo(java.io.ByteArrayOutputStream()))
    }

    @Test fun floatingExponentAndNullNumbersRejected() {
        for (number in listOf("1.0", "1e0", "null", "true", "-0.0")) {
            assertThrows(AranFormatException::class.java) {
                AranManifest.parse("""{"block_list":["$hash,1"],"size":$number}""")
            }
        }
    }

    @Test fun manifestBytesAndTokenCountsAreBounded() {
        assertThrows(AranFormatException::class.java) { AranManifest.parse(" ".repeat(AranLimits.MAX_MANIFEST_BYTES + 1)) }
        val values = "0,".repeat(450_001) + "0"
        assertThrows(AranFormatException::class.java) { AranManifest.parse("""{"block_list":["$hash,1"],"unknown":[$values]}""") }
    }

    @Test fun keyDerivationRepeatsAndTruncatesBytes() {
        val data = ByteArray(32) { it.toByte() }
        assertArrayEquals(AranCrypto.encrypt(data, "abc".toByteArray()),
            AranCrypto.encrypt(data, ByteArray(32) { "abc"[it % 3].code.toByte() }))
        assertArrayEquals(AranCrypto.encrypt(data, ByteArray(32) { it.toByte() }),
            AranCrypto.encrypt(data, ByteArray(80) { it.toByte() }))
    }

    @Test fun packedSubblockVectorAndRejections() {
        val key = "my-block-key".toByteArray()
        val pt1 = ByteArray(32) { it.toByte() }
        val pt2 = ByteArray(32) { (it + 32).toByte() }
        val c1 = AranCipher(AranMethod.AES_GCM_DET, key, true).encrypt(pt1)
        val c2 = AranCipher(AranMethod.AES_GCM_DET, key, true).encrypt(pt2)
        val h1 = "142905AC238FFD7141ABEFB36138997BE6A44874"
        val h2 = "37054E03D66941FCA53AAF7C73FE192723ABF216"
        assertEquals(h1, AranCrypto.hash(c1))
        assertEquals(h2, AranCrypto.hash(c2))
        val map = mapOf(h1 to c1, h2 to c2)
        val src = BlockSource { h, _ -> map[h] ?: error("missing $h") }

        val mSingle = AranManifest.parse("""{"block_list":["$h1,10@12"],"block_size":32,"method":"AES-GCM-DET","size":10}""")
        assertArrayEquals(hex("0c0d0e0f101112131415"), AranReader(mSingle, src, AranCredentials(key)).readRange(0, 10))

        val splitJson = """{"block_list":["$h1,12@20","$h2,8"],"block_size":32,"method":"AES-GCM-DET","size":20}"""
        val mSplit = AranManifest.parse(splitJson)
        assertTrue(mSplit.toJson().contains("$h1,12@20"))
        assertFalse(mSplit.toJson().contains("@0"))
        val rSplit = AranReader(mSplit, src, AranCredentials(key))
        assertArrayEquals(hex("1415161718191a1b1c1d1e1f2021222324252627"), rSplit.readRange(0, 20))
        assertArrayEquals(hex("1e1f20212223"), rSplit.readRange(10, 6))
        val copied = java.io.ByteArrayOutputStream()
        assertEquals(20L, rSplit.copyTo(copied))
        assertArrayEquals(hex("1415161718191a1b1c1d1e1f2021222324252627"), copied.toByteArray())

        for (bad in listOf(
            """{"block_list":["$h1,10@23"],"block_size":32,"size":10}""",
            """{"block_list":["$h1,0@1"],"block_size":32,"size":0}""",
            """{"block_list":["$h1,10","$h2,5"],"block_size":32,"size":15}""",
            """{"block_list":["$h1,10@+1"],"block_size":32,"size":10}""",
            """{"block_list":["$h1,10@-1"],"block_size":32,"size":10}""",
            """{"block_list":["$h1,10@1@2"],"block_size":32,"size":10}"""
        )) {
            assertThrows(bad, AranFormatException::class.java) { AranManifest.parse(bad) }
        }
    }

    companion object {
        fun hex(value: String): ByteArray = value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        fun wrappedManifest(): String = """{"block_list":["${"A".repeat(40)},16"],"block_size":16,"key_wrap":{"kdf":"pbkdf2-sha256","cipher":"aes-256-gcm","iter":200000,"salt":"AAECAwQFBgcICQoLDA0ODw==","nonce":"EBESExQVFhcYGRob","wrapped":"UJbg5Yu45beUpMYenIbw5o7J7mGIQskfQ02p+w=="}}"""
    }
}
