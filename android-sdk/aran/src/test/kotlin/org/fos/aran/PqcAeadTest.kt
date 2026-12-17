package org.fos.aran

import java.io.File
import java.util.Base64
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class PqcAeadTest {
    @get:Rule val temporary = TemporaryFolder()

    @Test fun aesGcmDetCanonicalVectorMatchesPythonAndDeduplicates() {
        val plaintext = ByteArray(32) { it.toByte() }
        val key = "my-block-key".toByteArray(Charsets.UTF_8)
        val expectedHex = "ccf48d05eefdf95d7ca21db0f3e2f0f91d8bae71d02cb2076ae4e82bc795ded23eaceaef6f187dad8d5463c7b5943aeeacbdb66f25de554eed2a664a"
        val expectedHash = "142905AC238FFD7141ABEFB36138997BE6A44874"

        val enc = AranCipher(AranMethod.AES_GCM_DET, key, true)
        val ct1 = enc.encrypt(plaintext)
        val ct2 = enc.encrypt(plaintext)
        assertArrayEquals(ct1, ct2)
        assertArrayEquals(FormatTest.hex(expectedHex), ct1)
        assertEquals(expectedHash, AranCrypto.hash(ct1))
        assertArrayEquals(plaintext, AranCipher(AranMethod.AES_GCM_DET, key, false).decrypt(ct1, 32))
    }

    @Test fun aesGcmRandomizedAndRejectsTamperWrongKeyAndCrossMode() {
        val plaintext = ByteArray(45) { (it * 7).toByte() }
        val key = "secret-block-key-32-bytes-long!!".toByteArray()

        val enc = AranCipher(AranMethod.AES_GCM, key, true)
        val ct1 = enc.encrypt(plaintext)
        val ct2 = enc.encrypt(plaintext)
        assertEquals(45 + 28, ct1.size)
        assertFalse(ct1.contentEquals(ct2))

        val dec = AranCipher(AranMethod.AES_GCM, key, false)
        assertArrayEquals(plaintext, dec.decrypt(ct1, 45))
        assertArrayEquals(plaintext, dec.decrypt(ct2, 45))

        // Cross-mode must fail due to HKDF domain separation.
        assertThrows(AranFormatException::class.java) {
            AranCipher(AranMethod.AES_GCM_DET, key, false).decrypt(ct1, 45)
        }
        // Wrong key fails authentication.
        assertThrows(AranFormatException::class.java) {
            AranCipher(AranMethod.AES_GCM, "wrong-key".toByteArray(), false).decrypt(ct1, 45)
        }
        // Tampered nonce / ciphertext / tag fails authentication.
        for (idx in listOf(0, 12, ct1.lastIndex)) {
            val bad = ct1.copyOf()
            bad[idx] = (bad[idx].toInt() xor 1).toByte()
            assertThrows(AranFormatException::class.java) { dec.decrypt(bad, 45) }
        }
    }

    @Test fun defaultReadPolicyAllowsAesGcmAndAesGcmDet() {
        for (method in listOf(AranMethod.AES_GCM, AranMethod.AES_GCM_DET)) {
            val store = LocalBlockStore(temporary.newFolder())
            val file = temporary.newFile()
            val data = ByteArray(113) { it.toByte() }
            val key = "high-entropy-test-key".toByteArray()
            AranWriter(store, AranCredentials(key), AranEncodingOptions(method, 37)).write(data.inputStream(), file)
            // Default AranReadOptions() must accept AES-GCM and AES-GCM-DET without opt-in.
            val reader = AranReader.openLocal(file, store, AranCredentials(key))
            assertEquals(method.wireName, reader.manifest.method)
            assertArrayEquals(data, reader.readRange(0, data.size))
            assertArrayEquals(data.copyOfRange(20, 95), reader.readRange(20, 75))
        }
    }

    @Test fun mlKemSeedDerivationMatchesFips203CanonicalSha256() {
        val seed = ByteArray(64) { it.toByte() }
        val expected = mapOf(
            AranMlKemAlgorithm.ML_KEM_768 to "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9",
            AranMlKemAlgorithm.ML_KEM_1024 to "c7b8fa0aa471d5ae18922d6ccad5b31e1d84f92ae723abfd13747018740a8530"
        )
        for ((alg, wantHex) in expected) {
            val kp = AranMlKem.keyPairFromSeed(seed, alg)
            val gotHex = AranCrypto.sha256(kp.encapsulationKey()).joinToString("") { "%02x".format(it) }
            assertEquals(alg.wireName, wantHex, gotHex)
        }
    }

    @Test fun mlKemKeyWrapEndToEndFor768And1024() {
        for (alg in AranMlKemAlgorithm.entries) {
            val kp = AranMlKem.generateKeyPair(alg)
            val wrongKp = AranMlKem.generateKeyPair(alg)
            val store = LocalBlockStore(temporary.newFolder())
            val file = temporary.newFile()
            val payload = ByteArray(150) { (it * 13).toByte() }
            val blockKey = AranCrypto.randomBytes(32)

            val writeCreds = AranCredentials.forMlKemWrap(
                kemPublicKey = kp.encapsulationKey(),
                key = blockKey,
                algorithm = alg
            )
            val manifest = AranWriter(
                store,
                writeCreds,
                AranEncodingOptions(AranMethod.AES_GCM, 64, KeyEmbedding.WRAPPED)
            ).write(payload.inputStream(), file)

            assertTrue(manifest.toJson().contains("\"kem\":\"${alg.wireName}\""))
            assertFalse(manifest.toJson().contains("\"key\":"))

            // Open via typed kemPrivateKey factory.
            val r1 = AranReader.openLocal(file, store, AranCredentials.forMlKemUnwrap(kp.decapsulationSeed()))
            assertArrayEquals(payload, r1.readRange(0, payload.size))

            // Open via Base64 seed passed through password channel.
            val r2 = AranReader.openLocal(file, store, AranCredentials(password = kp.decapsulationSeedBase64()))
            assertArrayEquals(payload, r2.readRange(0, payload.size))

            // Missing or wrong key must fail with AranPasswordException.
            assertThrows(AranPasswordException::class.java) {
                AranReader.openLocal(file, store, AranCredentials())
            }
            assertThrows(AranPasswordException::class.java) {
                AranReader.openLocal(file, store, AranCredentials.forMlKemUnwrap(wrongKp.decapsulationSeed()))
            }
        }
    }

    @Test fun sharedCanonicalVectorsFixtureUnwrapsInAndroid() {
        val candidates = listOf(
            File("../../docs/canonical-vectors.json"),
            File("../docs/canonical-vectors.json"),
            File("docs/canonical-vectors.json")
        )
        val fixtureFile = candidates.firstOrNull { it.isFile }
            ?: error("Could not locate docs/canonical-vectors.json from ${File(".").absolutePath}")
        val root = Json.parseToJsonElement(fixtureFile.readText()).jsonObject

        // 1. Password key_wrap
        val pwObj = root["password_key_wrap"]!!.jsonObject
        val pwWrap = AranKeyWrap.parse(pwObj["key_wrap"]!!.jsonObject)
        assertArrayEquals(
            pwObj["key"]!!.jsonPrimitive.content.toByteArray(Charsets.UTF_8),
            pwWrap.unwrap(pwObj["password"]!!.jsonPrimitive.content)
        )

        // 2. ML-KEM-768 and ML-KEM-1024 key_wrap generated by Python reference
        val kemRoot = root["mlkem_key_wrap"]!!.jsonObject
        for (kem in listOf("ml-kem-768", "ml-kem-1024")) {
            val entry = kemRoot[kem]!!.jsonObject
            val seed = Base64.getDecoder().decode(entry["seed_b64"]!!.jsonPrimitive.content)
            val kw = AranKeyWrap.parse(entry["key_wrap"]!!.jsonObject)
            assertArrayEquals(
                kem,
                entry["key"]!!.jsonPrimitive.content.toByteArray(Charsets.UTF_8),
                kw.unwrapMlKem(seed)
            )
        }

        // 3. Deterministic AES-CBC full-block vector
        fun decodeHex(hex: String) = ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
        val aesObj = root["aes_cbc"]!!.jsonObject
        val aesCt = AranCipher(AranMethod.AES, aesObj["key"]!!.jsonPrimitive.content.toByteArray(Charsets.UTF_8), true)
            .encrypt(decodeHex(aesObj["plaintext_hex"]!!.jsonPrimitive.content))
        assertArrayEquals(decodeHex(aesObj["ciphertext_hex"]!!.jsonPrimitive.content), aesCt)
        assertEquals(aesObj["sha1"]!!.jsonPrimitive.content, AranCrypto.hash(aesCt))

        // 4. Packed subblock + explicit-size truncation + zero sentinel vectors
        val packed = root["packed_subblock"]!!.jsonObject
        val packedKey = packed["key"]!!.jsonPrimitive.content.toByteArray(Charsets.UTF_8)
        val packedBs = packed["block_size"]!!.jsonPrimitive.content.toInt()
        val packedMethod = packed["method"]!!.jsonPrimitive.content
        val packedBlocks = HashMap<String, ByteArray>()
        for (blkEl in packed["blocks"]!!.jsonArray) {
            val blk = blkEl.jsonObject
            val ct = AranCipher(AranMethod.AES_GCM_DET, packedKey, true)
                .encrypt(decodeHex(blk["plaintext_hex"]!!.jsonPrimitive.content))
            assertEquals(blk["sha1"]!!.jsonPrimitive.content, AranCrypto.hash(ct))
            packedBlocks[blk["sha1"]!!.jsonPrimitive.content] = ct
        }
        val mapSource = BlockSource { hash, _ -> packedBlocks[hash] ?: error("missing $hash") }
        val allMethods = AranReadOptions(AranMethod.entries.toSet())
        for (name in listOf("single_slice", "split_tail", "truncated_explicit_size", "truncated_packed", "zero_size_sentinel")) {
            val node = packed[name]!!.jsonObject
            val blJson = node["block_list"]!!.jsonArray.joinToString(",") { it.toString() }
            val sz = node["size"]!!.jsonPrimitive.content.toLong()
            val manifest = AranManifest.parse(
                """{"block_list":[$blJson],"block_size":$packedBs,"method":"$packedMethod","size":$sz}""",
                allMethods
            )
            val expected = decodeHex(node["expected_hex"]!!.jsonPrimitive.content)
            val actual = AranReader(manifest, mapSource, AranCredentials(packedKey), allMethods).readRange(0, expected.size)
            assertArrayEquals(name, expected, actual)
        }

        // 5. Shared invalid_manifests must all be rejected
        for (item in root["invalid_manifests"]!!.jsonArray) {
            val obj = item.jsonObject
            val name = obj["name"]!!.jsonPrimitive.content
            val manifestJson = obj["manifest"]!!.toString()
            assertThrows(name, AranFormatException::class.java) {
                AranManifest.parse(manifestJson, allMethods)
            }
        }
    }

    @Test fun wrappedEmbeddingWithoutExplicitKeyGeneratesRandomSecretKey() {
        val kp = AranMlKem.generateKeyPair(AranMlKemAlgorithm.ML_KEM_768)
        val payload = "Random key auto-generation security check!".toByteArray()

        // 1. ML-KEM wrap with key = null must generate a fresh random 32-byte key (never DefaultKey)
        val storeKem = LocalBlockStore(temporary.newFolder())
        val kemFile = temporary.newFile()
        val kemManifest = AranWriter(
            storeKem,
            AranCredentials.forMlKemWrap(kp.encapsulationKey()),
            AranEncodingOptions(AranMethod.AES_GCM_DET, 64, KeyEmbedding.WRAPPED)
        ).write(payload.inputStream(), kemFile)
        val kemKey = kemManifest.resolveKey(AranCredentials.forMlKemUnwrap(kp.decapsulationSeed()))
        assertEquals(32, kemKey.size)
        assertFalse(kemKey.contentEquals(AranCrypto.defaultKey()))
        assertThrows(AranFormatException::class.java) {
            AranReader.openLocal(kemFile, storeKem, AranCredentials(AranCrypto.defaultKey())).readRange(0, payload.size)
        }
        assertArrayEquals(
            payload,
            AranReader.openLocal(kemFile, storeKem, AranCredentials.forMlKemUnwrap(kp.decapsulationSeed())).readRange(0, payload.size)
        )

        // 2. Password wrap with key = null must also generate a fresh random 32-byte key
        val storePw = LocalBlockStore(temporary.newFolder())
        val pwFile = temporary.newFile()
        val pwManifest = AranWriter(
            storePw,
            AranCredentials(password = "strong-pw"),
            AranEncodingOptions(AranMethod.AES_GCM, 64, KeyEmbedding.WRAPPED)
        ).write(payload.inputStream(), pwFile)
        val pwKey = pwManifest.resolveKey(AranCredentials(password = "strong-pw"))
        assertEquals(32, pwKey.size)
        assertFalse(pwKey.contentEquals(AranCrypto.defaultKey()))
        assertArrayEquals(
            payload,
            AranReader.openLocal(pwFile, storePw, AranCredentials(password = "strong-pw")).readRange(0, payload.size)
        )
    }
}
