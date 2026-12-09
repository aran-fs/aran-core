package org.fos.aran

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AranSmokeTest {
    @Test fun everyCipherRoundTripsOnAndroidWithoutProviderRegistration() {
        val providers = java.security.Security.getProviders().toList()
        val cache = InstrumentationRegistry.getInstrumentation().targetContext.cacheDir
        val directory = Files.createTempDirectory(cache.toPath(), "aran-ciphers-").toFile()
        try {
            val store = LocalBlockStore(File(directory, "pool"))
            val data = ByteArray(113) { it.toByte() }
            for (method in AranMethod.entries) {
                val file = File(directory, "$method.Aran")
                AranWriter(store, options = AranEncodingOptions(method, 48)).write(data.inputStream(), file)
                val reader = AranReader.openLocal(file, store, readOptions = AranReadOptions(setOf(method)))
                assertArrayEquals(data, reader.readRange(0, data.size))
                assertArrayEquals(data.copyOfRange(43, 99), reader.readRange(43, 56))
            }
            assertEquals(providers, java.security.Security.getProviders().toList())
        } finally { directory.deleteRecursively() }
    }

    @Test fun platformJcaAndAtomicLocalRoundTrip() {
        val cache = InstrumentationRegistry.getInstrumentation().targetContext.cacheDir
        val directory = Files.createTempDirectory(cache.toPath(), "aran-smoke-").toFile()
        try {
            val store = LocalBlockStore(File(directory, "pool"))
            val file = File(directory, "sample.Aran")
            val plaintext = ByteArray(101) { (it % 251).toByte() }
            val writer = AranWriter(store, AranCredentials("device-key".toByteArray(), "p\u00e4ss\u5bc6"),
                AranWriteOptions(32, KeyEmbedding.WRAPPED))
            writer.write(plaintext.inputStream(), file)
            writer.write(plaintext.inputStream(), file)
            val reader = AranReader.openLocal(file, store, AranCredentials(password = "p\u00e4ss\u5bc6"))
            assertArrayEquals(plaintext.copyOfRange(27, 74), reader.readRange(27, 47))
            val output = ByteArrayOutputStream()
            assertEquals(101L, reader.copyTo(output))
            assertArrayEquals(plaintext, output.toByteArray())
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test fun canonicalWrapOnAndroidProvider() {
        val json = """{"block_list":["${"A".repeat(40)},16"],"block_size":16,"key_wrap":{"kdf":"pbkdf2-sha256","cipher":"aes-256-gcm","iter":200000,"salt":"AAECAwQFBgcICQoLDA0ODw==","nonce":"EBESExQVFhcYGRob","wrapped":"UJbg5Yu45beUpMYenIbw5o7J7mGIQskfQ02p+w=="}}"""
        val manifest = AranManifest.parse(json)
        val key = "my-block-key".toByteArray()
        val plaintext = ByteArray(16) { it.toByte() }
        val ciphertext = javax.crypto.Cipher.getInstance("AES/CBC/NoPadding").apply {
            init(javax.crypto.Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec(ByteArray(32) { key[it % key.size] }, "AES"),
                javax.crypto.spec.IvParameterSpec("Yes,We_Loving_U.".toByteArray()))
        }.doFinal(plaintext)
        val hash = java.security.MessageDigest.getInstance("SHA-1").digest(ciphertext).joinToString("") { "%02X".format(it) }
        val actual = AranManifest.parse(manifest.toJson().replace("A".repeat(40), hash))
        assertArrayEquals(plaintext, AranReader(actual, BlockSource { _, _ -> ciphertext }, AranCredentials(password = "hunter2")).readRange(0, 16))
    }
}
