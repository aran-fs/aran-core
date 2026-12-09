package org.fos.aran

import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class KeyWrapTest {
    @get:Rule val temporary = TemporaryFolder()

    @Test fun pythonUtf8EmptyNulAndLongPasswordVectors() {
        val vectors = listOf(
            "" to "/niMddYPkueD4E6GLKtFOi5jTWM=",
            "p\u00e4ss\u5bc6\uD83D\uDD11" to "AHBU9wFBqllAn8TT/qbaAdLQYiQ=",
            "a\u0000b" to "jjwT4juaVME7SNopsQNC/evVl18=",
            "\u00e9".repeat(40) to "N4fgPdirczaaPQtUUwkMqCvV/w8="
        )
        for ((password, wrapped) in vectors) {
            val json = FormatTest.wrappedManifest().replace("UJbg5Yu45beUpMYenIbw5o7J7mGIQskfQ02p+w==", wrapped)
            assertArrayEquals(byteArrayOf(0, 255.toByte(), 16, 128.toByte()),
                AranManifest.parse(json).resolveKey(AranCredentials(password = password)))
        }
    }

    @Test fun allEmbeddingModesRoundTripAndExplicitEmptyKeyWins() {
        val store = LocalBlockStore(temporary.newFolder())
        val data = ByteArray(65) { it.toByte() }
        val key = "K\u00e9\u5bc6".toByteArray(Charsets.UTF_8)
        for (embedding in KeyEmbedding.entries) {
            val file = temporary.newFile()
            val credentials = AranCredentials(key, "")
            val manifest = AranWriter(store, credentials, AranWriteOptions(32, embedding)).write(data.inputStream(), file)
            val readCredentials = if (embedding == KeyEmbedding.NONE) credentials else AranCredentials(password = "")
            assertArrayEquals(data, AranReader.openLocal(file, store, readCredentials).readRange(0, data.size))
            assertEquals(embedding == KeyEmbedding.PLAIN, manifest.toJson().contains("\"key\":"))
            assertEquals(embedding == KeyEmbedding.WRAPPED, manifest.toJson().contains("\"key_wrap\":"))
            if (embedding != KeyEmbedding.NONE) {
                assertFalse(data.contentEquals(AranReader(manifest, store, AranCredentials(byteArrayOf())).readRange(0, data.size)))
            }
        }
    }

    @Test fun binaryAndEmptyKeysCanBeWrapped() {
        for (key in listOf(byteArrayOf(), byteArrayOf(0, 255.toByte(), 128.toByte()))) {
            val store = LocalBlockStore(temporary.newFolder())
            val file = temporary.newFile()
            val data = ByteArray(16) { 17 }
            val manifest = AranWriter(store, AranCredentials(key, "pw"), AranWriteOptions(16, KeyEmbedding.WRAPPED))
                .write(data.inputStream(), file)
            assertArrayEquals(data, AranReader(manifest, store, AranCredentials(password = "pw")).readRange(0, 16))
        }
    }

    @Test fun keyWrapUsesFreshSaltAndNonceWhileBlocksDeduplicate() {
        val store = LocalBlockStore(temporary.newFolder())
        val writer = AranWriter(store, AranCredentials("key".toByteArray(), "pw"), AranWriteOptions(16, KeyEmbedding.WRAPPED))
        val first = writer.write(ByteArray(16).inputStream(), temporary.newFile())
        val second = writer.write(ByteArray(16).inputStream(), temporary.newFile())
        assertEquals(first.entries, second.entries)
        assertNotEquals(first.keyWrap!!.toJson()["salt"], second.keyWrap!!.toJson()["salt"])
        assertNotEquals(first.keyWrap.toJson()["nonce"], second.keyWrap.toJson()["nonce"])
    }

    @Test fun invalidWrapStructureRejectedBeforeKeyResolution() {
        val valid = FormatTest.wrappedManifest()
        for (json in listOf(
            valid.replace("pbkdf2-sha256", "scrypt"),
            valid.replace("aes-256-gcm", "aes-cbc"),
            valid.replace("AAECAwQFBgcICQoLDA0ODw==", "!invalid"),
            valid.replace("AAECAwQFBgcICQoLDA0ODw==", "AA=="),
            valid.replace("EBESExQVFhcYGRob", "AA=="),
            valid.replace("UJbg5Yu45beUpMYenIbw5o7J7mGIQskfQ02p+w==", "AA==")
        )) assertThrows(AranFormatException::class.java) { AranManifest.parse(json) }
    }

    @Test fun wrapReaderDefaultsMatchPython() {
        val json = FormatTest.wrappedManifest()
            .replace("\"kdf\":\"pbkdf2-sha256\",", "")
            .replace("\"cipher\":\"aes-256-gcm\",", "")
            .replace("\"iter\":200000,", "")
        assertArrayEquals("my-block-key".toByteArray(), AranManifest.parse(json).resolveKey(AranCredentials(password = "hunter2")))
    }

    @Test fun credentialsSnapshotInputAndEnforceWorkBounds() {
        val key = "key".toByteArray()
        val credentials = AranCredentials(key)
        key.fill(0)
        assertArrayEquals("key".toByteArray(), credentials.key())
        assertThrows(IllegalArgumentException::class.java) { AranCredentials(ByteArray(4097)) }
        assertThrows(IllegalArgumentException::class.java) { AranCredentials(password = "\u00e9".repeat(2049)) }
        assertThrows(AranFormatException::class.java) { AranCredentials(password = "\uD800") }
    }

    @Test fun pbkdf2IterationLimitMatchesTwoMillion() {
        assertEquals(2_000_000, AranLimits.MAX_PBKDF2_ITERATIONS)
        val atLimit = FormatTest.wrappedManifest().replace("200000", "2000000")
        assertNotNull(AranManifest.parse(atLimit).keyWrap)
        val aboveLimit = FormatTest.wrappedManifest().replace("200000", "2000001")
        assertThrows(AranFormatException::class.java) { AranManifest.parse(aboveLimit) }
    }
}
