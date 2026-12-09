package org.fos.aran

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption

private class DirectByteArrayOutputStream(initialCapacity: Int) : ByteArrayOutputStream(initialCapacity) {
    fun toByteArrayExact(): ByteArray = if (count == buf.size) buf else super.toByteArray()
}

internal const val MAX_UNTRUSTED_INITIAL_CAPACITY = 64 * 1024
internal const val MAX_BLOCK_INITIAL_CAPACITY = 4 * 1024 * 1024

internal fun readBounded(
    input: InputStream,
    limit: Int,
    initialCapacity: Int = -1,
    maxInitialCapacity: Int = limit,
): ByteArray {
    val capLimit = minOf(limit, maxInitialCapacity).coerceAtLeast(0)
    val capacity = if (initialCapacity in 1..limit) minOf(initialCapacity, capLimit) else minOf(capLimit, 8192)
    val output = DirectByteArrayOutputStream(capacity)
    val buffer = ByteArray(minOf(limit + 1, 8192))
    while (true) {
        // Blocking socket reads ignore interrupts; checking per chunk stops a cancelled body
        // download (for example the loser of a RaceBlockSource) instead of reading it to the end.
        if (Thread.currentThread().isInterrupted) throw java.io.InterruptedIOException("Read interrupted")
        val count = input.read(buffer, 0, minOf(buffer.size, limit - output.size() + 1))
        if (count == -1) return output.toByteArrayExact()
        if (count == 0) {
            val value = input.read()
            if (value == -1) return output.toByteArrayExact()
            if (output.size() == limit) throw AranLimitException("Input exceeds byte limit")
            output.write(value)
        } else {
            if (count > limit - output.size()) throw AranLimitException("Input exceeds byte limit")
            output.write(buffer, 0, count)
        }
    }
}

internal fun atomicPublish(destination: File, bytes: ByteArray) {
    val target = destination.absoluteFile.toPath()
    val temporary = Files.createTempFile(target.parent, ".aran-", ".tmp")
    try {
        FileOutputStream(temporary.toFile()).use { output ->
            output.write(bytes)
            output.fd.sync()
        }
        Files.move(temporary, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
    } finally {
        Files.deleteIfExists(temporary)
    }
}
