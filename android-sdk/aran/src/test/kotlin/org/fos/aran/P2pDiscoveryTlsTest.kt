package org.fos.aran

import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.io.File
import java.net.InetSocketAddress
import java.net.URL
import java.net.URLConnection
import java.net.URLStreamHandler
import java.nio.file.Files
import java.security.KeyStore
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.TrustManagerFactory
import org.junit.Assert.*
import org.junit.Test

class P2pDiscoveryTlsTest {
    @Test fun trustedLocalCertificateStillRequiresMatchingHttpsHostname() {
        val directory = Files.createTempDirectory("p2p-tls-").toFile()
        try {
            val storeFile = File(directory, "server.p12")
            val password = "fixture-password".toCharArray()
            val executable = File(System.getProperty("java.home"), "bin/keytool${if (System.getProperty("os.name").orEmpty().startsWith("Windows")) ".exe" else ""}")
            val keytool = ProcessBuilder(executable.path, "-genkeypair", "-alias", "fixture", "-keyalg", "RSA",
                "-keysize", "2048", "-dname", "CN=localhost", "-ext", "SAN=dns:localhost", "-validity", "2",
                "-keystore", storeFile.path, "-storetype", "PKCS12", "-storepass", String(password), "-noprompt")
                .redirectErrorStream(true).start()
            try {
                assertTrue(keytool.waitFor(20, TimeUnit.SECONDS))
                assertEquals(keytool.inputStream.bufferedReader().use { it.readText() }, 0, keytool.exitValue())
            } finally { if (keytool.isAlive) keytool.destroyForcibly() }
            val store = KeyStore.getInstance("PKCS12").apply { storeFile.inputStream().use { load(it, password) } }
            val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, password) }
            val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
            val tls = SSLContext.getInstance("TLS").apply { init(keys.keyManagers, trust.trustManagers, null) }
            val server = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0)
            server.httpsConfigurator = HttpsConfigurator(tls)
            server.createContext("/peers") { exchange -> exchange.use {
                val body = """{"peers":[]}""".toByteArray()
                it.sendResponseHeaders(200, body.size.toLong()); it.responseBody.write(body)
            } }
            server.start()
            val handler = object : URLStreamHandler() {
                override fun openConnection(url: URL): URLConnection =
                    (URL(url.toExternalForm()).openConnection() as HttpsURLConnection).apply { sslSocketFactory = tls.socketFactory }
            }
            try {
                val matching = URL(null, "https://localhost:${server.address.port}", handler)
                P2pBlockSource(AranP2pOptions("test", matching)).start().use { assertNull(it.lastDiscoveryError) }
                val mismatch = URL(null, "https://127.0.0.1:${server.address.port}", handler)
                P2pBlockSource(AranP2pOptions("test", mismatch)).use {
                    assertThrows(SSLHandshakeException::class.java) { it.start() }
                }
            } finally { server.stop(0) }
        } finally { directory.deleteRecursively() }
    }
}
