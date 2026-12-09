# Aran Android SDK

Native Kotlin library for reading and writing the shared `.Aran` format.
The `:aran` module produces an AAR, not an app. It supports local block pools,
HTTP and native UDP P2P reads, ordered block-source fallback, authenticated
`AES-GCM` / `AES-GCM-DET` block ciphers, and FIPS 203 `ML-KEM-768` /
`ML-KEM-1024` post-quantum `key_wrap` via BouncyCastle. The default read policy
allows `AES`, `AES-GCM`, and `AES-GCM-DET`; legacy non-AES methods require
explicit opt-in. There is no UI, Media3 adapter, remote upload API, or
`aran://` URL helper.

> **Use `AES-GCM` or `AES-GCM-DET` with a secret key for confidentiality and
> block authentication.** Legacy `AES` (fixed-IV CBC), `BLOWFISH`, `SM4`, and
> `RSA` are unauthenticated legacy formats retained for compatibility. See
> [Format and key safety](#format-and-key-safety).

## Requirements and integration

The build uses Android API 26 minimum, compileSdk 36, Build Tools 35.0.0,
Kotlin 2.3.21, Android Gradle Plugin 8.13.2, Java 17, and Gradle 8.13.
Install those Android SDK packages and configure the SDK through `ANDROID_HOME`
or your local `local.properties`. Run Gradle with Java 17.

### Maven dependency (recommended)

Published release AARs and POM metadata are hosted on the `maven` branch of
`https://github.com/aran-fs/aran-core`. Add the repository in your consumer's
`settings.gradle.kts`:

```kotlin
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        maven {
            url = uri("https://raw.githubusercontent.com/aran-fs/aran-core/maven")
            content {
                includeGroup("org.fos.aran")
            }
        }
    }
}
```

Then add the dependency in your app module `build.gradle.kts`:

```kotlin
dependencies {
    implementation("org.fos.aran:aran:0.2.0")
}
```

### Local module

For local SDK development, clone `aran-core` beside your app project, then
include the library directory, not the SDK root. For example, with sibling
directories `MyApp/` and `aran-core/`, merge this into the **consumer's**
root `settings.gradle.kts`:

```kotlin
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "MyApp"
include(":app", ":aran")
project(":aran").projectDir = file("../aran-core/android-sdk/aran")
```

Plugin repositories belong in `pluginManagement`; library dependency repositories
belong in `dependencyResolutionManagement`. The included module doesn't inherit
`android-sdk/settings.gradle.kts` or its root plugin declarations. Merge these
versions into the **consumer's root** `build.gradle.kts`, avoiding duplicate or
conflicting plugin versions:

```kotlin
plugins {
    id("com.android.application") version "8.13.2" apply false
    id("com.android.library") version "8.13.2" apply false
    id("org.jetbrains.kotlin.android") version "2.3.21" apply false
}
```

Use Gradle 8.13 in the consumer wrapper. In `app/build.gradle.kts`, retain your
app's namespace, application ID and other configuration, and configure:

```kotlin
plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    compileSdk = 36
    defaultConfig { minSdk = 26 }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    jvmToolchain(17)
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(project(":aran"))
}
```

The module brings its Kotlin, JSON, and Bouncy Castle runtime dependencies through
Gradle. Consumers don't need the Kotlin serialization compiler plugin. Bouncy
Castle's lightweight APIs implement BLOWFISH, SM4, and RSA without registering or
replacing an Android security provider; AES and key wrapping retain platform JCA.
See the [MIT third-party notice](THIRD-PARTY-NOTICES.md).

### Direct AAR

Build `:aran:assembleRelease` from `android-sdk/`, then place
`aran/build/outputs/aar/aran-release.aar` in the consumer's `app/libs/`.
Use the same Android/Java/Kotlin baseline and dependency repositories above.
Instead of the project dependency, add this to the app module:

```kotlin
dependencies {
    implementation(files("libs/aran-release.aar"))
    implementation("org.jetbrains.kotlin:kotlin-stdlib:2.3.21")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    implementation("org.bouncycastle:bcprov-jdk15to18:1.86")
}
```

A standalone AAR doesn't carry Maven dependency metadata, so declare all three
runtime dependencies explicitly. Gradle resolves the JSON library's transitive
serialization-core dependency.

## Local write and read

All SDK operations are blocking, including local I/O, hashing, encryption, JSON
parsing, password derivation, and P2P start/fetch/refresh/close. Don't call these
APIs on the Android main thread. Use an app-owned executor or your app's coroutine
I/O dispatcher. The SDK doesn't depend on coroutines; P2P owns transport and
maintenance workers, but its public operations still block.

The following function writes a nonempty source file using a supplied secret data
key and password-wrapped embedding, exports it again, and returns its first bytes.
Call it on a worker thread. `directory` can be an app-private directory under
`context.filesDir`; input, output, and manifest must be distinct files.

```kotlin
import java.io.File
import org.fos.aran.*

fun localRoundTrip(
    directory: File,
    inputFile: File,
    outputFile: File,
    secretKey: ByteArray,
    password: String
): ByteArray {
    check(directory.isDirectory || directory.mkdirs())
    val store = LocalBlockStore(File(directory, "meta"))
    val manifestFile = File(directory, "document.Aran")
    val writer = AranWriter(
        store,
        AranCredentials(key = secretKey, password = password),
        AranWriteOptions(embedding = KeyEmbedding.WRAPPED)
    )
    inputFile.inputStream().use { writer.write(it, manifestFile) }

    val reader = AranReader.openLocal(
        manifestFile, store, AranCredentials(password = password)
    )
    outputFile.outputStream().use { reader.copyTo(it) }
    return reader.readRange(offset = 0L, length = 1024)
}
```

`write(InputStream, File)` returns an `AranManifest`. It streams through fixed-size
blocks, then publishes the manifest. `copyTo(OutputStream)` returns the number of
plaintext bytes written as a `Long`. `readRange(offset: Long, length: Int)` returns
up to `length` bytes, clips at EOF, and returns an empty array at or beyond EOF.
Neither reader nor writer needs `close()`.

**Streams remain caller-owned.** The SDK neither closes the input passed to
`write` nor closes or flushes the output passed to `copyTo`. The examples use
`use` because they open those streams themselves. SDK-opened local and HTTP
streams are closed internally. A failed export can leave partial output.

`LocalBlockStore` creates its pool directory. The manifest's parent directory
must already exist. Block and manifest publication uses a temporary file beside
the destination, file sync, and a same-filesystem atomic rename. The filesystem
must support that rename; there is no non-atomic fallback. This isn't a
transaction across all blocks: a failed write can leave unreferenced blocks.
There is no automatic garbage collection, so don't remove shared blocks without
checking every manifest that references them.

### Using AES-GCM, ML-KEM, and opting into legacy methods

Existing `AranWriteOptions` and no-options writers still default to `AES` for
backward compatibility. Use `AranEncodingOptions` with `AranMethod.AES_GCM` or
`AranMethod.AES_GCM_DET` for authenticated encryption, and `AranMlKem` /
`AranCredentials.forMlKemWrap` for post-quantum key wrapping:

```kotlin
import java.io.File
import org.fos.aran.*

fun pqcRoundTrip(directory: File, inputFile: File, outputFile: File) {
    val store = LocalBlockStore(File(directory, "meta"))
    val manifestFile = File(directory, "pqc.Aran")
    val kp = AranMlKem.generateKeyPair(AranMlKemAlgorithm.ML_KEM_768)

    // key = null with KeyEmbedding.WRAPPED auto-generates a fresh 32-byte random block key
    val writeCreds = AranCredentials.forMlKemWrap(kp.encapsulationKey())
    val writer = AranWriter(
        store,
        writeCreds,
        AranEncodingOptions(AranMethod.AES_GCM_DET, AranLimits.DEFAULT_BLOCK_SIZE, KeyEmbedding.WRAPPED)
    )
    inputFile.inputStream().use { writer.write(it, manifestFile) }

    // Default AranReadOptions() already allows AES, AES-GCM, and AES-GCM-DET
    val reader = AranReader.openLocal(
        manifestFile,
        store,
        AranCredentials.forMlKemUnwrap(kp.decapsulationSeed())
    )
    outputFile.outputStream().use { reader.copyTo(it) }
}
```

To read or write legacy non-AES methods (`BLOWFISH`, `SM4`, `RSA`, `NONE`), pass
an explicit `AranReadOptions` policy:

```kotlin
import java.io.File
import org.fos.aran.*

fun blowfishRoundTrip(
    directory: File, inputFile: File, outputFile: File, secretKey: ByteArray
) {
    val store = LocalBlockStore(File(directory, "meta"))
    val manifestFile = File(directory, "blowfish.Aran")
    val credentials = AranCredentials(key = secretKey)
    val writer = AranWriter(store, credentials, AranEncodingOptions(
        method = AranMethod.BLOWFISH,
        blockSize = 4 * 1024 * 1024,
        embedding = KeyEmbedding.NONE
    ))
    inputFile.inputStream().use { writer.write(it, manifestFile) }
    val policy = AranReadOptions(setOf(AranMethod.AES, AranMethod.BLOWFISH))
    val reader = AranReader.openLocal(manifestFile, store, credentials, readOptions = policy)
    outputFile.outputStream().use { reader.copyTo(it) }
}
```

`directory` must exist. The same policy applies at every entry point; parsing
with a broader policy doesn't bypass the reader's own default restriction:

```kotlin
val policy = AranReadOptions(setOf(AranMethod.AES, AranMethod.AES_GCM, AranMethod.AES_GCM_DET, AranMethod.SM4))
val manifest = AranManifest.parse(json, readOptions = policy)
val reader = AranReader(manifest, source, credentials, readOptions = policy)
val localReader = AranReader.openLocal(manifestFile, source, credentials, readOptions = policy)
val httpReader = AranReader.openHttp(manifestUrl, credentials, readOptions = policy)
```

These are alternative entry points using caller-supplied JSON, sources, files,
and URLs. Allow only the methods your app expects. Defaults accept **`AES`,
`AES-GCM`, and `AES-GCM-DET`**, including for HTTP reads. `NONE` must be opted
into and means **no encryption**. Unknown method names always throw
`AranFormatException`, even if all known methods are allowed. Non-AES/GCM
legacy files aren't compatible with the web/edge players or decrypted serving
paths in `caddy-aran` and `aran-server`.

## HTTP reads and local fallback

Use HTTPS URLs for manifests and ciphertext blocks, not an endpoint that already
serves decrypted file data. This blocking function downloads and exports a file:

```kotlin
import java.io.File
import java.net.URL
import org.fos.aran.*

fun exportRemote(
    manifestUrl: URL,
    destination: File,
    credentials: AranCredentials
): Long {
    val reader = AranReader.openHttp(manifestUrl, credentials)
    return destination.outputStream().use { reader.copyTo(it) }
}
```

For `https://files.example.org/library/document.Aran`, `openHttp` fetches blocks
from `https://files.example.org/meta/<SHA1>`, at the origin root, **not** under
`/library/meta/`. It downloads the manifest when opened and fetches whole blocks
on demand during reads. A range read isn't an HTTP Range request.

For explicitly configured mirrors, use `MirroredHttpSource(listOf(primaryUrl,
backupUrl), AranHttpOptions())` and construct `AranReader(source.readManifest(),
source, credentials)`. Supply one to four complete manifest URLs. Each source
uses its own origin-root `/meta/` path. Both manifest reads and verified block
reads try the next mirror immediately on failure; transient failures (including
HTTP 554) retry for at most `maxAttempts` rounds; the delay between rounds starts at
`retryBaseDelayMillis` (default 250 ms), doubles, and is capped at
`retryMaxDelayMillis` (default 8,000 ms). Single-origin `HttpBlockSource` /
`AranReader.openHttp` retries use the same schedule. A working
mirror is preferred on subsequent reads. Permanent HTTP failures are tried only
once per operation. Interruptions stop retries, and redirects, oversized bodies,
and invalid block hashes are never accepted. Configure finite connect/read
timeouts through `AranHttpOptions`; retries do not nest HTTP retry loops.

For local-first reads, supply an ordered list to `FallbackBlockSource` and use a
local manifest:

```kotlin
import java.io.File
import java.net.URL
import org.fos.aran.*

fun openWithFallback(
    manifestFile: File,
    poolDirectory: File,
    credentials: AranCredentials
): AranReader {
    val source = FallbackBlockSource(listOf(
        LocalBlockStore(poolDirectory),
        HttpBlockSource(URL("https://files.example.org/meta/"))
    ))
    return AranReader.openLocal(manifestFile, source, credentials)
}
```

For an already available JSON string, the public alternative is
`AranReader(AranManifest.parse(json), source, credentials)`. A manifest's constructor
is internal; use `parse`, `openLocal`, or `openHttp`. You can derive a block source
with `HttpBlockSource.fromManifestUrl(url)` rather than specifying `/meta/` yourself.

Fallback verifies each result and tries the next source on `IOException`, including
missing or corrupt local blocks. If every source fails, it throws the last failure.
Thread interruption propagates without trying more sources; socket timeouts can
fall through to the next source.
**There is no automatic disk or plaintext cache** and a remote hit isn't saved into
the local store. Repeated reads may fetch and decrypt the same block again.

The AAR manifest declares `android.permission.INTERNET`, which merges into the app.
It doesn't enable cleartext traffic or override the app's network security policy.
Only `http` and `https` URLs with a host and **no userinfo, query, or fragment** are
accepted. There is no `aran://` conversion or signed-query URL support. Credentials
are used locally for decryption and aren't transmitted by these HTTP APIs.
Requests don't follow redirects and require HTTP 200. `AranHttpOptions` defaults
to 5,000 ms connect/read timeouts and 3 attempts for selected transient failures;
timeouts must be 1 through 120,000 ms and attempts 1 through
`AranHttpOptions.MAX_ATTEMPTS` (10). `MirroredHttpSource.warm(hash)` sends a HEAD
for one block with the same mirror order and retry budget (no body is read), and
`AranReader.prefetch(index)` fetches and verifies one block without decrypting it,
so a caching `BlockSource` can be filled ahead of playback.

## Native P2P reads

`P2pBlockSource` is a **ciphertext consumer**, compatible with the Go and Python
UDP peers, and optionally a seeder (see below). It doesn't cache blocks or act as
a storage cluster member. A fetch probes every peer, keeps one validated candidate
per peer, asks each a single-fragment question, then pulls single fragments from
every holder through its own congestion window (it never sends the bulk ALL
request). Fetch failures read `No P2P peer answered`, `No P2P peer sent data`,
`Block absent from P2P peers`, `P2P stalled` or `P2P peers sent bad data`; after
the first two the source skips P2P for 30 s, and a peer that sent bad data is
skipped for 10 minutes. Manifests and decryption keys aren't sent over P2P; obtain the
manifest separately, then compose local, P2P, and HTTP sources. This function must
run on a worker thread and keeps the P2P source open until export finishes:

```kotlin
import java.io.File
import java.net.InetSocketAddress
import java.net.URL
import org.fos.aran.*

fun exportWithP2p(
    manifestFile: File,
    poolDirectory: File,
    destination: File,
    credentials: AranCredentials,
    group: String,
    token: String,
    staticPeers: List<InetSocketAddress>,
    discoveryUrl: URL? = null
): Long {
    val options = AranP2pOptions(
        group = group,
        token = token,
        staticPeers = staticPeers,
        discoveryUrl = discoveryUrl,
        mode = P2pDiscoveryMode.LOOKUP_ONLY
    )
    return P2pBlockSource(options).start().use { p2p ->
        val source = FallbackBlockSource(listOf(
            LocalBlockStore(poolDirectory),
            p2p,
            HttpBlockSource(URL("https://files.example.org/meta/"))
        ))
        val reader = AranReader.openLocal(manifestFile, source, credentials)
        destination.outputStream().use { reader.copyTo(it) }
    }
}
```

Supply resolved static addresses, such as `InetSocketAddress("192.0.2.10", 7300)`
with your real peer address and port, and/or an explicit discovery URL. Resolve
static hostnames off the main thread before creating options. No discovery server
is selected implicitly. Configured HTTP(S) discovery URLs may contain hostnames;
HTTPS retains normal hostname/certificate verification. As with block URLs,
userinfo, query, and fragment aren't accepted. Discovered peer candidates must be
numeric; a discovery server's STUN `udp_addr` hostname is resolved within the
bounded discovery operation. `group` and `token` are separate fields.

- **`LOOKUP_ONLY` (default):** looks up peers without registering, heartbeats, or
  registered STUN/punching maintenance. Use this mode for metastore groups so a
  read-only consumer doesn't alter storage placement membership.
- **`REGISTERED`:** explicitly joins an ordinary peer group, with registration,
  heartbeat, same-socket STUN, and hole-punching maintenance. It still doesn't
  serve blocks. **Don't use this mode for metastore groups**: discovery membership
  can affect placement even though this client isn't a storage node.
- **`MEMBER`:** like `REGISTERED`, but `start()` never fails on discovery:
  registration is retried with 30 s to 5 min backoff (heartbeat 60 s, peer list
  30 s, STUN 25 s, mesh pings to the first 32 peers every 20 s) while static peers
  and HTTP keep working. The same metastore warning applies.
- **Seeding:** pass `blockStore` (a `P2pBlockStore`) to serve verified blocks.
  `seeding` (`P2pSeeding`, also settable at runtime through
  `P2pBlockSource.seeding`) serves LAN requesters (private, link-local, ULA and
  loopback addresses) while enabled; WAN requesters only when `wan` is on and their
  address answered one of our pings in the last 10 minutes, paced by
  `wanLimitBytesPerSecond` (default 1 MiB/s, 0 = unlimited).
- **Racing and stats:** `RaceBlockSource(p2p, http, stats)` starts both sources per
  block, returns the first verified result and cancels the other by interruption
  (blocking HTTP reads may only stop at their read timeout). Share one `P2pStats`
  between sources and races for block, byte, race-win, upload and per-peer counters.
- **Security and reachability:** UDP peers aren't authenticated or encrypted by
  the transport. Tokens protect discovery, not UDP block exchange; registered
  STUN sends the token in plaintext. Use HTTPS for discovery, but don't treat its
  token as end-to-end transport protection. NAT traversal isn't guaranteed and
  there is no TURN relay. Keep HTTP fallback for unreachable peers.
- **Lifecycle:** call `start()` before reads, and `close()` after all readers using
  the source finish. `use` closes it automatically. Running `start()` again is
  idempotent; a closed or failed source must be replaced. Recreate it after an
  Android network change. The SDK provides no Android background service; the app
  owns foreground/background lifecycle and OS network-policy handling, including
  any applicable local-network permission for newer Android targets.

Fetch failures can fall through to HTTP; a failure during `start()` instead
throws before the fallback reader exists. Inspect `lastDiscoveryError`,
`lastTransportError`, `localPort`, and `serverReflexiveAddress` for diagnostics.
Discovery uses two process-shared daemon workers with no task queue and fails
fast when both are occupied. A caller's discovery wait can time out or be
cancelled while platform DNS/HTTP is still running; that remaining work stays
limited to the shared workers. Closing cancels discovery waiters and releases the
source's transport and maintenance resources, but can't guarantee immediate
physical DNS/HTTP termination. Unregister is asynchronous and best effort;
`close()` doesn't wait for or confirm successful unregister.

P2P bounds are 1 through 255 UTF-8 bytes for a group, at most 255 for a token,
and at most 1,000 peers including static peers, with 10 candidates per discovered
peer. `bindPort` defaults to 0 (dynamic); static peer ports must be 1 through
65,535. Unresolved, wildcard, and multicast static addresses are rejected.
`timeoutMillis` defaults to 5,000 and accepts 1 through 120,000; the fetch budget
includes capacity waits, probes, and retries. `discoveryTimeoutMillis` defaults
to 5,000 and accepts 1 through 10,000. Per source, limits include four concurrent
fetches, 64 MiB aggregate reassembly, 32 active probes, and 2048 queued packets per
fetch; discovery responses are capped at 1 MiB. These bounds don't guarantee low
total heap use. The production library doesn't enable cleartext traffic or add
runtime-permission switches; the app's Android network policy still applies.

## Format and key safety

Empty writes emit the canonical single zero-byte sentinel block (`["<HASH>,0"]`,
`size: 0`), and readers accept single-entry zero-byte sentinels while rejecting
empty `block_list: []` and multi-block `dataSize == 0` entries.

All methods random-fill short plaintext to `blockSize` before their cipher
framing, then readers slice to the manifest's `data_size`:

| Method | Framing and key handling |
| --- | --- |
| `AES` (legacy default) | AES-256-CBC, fixed IV, no PKCS#7. `blockSize` must be a multiple of 16. Key repeats/truncates to 32 bytes. |
| `AES-GCM` (AEAD) | AES-256-GCM with HKDF-SHA256 key (`aran-block-aes-gcm-v1`), fresh 12-byte CSPRNG nonce, 16-byte tag (`blockSize + 28` bytes). Any positive `blockSize`. |
| `AES-GCM-DET` (AEAD dedup) | AES-256-GCM with HKDF-SHA256 enc/nonce keys and deterministic HMAC-SHA256 12-byte nonce (`blockSize + 28` bytes). Deduplicates identical full blocks. |
| `BLOWFISH` | ECB, no extra padding; `blockSize` must be a multiple of 8. After default substitution, keys shorter than 4 bytes repeat/truncate to 56 bytes; 4 through 56 bytes stay unchanged; longer keys truncate to 56. |
| `SM4` | ECB, key repeats/truncates to 16 bytes. Writes use Python-compatible PKCS#7 after random fill, with ciphertext length `16 * (floor(blockSize / 16) + 1)`. Reads also accept aligned Go raw ECB frames of exactly `blockSize` bytes. Framing is selected by exact ciphertext size, never by padding-like plaintext suffixes. |
| `RSA` | Chunked PKCS#1 v1.5 with randomized ciphertext. For modulus size `k` bytes, ciphertext length is `ceil(blockSize / (k - 11)) * k`. Encryption and decryption normally use different keys; see below. |
| `NONE` | No encryption; stores the random-filled plaintext unchanged and ignores the data key. |

RSA accepts PKCS#1 PEM `RSA PUBLIC KEY` for encryption and `RSA PRIVATE KEY`
for decryption, not generic SPKI `PUBLIC KEY` or PKCS#8 `PRIVATE KEY` PEM. A
private PEM is also accepted by the writer, which uses its public components to
encrypt. Custom RSA embedding requires the private PEM; public-only embedding is
rejected because it couldn't decrypt the file. Plain embedding exposes that
private key. The default or empty key selects the publicly known **sample keypair**, not
a new private identity. RSA ciphertext hashes aren't reproducible even for full
blocks; interop checks recovery, not hash equality.

Reader key precedence is: explicit `AranCredentials.key`, then manifest `key`,
then `key_wrap` unwrapped with `AranCredentials.kemPrivateKey` (for ML-KEM wraps)
or `password`, then the test default `Yes,We_Loving_U.`. `null` means no
explicit key. An empty `ByteArray` is an explicit override that bypasses
embedded keys and wraps, though `AES`/`AES-GCM`/`AES-GCM-DET` normalize it to
the default key. A missing or wrong password/decapsulation seed throws
`AranPasswordException`; it doesn't fall back to default.

The writer offers three embedding choices:

| `KeyEmbedding` | Behavior |
| --- | --- |
| `NONE` (default) | No key material in the manifest. Preserve the data key separately. |
| `PLAIN` | Embeds a UTF-8 string as `key`; the key bytes must be valid UTF-8. Anyone with the manifest has the key. |
| `WRAPPED` | Requires a password or `AranCredentials.forMlKemWrap(...)` and embeds `key_wrap` using PBKDF2-HMAC-SHA256 + AES-256-GCM or FIPS 203 ML-KEM-768/1024 + HKDF-SHA256 + AES-256-GCM. When `credentials.key` is `null` (for non-RSA methods), `AranWriter` automatically generates a fresh 32-byte CSPRNG block key instead of wrapping the public default key. |

For `AES-GCM` and `AES-GCM-DET`, every block carries an authenticated 128-bit GCM
tag: wrong keys, tampered blocks, or non-matching ciphers fail authentication with
`AranFormatException`. Legacy `AES` (fixed IV) and `BLOWFISH`/`SM4` (ECB) have no
per-block authentication tag; use `AES-GCM` or `AES-GCM-DET` for confidentiality
and integrity.

## Bounds and failures

The hard bounds in `AranLimits` are:

| Constant | Value |
| --- | --- |
| `MAX_MANIFEST_BYTES` | 16,777,216 bytes (16 MiB) |
| `MAX_BLOCK_BYTES` | 67,108,864 bytes (64 MiB) |
| `MAX_RANGE_BYTES` | 67,108,864 bytes (64 MiB) per call |
| `MAX_ENTRIES` | 200,000 blocks |
| `MAX_KEY_BYTES` | 4,096 bytes |
| `MAX_PASSWORD_BYTES` | 4,096 UTF-8 bytes |
| `MAX_PBKDF2_ITERATIONS` | 2,000,000 |
| `DEFAULT_BLOCK_SIZE` | 4,194,304 bytes (4 MiB) |

Both plaintext block size and stored ciphertext must fit 1 byte through 64 MiB,
subject to the method's alignment. `AES-GCM` / `AES-GCM-DET` add 28 bytes, and
SM4 padding / RSA expansion can reduce the maximum writable plaintext block
size; expanded sizes are checked before reading writer input or fetching blocks.
A custom `BlockSource.fetch(hash, expectedSize)` must return exactly that
**ciphertext** size, not assume it equals `blockSize` or has AES alignment. SM4
readers may try both padded and raw sizes, but don't reinterpret malformed
padding after a hash-valid padded frame is fetched. PBKDF2 iteration counts
must be positive. File sizes and offsets are `Long`; individual range lengths are
bounded `Int` values, not whole-file allocation requests. Negative offsets or
invalid range lengths throw `IllegalArgumentException`. Use `copyTo` for large
exports. Memory still includes whole encrypted/decrypted blocks and, for
`readRange`, the returned array; the limits aren't a promise of low heap use on
every Android device.

The SDK's `AranFormatException`, `AranIntegrityException`, `AranLimitException`,
`AranPasswordException`, and `AranHttpException` extend `IOException`. They cover
invalid/unsupported manifests, ciphertext mismatch, bounded-I/O limits, missing
or failed wrap secrets, and non-200 HTTP responses respectively. Inspect
`AranIntegrityException.hash` or `AranHttpException.statusCode` when needed.
Filesystem/network `IOException`s also propagate. Argument validation can throw
`IllegalArgumentException`; malformed format bounds may instead produce
`AranFormatException`. Handle failures on the worker boundary and present them
through your app's own UI.

## Build and verification

From `android-sdk/`:

```bash
./gradlew :aran:testDebugUnitTest :aran:lintDebug :aran:assembleRelease :aran:assembleDebugAndroidTest
```

The release artifact is `aran/build/outputs/aar/aran-release.aar`. Unit tests run
on the host JVM. Building the instrumentation APK doesn't execute it. With an
API 26+ emulator or device connected, run:

```bash
./gradlew :aran:connectedDebugAndroidTest
```

Actual Android runtime behavior may remain unverified until that connected test
task runs successfully. Build commands here are instructions, not claims that
this checkout has passed them or has been tested on a device.

To publish Maven artifacts locally (`.aar`, `.pom`, `.module`, sources JAR):

```bash
./gradlew :aran:publishReleasePublicationToLocalRepoRepository -ParanVersion=0.2.0
```
