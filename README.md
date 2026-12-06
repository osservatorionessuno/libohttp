# libohttp

A minimal Oblivious HTTP (RFC 9458) client core for Kotlin/JVM and Android. Operates on opaque `ByteArray` payloads. HPKE (RFC 9180) is supplied by a separate backend.

## Usage

```kotlin
import org.osservatorionessuno.libohttp.OhttpClient
import org.osservatorionessuno.libohttp.bouncycastle.BouncyCastleHpkeBackend   // from libohttp-hpke-bc

val client = OhttpClient.fromKeyConfig(keyConfigBytes, BouncyCastleHpkeBackend())
val encapsulated = client.encapsulateRequest(bhttpRequestBytes)   // message/ohttp-req body
// POST encapsulated.bytes to the relay (Content-Type: message/ohttp-req), read the response ...
val bhttpResponseBytes = encapsulated.decapsulateResponse(ohttpResBody)
```

## Supported ciphersuites

KDF `0x0001` HKDF-SHA256 with AEAD `0x0001` AES-128-GCM (the mandatory-to-implement suite, RFC 9458
§8.2) or `0x0002` AES-256-GCM.

Every KEM in the IANA HPKE KEM registry is parsed: DHKEM over P-256, P-384, P-521, X25519 and X448,
ML-KEM-512/768/1024, and the hybrids MLKEM768-P256, MLKEM1024-P384 and MLKEM768-X25519 (X-Wing,
draft-ietf-hpke-pq). Which of them can be used depends on the `HpkeBackend`: with
[libohttp-hpke-bc](https://github.com/osservatorionessuno/libohttp-hpke-bc) that is BouncyCastle's
HPKE, which has all of them from 1.87 and only the DHKEMs before.

`OhttpClient.fromKeyConfigList` prefers a post-quantum KEM: it takes the first entry the backend
supports whose KEM is post-quantum, else the first supported entry. The `kems` argument replaces that
with an explicit order; `kems = listOf(KEM_MLKEM768_X25519)` refuses any classical fallback.