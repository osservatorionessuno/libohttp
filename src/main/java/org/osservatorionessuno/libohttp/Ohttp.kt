package org.osservatorionessuno.libohttp

import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

// 9180 HPKE
// 9458 OHTTP
// draft-ietf-ohai-chunked-ohttp (chunked variant)

// RFC 9180
// §7.1 (KEM), IANA HPKE KEM registry
const val KEM_P256_HKDF_SHA256 = 0x0010
const val KEM_P384_HKDF_SHA384 = 0x0011
const val KEM_P521_HKDF_SHA512 = 0x0012
const val KEM_X25519_HKDF_SHA256 = 0x0020
const val KEM_X448_HKDF_SHA512 = 0x0021

// draft-ietf-hpke-pq: post-quantum, and post-quantum/traditional hybrids
const val KEM_ML_KEM_512 = 0x0040
const val KEM_ML_KEM_768 = 0x0041
const val KEM_ML_KEM_1024 = 0x0042
const val KEM_MLKEM768_P256 = 0x0050
const val KEM_MLKEM1024_P384 = 0x0051
const val KEM_MLKEM768_X25519 = 0x647a // X-Wing

// preferred over the traditional KEMs when picking a key config
private val POST_QUANTUM_KEMS =
    setOf(KEM_ML_KEM_512, KEM_ML_KEM_768, KEM_ML_KEM_1024, KEM_MLKEM768_P256, KEM_MLKEM1024_P384, KEM_MLKEM768_X25519)

// public key size (Npk) per KEM; the key config carries no length for the key. Whether a KEM
// can be used is the HpkeBackend's call.
private val KEM_NPK =
    mapOf(
        KEM_P256_HKDF_SHA256 to 65,
        KEM_P384_HKDF_SHA384 to 97,
        KEM_P521_HKDF_SHA512 to 133,
        KEM_X25519_HKDF_SHA256 to 32,
        KEM_X448_HKDF_SHA512 to 56,
        KEM_ML_KEM_512 to 800,
        KEM_ML_KEM_768 to 1184,
        KEM_ML_KEM_1024 to 1568,
        KEM_MLKEM768_P256 to 1249,
        KEM_MLKEM1024_P384 to 1665,
        KEM_MLKEM768_X25519 to 1216,
    )

// §7.2 (KDF)
const val KDF_HKDF_SHA256 = 0x0001

// §7.3 (AEAD)
const val AEAD_AES_128_GCM = 0x0001
const val AEAD_AES_256_GCM = 0x0002

// RFC 9458 §6
const val MEDIA_TYPE_REQUEST = "message/ohttp-req"
const val MEDIA_TYPE_RESPONSE = "message/ohttp-res"
const val MEDIA_TYPE_KEYS = "application/ohttp-keys"

// draft-ietf-ohai-chunked-ohttp §8
const val MEDIA_TYPE_CHUNKED_REQUEST = "message/ohttp-chunked-req"
const val MEDIA_TYPE_CHUNKED_RESPONSE = "message/ohttp-chunked-res"

// RFC 9180 §5.1.1
interface HpkeSender {
    val encapsulation: ByteArray // enc

    fun seal(
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray

    fun export(
        exporterContext: ByteArray,
        length: Int,
    ): ByteArray
}

// HPKE backend, pluggable from a separate package
interface HpkeBackend {
    // whether this backend can run the KEM; a KEM it lacks is skipped when picking a key config.
    // Backends predating this method are assumed to run only the mandatory X25519.
    fun supportsKem(kemId: Int): Boolean = kemId == KEM_X25519_HKDF_SHA256

    fun setupBaseSender(
        kemId: Int,
        kdfId: Int,
        aeadId: Int,
        recipientPublicKey: ByteArray,
        info: ByteArray,
    ): HpkeSender
}

// RFC 9458 §3 (Key Config)
class KeyConfig(
    val keyId: Int,
    val kemId: Int,
    val publicKey: ByteArray,
    val kdfId: Int,
    val aeadId: Int,
) {
    companion object {
        // a single key config: key_id(8) | kem_id(16) | public_key(Npk) | algs_len(16) | (kdf_id(16) | aead_id(16))+
        fun parse(b: ByteArray): KeyConfig = parseAt(b, 0, b.size) ?: throw IllegalArgumentException("unsupported key config")

        // application/ohttp-keys: ([u16 length][key config])+, keeping each entry with a supported KEM and suite
        fun parseList(b: ByteArray): List<KeyConfig> {
            val out = ArrayList<KeyConfig>()
            var o = 0
            while (o + 2 <= b.size) {
                val len = u16(b, o)
                o += 2
                require(o + len <= b.size) { "truncated key config list" }
                parseAt(b, o, o + len)?.let { out.add(it) }
                o += len
            }
            return out
        }

        // returns null when the entry's KEM or every advertised suite is unsupported
        private fun parseAt(
            b: ByteArray,
            off: Int,
            end: Int,
        ): KeyConfig? {
            if (end - off < 3) return null
            val kemId = u16(b, off + 1)
            val npk = KEM_NPK[kemId] ?: return null
            val algsOff = off + 3 + npk
            if (end - algsOff < 6) return null
            val algsLen = u16(b, algsOff)
            require(algsLen >= 4 && algsLen % 4 == 0 && algsOff + 2 + algsLen <= end) { "bad symmetric algorithms" }
            var o = algsOff + 2
            while (o < algsOff + 2 + algsLen) {
                val kdfId = u16(b, o)
                val aeadId = u16(b, o + 2)
                if (kdfId == KDF_HKDF_SHA256 && (aeadId == AEAD_AES_128_GCM || aeadId == AEAD_AES_256_GCM)) {
                    return KeyConfig(b[off].toInt() and 0xFF, kemId, b.copyOfRange(off + 3, algsOff), kdfId, aeadId)
                }
                o += 4
            }
            return null
        }
    }
}

class OhttpClient(
    internal val config: KeyConfig,
    private val backend: HpkeBackend,
) {
    // RFC 9458 §4.3
    fun encapsulateRequest(request: ByteArray): EncapsulatedRequest {
        val hdr = byteArrayOf(config.keyId.toByte()) + u16b(config.kemId) + u16b(config.kdfId) + u16b(config.aeadId)
        val info = REQUEST_INFO + 0x00.toByte() + hdr
        val sender = backend.setupBaseSender(config.kemId, config.kdfId, config.aeadId, config.publicKey, info)
        val ct = sender.seal(EMPTY, request)
        val secret = sender.export(RESPONSE_INFO, aeadKeyLength(config.aeadId)) // §4.4
        return EncapsulatedRequest(hdr + sender.encapsulation + ct, sender.encapsulation, secret, config.aeadId)
    }

    // draft-ietf-ohai-chunked-ohttp §6.1: same setup as the non-chunked variant but with the
    // chunked info string; the request body is then sealed chunk by chunk on the returned
    // request, and sent as media type [MEDIA_TYPE_CHUNKED_REQUEST].
    fun encapsulateChunkedRequest(): ChunkedRequest {
        val hdr = byteArrayOf(config.keyId.toByte()) + u16b(config.kemId) + u16b(config.kdfId) + u16b(config.aeadId)
        val info = CHUNKED_REQUEST_INFO + 0x00.toByte() + hdr
        val sender = backend.setupBaseSender(config.kemId, config.kdfId, config.aeadId, config.publicKey, info)
        val entropyLen = maxOf(AEAD_NONCE_LENGTH, aeadKeyLength(config.aeadId)) // max(Nn, Nk)
        val secret = sender.export(CHUNKED_RESPONSE_INFO, entropyLen) // §6.2
        return ChunkedRequest(hdr + sender.encapsulation, sender.encapsulation, secret, config.aeadId, sender)
    }

    companion object {
        fun fromKeyConfig(
            encodedConfig: ByteArray,
            backend: HpkeBackend,
        ) = OhttpClient(KeyConfig.parse(encodedConfig), backend)

        // pick a config from an application/ohttp-keys list, among those whose KEM the backend
        // supports: a post-quantum one if offered, else the first; or with [kems] the first of
        // those in the caller's order
        fun fromKeyConfigList(
            encodedConfigs: ByteArray,
            backend: HpkeBackend,
            kems: List<Int>? = null,
        ): OhttpClient {
            val configs = KeyConfig.parseList(encodedConfigs).filter { backend.supportsKem(it.kemId) }
            val config =
                if (kems == null) {
                    configs.firstOrNull { it.kemId in POST_QUANTUM_KEMS } ?: configs.firstOrNull()
                } else {
                    kems.firstNotNullOfOrNull { kem -> configs.firstOrNull { it.kemId == kem } }
                } ?: throw IllegalArgumentException("no usable key config")
            return OhttpClient(config, backend)
        }
    }
}

// [bytes] is the message/ohttp-req body;
class EncapsulatedRequest internal constructor(
    val bytes: ByteArray,
    private val enc: ByteArray,
    private val secret: ByteArray,
    private val aeadId: Int,
) {
    // RFC 9458 §4.5
    fun decapsulateResponse(response: ByteArray): ByteArray {
        val nonceLen = responseNonceLength(aeadId)
        require(response.size >= nonceLen) { "response too short" }
        val (key, nonce) = deriveResponseKeys(enc, secret, aeadId, response.copyOfRange(0, nonceLen))
        return aesGcmOpen(key, nonce, response.copyOfRange(nonceLen, response.size))
    }
}

// draft-ietf-ohai-chunked-ohttp. [header] is the Chunked Request Header of §4 (key/algorithm IDs
// plus the KEM encapsulated key): send it first, then each sealed chunk, as one HTTP content.
class ChunkedRequest internal constructor(
    val header: ByteArray,
    private val enc: ByteArray,
    private val secret: ByteArray,
    private val aeadId: Int,
    private val sender: HpkeSender,
) {
    // §6.1: non-final chunks are HPKE-sealed with an empty AAD and length-prefixed; the HPKE
    // sequence number protects their order. Zero-length plaintext is reserved for the final chunk.
    fun sealChunk(chunk: ByteArray): ByteArray {
        require(chunk.isNotEmpty()) { "non-final chunk must not be empty" }
        val sealed = sender.seal(EMPTY, chunk)
        return varint(sealed.size.toLong()) + sealed
    }

    // §6.1: the final chunk is sealed with the AAD "final" and prefixed with a zero length — it
    // extends to the end of the outer stream, and its AAD is what authenticates the message as
    // complete rather than truncated.
    fun sealFinalChunk(chunk: ByteArray): ByteArray = varint(0) + sender.seal(FINAL_AAD, chunk)

    // §5/§6.2. Each chunk of the returned stream is released only after its own AEAD tag
    // verified (order is bound by the counter in the nonce), so the plaintext is authenticated
    // as it flows; EOF is only ever reported after the "final"-AAD chunk opened — truncation or
    // tampering anywhere instead throws from the read that hits it.
    fun decapsulateChunkedResponse(
        response: InputStream,
        maxChunkBytes: Int = DEFAULT_MAX_CHUNK_BYTES,
    ): InputStream {
        val responseNonce = readExactly(response, responseNonceLength(aeadId), "response too short")
        val (key, nonce) = deriveResponseKeys(enc, secret, aeadId, responseNonce)
        return ChunkedResponseStream(response, key, nonce, maxChunkBytes)
    }
}

// draft-ietf-ohai-chunked-ohttp §5/§6.2: length-prefixed AEAD chunks under the derived response
// key, with the chunk counter XORed into the nonce and a zero length marking the final chunk,
// which runs to the end of the outer stream and must carry the "final" AAD.
private class ChunkedResponseStream(
    private val input: InputStream,
    private val key: ByteArray,
    private val aeadNonce: ByteArray,
    private val maxChunkBytes: Int,
) : InputStream() {
    private var counter = 0L
    private var buf = EMPTY
    private var pos = 0
    private var sawFinal = false

    override fun read(): Int {
        val one = ByteArray(1)
        return if (read(one, 0, 1) < 0) -1 else one[0].toInt() and 0xFF
    }

    override fun read(
        b: ByteArray,
        off: Int,
        len: Int,
    ): Int {
        if (len == 0) return 0
        while (pos == buf.size) {
            if (sawFinal) return -1
            openNextChunk()
        }
        val n = minOf(len, buf.size - pos)
        buf.copyInto(b, off, pos, pos + n)
        pos += n
        return n
    }

    private fun openNextChunk() {
        val length = readVarint(input) // EOF here, before a final chunk was seen, throws: truncation
        if (length > maxChunkBytes) throw IOException("chunk exceeds $maxChunkBytes bytes")
        sawFinal = length == 0L // §5: a zero length means the chunk extends to the end of the stream
        val sealed = if (sawFinal) readToEnd() else readExactly(input, length.toInt(), "truncated chunk")
        buf =
            try {
                aesGcmOpen(key, chunkNonce(aeadNonce, counter), sealed, if (sawFinal) FINAL_AAD else EMPTY)
            } catch (e: GeneralSecurityException) {
                throw IOException("chunk failed authentication", e)
            }
        counter++
        // §6: a non-final chunk with no data must be treated as a decryption error
        if (!sawFinal && buf.isEmpty()) throw IOException("empty non-final chunk")
        pos = 0
    }

    private fun readToEnd(): ByteArray {
        val out = ByteArrayOutputStream()
        val chunk = ByteArray(8 * 1024)
        while (true) {
            val r = input.read(chunk)
            if (r < 0) break
            out.write(chunk, 0, r)
            if (out.size() > maxChunkBytes) throw IOException("chunk exceeds $maxChunkBytes bytes")
        }
        return out.toByteArray()
    }

    override fun close() = input.close()
}

private const val AEAD_NONCE_LENGTH = 12 // Nn, AES-GCM
private val EMPTY = ByteArray(0)
private val REQUEST_INFO = "message/bhttp request".toByteArray(Charsets.US_ASCII)
private val RESPONSE_INFO = "message/bhttp response".toByteArray(Charsets.US_ASCII)
private val KEY_LABEL = "key".toByteArray(Charsets.US_ASCII)
private val NONCE_LABEL = "nonce".toByteArray(Charsets.US_ASCII)

// draft-ietf-ohai-chunked-ohttp §6.1/§6.2
private val CHUNKED_REQUEST_INFO = "message/bhttp chunked request".toByteArray(Charsets.US_ASCII)
private val CHUNKED_RESPONSE_INFO = "message/bhttp chunked response".toByteArray(Charsets.US_ASCII)
private val FINAL_AAD = "final".toByteArray(Charsets.US_ASCII) // §6: sentinel AAD of the final chunk

// Receivers MUST accept 2^14-octet chunks (§3); we accept far beyond that, bounded only so a
// hostile length prefix cannot force an unbounded allocation.
private const val DEFAULT_MAX_CHUNK_BYTES = 1 shl 20

// QUIC variable-length integers (RFC 9000 §16), the chunk length prefix encoding (§4/§5)
private fun varint(v: Long): ByteArray =
    when {
        v < 0x40 -> byteArrayOf(v.toByte())
        v < 0x4000 -> byteArrayOf((0x40 or (v ushr 8).toInt()).toByte(), v.toByte())
        v < 0x40000000 -> byteArrayOf((0x80 or (v ushr 24).toInt()).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
        else -> ByteArray(8) { i -> (v ushr (56 - 8 * i)).toByte() }.also { it[0] = (it[0].toInt() or 0xC0).toByte() }
    }

private fun readVarint(input: InputStream): Long {
    val first = input.read()
    if (first < 0) throw EOFException("truncated before final chunk")
    val len = 1 shl (first ushr 6)
    var v = (first and 0x3F).toLong()
    for (i in 1 until len) {
        val b = input.read()
        if (b < 0) throw EOFException("truncated length prefix")
        v = (v shl 8) or b.toLong()
    }
    return v
}

// response_nonce = max(Nn, Nk), RFC 9458 §4.4 / draft chunked §6.2
private fun responseNonceLength(aeadId: Int) = maxOf(AEAD_NONCE_LENGTH, aeadKeyLength(aeadId))

// aead_key/aead_nonce from the exported secret and the response nonce — the derivation is
// identical for the non-chunked (RFC 9458 §4.4) and chunked (draft §6.2) variants.
private fun deriveResponseKeys(
    enc: ByteArray,
    secret: ByteArray,
    aeadId: Int,
    responseNonce: ByteArray,
): Pair<ByteArray, ByteArray> {
    val prk = hkdfExtract(enc + responseNonce, secret)
    return hkdfExpand(prk, KEY_LABEL, aeadKeyLength(aeadId)) to hkdfExpand(prk, NONCE_LABEL, AEAD_NONCE_LENGTH)
}

// draft chunked §6.2: chunk_nonce = aead_nonce XOR encode(Nn, counter)
private fun chunkNonce(
    aeadNonce: ByteArray,
    counter: Long,
): ByteArray {
    val nonce = aeadNonce.copyOf()
    var c = counter
    var i = nonce.size - 1
    while (c != 0L) {
        nonce[i] = (nonce[i].toInt() xor (c and 0xFF).toInt()).toByte()
        c = c ushr 8
        i--
    }
    return nonce
}

private fun readExactly(
    input: InputStream,
    n: Int,
    truncationError: String,
): ByteArray {
    val out = ByteArray(n)
    var got = 0
    while (got < n) {
        val r = input.read(out, got, n - got)
        if (r < 0) throw EOFException(truncationError)
        got += r
    }
    return out
}

private fun aeadKeyLength(aeadId: Int) =
    when (aeadId) { // Nk
        AEAD_AES_128_GCM -> 16
        AEAD_AES_256_GCM -> 32
        else -> throw IllegalArgumentException("unsupported AEAD")
    }

private fun u16(
    b: ByteArray,
    i: Int,
) = ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)

private fun u16b(v: Int) = byteArrayOf((v ushr 8).toByte(), v.toByte())

private fun hkdfExtract(
    salt: ByteArray,
    ikm: ByteArray,
) = Mac.getInstance("HmacSHA256").run {
    init(SecretKeySpec(salt, "HmacSHA256"))
    doFinal(ikm)
}

private fun hkdfExpand(
    prk: ByteArray,
    info: ByteArray,
    length: Int,
): ByteArray {
    val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(prk, "HmacSHA256")) }
    val out = ByteArray(length)
    var t = EMPTY
    var filled = 0
    var counter = 1
    while (filled < length) {
        mac.update(t)
        mac.update(info)
        mac.update(counter.toByte())
        t = mac.doFinal()
        val take = minOf(t.size, length - filled)
        t.copyInto(out, filled, 0, take)
        filled += take
        counter++
    }
    return out
}

private fun aesGcmOpen(
    key: ByteArray,
    nonce: ByteArray,
    ct: ByteArray,
    aad: ByteArray = EMPTY,
) = Cipher.getInstance("AES/GCM/NoPadding").run {
    init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
    if (aad.isNotEmpty()) updateAAD(aad)
    doFinal(ct)
}
