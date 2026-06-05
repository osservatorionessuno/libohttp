package org.osservatorionessuno.libohttp

import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

// 9180 HPKE
// 9458 OHTTP

// RFC 9180
// §7.2 (KEM)
const val KEM_X25519_HKDF_SHA256 = 0x0020

// §7.2 (KDF)
const val KDF_HKDF_SHA256 = 0x0001

// §7.3 (AEAD)
const val AEAD_AES_128_GCM = 0x0001
const val AEAD_AES_256_GCM = 0x0002

// RFC 9458 §6
const val MEDIA_TYPE_REQUEST = "message/ohttp-req"
const val MEDIA_TYPE_RESPONSE = "message/ohttp-res"
const val MEDIA_TYPE_KEYS = "application/ohttp-keys"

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
        // key_id(8) | kem_id(16) | public_key(Npk) | algs_len(16) | (kdf_id(16) | aead_id(16))+
        fun parse(b: ByteArray): KeyConfig {
            require(b.size >= 41) { "key config too short" }
            require(u16(b, 1) == KEM_X25519_HKDF_SHA256) { "unsupported KEM" }
            val algsLen = u16(b, 35)
            require(algsLen >= 4 && algsLen % 4 == 0 && 37 + algsLen <= b.size) { "bad symmetric algorithms" }
            var o = 37
            while (o < 37 + algsLen) {
                val kdfId = u16(b, o)
                val aeadId = u16(b, o + 2)
                if (kdfId == KDF_HKDF_SHA256 && (aeadId == AEAD_AES_128_GCM || aeadId == AEAD_AES_256_GCM)) {
                    return KeyConfig(b[0].toInt() and 0xFF, KEM_X25519_HKDF_SHA256, b.copyOfRange(3, 35), kdfId, aeadId)
                }
                o += 4
            }
            throw IllegalArgumentException("no supported KDF/AEAD suite in key config")
        }
    }
}

class OhttpClient(
    private val config: KeyConfig,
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

    companion object {
        fun fromKeyConfig(
            encodedConfig: ByteArray,
            backend: HpkeBackend,
        ) = OhttpClient(KeyConfig.parse(encodedConfig), backend)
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
        val nk = aeadKeyLength(aeadId)
        val nonceLen = maxOf(AEAD_NONCE_LENGTH, nk) // response_nonce = max(Nn, Nk)
        require(response.size >= nonceLen) { "response too short" }
        val responseNonce = response.copyOfRange(0, nonceLen)
        val ct = response.copyOfRange(nonceLen, response.size)
        val prk = hkdfExtract(enc + responseNonce, secret)
        val key = hkdfExpand(prk, KEY_LABEL, nk)
        val nonce = hkdfExpand(prk, NONCE_LABEL, AEAD_NONCE_LENGTH)
        return aesGcmOpen(key, nonce, ct)
    }
}

private const val AEAD_NONCE_LENGTH = 12 // Nn, AES-GCM
private val EMPTY = ByteArray(0)
private val REQUEST_INFO = "message/bhttp request".toByteArray(Charsets.US_ASCII)
private val RESPONSE_INFO = "message/bhttp response".toByteArray(Charsets.US_ASCII)
private val KEY_LABEL = "key".toByteArray(Charsets.US_ASCII)
private val NONCE_LABEL = "nonce".toByteArray(Charsets.US_ASCII)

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
) = Cipher.getInstance("AES/GCM/NoPadding").run {
    init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
    doFinal(ct)
}
