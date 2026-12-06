package org.osservatorionessuno.libohttp

import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.hpke.HPKEContext
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

// Round trip for draft-ietf-ohai-chunked-ohttp: the gateway side is simulated directly on
// BouncyCastle HPKE (multi-open on one context, §6.1) and JCE GCM (counter nonces, §6.2), so
// the client implementation is checked against an independent construction of the format.
// BC is a test-only dependency; consumers supply their backend (see libohttp-hpke-bc).
class ChunkedOhttpRoundTripTest {
    @Test
    fun `chunked request opens in order on the gateway`() {
        val gw = gateway()
        val request = gw.client.encapsulateChunkedRequest()
        val wire = ByteArrayOutputStream()
        wire.write(request.header)
        wire.write(request.sealChunk("first ".toByteArray()))
        wire.write(request.sealChunk("second ".toByteArray()))
        wire.write(request.sealFinalChunk("third".toByteArray()))

        assertEquals("first second third", String(gw.openRequest(wire.toByteArray()).second))
    }

    @Test
    fun `chunked response decapsulates across chunk boundaries`() {
        val gw = gateway()
        val request = gw.client.encapsulateChunkedRequest()
        val ctx = gw.openRequest(request.header + request.sealFinalChunk("req".toByteArray())).first

        val chunks = listOf("part one, ".toByteArray(), "part two, ".toByteArray(), "part three".toByteArray())
        val plaintext = request.decapsulateChunkedResponse(ByteArrayInputStream(gw.sealResponse(ctx, chunks))).use { it.readBytes() }
        assertArrayEquals(chunks.reduce(ByteArray::plus), plaintext)
    }

    @Test
    fun `round trip over every registered KEM`() {
        // the gateway's key config is built from BC's serialized public key, so a wrong Npk in
        // the parser's table would fail to parse here
        for (kemId in ALL_KEMS) {
            val gw = gateway(kemId)
            val request = gw.client.encapsulateChunkedRequest()
            assertEquals(7 + gw.hpke.encSize, request.header.size, "kem ${kemId.toString(16)}") // hdr + Nenc
            val (ctx, body) = gw.openRequest(request.header + request.sealFinalChunk("req".toByteArray()))
            assertEquals("req", String(body))
            val response = gw.sealResponse(ctx, listOf("resp".toByteArray()))
            val plaintext = request.decapsulateChunkedResponse(ByteArrayInputStream(response)).use { it.readBytes() }
            assertEquals("resp", String(plaintext))
        }
    }

    @Test
    fun `large chunked response streams through`() {
        val gw = gateway()
        val request = gw.client.encapsulateChunkedRequest()
        val ctx = gw.openRequest(request.header + request.sealFinalChunk("req".toByteArray())).first

        // 64 chunks of the mandatory 2^14 size (§3)
        val chunks = List(64) { ByteArray(1 shl 14).also(SecureRandom()::nextBytes) }
        val plaintext = request.decapsulateChunkedResponse(ByteArrayInputStream(gw.sealResponse(ctx, chunks))).use { it.readBytes() }
        assertArrayEquals(chunks.reduce(ByteArray::plus), plaintext)
    }

    @Test
    fun `tampered response chunk throws`() {
        val gw = gateway()
        val request = gw.client.encapsulateChunkedRequest()
        val ctx = gw.openRequest(request.header + request.sealFinalChunk("req".toByteArray())).first

        val wire = gw.sealResponse(ctx, listOf("part one".toByteArray(), "part two".toByteArray()))
        wire[wire.size / 2]++
        val stream = request.decapsulateChunkedResponse(ByteArrayInputStream(wire))
        assertThrows(IOException::class.java) { stream.use { it.readBytes() } }
    }

    @Test
    fun `reordered response chunks throw`() {
        val gw = gateway()
        val request = gw.client.encapsulateChunkedRequest()
        val ctx = gw.openRequest(request.header + request.sealFinalChunk("req".toByteArray())).first

        // Swap the two equal-length non-final chunks; the counter nonce must reject them.
        val wire = gw.sealResponse(ctx, listOf("part one".toByteArray(), "part 2nd".toByteArray(), "end".toByteArray()))
        // layout: nonce(16) | varint(1) c0(24) | varint(1) c1(24) | varint(0) final
        val c0 = 16 + 1
        val c1 = c0 + 24 + 1
        for (i in 0 until 24) {
            val t = wire[c0 + i]
            wire[c0 + i] = wire[c1 + i]
            wire[c1 + i] = t
        }
        val stream = request.decapsulateChunkedResponse(ByteArrayInputStream(wire))
        assertThrows(IOException::class.java) { stream.use { it.readBytes() } }
    }

    @Test
    fun `truncation before the final chunk throws`() {
        val gw = gateway()
        val request = gw.client.encapsulateChunkedRequest()
        val ctx = gw.openRequest(request.header + request.sealFinalChunk("req".toByteArray())).first

        val full = gw.sealResponse(ctx, listOf("part one".toByteArray(), "part two".toByteArray()))
        // Drop the final chunk: varint(0) + sealed ("part two" + 16-byte tag)
        val truncated = full.copyOfRange(0, full.size - (1 + "part two".length + 16))
        val stream = request.decapsulateChunkedResponse(ByteArrayInputStream(truncated))
        assertThrows(EOFException::class.java) { stream.use { it.readBytes() } }
    }
}

// --- gateway side, per §6.1/§6.2, independent of the implementation under test ---------------

private val ALL_KEMS =
    listOf(
        KEM_P256_HKDF_SHA256,
        KEM_P384_HKDF_SHA384,
        KEM_P521_HKDF_SHA512,
        KEM_X25519_HKDF_SHA256,
        KEM_X448_HKDF_SHA512,
        KEM_ML_KEM_512,
        KEM_ML_KEM_768,
        KEM_ML_KEM_1024,
        KEM_MLKEM768_P256,
        KEM_MLKEM1024_P384,
        KEM_MLKEM768_X25519,
    )

private class Gateway(
    val client: OhttpClient,
    val hpke: HPKE,
    private val keyPair: AsymmetricCipherKeyPair,
) {
    // §6.1: open the chunked request; returns the recipient context (for the response) and body
    fun openRequest(wire: ByteArray): Pair<RecipientState, ByteArray> {
        val hdr = wire.copyOfRange(0, 7)
        val enc = wire.copyOfRange(7, 7 + hpke.encSize)
        val info = "message/bhttp chunked request".toByteArray(Charsets.US_ASCII) + 0x00.toByte() + hdr
        val ctx = hpke.setupBaseR(enc, keyPair, info)
        val body = ByteArrayOutputStream()
        val input = ByteArrayInputStream(wire, 7 + hpke.encSize, wire.size - 7 - hpke.encSize)
        while (true) {
            val len = readTestVarint(input)
            if (len == 0L) {
                body.write(ctx.open("final".toByteArray(Charsets.US_ASCII), input.readBytes()))
                break
            }
            body.write(ctx.open(ByteArray(0), readN(input, len.toInt())))
        }
        return RecipientState(ctx, enc) to body.toByteArray()
    }

    // §6.2: seal response chunks under the exported key with counter nonces
    fun sealResponse(
        state: RecipientState,
        chunks: List<ByteArray>,
    ): ByteArray {
        val nk = 16
        val nn = 12
        val secret = state.ctx.export("message/bhttp chunked response".toByteArray(Charsets.US_ASCII), maxOf(nn, nk))
        val responseNonce = ByteArray(maxOf(nn, nk)).also(SecureRandom()::nextBytes)
        val prk = testHkdfExtract(state.enc + responseNonce, secret)
        val key = testHkdfExpand(prk, "key".toByteArray(), nk)
        val nonce = testHkdfExpand(prk, "nonce".toByteArray(), nn)

        val out = ByteArrayOutputStream()
        out.write(responseNonce)
        chunks.forEachIndexed { counter, chunk ->
            val final = counter == chunks.size - 1
            val aad = if (final) "final".toByteArray(Charsets.US_ASCII) else ByteArray(0)
            val sealed = gcmSeal(key, xorNonce(nonce, counter.toLong()), aad, chunk)
            out.write(if (final) byteArrayOf(0) else testVarint(sealed.size))
            out.write(sealed)
        }
        return out.toByteArray()
    }
}

private class RecipientState(
    val ctx: HPKEContext,
    val enc: ByteArray,
)

private fun gateway(kemId: Int = KEM_X25519_HKDF_SHA256): Gateway {
    val hpke = HPKE(HPKE.mode_base, kemId.toShort(), KDF_HKDF_SHA256.toShort(), AEAD_AES_128_GCM.toShort())
    val keyPair = hpke.generatePrivateKey()
    val config =
        byteArrayOf(0x2A) + u16(kemId) + hpke.serializePublicKey(keyPair.public) +
            u16(4) + u16(KDF_HKDF_SHA256) + u16(AEAD_AES_128_GCM)
    return Gateway(OhttpClient.fromKeyConfig(config, BcTestBackend()), hpke, keyPair)
}

// Minimal HpkeBackend on BC, mirroring libohttp-hpke-bc's production backend
private class BcTestBackend : HpkeBackend {
    override fun supportsKem(kemId: Int) = runCatching { HPKE(HPKE.mode_base, kemId.toShort(), 1, 1) }.isSuccess

    override fun setupBaseSender(
        kemId: Int,
        kdfId: Int,
        aeadId: Int,
        recipientPublicKey: ByteArray,
        info: ByteArray,
    ): HpkeSender {
        val hpke = HPKE(HPKE.mode_base, kemId.toShort(), kdfId.toShort(), aeadId.toShort())
        val ctx = hpke.setupBaseS(hpke.deserializePublicKey(recipientPublicKey), info)
        return object : HpkeSender {
            override val encapsulation: ByteArray = ctx.encapsulation

            override fun seal(
                aad: ByteArray,
                plaintext: ByteArray,
            ) = ctx.seal(aad, plaintext)

            override fun export(
                exporterContext: ByteArray,
                length: Int,
            ) = ctx.export(exporterContext, length)
        }
    }
}

private fun readN(
    input: ByteArrayInputStream,
    n: Int,
): ByteArray {
    val out = ByteArray(n)
    var got = 0
    while (got < n) got += input.read(out, got, n - got)
    return out
}

// --- primitives -------------------------------------------------------------------------------

private fun u16(v: Int) = byteArrayOf((v ushr 8).toByte(), v.toByte())

private fun xorNonce(
    nonce: ByteArray,
    counter: Long,
): ByteArray {
    val n = nonce.copyOf()
    var c = counter
    var i = n.size - 1
    while (c != 0L) {
        n[i] = (n[i].toInt() xor (c and 0xFF).toInt()).toByte()
        c = c ushr 8
        i--
    }
    return n
}

private fun testVarint(v: Int): ByteArray =
    when {
        v < 0x40 -> byteArrayOf(v.toByte())
        v < 0x4000 -> byteArrayOf((0x40 or (v ushr 8)).toByte(), v.toByte())
        else -> byteArrayOf((0x80 or (v ushr 24)).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
    }

private fun readTestVarint(input: ByteArrayInputStream): Long {
    val first = input.read()
    check(first >= 0)
    val len = 1 shl (first ushr 6)
    var v = (first and 0x3F).toLong()
    for (i in 1 until len) v = (v shl 8) or input.read().toLong()
    return v
}

private fun testHkdfExtract(
    salt: ByteArray,
    ikm: ByteArray,
) = Mac.getInstance("HmacSHA256").run {
    init(SecretKeySpec(salt, "HmacSHA256"))
    doFinal(ikm)
}

private fun testHkdfExpand(
    prk: ByteArray,
    info: ByteArray,
    length: Int,
): ByteArray {
    val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(prk, "HmacSHA256")) }
    val out = ByteArray(length)
    var t = ByteArray(0)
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

private fun gcmSeal(
    key: ByteArray,
    nonce: ByteArray,
    aad: ByteArray,
    pt: ByteArray,
) = Cipher.getInstance("AES/GCM/NoPadding").run {
    init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
    if (aad.isNotEmpty()) updateAAD(aad)
    doFinal(pt)
}
