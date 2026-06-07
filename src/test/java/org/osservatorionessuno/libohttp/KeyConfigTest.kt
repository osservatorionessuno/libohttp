package org.osservatorionessuno.libohttp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class KeyConfigTest {
    private fun u16b(v: Int) = byteArrayOf((v ushr 8).toByte(), v.toByte())

    // build one bare key config with the given key id, kem and suites
    private fun config(
        keyId: Int,
        kemId: Int,
        suites: List<Pair<Int, Int>>,
    ): ByteArray {
        val pk = ByteArray(32) { keyId.toByte() }
        var algs = ByteArray(0)
        for ((kdf, aead) in suites) algs += u16b(kdf) + u16b(aead)
        return byteArrayOf(keyId.toByte()) + u16b(kemId) + pk + u16b(algs.size) + algs
    }

    // length-prefix each config and concatenate
    private fun list(vararg configs: ByteArray): ByteArray {
        var out = ByteArray(0)
        for (c in configs) out += u16b(c.size) + c
        return out
    }

    @Test
    fun parsesSingleConfigAndPicksSupportedSuite() {
        val c = config(7, KEM_X25519_HKDF_SHA256, listOf(0x1234 to 0x5678, KDF_HKDF_SHA256 to AEAD_AES_256_GCM))
        val parsed = KeyConfig.parse(c)
        assertEquals(7, parsed.keyId)
        assertEquals(KDF_HKDF_SHA256, parsed.kdfId)
        assertEquals(AEAD_AES_256_GCM, parsed.aeadId)
    }

    @Test
    fun parseListSkipsUnsupportedKemAndKeepsUsable() {
        val unsupportedKem = config(1, 0x0010, listOf(KDF_HKDF_SHA256 to AEAD_AES_128_GCM))
        val noUsableSuite = config(2, KEM_X25519_HKDF_SHA256, listOf(0x1234 to 0x5678))
        val good = config(3, KEM_X25519_HKDF_SHA256, listOf(KDF_HKDF_SHA256 to AEAD_AES_128_GCM))
        val parsed = KeyConfig.parseList(list(unsupportedKem, noUsableSuite, good))
        assertEquals(1, parsed.size)
        assertEquals(3, parsed[0].keyId)
    }

    @Test
    fun parseListPicksFirstUsable() {
        val a = config(10, KEM_X25519_HKDF_SHA256, listOf(KDF_HKDF_SHA256 to AEAD_AES_128_GCM))
        val b = config(11, KEM_X25519_HKDF_SHA256, listOf(KDF_HKDF_SHA256 to AEAD_AES_256_GCM))
        val parsed = KeyConfig.parseList(list(a, b))
        assertEquals(2, parsed.size)
        assertEquals(10, parsed[0].keyId)
    }

    @Test
    fun parseListRejectsTruncated() {
        val good = config(3, KEM_X25519_HKDF_SHA256, listOf(KDF_HKDF_SHA256 to AEAD_AES_128_GCM))
        val truncated = u16b(good.size + 5) + good // length claims more than is present
        assertThrows(IllegalArgumentException::class.java) { KeyConfig.parseList(truncated) }
    }

    @Test
    fun parseRejectsUnsupportedSingleConfig() {
        val c = config(1, 0x0010, listOf(KDF_HKDF_SHA256 to AEAD_AES_128_GCM))
        assertThrows(IllegalArgumentException::class.java) { KeyConfig.parse(c) }
    }

    @Test
    fun parseListIgnoresEmptyInput() {
        assertTrue(KeyConfig.parseList(ByteArray(0)).isEmpty())
    }
}
