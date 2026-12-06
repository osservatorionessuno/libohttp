package org.osservatorionessuno.libohttp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class KeyConfigTest {
    private fun u16b(v: Int) = byteArrayOf((v ushr 8).toByte(), v.toByte())

    // a backend that claims the given KEMs and is never asked to encrypt
    private fun backend(vararg kems: Int) =
        object : HpkeBackend {
            override fun supportsKem(kemId: Int) = kemId in kems

            override fun setupBaseSender(
                kemId: Int,
                kdfId: Int,
                aeadId: Int,
                recipientPublicKey: ByteArray,
                info: ByteArray,
            ): HpkeSender = error("unused")
        }

    // build one bare key config with the given key id, kem and suites
    private fun config(
        keyId: Int,
        kemId: Int,
        suites: List<Pair<Int, Int>>,
    ): ByteArray {
        val npk =
            when (kemId) {
                KEM_MLKEM768_X25519 -> 1216
                KEM_ML_KEM_768 -> 1184
                KEM_P256_HKDF_SHA256 -> 65
                else -> 32
            }
        val pk = ByteArray(npk) { keyId.toByte() }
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
        val unsupportedKem = config(1, 0x0030, listOf(KDF_HKDF_SHA256 to AEAD_AES_128_GCM)) // X25519Kyber768Draft00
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
    fun parsesMlkem768X25519WithItsKeySize() {
        val c = config(5, KEM_MLKEM768_X25519, listOf(KDF_HKDF_SHA256 to AEAD_AES_128_GCM))
        val parsed = KeyConfig.parse(c)
        assertEquals(KEM_MLKEM768_X25519, parsed.kemId)
        assertEquals(1216, parsed.publicKey.size)
    }

    @Test
    fun parsesOtherRegisteredKemsByTheirKeySize() {
        val p256 = KeyConfig.parse(config(6, KEM_P256_HKDF_SHA256, listOf(KDF_HKDF_SHA256 to AEAD_AES_128_GCM)))
        assertEquals(KEM_P256_HKDF_SHA256, p256.kemId)
        assertEquals(65, p256.publicKey.size)
    }

    @Test
    fun fromKeyConfigListPrefersPostQuantumAmongBackendSupportedKems() {
        val classic = config(1, KEM_X25519_HKDF_SHA256, listOf(KDF_HKDF_SHA256 to AEAD_AES_128_GCM))
        val pq = config(2, KEM_MLKEM768_X25519, listOf(KDF_HKDF_SHA256 to AEAD_AES_128_GCM))
        val pq2 = config(3, KEM_ML_KEM_768, listOf(KDF_HKDF_SHA256 to AEAD_AES_128_GCM))
        val all = backend(KEM_MLKEM768_X25519, KEM_ML_KEM_768, KEM_X25519_HKDF_SHA256)
        // post-quantum wins wherever it is listed; among post-quantum entries, list order
        assertEquals(2, OhttpClient.fromKeyConfigList(list(classic, pq), all).config.keyId)
        assertEquals(3, OhttpClient.fromKeyConfigList(list(classic, pq2, pq), all).config.keyId)
        assertEquals(1, OhttpClient.fromKeyConfigList(list(classic), all).config.keyId)
        // backend without X-Wing (e.g. an older BouncyCastle): the X-Wing entry is skipped
        assertEquals(1, OhttpClient.fromKeyConfigList(list(pq, classic), backend(KEM_X25519_HKDF_SHA256)).config.keyId)
        assertThrows(IllegalArgumentException::class.java) { OhttpClient.fromKeyConfigList(list(pq), backend(KEM_X25519_HKDF_SHA256)) }
    }

    @Test
    fun backendWithoutSupportsKemGetsOnlyX25519() {
        val legacy =
            object : HpkeBackend {
                override fun setupBaseSender(
                    kemId: Int,
                    kdfId: Int,
                    aeadId: Int,
                    recipientPublicKey: ByteArray,
                    info: ByteArray,
                ): HpkeSender = error("unused")
            }
        val classic = config(1, KEM_X25519_HKDF_SHA256, listOf(KDF_HKDF_SHA256 to AEAD_AES_128_GCM))
        val pq = config(2, KEM_MLKEM768_X25519, listOf(KDF_HKDF_SHA256 to AEAD_AES_128_GCM))
        assertEquals(1, OhttpClient.fromKeyConfigList(list(pq, classic), legacy).config.keyId)
    }

    @Test
    fun fromKeyConfigListHonoursCallerKemOrder() {
        val classic = config(1, KEM_X25519_HKDF_SHA256, listOf(KDF_HKDF_SHA256 to AEAD_AES_128_GCM))
        val pq = config(2, KEM_MLKEM768_X25519, listOf(KDF_HKDF_SHA256 to AEAD_AES_128_GCM))
        val both = backend(KEM_MLKEM768_X25519, KEM_X25519_HKDF_SHA256)
        val classicFirst = listOf(KEM_X25519_HKDF_SHA256, KEM_MLKEM768_X25519)
        // caller's order beats both the list's and the post-quantum default
        assertEquals(1, OhttpClient.fromKeyConfigList(list(pq, classic), both, classicFirst).config.keyId)
        assertEquals(2, OhttpClient.fromKeyConfigList(list(pq), both, classicFirst).config.keyId)
        // caller requires X-Wing only and the list lacks it: no silent downgrade
        assertThrows(IllegalArgumentException::class.java) {
            OhttpClient.fromKeyConfigList(list(classic), both, listOf(KEM_MLKEM768_X25519))
        }
    }

    @Test
    fun parseListRejectsTruncated() {
        val good = config(3, KEM_X25519_HKDF_SHA256, listOf(KDF_HKDF_SHA256 to AEAD_AES_128_GCM))
        val truncated = u16b(good.size + 5) + good // length claims more than is present
        assertThrows(IllegalArgumentException::class.java) { KeyConfig.parseList(truncated) }
    }

    @Test
    fun parseRejectsUnsupportedSingleConfig() {
        val c = config(1, 0x0030, listOf(KDF_HKDF_SHA256 to AEAD_AES_128_GCM))
        assertThrows(IllegalArgumentException::class.java) { KeyConfig.parse(c) }
    }

    @Test
    fun parseListIgnoresEmptyInput() {
        assertTrue(KeyConfig.parseList(ByteArray(0)).isEmpty())
    }
}
