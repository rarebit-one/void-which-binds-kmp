package one.rarebit.voidwhichbinds.custody.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume
import org.junit.Test
import java.security.InvalidKeyException
import java.util.Base64

/**
 * The real device-side space crypto ([VoidbindSpaceCrypto] over the root library's
 * `VoidbindEncryption`), against the cross-language golden vectors void-which-binds-go minted
 * (`spacecrypto.json`, gen2 / ADR-0022). Go SEALED the space keys and ENCRYPTED the changes; this
 * asserts the phone reproduces the exact space key and plaintext from those bytes — the
 * difference between being able to open a peer-stored space (Invariant 6, ADR-0049) and not. If a
 * library change ever drifted the wrap/AEAD wire format, these fail. Ported from the apps' copies
 * with the vectors unchanged ([Vectors.SPACECRYPTO_SHA256] pins the file).
 */
class SpaceCryptoTest {
    private val crypto: SpaceCrypto = VoidbindSpaceCrypto

    private fun b64(s: String): ByteArray = Base64.getDecoder().decode(s)

    @Test
    fun goldenWrapVectorsUnwrap() {
        val body = Vectors.spaceCrypto()
        var seen = 0
        for (v in Vectors.objects(body, "wraps")) {
            val name = Vectors.string(v, "name")!!
            val seed = Hex.decodeOrNull(Vectors.string(v, "recipient_seed_hex")!!)!!
            val wrapped = b64(Vectors.string(v, "wrapped_b64")!!)
            val wantKey = Hex.decodeOrNull(Vectors.string(v, "space_key_hex")!!)!!
            val wantPub = Vectors.string(v, "recipient_pub")!!
            val wantPubHex = Vectors.string(v, "recipient_pub_hex")!!

            assertEquals("wrapped blob is 104 bytes ($name)", 104, wrapped.size)
            assertArrayEquals("unwrap($name)", wantKey, crypto.unwrap(wrapped, seed))

            val pub = Hex.decodeOrNull(wantPubHex)!!
            assertEquals("recipient id ($name)", wantPub, "x25519:$wantPubHex")
            assertEquals("recipient render ($name)", wantPub, x25519Recipient(pub))
            assertArrayEquals("parse recipient ($name)", pub, parseX25519Recipient(wantPub))
            seen++
        }
        assertTrue("expected several wrap vectors", seen >= 3)
    }

    @Test
    fun goldenContentVectorsDecrypt() {
        val body = Vectors.spaceCrypto()
        var seen = 0
        for (v in Vectors.objects(body, "contents")) {
            val name = Vectors.string(v, "name")!!
            val key = Hex.decodeOrNull(Vectors.string(v, "space_key_hex")!!)!!
            val wantPt = b64(Vectors.string(v, "plaintext_b64") ?: "")
            val ct = b64(Vectors.string(v, "content_b64")!!)
            assertArrayEquals("decryptChange($name)", wantPt, crypto.decryptChange(key, ct))
            seen++
        }
        assertTrue("expected several content vectors", seen >= 4)
    }

    @Test
    fun wrongRecipientCannotUnwrap() {
        val body = Vectors.spaceCrypto()
        val wraps = Vectors.objects(body, "wraps")
        val wrappedForA = b64(Vectors.string(wraps[0], "wrapped_b64")!!)
        val seedB = Hex.decodeOrNull(Vectors.string(wraps[1], "recipient_seed_hex")!!)!!
        assertThrows(Exception::class.java) { crypto.unwrap(wrappedForA, seedB) }
    }

    @Test
    fun tamperedChangeFails() {
        val body = Vectors.spaceCrypto()
        val c = Vectors.objects(body, "contents").last()
        val key = Hex.decodeOrNull(Vectors.string(c, "space_key_hex")!!)!!
        val ct = b64(Vectors.string(c, "content_b64")!!)
        val mutated = ct.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0x01).toByte() }
        assertThrows(Exception::class.java) { crypto.decryptChange(key, mutated) }
    }

    @Test
    fun wrongKeyCannotDecrypt() {
        val body = Vectors.spaceCrypto()
        val c = Vectors.objects(body, "contents").first()
        val ct = b64(Vectors.string(c, "content_b64")!!)
        val otherKey = ByteArray(32) { (0x11 + it).toByte() }
        assertThrows(Exception::class.java) { crypto.decryptChange(otherKey, ct) }
    }

    /**
     * seal → unwrap round-trips on-device (fresh ephemeral + nonce each seal). Uses a matching
     * (seed, pub) pair from the golden vectors since the crypto seam has no pub-from-seed
     * derivation.
     */
    @Test
    fun sealThenUnwrapRoundTrips() {
        val body = Vectors.spaceCrypto()
        val v = Vectors.objects(body, "wraps").first()
        val recipientSeed = Hex.decodeOrNull(Vectors.string(v, "recipient_seed_hex")!!)!!
        val recipientPub = Hex.decodeOrNull(Vectors.string(v, "recipient_pub_hex")!!)!!
        val spaceKey = crypto.newSpaceKey()
        assertEquals(32, spaceKey.size)
        val unwrapped = try {
            val wrapped = crypto.seal(spaceKey, recipientPub)
            assertEquals(104, wrapped.size)
            crypto.unwrap(wrapped, recipientSeed)
        } catch (e: InvalidKeyException) {
            // SunJCE ChaCha20-Poly1305 refuses to reinit with a (key, nonce) it just used to
            // encrypt in-process. The Go-golden-vector decrypt KATs above are unaffected; the
            // full on-device round trip is a device-test item.
            Assume.assumeNoException("JVM provider rejects decrypt after in-process encrypt; verify on-device", e)
            return
        }
        assertArrayEquals(spaceKey, unwrapped)
    }

    @Test
    fun encryptThenDecryptRoundTrips() {
        val spaceKey = crypto.newSpaceKey()
        val plaintext = "an album change: add one photo".encodeToByteArray()
        val decrypted = try {
            val blob = crypto.encryptChange(spaceKey, plaintext)
            assertTrue("nonce(24) + tag(16) framing", blob.size >= plaintext.size + 24 + 16)
            crypto.decryptChange(spaceKey, blob)
        } catch (e: InvalidKeyException) {
            Assume.assumeNoException("JVM provider rejects decrypt after in-process encrypt; verify on-device", e)
            return
        }
        assertArrayEquals(plaintext, decrypted)
    }

    @Test
    fun deviceRecipientIdRendersAndParses() {
        val body = Vectors.spaceCrypto()
        val v = Vectors.objects(body, "wraps").first()
        val pub = Hex.decodeOrNull(Vectors.string(v, "recipient_pub_hex")!!)!!
        val seed = Hex.decodeOrNull(Vectors.string(v, "recipient_seed_hex")!!)!!
        val device = object : DeviceEncKey {
            override fun publicKey() = pub
            override fun seed() = seed
        }
        assertEquals(Vectors.string(v, "recipient_pub"), device.recipientId())
        val parsed = parseX25519Recipient(device.recipientId())
        assertNotNull(parsed)
        assertArrayEquals(pub, parsed)
    }
}
