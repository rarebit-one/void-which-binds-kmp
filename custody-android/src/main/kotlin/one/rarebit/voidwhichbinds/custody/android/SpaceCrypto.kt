package one.rarebit.voidwhichbinds.custody.android

import one.rarebit.voidwhichbinds.crypto.VoidbindEncryption

/**
 * The space-key crypto a device needs, as a seam so tests can substitute a deterministic fake
 * for the real X25519/XChaCha20 primitives. The real implementation delegates to
 * the root library's [VoidbindEncryption] (byte-identical to void-which-binds-go, KAT-proven) —
 * this module re-derives NO wire format (the one-copy rule). A space key is a raw 32-byte key; a
 * wrapped key is 104 bytes; a change ciphertext is `nonce(24) ‖ AEAD`.
 */
interface SpaceCrypto {
    fun newSpaceKey(): ByteArray
    fun seal(spaceKey: ByteArray, recipientPub: ByteArray): ByteArray
    fun unwrap(wrapped: ByteArray, recipientSeed: ByteArray): ByteArray
    fun encryptChange(spaceKey: ByteArray, plaintext: ByteArray): ByteArray
    fun decryptChange(spaceKey: ByteArray, blob: ByteArray): ByteArray

    /** Open one key-history row: the previous epoch's key sealed under [sealing] (ADR-0103). */
    fun openSpaceKey(sealing: ByteArray, sealed: ByteArray): ByteArray
}

object VoidbindSpaceCrypto : SpaceCrypto {
    override fun newSpaceKey(): ByteArray = VoidbindEncryption.newSpaceKey()
    override fun seal(spaceKey: ByteArray, recipientPub: ByteArray): ByteArray =
        VoidbindEncryption.seal(spaceKey, recipientPub)
    override fun unwrap(wrapped: ByteArray, recipientSeed: ByteArray): ByteArray =
        VoidbindEncryption.unwrap(wrapped, recipientSeed)
    override fun encryptChange(spaceKey: ByteArray, plaintext: ByteArray): ByteArray =
        VoidbindEncryption.encryptChange(spaceKey, plaintext)
    override fun decryptChange(spaceKey: ByteArray, blob: ByteArray): ByteArray =
        VoidbindEncryption.decryptChange(spaceKey, blob)
    override fun openSpaceKey(sealing: ByteArray, sealed: ByteArray): ByteArray =
        VoidbindEncryption.openSpaceKey(sealing, sealed)
}

/**
 * This phone's X25519 encryption key — the recipient a space key is wrapped for and the seed
 * that unwraps it. The private scalar is held sealed-at-rest by [SealedSecretStore] (X25519
 * agreement keys cannot live in the secure element; ADR-0001), so [seed] returns the unsealed
 * bytes; the ECDH runs in [SpaceCrypto], not in the enclave. The recipient id renders exactly
 * like Go's `encryption.FormatPublicKey`: `x25519:<lowercase-hex>`.
 */
interface DeviceEncKey {
    fun publicKey(): ByteArray
    fun seed(): ByteArray
    fun recipientId(): String = x25519Recipient(publicKey())
}

/** Render a raw X25519 public key as a recipient id (`x25519:<hex>`), the form a wrapped key names. */
fun x25519Recipient(publicKey: ByteArray): String = "x25519:" + Hex.encode(publicKey)

/** Parse an `x25519:<hex>` recipient id (e.g. a member's `denc`) into a raw 32-byte public key, or null. */
fun parseX25519Recipient(id: String): ByteArray? {
    val hex = id.removePrefix("x25519:")
    if (hex == id || hex.length != X25519_HEX_LENGTH) return null
    return Hex.decodeOrNull(hex)?.takeIf { it.size == X25519_KEY_BYTES }
}

private const val X25519_KEY_BYTES = 32
private const val X25519_HEX_LENGTH = X25519_KEY_BYTES * 2
