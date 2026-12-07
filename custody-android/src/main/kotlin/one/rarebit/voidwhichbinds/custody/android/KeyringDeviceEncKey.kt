package one.rarebit.voidwhichbinds.custody.android

/**
 * [DeviceEncKey] backed by the phone's keyring. The X25519 encryption key is sealed at rest by
 * [SealedSecretStore] (agreement keys cannot live in the secure element; ADR-0001), so reading
 * it is a file/unseal — no biometric — and the ECDH runs off-enclave in [SpaceCrypto]. Cached:
 * the key is stable per install. Each call returns a copy, so a caller may zero what it gets.
 */
class KeyringDeviceEncKey(private val keyring: DeviceKeyring) : DeviceEncKey {
    private val key by lazy { keyring.encryptionKey() }
    override fun publicKey(): ByteArray = key.publicKey.copyOf()
    override fun seed(): ByteArray = key.privateKey.copyOf()
}
