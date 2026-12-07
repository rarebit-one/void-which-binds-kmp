package one.rarebit.voidwhichbinds.custody.android

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import one.rarebit.voidwhichbinds.DeviceKeyStore
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * The AndroidKeyStore half of custody, behind a seam so the fail-closed rules around it are
 * unit-tested on the JVM. Production is always [Android]; the on-device tests cover that.
 */
internal interface SigningKeys {
    /** What the phone holds for [alias]'s sealed signing key; never provisions. */
    fun custody(alias: String): DeviceKeyStore.Custody

    /** The existing key; only called when [custody] is PRESENT. */
    fun open(alias: String): DeviceKeyStore

    /**
     * Provision a new key, refusing (DeviceKeyStoreException) if a seed exists or its absence
     * cannot be confirmed. Only called on a fresh install. May need user authentication.
     */
    fun create(alias: String, userAuthValiditySeconds: Int): DeviceKeyStore

    /** Delete the sealed seed, then its wrapping key. */
    fun delete(alias: String)

    fun tier(ks: DeviceKeyStore): KeyTier

    /** Sign with [ks]; the keystore's own exceptions propagate. */
    fun sign(ks: DeviceKeyStore, message: ByteArray): ByteArray

    /** How this keystore's exceptions classify ([classifyKeystoreFailure]). */
    val errors: PlatformKeystoreErrors get() = PlatformKeystoreErrors.Android

    object Android : SigningKeys {
        override fun custody(alias: String) = DeviceKeyStore.custody(alias)
        override fun open(alias: String) = DeviceKeyStore.open(alias)
        override fun create(alias: String, userAuthValiditySeconds: Int) =
            DeviceKeyStore.provision(alias, userAuthValiditySeconds = userAuthValiditySeconds)
        override fun delete(alias: String) = DeviceKeyStore.delete(alias)
        override fun sign(ks: DeviceKeyStore, message: ByteArray): ByteArray = ks.sign(message)
        override fun tier(ks: DeviceKeyStore) = when (ks.securityLevel()) {
            DeviceKeyStore.SecurityLevel.STRONGBOX -> KeyTier.STRONGBOX
            DeviceKeyStore.SecurityLevel.TEE -> KeyTier.TEE
            DeviceKeyStore.SecurityLevel.SOFTWARE -> KeyTier.SOFTWARE
        }
    }
}

/** The AES-256-GCM wrapping keys of [SealedSecretStore], by keystore alias. */
internal interface WrapKeys {
    fun load(alias: String): SecretKey?
    fun create(alias: String): SecretKey
    fun delete(alias: String)

    /** How this keystore's exceptions classify ([classifyKeystoreFailure]). */
    val errors: PlatformKeystoreErrors get() = PlatformKeystoreErrors.Android

    object Android : WrapKeys {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val WRAP_KEY_BITS = 256

        override fun load(alias: String): SecretKey? {
            val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
            return ks.getKey(alias, null) as? SecretKey
        }

        override fun create(alias: String): SecretKey {
            fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(WRAP_KEY_BITS)
                .setIsStrongBoxBacked(strongBox)
                .build()

            val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
            return try {
                gen.init(spec(strongBox = true))
                gen.generateKey()
            } catch (_: StrongBoxUnavailableException) {
                gen.init(spec(strongBox = false))
                gen.generateKey()
            }
        }

        override fun delete(alias: String) {
            val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
            if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        }
    }
}
