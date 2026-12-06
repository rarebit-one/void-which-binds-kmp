package one.rarebit.voidwhichbinds.custody.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Seals app-owned secrets at rest with a non-extractable AES-256-GCM key held in the
 * AndroidKeyStore (StrongBox where the device has one, TEE otherwise) — the same mechanism the
 * root library's `DeviceKeyStore` uses for the Ed25519 seed (ADR-0001), applied here to the device
 * **X25519 encryption private key**, which no secure element can hold as an agreement key.
 *
 * Deliberately **not** user-authentication-gated: this is at-rest protection. The enc key is only
 * ever used inside the pairing flow and to unwrap a space key, both already gated. An attacker
 * with the flash but not the secure element cannot recover the sealed secret.
 *
 * The wrapping key's alias is `<profile.secretWrapPrefix><name>` and the sealed file
 * `<profile.stateDir>/secret.<name>`, framed by [SealedFrame]: exactly what each app's own copy of
 * this class wrote, so a secret sealed by an installed build opens after the update.
 */
class SealedSecretStore(private val context: Context, private val profile: CustodyProfile) {

    fun exists(name: String): Boolean = file(name).exists()

    fun seal(name: String, secret: ByteArray) {
        val key = loadWrapKey(name) ?: createWrapKey(name)
        val cipher = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }
        val ct = cipher.doFinal(secret)
        file(name).writeBytes(SealedFrame.encode(cipher.iv, ct))
    }

    @Suppress("ReturnCount") // Each missing piece reads as "no secret", in the order it is looked for.
    fun unseal(name: String): ByteArray? {
        val f = file(name)
        if (!f.exists()) return null
        val (iv, ct) = SealedFrame.readOrNull(f) ?: return null
        val key = loadWrapKey(name) ?: return null
        return Cipher.getInstance(TRANSFORMATION).run {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            doFinal(ct)
        }
    }

    fun delete(name: String) {
        file(name).delete()
        runCatching {
            KeyStore.getInstance(KEYSTORE).apply { load(null) }.deleteEntry(wrapAlias(profile, name))
        }
    }

    private fun createWrapKey(name: String): SecretKey {
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(
            wrapAlias(profile, name),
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

    private fun loadWrapKey(name: String): SecretKey? {
        val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        return ks.getKey(wrapAlias(profile, name), null) as? SecretKey
    }

    private fun file(name: String): File = secretFile(context.filesDir, profile, name)

    internal companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val GCM_TAG_BITS = 128
        const val WRAP_KEY_BITS = 256

        /** The AndroidKeyStore alias of [name]'s wrapping key. Gen1's `<app>.device.wrap.` is never loaded. */
        fun wrapAlias(profile: CustodyProfile, name: String) = profile.secretWrapPrefix + name

        /** The sealed file: the profile's state dir; the signing-key alias is irrelevant to its path. */
        fun secretFile(filesDir: File, profile: CustodyProfile, name: String): File =
            DeviceStateFiles(filesDir, profile, alias = "").secretFile(name)
    }
}

/**
 * The on-disk frame of a sealed secret: `len(iv) ‖ iv ‖ len(ct) ‖ ct`, each length a 4-byte
 * big-endian count. Pure, so a file an installed build wrote is replayed on the JVM.
 */
internal object SealedFrame {
    @Suppress("MagicNumber") // The big-endian length bytes.
    fun encode(iv: ByteArray, ct: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        fun put(b: ByteArray) {
            val n = b.size
            out.write(n ushr 24)
            out.write(n ushr 16)
            out.write(n ushr 8)
            out.write(n)
            out.write(b)
        }
        put(iv)
        put(ct)
        return out.toByteArray()
    }

    /** [decodeOrNull] over [f]'s bytes; an unreadable file is "no secret" too. */
    @Suppress("TooGenericExceptionCaught")
    fun readOrNull(f: File): Pair<ByteArray, ByteArray>? = try {
        decodeOrNull(f.readBytes())
    } catch (_: Exception) {
        null
    }

    /** The (iv, ct) pair, or null for any malformed frame: it reads as "no secret", never a crash. */
    @Suppress("TooGenericExceptionCaught", "MagicNumber")
    fun decodeOrNull(bytes: ByteArray): Pair<ByteArray, ByteArray>? = try {
        var i = 0
        fun take(): ByteArray {
            val n = ((bytes[i].toInt() and 0xFF) shl 24) or ((bytes[i + 1].toInt() and 0xFF) shl 16) or
                ((bytes[i + 2].toInt() and 0xFF) shl 8) or (bytes[i + 3].toInt() and 0xFF)
            i += 4
            val slice = bytes.copyOfRange(i, i + n)
            i += n
            return slice
        }
        take() to take()
    } catch (_: Exception) {
        null
    }
}
