package one.rarebit.voidwhichbinds.custody.android

import android.content.Context
import one.rarebit.voidwhichbinds.custody.android.CustodyLostException.Reason
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.security.GeneralSecurityException
import java.security.ProviderException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec

/**
 * Seals the device **X25519 encryption private key** at rest with a non-extractable AES-256-GCM key
 * held in the AndroidKeyStore (StrongBox where the device has one, TEE otherwise) — the same
 * mechanism the root library's `DeviceKeyStore` uses for the Ed25519 seed (ADR-0001), for the one
 * key no secure element can hold as an agreement key.
 *
 * Deliberately **not** user-authentication-gated: this is at-rest protection against someone with
 * the flash but not the secure element. Any code running in the app's process can unseal while the
 * phone is locked (background unwrap needs that), so the app sandbox is part of what keeps the
 * secret. The wrapping keys already on phones were created this way and cannot be changed.
 *
 * The wrapping key's alias is `<profile.secretWrapPrefix><name>` and the sealed file
 * `<profile.stateDir>/secret.<name>`, framed by [SealedFrame]: exactly what each app's own copy of
 * this class wrote, so a secret sealed by an installed build opens after the update.
 *
 * Internal: only [DeviceKeyring] seals or deletes, under its lock and its fresh-install rule.
 */
internal class SealedSecretStore(
    context: Context,
    private val profile: CustodyProfile,
    private val wrapKeys: WrapKeys,
) {
    private val filesDir = context.filesDir
    private val custody = ProfileCustody.of(filesDir, profile)

    /**
     * Seal [secret] as [name], which must hold nothing yet: throws [FileAlreadyExistsException]
     * and writes nothing when a sealed file is there or its absence cannot be confirmed. An
     * existing wrapping key with no file protects nothing, so it is reused.
     */
    fun sealNew(name: String, secret: ByteArray) = custody.locked {
        // Refuse before touching the wrapping key, so a file whose key is missing is never re-keyed.
        if (file(
                name,
            ).existsOrThrow(Reason.ENCRYPTION_KEY_UNAVAILABLE)
        ) {
            throw FileAlreadyExistsException(file(name).path)
        }
        val key =
            lookup(file(name)) { wrapKeys.load(wrapAlias(profile, name)) } ?: wrapKeys.create(wrapAlias(profile, name))
        val cipher = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }
        val ct = cipher.doFinal(secret)
        writeAtomically(file(name), SealedFrame.encode(cipher.iv, ct), replace = false)
    }

    /**
     * The secret sealed as [name], or null when nothing was ever sealed under it (the filesystem
     * says there is no file). Otherwise it opens or throws [CustodyLostException], changing nothing:
     *  - [Reason.ENCRYPTION_KEY_UNAVAILABLE] (retryable): the file's existence or bytes could not
     *    be read, or the keystore failed for a reason that is not a refusal;
     *  - [Reason.ENCRYPTION_KEY_CORRUPT]: the bytes are not a frame;
     *  - [Reason.ENCRYPTION_WRAP_KEY_MISSING]: the wrapping key is not in the keystore;
     *  - [Reason.ENCRYPTION_KEY_UNDECRYPTABLE]: the keystore refuses this frame with this key (a
     *    failed tag, an invalidated or mismatched key).
     */
    @Suppress("ThrowsCount") // One reason per way the sealed file can fail to open.
    fun unseal(name: String): ByteArray? {
        val f = file(name)
        if (!f.existsOrThrow(Reason.ENCRYPTION_KEY_UNAVAILABLE)) return null
        val bytes = try {
            f.readBytes()
        } catch (e: IOException) {
            throw CustodyLostException(Reason.ENCRYPTION_KEY_UNAVAILABLE, "cannot read ${f.name}", e)
        }
        val (iv, ct) = SealedFrame.decodeOrNull(bytes)
            ?: throw CustodyLostException(Reason.ENCRYPTION_KEY_CORRUPT, "${f.name} is not a sealed frame")
        val key = lookup(f) { wrapKeys.load(wrapAlias(profile, name)) }
            ?: throw CustodyLostException(
                Reason.ENCRYPTION_WRAP_KEY_MISSING,
                "${f.name} is sealed, but its wrapping key is not in the keystore",
            )
        return decrypt(f, key, iv, ct)
    }

    private fun decrypt(f: File, key: javax.crypto.SecretKey, iv: ByteArray, ct: ByteArray): ByteArray = try {
        Cipher.getInstance(TRANSFORMATION).run {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            doFinal(ct)
        }
    } catch (e: GeneralSecurityException) {
        throw refusal(f, e)
    } catch (e: ProviderException) {
        throw refusal(f, e)
    }

    /**
     * A wrapping-key lookup, its failures classified like any other ([classifyKeystoreFailure]).
     * On Android 13–16 a failed `KeyStore.getKey` is an `UnrecoverableKeyException` whose cause is
     * either dropped (retryable) or keystore2's `KeyStoreException`, of which only
     * `ERROR_KEY_CORRUPTED` is a loss.
     */
    private inline fun <T> lookup(f: File, block: () -> T): T = try {
        block()
    } catch (e: GeneralSecurityException) {
        throw refusal(f, e)
    } catch (e: ProviderException) {
        throw refusal(f, e)
    } catch (e: IOException) {
        throw CustodyLostException(Reason.ENCRYPTION_KEY_UNAVAILABLE, "the keystore could not be read", e)
    }

    /**
     * Name a keystore failure on [f] ([classifyKeystoreFailure]): only a refusal known to be
     * permanent is a loss. A transient error, a locked phone, or anything unrecognised is
     * [Reason.ENCRYPTION_KEY_UNAVAILABLE].
     */
    private fun refusal(f: File, e: Exception): CustodyLostException =
        when (classifyKeystoreFailure(e, wrapKeys.errors)) {
            KeystoreVerdict.LOST -> CustodyLostException(
                Reason.ENCRYPTION_KEY_UNDECRYPTABLE,
                "the keystore refuses to open ${f.name} for good",
                e,
            )

            KeystoreVerdict.CORRUPT -> CustodyLostException(
                Reason.ENCRYPTION_KEY_CORRUPT,
                "${f.name} carries an unusable IV",
                e,
            )

            KeystoreVerdict.AUTHENTICATE, KeystoreVerdict.RETRY -> CustodyLostException(
                Reason.ENCRYPTION_KEY_UNAVAILABLE,
                "the keystore could not open ${f.name} right now",
                e,
            )
        }

    /**
     * Delete [name]'s sealed file, then its wrapping key: the secret is gone for good. Throws
     * [IOException] when either could not be removed; calling it again finishes the job.
     */
    fun delete(name: String) = custody.locked {
        val f = file(name)
        Files.deleteIfExists(f.toPath()) // throws when the file is there but cannot be removed
        try {
            wrapKeys.delete(wrapAlias(profile, name))
        } catch (e: GeneralSecurityException) {
            throw IOException("could not delete the wrapping key of ${f.name}", e)
        }
    }

    private fun file(name: String): File = secretFile(filesDir, profile, name)

    companion object {
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val GCM_TAG_BITS = 128

        /** The AndroidKeyStore alias of [name]'s wrapping key. Gen1's `<app>.device.wrap.` is never loaded. */
        fun wrapAlias(profile: CustodyProfile, name: String) = profile.secretWrapPrefix + name

        /** The sealed file: the profile's state dir; the signing-key alias is irrelevant to its path. */
        fun secretFile(filesDir: File, profile: CustodyProfile, name: String): File =
            DeviceStateFiles(filesDir, profile).secretFile(name)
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

    /** The keystore's GCM IV, as every frame on a phone carries it. */
    const val IV_BYTES = 12

    /** The sealed X25519 private key: 32 bytes and a 16-byte tag, as every frame on a phone holds. */
    const val SEALED_SECRET_BYTES = 48

    /**
     * The (iv, ct) pair, or null for any malformed frame, which [SealedSecretStore.unseal] refuses
     * as corrupt: trailing bytes, or an IV or ciphertext of any other length than every frame this
     * code and the apps' copies before it wrote.
     */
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
        val frame = take() to take()
        frame.takeIf { i == bytes.size && it.first.size == IV_BYTES && it.second.size == SEALED_SECRET_BYTES }
    } catch (_: Exception) {
        null
    }
}
