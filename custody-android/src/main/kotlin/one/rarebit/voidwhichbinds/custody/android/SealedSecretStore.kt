package one.rarebit.voidwhichbinds.custody.android

import android.content.Context
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec

/**
 * Seals app-owned secrets at rest with a non-extractable AES-256-GCM key held in the
 * AndroidKeyStore (StrongBox where the device has one, TEE otherwise) — the same mechanism the
 * root library's `DeviceKeyStore` uses for the Ed25519 seed (ADR-0001), applied here to the device
 * **X25519 encryption private key**, which no secure element can hold as an agreement key.
 *
 * Deliberately **not** user-authentication-gated: this is at-rest protection against someone with
 * the flash but not the secure element. Any code running in the app's process can unseal while the
 * phone is locked (background unwrap needs that), so the app sandbox is part of what keeps the
 * secret. The wrapping keys already on phones were created this way and cannot be changed.
 *
 * The wrapping key's alias is `<profile.secretWrapPrefix><name>` and the sealed file
 * `<profile.stateDir>/secret.<name>`, framed by [SealedFrame]: exactly what each app's own copy of
 * this class wrote, so a secret sealed by an installed build opens after the update. Writes are
 * atomic ([writeAtomically]) and serialised per profile with [DeviceKeyring]'s.
 */
class SealedSecretStore internal constructor(
    context: Context,
    private val profile: CustodyProfile,
    private val wrapKeys: WrapKeys,
) {
    constructor(context: Context, profile: CustodyProfile) : this(context, profile, WrapKeys.Android)

    private val filesDir = context.filesDir
    private val custody = ProfileCustody.of(filesDir, profile)

    fun exists(name: String): Boolean = file(name).exists()

    /**
     * Seal [secret] as [name], atomically replacing anything sealed under that name. Replacing a
     * sealed secret destroys it, so only seal a name that holds nothing yet ([DeviceKeyring] seals
     * the X25519 key only on a fresh install).
     */
    fun seal(name: String, secret: ByteArray) = custody.locked {
        val key = wrapKeys.load(wrapAlias(profile, name)) ?: wrapKeys.create(wrapAlias(profile, name))
        val cipher = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }
        val ct = cipher.doFinal(secret)
        writeAtomically(file(name), SealedFrame.encode(cipher.iv, ct))
    }

    /**
     * The secret sealed as [name], or null when nothing was ever sealed under it (no file).
     *
     * Throws [CustodyLostException] when the file is there but cannot be opened: its wrapping key
     * is gone ([CustodyLostException.Reason.SECRET_WRAP_KEY_MISSING]), or it cannot be read or is
     * not a frame ([CustodyLostException.Reason.SECRET_UNREADABLE]). A keystore refusal to decrypt
     * (a tampered frame, an invalidated key) propagates as the keystore threw it. Nothing is changed
     * on any of these paths.
     */
    @Suppress("ThrowsCount") // One refusal per way a sealed secret can be lost.
    fun unseal(name: String): ByteArray? {
        val f = file(name)
        if (!f.exists()) return null
        val bytes = try {
            f.readBytes()
        } catch (e: IOException) {
            throw CustodyLostException(CustodyLostException.Reason.SECRET_UNREADABLE, "cannot read ${f.name}", e)
        }
        val (iv, ct) = SealedFrame.decodeOrNull(bytes)
            ?: throw CustodyLostException(
                CustodyLostException.Reason.SECRET_UNREADABLE,
                "${f.name} is not a sealed frame",
            )
        val key = wrapKeys.load(wrapAlias(profile, name))
            ?: throw CustodyLostException(
                CustodyLostException.Reason.SECRET_WRAP_KEY_MISSING,
                "${f.name} is sealed, but its wrapping key is not in the keystore",
            )
        return Cipher.getInstance(TRANSFORMATION).run {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            doFinal(ct)
        }
    }

    /** Delete [name]'s sealed file and its wrapping key: the secret is gone for good. */
    fun delete(name: String) = custody.locked {
        file(name).delete()
        runCatching { wrapKeys.delete(wrapAlias(profile, name)) }
        Unit
    }

    private fun file(name: String): File = secretFile(filesDir, profile, name)

    internal companion object {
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

    /** The (iv, ct) pair, or null for any malformed frame, which [SealedSecretStore.unseal] refuses. */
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
