package one.rarebit.voidwhichbinds

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.KeyStore
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Android `actual` for [DeviceKeyStore] — **hardware-backed**.
 *
 * The device signing key is a software Ed25519 seed ([Ed25519Engine]) whose 32
 * bytes are sealed at rest by an **AES-256-GCM wrapping key held in the
 * AndroidKeyStore, StrongBox-backed where the device has a StrongBox secure
 * element** (TEE-backed otherwise). The wrapping key is non-extractable and
 * requires a recent user authentication; the seed is unsealed only transiently
 * to sign and zeroized immediately after. See
 * docs/adr/0001-hardware-keystore-mechanism.md.
 *
 * Authentication: the wrapping key is bound to a short post-authentication
 * validity window. When the app has not authenticated recently,
 * [getOrCreate] (on first provisioning) and [sign] throw
 * [AuthenticationRequiredException]; the app runs a `BiometricPrompt` and
 * retries within the window.
 */
actual class DeviceKeyStore private constructor(private val alias: String, private val publicKeyBytes: ByteArray) {

    actual val isHardwareBacked: Boolean = true

    /** The AndroidKeyStore security tier actually backing this device's wrapping key. */
    enum class SecurityLevel { STRONGBOX, TEE, SOFTWARE }

    /**
     * Android only: what this phone holds for one alias ([custody]), read without provisioning,
     * prompting or decrypting. A caller that must never re-key an existing device (an app whose
     * admission binds this key) checks this and uses [open] / [provision], never [getOrCreate].
     */
    enum class Custody {
        /** Definitely no sealed seed (the file does not exist): nothing to lose, so provisioning is safe. */
        NONE,

        /** A well-formed sealed seed and its wrapping key: [open] returns it. */
        PRESENT,

        /**
         * A sealed seed whose wrapping key is gone (a restore onto another phone, a wiped keystore),
         * or that the keystore reports permanently invalidated: either way the seed cannot be opened.
         */
        WRAP_KEY_MISSING,

        /**
         * A file that was read but is not a sealed seed (truncated, overwritten, or fields of the
         * wrong length): it is lost.
         */
        CORRUPT,

        /**
         * The seed or its wrapping key could not be looked at right now: an I/O error, a stat that
         * could not tell whether the file exists, or a keystore error. Nothing is known to be lost;
         * retry, and never provision over it.
         */
        UNAVAILABLE,
    }

    /**
     * The REAL security tier of the wrapping key. [createWrapKey] falls back to TEE on
     * devices without a StrongBox secure element, so we must query the level rather than
     * assume StrongBox — the UI must never over-state hardware backing.
     */
    fun securityLevel(): SecurityLevel {
        val key = loadWrapKey(alias) ?: return SecurityLevel.SOFTWARE
        return try {
            val factory = SecretKeyFactory.getInstance(key.algorithm, KEYSTORE)
            val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> SecurityLevel.STRONGBOX
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> SecurityLevel.TEE
                else -> SecurityLevel.SOFTWARE
            }
        } catch (_: Exception) {
            // Can't read the tier (older HAL / unknown): the key is still in the
            // AndroidKeyStore and non-extractable — report TEE conservatively, never StrongBox.
            SecurityLevel.TEE
        }
    }

    actual fun publicKey(): KeyRef = KeyRef.ed25519(publicKeyBytes)

    // The keystore half and the software half fail differently; each is named (TooGeneric: any provider failure).
    @Suppress("ThrowsCount", "TooGenericExceptionCaught")
    actual fun sign(message: ByteArray): ByteArray {
        val sealed = readSealed(alias)
        val key = loadWrapKey(alias)
            ?: throw DeviceKeyStoreException("wrapping key missing for alias '$alias'")
        val seed = try {
            Cipher.getInstance(TRANSFORMATION).run {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, sealed.iv))
                doFinal(sealed.ciphertext)
            }
        } catch (e: UserNotAuthenticatedException) {
            throw AuthenticationRequiredException("device authentication required to sign", e)
        }
        try {
            return Ed25519Engine.sign(seed, message)
        } catch (e: Exception) {
            // The software half: a provider failure here is not the keystore refusing the key.
            throw DeviceKeyStoreException("software Ed25519 signing failed", e)
        } finally {
            seed.fill(0)
        }
    }

    // The key's whole lifecycle (provision, inspect, open, delete) and its sealed-seed storage.
    @Suppress("TooManyFunctions")
    actual companion object {
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val KEYSTORE = "AndroidKeyStore"
        private const val GCM_TAG_BITS = 128
        private const val WRAP_KEY_BITS = 256
        private const val MAX_CAUSES = 8

        // Every seed this library has written: a 32-byte Ed25519 public key, the keystore's 12-byte
        // GCM IV, and the 32-byte seed sealed with a 16-byte tag.
        private const val PUBLIC_KEY_BYTES = 32
        private const val IV_BYTES = 12
        private const val SEALED_SEED_BYTES = 48

        /**
         * Android only: [alias]'s [Custody]. A file is absent only when the filesystem says so; a
         * stat, read or keystore failure is [Custody.UNAVAILABLE], never [Custody.NONE]. A
         * wrapping key the keystore reports permanently invalidated is [Custody.WRAP_KEY_MISSING].
         */
        @Suppress("TooGenericExceptionCaught") // Any other keystore failure is "cannot tell right now".
        fun custody(alias: String): Custody = locked(alias) {
            val path = keyFile(alias).toPath()
            if (Files.notExists(path, LinkOption.NOFOLLOW_LINKS)) return@locked Custody.NONE
            try {
                when {
                    parseSealedOrNull(Files.readAllBytes(path)) == null -> Custody.CORRUPT
                    loadWrapKey(alias) == null -> Custody.WRAP_KEY_MISSING
                    else -> Custody.PRESENT
                }
            } catch (e: Exception) {
                if (e.permanentlyInvalidated()) Custody.WRAP_KEY_MISSING else Custody.UNAVAILABLE
            }
        }

        /**
         * Android only: the existing key under [alias], never provisioning one. Throws
         * [DeviceKeyStoreException] unless its [custody] is [Custody.PRESENT].
         */
        fun open(alias: String): DeviceKeyStore = locked(alias) {
            val state = custody(alias)
            if (state != Custody.PRESENT) throw DeviceKeyStoreException("no openable device key for '$alias': $state")
            DeviceKeyStore(alias, readSealed(alias).publicKey)
        }

        /**
         * Android only: provision a NEW key under [alias], and only when its [custody] is
         * [Custody.NONE]. Never replaces a seed or the wrapping key of one: it throws
         * [DeviceKeyStoreException] when a seed exists or its absence cannot be confirmed. The
         * check, the new wrapping key and the write all happen under this process's lock for
         * [alias] (which [custody], [open], [delete] and [getOrCreate] also take), so concurrent
         * first runs in one process provision once; another process sharing the files is not
         * covered. Like [getOrCreate], it throws [AuthenticationRequiredException] when the seal
         * needs a fresh user authentication; no seed is written then, so the caller retries.
         */
        @Suppress("ThrowsCount") // Refused, needs authentication, or could not be written.
        fun provision(alias: String, userAuthValiditySeconds: Int = 30): DeviceKeyStore = locked(alias) {
            val state = custody(alias)
            if (state != Custody.NONE) throw DeviceKeyStoreException("refusing to provision over '$alias': $state")
            // Only now, under the lock with no seed present, may the wrapping key be (re)made: an
            // orphan key with no seed protects nothing, and createWrapKey replaces it with one
            // that has this auth window.
            val generated = Ed25519Engine.generate()
            val wrapKey = createWrapKey(alias, userAuthValiditySeconds)
            val sealed = try {
                Cipher.getInstance(TRANSFORMATION).run {
                    init(Cipher.ENCRYPT_MODE, wrapKey)
                    val ciphertext = doFinal(generated.privateSeed)
                    Sealed(generated.publicKey, iv, ciphertext)
                }
            } catch (e: UserNotAuthenticatedException) {
                throw AuthenticationRequiredException(
                    "device authentication required to provision the device key",
                    e,
                )
            } finally {
                generated.privateSeed.fill(0)
            }
            try {
                writeNewAtomically(keyFile(alias), encodeSealed(sealed))
            } catch (e: IOException) {
                throw DeviceKeyStoreException("could not write a new sealed key for '$alias'", e)
            }
            DeviceKeyStore(alias, sealed.publicKey)
        }

        /**
         * Android only: delete [alias]'s sealed seed, then its wrapping key. Irreversible: the key
         * is gone, and the next provisioning makes a new one with a new public key. The file goes
         * first, so an interruption leaves only an orphan wrapping key, which reads as
         * [Custody.NONE], rather than a seed without its key.
         */
        fun delete(alias: String) = locked(alias) {
            val path = keyFile(alias).toPath()
            try {
                Files.deleteIfExists(path)
            } catch (e: IOException) {
                throw DeviceKeyStoreException("could not delete the sealed key for '$alias'", e)
            }
            val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
            if (ks.containsAlias(wrapKeyAlias(alias))) ks.deleteEntry(wrapKeyAlias(alias))
        }

        private val aliasLocks = ConcurrentHashMap<String, Any>()

        /** This process's lock for [alias]: one key lifecycle step at a time per alias. */
        private inline fun <T> locked(alias: String, block: () -> T): T =
            synchronized(aliasLocks.computeIfAbsent(alias) { Any() }, block)

        /** True when the keystore says, anywhere in this cause chain, that the key is gone for good. */
        private fun Throwable.permanentlyInvalidated(): Boolean =
            generateSequence(this) { it.cause.takeIf { c -> c !== it } }.take(MAX_CAUSES)
                .any { it is KeyPermanentlyInvalidatedException }

        /**
         * On a [Custody.WRAP_KEY_MISSING] or [Custody.CORRUPT] seed this provisions a new key in
         * its place (its long-standing behaviour); on [Custody.UNAVAILABLE] it throws
         * [DeviceKeyStoreException] rather than replace a key it merely could not read.
         */
        actual fun getOrCreate(alias: String, userAuthValiditySeconds: Int): DeviceKeyStore = locked(alias) {
            getOrCreateLocked(alias, userAuthValiditySeconds)
        }

        private fun getOrCreateLocked(alias: String, userAuthValiditySeconds: Int): DeviceKeyStore =
            when (custody(alias)) {
                Custody.PRESENT -> open(alias)

                Custody.NONE -> provision(alias, userAuthValiditySeconds)

                Custody.UNAVAILABLE -> throw DeviceKeyStoreException(
                    "the device key for '$alias' cannot be read right now",
                )

                Custody.WRAP_KEY_MISSING, Custody.CORRUPT -> {
                    delete(alias)
                    provision(alias, userAuthValiditySeconds)
                }
            }

        // --- hardware wrapping key -----------------------------------------

        private fun wrapKeyAlias(alias: String) = "void-which-binds.wrap.$alias"

        /**
         * Create the AES-GCM wrapping key, StrongBox-backed where available.
         *
         * [userAuthValiditySeconds] is the post-authentication validity window — how long one
         * biometric / device-credential authorises this wrapping key before the platform demands
         * a fresh one. A short window (the 30 s default) is the strict per-use posture for
         * enrol/authorise acts; a long window (e.g. 3600 s under a distinct `*.authorising` alias)
         * lets one biometric cover an hour of short possession-proof signing. See [getOrCreate].
         */
        private fun createWrapKey(alias: String, userAuthValiditySeconds: Int): SecretKey {
            fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(
                wrapKeyAlias(alias),
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(WRAP_KEY_BITS)
                .setUnlockedDeviceRequired(true)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(
                    userAuthValiditySeconds,
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                )
                .setIsStrongBoxBacked(strongBox)
                .build()

            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
            return try {
                generator.init(spec(strongBox = true))
                generator.generateKey()
            } catch (_: StrongBoxUnavailableException) {
                // No StrongBox secure element on this device — fall back to the
                // TEE-backed AndroidKeyStore, still non-extractable.
                generator.init(spec(strongBox = false))
                generator.generateKey()
            }
        }

        private fun loadWrapKey(alias: String): SecretKey? {
            val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
            return ks.getKey(wrapKeyAlias(alias), null) as? SecretKey
        }

        // --- sealed-seed storage (public key is not secret) -----------------

        private class Sealed(val publicKey: ByteArray, val iv: ByteArray, val ciphertext: ByteArray)

        private fun keyFile(alias: String): File {
            val dir = File(VoidbindAndroid.requireContext().filesDir, "void-which-binds").apply { mkdirs() }
            return File(dir, "$alias.key")
        }

        private fun encodeSealed(sealed: Sealed): ByteArray {
            // length-prefixed: [pubLen][pub][ivLen][iv][ctLen][ct]
            val out = ArrayList<Byte>()
            fun put(b: ByteArray) {
                val n = b.size
                out.add((n ushr 24).toByte())
                out.add((n ushr 16).toByte())
                out.add((n ushr 8).toByte())
                out.add(n.toByte())
                b.forEach { out.add(it) }
            }
            put(sealed.publicKey)
            put(sealed.iv)
            put(sealed.ciphertext)
            return out.toByteArray()
        }

        /** [bytes] as a sealed seed, or null when they are not one. */
        @Suppress("TooGenericExceptionCaught")
        private fun parseSealedOrNull(bytes: ByteArray): Sealed? = try {
            parseSealed(bytes)
        } catch (_: Exception) {
            null
        }

        private fun readSealed(alias: String): Sealed = parseSealed(keyFile(alias).readBytes())

        private fun parseSealed(bytes: ByteArray): Sealed {
            var i = 0
            fun take(): ByteArray {
                val n = ((bytes[i].toInt() and 0xFF) shl 24) or ((bytes[i + 1].toInt() and 0xFF) shl 16) or
                    ((bytes[i + 2].toInt() and 0xFF) shl 8) or (bytes[i + 3].toInt() and 0xFF)
                i += 4
                val slice = bytes.copyOfRange(i, i + n)
                i += n
                return slice
            }
            val sealed = Sealed(take(), take(), take())
            require(i == bytes.size) { "trailing bytes after the sealed seed" }
            require(
                sealed.publicKey.size == PUBLIC_KEY_BYTES && sealed.iv.size == IV_BYTES &&
                    sealed.ciphertext.size == SEALED_SEED_BYTES,
            ) { "a sealed seed's fields have the wrong lengths" }
            return sealed
        }
    }
}

/**
 * Create [target] holding [bytes], whole or not at all: a temp file in the same dir, synced, then
 * renamed into place, then the dir synced where the filesystem allows it. [target] must definitely
 * not exist (the filesystem says so) just before the rename, or it throws
 * [FileAlreadyExistsException] and writes nothing. That is no-clobber against a stale or failed
 * stat; against a concurrent writer only under the caller's lock (the rename itself replaces).
 */
private fun writeNewAtomically(target: File, bytes: ByteArray) {
    val dir = target.absoluteFile.parentFile
    val tmp = File.createTempFile(".${target.name}.", ".tmp", dir)
    try {
        FileOutputStream(tmp).use { out ->
            out.write(bytes)
            out.fd.sync()
        }
        if (!Files.notExists(target.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            throw FileAlreadyExistsException(target.path)
        }
        Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE)
        @Suppress("TooGenericExceptionCaught")
        try {
            FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) }
        } catch (_: Exception) {
            // Not every filesystem lets a directory be opened to sync; the rename stands.
        }
    } finally {
        tmp.delete()
    }
}
