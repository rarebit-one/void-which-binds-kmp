package one.rarebit.cruciform.domain

import android.security.keystore.KeyPermanentlyInvalidatedException
import one.rarebit.voidwhichbinds.AuthenticationRequiredException
import one.rarebit.voidwhichbinds.DeviceKeyStore
import one.rarebit.voidwhichbinds.DeviceKeyStoreException
import javax.crypto.AEADBadTagException

/**
 * The device signing key as [DeviceVoidbindEngine] uses it: a public key, a signature,
 * and the hardware tier backing it. Never the private half.
 *
 * A seam over the library's [DeviceKeyStore] (an `expect class` bound to the
 * AndroidKeyStore on this target), so the engine's own logic runs in a plain JVM unit
 * test against a software key. Production always goes through [HardwareDeviceKeys].
 */
interface DeviceSigningKey {
    /** The 32-byte Ed25519 public signing key. */
    val publicKey: ByteArray

    /**
     * Sign [message] with the device key. On hardware this can throw
     * [one.rarebit.voidwhichbinds.AuthenticationRequiredException] when the post-authentication
     * window has lapsed, and [CustodyLostException] when the key cannot be used.
     */
    fun sign(message: ByteArray): ByteArray

    /** The REAL tier holding the key's wrapping key, queried rather than assumed. */
    fun backing(): HardwareBacking
}

/**
 * What this phone holds for the device key, read without provisioning, prompting or
 * decrypting: the library's [DeviceKeyStore.Custody], one for one.
 */
enum class DeviceCustody {
    /** Definitely no sealed key: nothing to lose, so a new device may provision one. */
    NONE,

    /** A sealed key and its wrapping key: it opens. */
    PRESENT,

    /**
     * A sealed key whose wrapping key is gone: a restore onto another phone, a wiped keystore, a
     * removed lock screen.
     */
    WRAP_KEY_MISSING,

    /** A key file that is not a sealed key. */
    CORRUPT,

    /** The key could not be looked at right now. Nothing is known to be lost: retry, never provision over it. */
    UNAVAILABLE,

    ;

    /** Why a device that should hold a key cannot use it, or null when it can. */
    fun lostReason(): CustodyLostException.Reason? = when (this) {
        PRESENT -> null
        NONE -> CustodyLostException.Reason.KEY_MISSING
        WRAP_KEY_MISSING -> CustodyLostException.Reason.WRAP_KEY_MISSING
        CORRUPT -> CustodyLostException.Reason.KEY_CORRUPT
        UNAVAILABLE -> CustodyLostException.Reason.KEY_UNAVAILABLE
    }
}

/**
 * The device key cannot be used. [retryable] tells a temporary failure (retry; never offer a
 * reset for it) from a key that is gone for good (say so, and set the phone up again only on
 * the user's choice). Nothing on disk or in the keystore changed.
 */
class CustodyLostException(val reason: Reason, message: String, cause: Throwable? = null) :
    Exception(message, cause) {

    val retryable: Boolean get() = reason.retryable

    enum class Reason(val retryable: Boolean) {
        /** The key could not be read or used right now (an I/O or keystore error). */
        KEY_UNAVAILABLE(retryable = true),

        /** An identity on this phone, but no sealed device key. */
        KEY_MISSING(retryable = false),

        /** The sealed key, but not its keystore wrapping key. */
        WRAP_KEY_MISSING(retryable = false),

        /** A key file that is not a sealed key. */
        KEY_CORRUPT(retryable = false),

        /** The keystore refuses the sealed key for good when signing (permanently invalidated, a failed tag). */
        KEY_UNDECRYPTABLE(retryable = false),
    }
}

/**
 * This device's signing key, never re-keyed behind the user's back (#161): [open] and
 * [provision] never replace a key, and only [delete] (a user-confirmed reset) removes one.
 * [provision] and signing can throw [one.rarebit.voidwhichbinds.AuthenticationRequiredException]
 * on hardware; the engine's `withDeviceAuth` prompts and retries.
 */
interface DeviceKeys {
    /** What this phone holds, without provisioning, prompting or decrypting. */
    fun custody(): DeviceCustody

    /** The existing key, never a new one: [CustodyLostException] unless [custody] is [DeviceCustody.PRESENT]. */
    fun open(): DeviceSigningKey

    /**
     * A NEW key, and only while [custody] is [DeviceCustody.NONE]; otherwise [CustodyLostException],
     * writing nothing.
     */
    fun provision(): DeviceSigningKey

    /** Delete the key and its wrapping key. Irreversible: only a user-confirmed reset calls it. */
    fun delete()
}

/**
 * Production [DeviceKeys]: the StrongBox/TEE-sealed [DeviceKeyStore] key under [alias], through
 * the library's `custody` / `open` / `provision` / `delete` (0.13.0). Never `getOrCreate`, which
 * replaces a key whose wrapping key is missing or whose file is corrupt.
 */
class HardwareDeviceKeys(private val alias: String = DEFAULT_ALIAS) : DeviceKeys {

    override fun custody(): DeviceCustody = when (DeviceKeyStore.custody(alias)) {
        DeviceKeyStore.Custody.NONE -> DeviceCustody.NONE
        DeviceKeyStore.Custody.PRESENT -> DeviceCustody.PRESENT
        DeviceKeyStore.Custody.WRAP_KEY_MISSING -> DeviceCustody.WRAP_KEY_MISSING
        DeviceKeyStore.Custody.CORRUPT -> DeviceCustody.CORRUPT
        DeviceKeyStore.Custody.UNAVAILABLE -> DeviceCustody.UNAVAILABLE
    }

    override fun open(): DeviceSigningKey {
        val ks = try {
            DeviceKeyStore.open(alias)
        } catch (e: DeviceKeyStoreException) {
            throw refusal("the device key cannot be opened", e)
        }
        return signing(ks)
    }

    override fun provision(): DeviceSigningKey {
        val ks = try {
            DeviceKeyStore.provision(alias)
        } catch (e: AuthenticationRequiredException) {
            throw e
        } catch (e: DeviceKeyStoreException) {
            // Refused over a key that is (or may be) there, or the new key could not be written.
            throw refusal("no new device key was made", e, whenNone = CustodyLostException.Reason.KEY_UNAVAILABLE)
        }
        return signing(ks)
    }

    override fun delete() = DeviceKeyStore.delete(alias)

    private fun signing(ks: DeviceKeyStore) = object : DeviceSigningKey {
        override val publicKey: ByteArray get() = ks.publicKey().bytes

        // Anything but "authenticate first" is custody: lost when the key is gone or the
        // keystore refused it for good, otherwise a retry. (TooGeneric: any provider failure.)
        @Suppress("TooGenericExceptionCaught")
        override fun sign(message: ByteArray): ByteArray = try {
            ks.sign(message)
        } catch (e: AuthenticationRequiredException) {
            throw e
        } catch (e: Exception) {
            val permanent = generateSequence<Throwable>(e) { it.cause }
                .any { it is KeyPermanentlyInvalidatedException || it is AEADBadTagException }
            throw if (permanent) {
                CustodyLostException(
                    CustodyLostException.Reason.KEY_UNDECRYPTABLE,
                    "the keystore refused the device key",
                    e,
                )
            } else {
                refusal("signing with the device key failed", e)
            }
        }

        override fun backing(): HardwareBacking = when (ks.securityLevel()) {
            DeviceKeyStore.SecurityLevel.STRONGBOX -> HardwareBacking.STRONGBOX
            DeviceKeyStore.SecurityLevel.TEE -> HardwareBacking.TEE
            DeviceKeyStore.SecurityLevel.SOFTWARE -> HardwareBacking.SOFTWARE
        }
    }

    /** What a failed step means, read from the custody it left behind (still PRESENT: a retry). */
    private fun refusal(
        what: String,
        cause: Throwable,
        whenNone: CustodyLostException.Reason = CustodyLostException.Reason.KEY_MISSING,
    ): CustodyLostException {
        val state = custody()
        val reason = when (state) {
            DeviceCustody.PRESENT -> CustodyLostException.Reason.KEY_UNAVAILABLE
            DeviceCustody.NONE -> whenNone
            else -> state.lostReason() ?: CustodyLostException.Reason.KEY_UNAVAILABLE
        }
        return CustodyLostException(reason, "$what ($state)", cause)
    }

    companion object {
        /** The alias the engine has always provisioned the device key under. Changing it orphans the key. */
        const val DEFAULT_ALIAS = "device"
    }
}
