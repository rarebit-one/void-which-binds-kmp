package one.rarebit.voidwhichbinds.custody.android

/**
 * This profile's device state is on the phone, but one of its keys cannot be recovered. Custody
 * fails closed: nothing on disk or in the keystore was changed, so a transient fault (an I/O
 * error) can clear and the next attempt opens the same device.
 *
 * Minting a replacement key would silently change this device's identity: the admission on disk
 * would still name the old keys, so the app would look enrolled while every possession proof is
 * refused and no space key wrapped to the device could be opened. So a key is provisioned only on
 * a fresh install, and the way out of a real loss (for example, app data restored onto a new phone
 * without its keystore) is deliberate: [DeviceKeyring.resetCustody], then pair in again.
 */
class CustodyLostException(val reason: Reason, message: String, cause: Throwable? = null) :
    Exception("device custody lost ($reason): $message", cause) {

    enum class Reason {
        /** An admission is stored, but there is no sealed signing key. */
        SIGNING_KEY_MISSING,

        /** The sealed signing key is on disk, but its keystore wrapping key is gone. */
        SIGNING_WRAP_KEY_MISSING,

        /** The sealed signing key's file cannot be read or parsed. */
        SIGNING_KEY_UNREADABLE,

        /** The X25519 key's public half or an admission is stored, but its sealed secret is not. */
        SECRET_MISSING,

        /** The sealed secret is on disk, but its keystore wrapping key is gone. */
        SECRET_WRAP_KEY_MISSING,

        /** The sealed secret's file cannot be read, or its frame is malformed. */
        SECRET_UNREADABLE,

        /** The stored X25519 public key is not the sealed private key's. */
        ENCRYPTION_KEY_MISMATCH,
    }
}
