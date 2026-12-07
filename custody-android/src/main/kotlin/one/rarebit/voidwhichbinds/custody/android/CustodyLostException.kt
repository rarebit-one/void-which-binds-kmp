package one.rarebit.voidwhichbinds.custody.android

/**
 * This profile's device custody cannot be used: its state is on the phone, but a key is lost, or
 * could not be read right now. Custody fails closed either way: nothing on disk or in the keystore
 * was changed.
 *
 * What the app does depends on [retryable] ([Reason.retryable]):
 *  - **retryable** (an I/O or keystore error, a busy secure element, a locked phone, a file whose
 *    existence could not be checked): nothing is known to be lost. Retry later, and do not offer a
 *    reset for it: resetting would destroy a device that may be perfectly healthy. Only when the
 *    same retryable failure persists, across at least 3 app starts and for longer than 24 hours, may
 *    the app offer an advanced "reset this device" option, behind an explicit confirmation that says
 *    the device will have to pair in again. Never reset automatically.
 *  - **not retryable**: the key is gone or unusable for good (its wrapping key is missing, its file
 *    is corrupt, the keystore refuses to open it, or its public half is not its own). The way back
 *    is deliberate: tell the user, and on their choice call [DeviceKeyring.resetCustody], then pair
 *    in again.
 *
 * Minting a replacement key instead would silently change this device's identity: the admission on
 * disk would still name the old keys, so the app would look enrolled while every possession proof
 * is refused and no space key wrapped to the device could be opened.
 *
 * Match on [reason] with an `else` branch, or on [retryable]: a later release may add a reason.
 */
class CustodyLostException internal constructor(val reason: Reason, message: String, cause: Throwable? = null) :
    Exception("device custody ${if (reason.retryable) "unavailable" else "lost"} ($reason): $message", cause) {

    /** True when retrying may succeed and a reset must not be offered. */
    val retryable: Boolean get() = reason.retryable

    enum class Reason(val retryable: Boolean) {
        /** An admission is stored, but there is no sealed signing key. */
        SIGNING_KEY_MISSING(false),

        /** The sealed signing key is on disk, but its keystore wrapping key is gone. */
        SIGNING_WRAP_KEY_MISSING(false),

        /** The sealed signing key's file was read, but is not a sealed key (truncated, overwritten). */
        SIGNING_KEY_CORRUPT(false),

        /**
         * The keystore refuses to open the sealed signing key: its wrapping key was invalidated
         * (the lock screen was removed) or does not match. Raised when signing.
         */
        SIGNING_KEY_UNDECRYPTABLE(false),

        /** The signing key could not be read right now (an I/O or keystore error). Retry. */
        SIGNING_KEY_UNAVAILABLE(true),

        /** The X25519 key's public half or an admission is stored, but its sealed secret is not. */
        ENCRYPTION_KEY_MISSING(false),

        /** The sealed X25519 key is on disk, but its keystore wrapping key is gone. */
        ENCRYPTION_WRAP_KEY_MISSING(false),

        /** The sealed X25519 key's file was read, but is not a sealed frame. */
        ENCRYPTION_KEY_CORRUPT(false),

        /**
         * The keystore refuses to open the sealed X25519 key: a tampered frame, or a wrapping key
         * that does not match or was invalidated.
         */
        ENCRYPTION_KEY_UNDECRYPTABLE(false),

        /** The stored X25519 public key is not the sealed private key's. */
        ENCRYPTION_KEY_MISMATCH(false),

        /** The X25519 key could not be read right now (an I/O or keystore error). Retry. */
        ENCRYPTION_KEY_UNAVAILABLE(true),

        /** The stored admission, replica or recovery recipient could not be read right now. Retry. */
        STATE_UNAVAILABLE(true),
    }
}
