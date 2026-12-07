package one.rarebit.cruciform.domain

import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import one.rarebit.voidwhichbinds.AuthenticationRequiredException
import one.rarebit.voidwhichbinds.DeviceKeyStoreException
import java.security.InvalidAlgorithmParameterException
import javax.crypto.AEADBadTagException
import android.security.KeyStoreException as PlatformKeyStoreException

// What a keystore failure means for the device key. The same verdicts as custody-android's
// `KeystoreFailures.kt`, which heyarr and Mnemosyne apply, so Cruciform names a loss the way they do.

/** What a keystore failure means for custody. */
internal enum class KeystoreVerdict {
    /** The key is gone for good: invalidated, corrupted, or it does not open this ciphertext. */
    LOST,

    /** The stored bytes are unusable (an IV the cipher refuses). */
    CORRUPT,

    /** The keystore wants a fresh user authentication, or the phone is locked: try again later. */
    AUTHENTICATE,

    /** Anything else: transient, a system error, or not recognised. Never a loss. */
    RETRY,
}

/**
 * Android's own keystore exception types, behind a seam: `android.security.KeyStoreException` has
 * no public constructor, so the JVM tests supply their own stand-in.
 */
internal fun interface PlatformKeystoreErrors {
    /** A verdict for [t] when it is one of the platform's keystore exceptions, else null. */
    fun verdict(t: Throwable): KeystoreVerdict?

    /**
     * AOSP keystore2 raises a plain `InvalidKeyException("Keystore operation failed")` for most
     * errors, with the `android.security.KeyStoreException` as its cause: that cause decides.
     */
    object Android : PlatformKeystoreErrors {
        override fun verdict(t: Throwable): KeystoreVerdict? = when (t) {
            is KeyPermanentlyInvalidatedException -> KeystoreVerdict.LOST

            is UserNotAuthenticatedException -> KeystoreVerdict.AUTHENTICATE

            is PlatformKeyStoreException -> when {
                t.requiresUserAuthentication() -> KeystoreVerdict.AUTHENTICATE
                t.numericErrorCode == PlatformKeyStoreException.ERROR_KEY_CORRUPTED -> KeystoreVerdict.LOST
                else -> KeystoreVerdict.RETRY // transient, a system error, or anything else
            }

            else -> null
        }
    }
}

/**
 * Classify a keystore failure by walking [e]'s cause chain: the first link that decides wins, and a
 * chain that never decides is [KeystoreVerdict.RETRY]. Only failures positively known to be
 * permanent are [KeystoreVerdict.LOST]; a plain `InvalidKeyException` is not one of them.
 */
@Suppress("ReturnCount") // The first link in the chain that decides returns.
internal fun classifyKeystoreFailure(e: Throwable, platform: PlatformKeystoreErrors): KeystoreVerdict {
    for (t in generateSequence(e) { it.cause.takeIf { c -> c !== it } }.take(MAX_CAUSES)) {
        platform.verdict(t)?.let { return it }
        when (t) {
            is AEADBadTagException -> return KeystoreVerdict.LOST

            is InvalidAlgorithmParameterException -> return KeystoreVerdict.CORRUPT

            // The root library's own report (a missing wrapping key, a software-signing failure,
            // an unreadable seed): the custody it left behind names it, so it is not a verdict.
            is DeviceKeyStoreException -> return KeystoreVerdict.RETRY
        }
    }
    return KeystoreVerdict.RETRY
}

/**
 * What a failed signature means, given [custody] as read just after it: a fresh authentication
 * ([AuthenticationRequiredException], so the engine prompts), a key gone for good, or a retry.
 */
internal fun signingFailure(e: Throwable, custody: DeviceCustody, platform: PlatformKeystoreErrors): Exception =
    when (classifyKeystoreFailure(e, platform)) {
        KeystoreVerdict.LOST -> CustodyLostException(
            CustodyLostException.Reason.KEY_UNDECRYPTABLE,
            "the keystore refused the device key",
            e,
        )

        KeystoreVerdict.CORRUPT ->
            CustodyLostException(CustodyLostException.Reason.KEY_CORRUPT, "the keystore refused the sealed key", e)

        KeystoreVerdict.AUTHENTICATE -> AuthenticationRequiredException("device authentication required to sign", e)

        KeystoreVerdict.RETRY -> custodyRefusal("signing with the device key failed", e, custody)
    }

/**
 * What a failed open, provision or signature means, read from the [state] it left behind: still
 * [DeviceCustody.PRESENT] or [DeviceCustody.UNAVAILABLE] is a retry, never a loss; [DeviceCustody.NONE]
 * is [whenNone]; a missing wrapping key or a corrupt file is lost.
 */
internal fun custodyRefusal(
    what: String,
    cause: Throwable,
    state: DeviceCustody,
    whenNone: CustodyLostException.Reason = CustodyLostException.Reason.KEY_MISSING,
): CustodyLostException {
    val reason = when (state) {
        DeviceCustody.PRESENT, DeviceCustody.UNAVAILABLE -> CustodyLostException.Reason.KEY_UNAVAILABLE
        DeviceCustody.NONE -> whenNone
        DeviceCustody.WRAP_KEY_MISSING -> CustodyLostException.Reason.WRAP_KEY_MISSING
        DeviceCustody.CORRUPT -> CustodyLostException.Reason.KEY_CORRUPT
    }
    return CustodyLostException(reason, "$what ($state)", cause)
}

private const val MAX_CAUSES = 8
