package one.rarebit.voidwhichbinds.custody.android

import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import one.rarebit.voidwhichbinds.DeviceKeyStoreException
import java.security.InvalidAlgorithmParameterException
import javax.crypto.AEADBadTagException
import android.security.KeyStoreException as PlatformKeyStoreException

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
     * AOSP keystore2 (`KeyStoreCryptoOperationUtils`) raises a plain `InvalidKeyException("Keystore
     * operation failed")` for most errors, with the `android.security.KeyStoreException` as its
     * cause: that cause decides. `UserNotAuthenticatedException` also covers a locked phone.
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
 * Classify a keystore failure by walking [e]'s cause chain: the first link that decides wins, and
 * a chain that never decides is [KeystoreVerdict.RETRY]. Only failures positively known to be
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
            // an unreadable seed): custody re-reads the state to name it, so it is not a verdict.
            is DeviceKeyStoreException -> return KeystoreVerdict.RETRY
        }
    }
    return KeystoreVerdict.RETRY
}

private const val MAX_CAUSES = 8
