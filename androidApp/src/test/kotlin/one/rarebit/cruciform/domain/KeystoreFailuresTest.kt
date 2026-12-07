package one.rarebit.cruciform.domain

import one.rarebit.voidwhichbinds.AuthenticationRequiredException
import one.rarebit.voidwhichbinds.DeviceKeyStoreException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.InvalidAlgorithmParameterException
import java.security.InvalidKeyException
import javax.crypto.AEADBadTagException
import kotlin.test.assertIs

/**
 * How [HardwareDeviceKeys] names a failed open, provision or signature ([custodyRefusal],
 * [signingFailure]): the same verdicts as custody-android's `KeystoreFailures.kt`. A key that is
 * still there, or that could not be looked at, is a retry and never a loss.
 */
class KeystoreFailuresTest {

    /** Stands in for `android.security.KeyStoreException` (no public constructor on the JVM). */
    private class FakeKeyStoreError(val verdict: KeystoreVerdict) : Exception("keystore error ($verdict)")

    private val platform = PlatformKeystoreErrors { (it as? FakeKeyStoreError)?.verdict }

    /** keystore2's usual shape: a plain InvalidKeyException carrying the platform error as its cause. */
    private fun keystore2(verdict: KeystoreVerdict) =
        InvalidKeyException("Keystore operation failed", FakeKeyStoreError(verdict))

    private fun signing(e: Throwable, custody: DeviceCustody = DeviceCustody.PRESENT) =
        assertIs<CustodyLostException>(signingFailure(e, custody, platform))

    // --- custodyRefusal: read from the state a failed step left behind ---------------------

    @Test
    fun aKeyThatIsStillThereOrUnreadableIsARetryNeverALoss() {
        for (state in listOf(DeviceCustody.PRESENT, DeviceCustody.UNAVAILABLE)) {
            val e = custodyRefusal("x", RuntimeException(), state)
            assertEquals(state.name, CustodyLostException.Reason.KEY_UNAVAILABLE, e.reason)
            assertTrue(state.name, e.retryable)
        }
    }

    @Test
    fun aMissingWrapKeyOrCorruptFileIsLost() {
        assertEquals(
            CustodyLostException.Reason.WRAP_KEY_MISSING,
            custodyRefusal("x", RuntimeException(), DeviceCustody.WRAP_KEY_MISSING).reason,
        )
        assertEquals(
            CustodyLostException.Reason.KEY_CORRUPT,
            custodyRefusal("x", RuntimeException(), DeviceCustody.CORRUPT).reason,
        )
    }

    @Test
    fun noKeyFileIsWhatTheCallerSays() {
        assertEquals(
            CustodyLostException.Reason.KEY_MISSING,
            custodyRefusal("open", RuntimeException(), DeviceCustody.NONE).reason,
        )
        // A provision that could not write its new key: nothing lost, retry.
        val e = custodyRefusal(
            "provision",
            RuntimeException(),
            DeviceCustody.NONE,
            CustodyLostException.Reason.KEY_UNAVAILABLE,
        )
        assertTrue(e.retryable)
    }

    // --- signingFailure: the keystore's verdict first, else the state ----------------------

    @Test
    fun aCorruptedOrInvalidatedKeyIsLost() {
        // ERROR_KEY_CORRUPTED and KeyPermanentlyInvalidatedException are LOST in the platform seam,
        // as in custody-android: lost, not a retry (review of #162).
        assertEquals(CustodyLostException.Reason.KEY_UNDECRYPTABLE, signing(keystore2(KeystoreVerdict.LOST)).reason)
        assertFalse(signing(keystore2(KeystoreVerdict.LOST)).retryable)
        assertEquals(CustodyLostException.Reason.KEY_UNDECRYPTABLE, signing(AEADBadTagException("tag")).reason)
    }

    @Test
    fun anIvTheCipherRefusesIsCorrupt() {
        assertEquals(
            CustodyLostException.Reason.KEY_CORRUPT,
            signing(InvalidKeyException(InvalidAlgorithmParameterException("iv"))).reason,
        )
    }

    @Test
    fun aKeystoreThatWantsAuthenticationAsksForIt() {
        val e = signingFailure(keystore2(KeystoreVerdict.AUTHENTICATE), DeviceCustody.PRESENT, platform)
        assertIs<AuthenticationRequiredException>(e)
    }

    @Test
    fun aTransientOrUnknownFailureOnAKeyStillThereIsARetry() {
        val transient = listOf(
            keystore2(KeystoreVerdict.RETRY),
            RuntimeException("busy"),
            InvalidKeyException("Keystore operation failed"),
        )
        for (e in transient) {
            for (state in listOf(DeviceCustody.PRESENT, DeviceCustody.UNAVAILABLE)) {
                val lost = signing(e, state)
                assertEquals("$e / $state", CustodyLostException.Reason.KEY_UNAVAILABLE, lost.reason)
                assertTrue(lost.retryable)
            }
        }
    }

    @Test
    fun theLibrarysOwnReportIsNamedByTheStateItLeft() {
        val missing = DeviceKeyStoreException("wrapping key missing for alias 'device'")
        assertEquals(
            CustodyLostException.Reason.WRAP_KEY_MISSING,
            signing(missing, DeviceCustody.WRAP_KEY_MISSING).reason,
        )
        assertEquals(CustodyLostException.Reason.KEY_MISSING, signing(missing, DeviceCustody.NONE).reason)
        assertTrue(signing(missing, DeviceCustody.PRESENT).retryable)
    }

    @Test
    fun aCauseChainThatLoopsEndsAsARetry() {
        val a = RuntimeException("a")
        val b = RuntimeException("b", a)
        a.initCause(b)
        assertEquals(KeystoreVerdict.RETRY, classifyKeystoreFailure(a, platform))
    }
}
