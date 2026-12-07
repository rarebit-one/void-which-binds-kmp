package one.rarebit.voidwhichbinds.custody.android

import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import one.rarebit.voidwhichbinds.DeviceKeyStoreException
import one.rarebit.voidwhichbinds.custody.android.CustodyLostException.Reason
import one.rarebit.voidwhichbinds.custody.android.InstalledLayout.Companion.withFilesDir
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.InvalidAlgorithmParameterException
import java.security.InvalidKeyException
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import javax.crypto.AEADBadTagException
import javax.crypto.spec.SecretKeySpec

/**
 * #157 round 3: a keystore failure is a loss only when it is known to be permanent (B-1); a
 * malformed frame is corrupt, not retryable (SF-B); a reset between provisioning and opening reads
 * as a fresh install (SF-C); a platform that cannot verify Ed25519 never makes an enrolled phone
 * read as not enrolled (SF-D).
 */
class CustodyRefusalsTest {
    private val profile = CustodyProfile.HEYARR

    private fun keystore(verdict: KeystoreVerdict) =
        InvalidKeyException("Keystore operation failed", FakeKeyStoreError(verdict))

    private fun verdict(e: Throwable) = classifyKeystoreFailure(e, FakePlatformErrors)

    // ── B-1: the classifier ────────────────────────────────────────────────────────────────

    @Test
    fun onlyPermanentKeystoreFailuresAreLost() {
        assertEquals(KeystoreVerdict.LOST, verdict(AEADBadTagException("tag")))
        assertEquals(KeystoreVerdict.LOST, verdict(KeyPermanentlyInvalidatedException("invalidated")))
        assertEquals(KeystoreVerdict.LOST, verdict(keystore(KeystoreVerdict.LOST)))
        // KeyStore.getKey can only surface "permanently invalidated" wrapped.
        assertEquals(
            KeystoreVerdict.LOST,
            verdict(UnrecoverableKeyException("lookup").apply { initCause(KeyPermanentlyInvalidatedException("x")) }),
        )
        assertEquals(KeystoreVerdict.CORRUPT, verdict(InvalidAlgorithmParameterException("iv")))
    }

    @Test
    fun transientUnknownAndProviderFailuresAreRetryable() {
        for (e in listOf(
            keystore(KeystoreVerdict.RETRY),
            InvalidKeyException("Keystore operation failed"),
            InvalidKeyException("anything else"),
            ProviderException("binder died"),
            UnrecoverableKeyException("lookup failed"),
            DeviceKeyStoreException("software Ed25519 signing failed", InvalidKeyException("provider")),
            RuntimeException("?"),
        )) {
            assertEquals("$e", KeystoreVerdict.RETRY, verdict(e))
        }
    }

    @Test
    fun authenticationAndALockedPhoneAreNeverLost() {
        assertEquals(KeystoreVerdict.AUTHENTICATE, verdict(UserNotAuthenticatedException("locked")))
        assertEquals(KeystoreVerdict.AUTHENTICATE, verdict(keystore(KeystoreVerdict.AUTHENTICATE)))
    }

    @Test
    fun theRealPlatformMappingKnowsAndroidsTypes() {
        val android = PlatformKeystoreErrors.Android
        assertEquals(KeystoreVerdict.LOST, android.verdict(KeyPermanentlyInvalidatedException()))
        assertEquals(KeystoreVerdict.AUTHENTICATE, android.verdict(UserNotAuthenticatedException()))
        assertNull(android.verdict(InvalidKeyException("Keystore operation failed")))
        assertNull(android.verdict(AEADBadTagException("tag")))
    }

    // ── B-1 / SF-B: the X25519 key ─────────────────────────────────────────────────────────

    private inner class Phone(val filesDir: File) {
        val signing = FakeSigningKeys(filesDir)
        val wrapKeys = FakeWrapKeys()
        var verifies = true
        fun keyring(gate: BiometricGate = BiometricGate.None) =
            DeviceKeyring(FilesContext(filesDir), gate, profile, signing, wrapKeys) { verifies }
        fun install() = InstalledLayout(filesDir, profile.stateDir, profile.deviceAlias)
            .plant(wrapKeys, profile.secretWrapPrefix, signing)
    }

    private fun lost(block: () -> Any?): CustodyLostException = assertThrows(CustodyLostException::class.java) {
        block()
    }

    @Test
    fun aWrappingKeyLookupIsLostOnlyWhenTheKeystoreSaysPermanentlyInvalidated() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        val before = installed.snapshot()
        phone.wrapKeys.loadFailure =
            UnrecoverableKeyException("lookup").apply { initCause(KeyPermanentlyInvalidatedException("x")) }
        assertEquals(Reason.ENCRYPTION_KEY_UNDECRYPTABLE, lost { phone.keyring().encryptionKey() }.reason)
        for (e in listOf(
            keystore(KeystoreVerdict.RETRY),
            UserNotAuthenticatedException("locked"),
            ProviderException("busy"),
        )) {
            phone.wrapKeys.loadFailure = e
            lost { phone.keyring().encryptionKey() }.let {
                assertEquals("$e", Reason.ENCRYPTION_KEY_UNAVAILABLE, it.reason)
                assertTrue(it.retryable)
            }
        }
        assertEquals(before, installed.snapshot())
    }

    @Test
    fun aPlainInvalidKeyExceptionAtDecryptIsRetryable() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        // A key the cipher refuses with a plain InvalidKeyException, as keystore2 does for most errors.
        phone.wrapKeys.keys[profile.secretWrapPrefix + "enc"] = SecretKeySpec(ByteArray(5), "AES")
        lost { phone.keyring().encryptionKey() }.let {
            assertEquals(Reason.ENCRYPTION_KEY_UNAVAILABLE, it.reason)
            assertTrue(it.cause is InvalidKeyException)
        }
        assertEquals(installed.sealedSecret.toList(), installed.secretFile.readBytes().toList())
    }

    @Test
    fun aFrameWithFieldsOfTheWrongLengthIsCorruptNotRetryable() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        // Well-framed, but a 16-byte IV no keystore ever produced here.
        installed.secretFile.writeBytes(SealedFrame.encode(ByteArray(16), ByteArray(48)))
        lost { phone.keyring().encryptionKey() }.let {
            assertEquals(Reason.ENCRYPTION_KEY_CORRUPT, it.reason)
            assertFalse(it.retryable)
        }
        // Trailing bytes after an otherwise valid frame, too.
        installed.secretFile.writeBytes(installed.sealedSecret + byteArrayOf(0))
        assertEquals(Reason.ENCRYPTION_KEY_CORRUPT, lost { phone.keyring().encryptionKey() }.reason)
    }

    // ── SF-C: a reset between provisioning and opening ─────────────────────────────────────

    @Test
    fun aResetBetweenProvisioningAndOpeningReadsAsAFreshInstall() = withFilesDir { dir ->
        val phone = Phone(dir)
        phone.install()
        lateinit var keyring: DeviceKeyring
        // A gate that lets the keystore call through, then has another caller reset custody
        // before info() opens the keys.
        val resetOnce = object : BiometricGate {
            var reset = false
            override suspend fun authenticate(title: String, subtitle: String) = false
            override fun <T> gated(title: String, subtitle: String, block: () -> T): T = block().also {
                if (!reset) {
                    reset = true
                    phone.keyring().resetCustody()
                }
            }
        }
        keyring = phone.keyring(resetOnce)
        val info = keyring.info()
        assertFalse(info.isEnrolled)
        assertEquals("the fresh install was provisioned", 1, phone.signing.created.get())
        assertEquals(info.deviceKey, checkNotNull(phone.keyring().peek()).deviceKey)
    }

    // ── SF-D: a platform that cannot verify Ed25519 ────────────────────────────────────────

    @Test
    fun anAdmissionThatCannotBeVerifiedHereIsRetryableNotUnenrolled() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        // Same op, a signature that no longer matches its body.
        val forged = installed.cert.dropLast(4) + if (installed.cert.endsWith("AAAA")) "BBBB" else "AAAA"
        installed.certFile.writeText(forged)
        phone.verifies = false
        lost { phone.keyring().certToken() }.let {
            assertEquals(Reason.STATE_UNAVAILABLE, it.reason)
            assertTrue(it.retryable)
        }
        assertEquals(forged, installed.certFile.readText())
        // Where Ed25519 does verify, the same file is simply not an admission for this device.
        phone.verifies = true
        assertNull(phone.keyring().certToken())
        installed.certFile.writeText(installed.cert)
        assertEquals(installed.cert, phone.keyring().certToken())
    }

    @Test
    fun theJvmVerifiesTheSelfCheckVector() {
        assertTrue(Ed25519Check.platformVerifies())
    }
}
