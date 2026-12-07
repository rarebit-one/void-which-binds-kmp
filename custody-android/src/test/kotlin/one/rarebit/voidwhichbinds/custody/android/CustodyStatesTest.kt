package one.rarebit.voidwhichbinds.custody.android

import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import one.rarebit.voidwhichbinds.AuthenticationRequiredException
import one.rarebit.voidwhichbinds.DeviceIdentity
import one.rarebit.voidwhichbinds.DeviceKeyStoreException
import one.rarebit.voidwhichbinds.KeyRef
import one.rarebit.voidwhichbinds.custody.android.CustodyLostException.Reason
import one.rarebit.voidwhichbinds.custody.android.InstalledLayout.Companion.withFilesDir
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.Parameterized
import java.io.File
import java.io.IOException
import java.nio.file.FileAlreadyExistsException
import java.security.InvalidAlgorithmParameterException
import java.security.InvalidKeyException
import java.security.ProviderException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.crypto.AEADBadTagException

/**
 * #157 round 2: a temporary failure is retryable and never a loss (SF-1); every way the keystore
 * can refuse a key is named (SF-1); no custody lock is held while a prompt waits (SF-3); a first
 * provisioning never replaces a file, and a stat that cannot answer is never "fresh" (SF-4); a
 * phone holding only one of the two keys gets only the other; a reset that fails part-way can be
 * run again.
 */
@RunWith(Parameterized::class)
class CustodyStatesTest(private val profile: CustodyProfile) {

    private inner class Phone(val filesDir: File) {
        val signing = FakeSigningKeys(filesDir)
        val wrapKeys = FakeWrapKeys()
        val encWrapAlias get() = profile.secretWrapPrefix + "enc"
        fun keyring(gate: BiometricGate = BiometricGate.None) =
            DeviceKeyring(FilesContext(filesDir), gate, profile, signing, wrapKeys)
        fun install() = InstalledLayout(filesDir, profile.stateDir, profile.deviceAlias)
            .plant(wrapKeys, profile.secretWrapPrefix, signing)
    }

    private fun lost(block: () -> Any?): CustodyLostException = assertThrows(CustodyLostException::class.java) {
        block()
    }

    // ── SF-1: retry vs lost ───────────────────────────────────────────────────────────────

    @Test
    fun aSigningKeyThatCannotBeReadRightNowIsRetryableAndNothingChanges() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        val before = installed.snapshot()
        phone.signing.unavailable = true
        for (call in listOf<
            (
                DeviceKeyring,
            ) -> Any?,
            >({ it.peek() }, { it.info() }, { it.keyStore() }, { it.certToken() })) {
            val e = lost { call(phone.keyring()) }
            assertEquals(Reason.SIGNING_KEY_UNAVAILABLE, e.reason)
            assertTrue(e.retryable)
        }
        assertEquals(before, installed.snapshot())
        assertEquals(0, phone.signing.created.get())
        phone.signing.unavailable = false
        assertEquals(
            "once it clears, the same device opens",
            installed.deviceKey,
            checkNotNull(phone.keyring().peek()).deviceKey,
        )
    }

    @Test
    fun onlyTheTransientReasonsAreRetryable() {
        val retryable = Reason.entries.filter { it.retryable }.toSet()
        assertEquals(
            setOf(Reason.SIGNING_KEY_UNAVAILABLE, Reason.ENCRYPTION_KEY_UNAVAILABLE, Reason.STATE_UNAVAILABLE),
            retryable,
        )
        assertFalse(CustodyLostException(Reason.SIGNING_KEY_CORRUPT, "x").retryable)
    }

    @Test
    fun anotherProfilesKeyThatExistsButDoesNotOpenThisFrameIsUndecryptable() = withFilesDir { dir ->
        val other = InstalledLayout.PROFILES.single { it !== profile }
        val wrapKeys = FakeWrapKeys()
        val secret = ByteArray(32) { it.toByte() }
        val frame = wrapKeys.sealFrame(profile.secretWrapPrefix + "enc", secret)
        wrapKeys.replace(other.secretWrapPrefix + "enc") // the other app's own, different key
        for (p in listOf(profile, other)) {
            SealedSecretStore.secretFile(dir, p, "enc").apply { parentFile.mkdirs() }.writeBytes(frame)
        }
        val context = FilesContext(dir)
        assertArrayEquals(secret, SealedSecretStore(context, profile, wrapKeys).unseal("enc"))
        val e = lost { SealedSecretStore(context, other, wrapKeys).unseal("enc") }
        assertEquals(Reason.ENCRYPTION_KEY_UNDECRYPTABLE, e.reason)
        assertFalse(e.retryable)
        assertTrue(e.cause is AEADBadTagException)
        assertArrayEquals(frame, SealedSecretStore.secretFile(dir, other, "enc").readBytes())
    }

    @Test
    fun aSealedSecretWhoseWrapKeyNoLongerMatchesIsUndecryptable() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        phone.wrapKeys.replace(phone.encWrapAlias)
        val before = installed.snapshot()
        for (call in listOf<(DeviceKeyring) -> Any?>({ it.peek() }, { it.encryptionKey() }, { it.certToken() })) {
            assertEquals(Reason.ENCRYPTION_KEY_UNDECRYPTABLE, lost { call(phone.keyring()) }.reason)
        }
        assertEquals(before, installed.snapshot())
    }

    @Test
    fun everySigningFailureIsNamedAndOnlyPermanentOnesAreLost() = withFilesDir { dir ->
        val phone = Phone(dir)
        phone.install()
        val identity = phone.keyring().identity()
        val message = byteArrayOf(1)
        fun failing(e: Exception): CustodyLostException {
            phone.signing.signFailure = e
            return lost { identity.sign(message) }
        }

        // What AOSP keystore2 throws for most errors: a plain InvalidKeyException, its cause the
        // platform's KeyStoreException.
        fun keystore(verdict: KeystoreVerdict) =
            InvalidKeyException("Keystore operation failed", FakeKeyStoreError(verdict))

        // Lost, for good.
        for (e in listOf(
            AEADBadTagException("tag"),
            KeyPermanentlyInvalidatedException("lock screen removed"),
            keystore(KeystoreVerdict.LOST), // ERROR_KEY_CORRUPTED
        )) {
            failing(e).let {
                assertEquals("$e", Reason.SIGNING_KEY_UNDECRYPTABLE, it.reason)
                assertFalse(it.retryable)
            }
        }
        assertEquals(Reason.SIGNING_KEY_CORRUPT, failing(InvalidAlgorithmParameterException("iv")).reason)

        // Retryable: a busy or failing secure element, an unrecognised InvalidKeyException, a
        // software-signing failure, an I/O error. None of them is a loss.
        for (e in listOf(
            keystore(KeystoreVerdict.RETRY), // isTransientFailure / isSystemError
            InvalidKeyException("Keystore operation failed"),
            DeviceKeyStoreException("software Ed25519 signing failed", InvalidKeyException("provider")),
            ProviderException("binder died"),
            IOException("EIO"),
        )) {
            failing(e).let {
                assertEquals("$e", Reason.SIGNING_KEY_UNAVAILABLE, it.reason)
                assertTrue("$e is retryable", it.retryable)
            }
        }

        // Wanting authentication, or a locked phone, goes to the gate; never a loss.
        for (e in listOf(
            AuthenticationRequiredException("authenticate"),
            UserNotAuthenticatedException("locked"),
            keystore(KeystoreVerdict.AUTHENTICATE), // requiresUserAuthentication
        )) {
            phone.signing.signFailure = e
            assertThrows("$e", AuthenticationRequiredException::class.java) { identity.sign(message) }
        }

        // The wrapping key went while the identity was held: custody says why, whatever was thrown.
        phone.signing.wrapKeys.clear()
        assertEquals(Reason.SIGNING_WRAP_KEY_MISSING, failing(keystore(KeystoreVerdict.RETRY)).reason)
        Unit
    }

    // ── SF-3: no lock is held across a prompt ─────────────────────────────────────────────

    /** A prompt that waits, as a real one does, until [release]. */
    private class BlockingGate(private val onAuthenticated: () -> Unit) : BiometricGate {
        val showing = CountDownLatch(1)
        val release = CountDownLatch(1)
        override suspend fun authenticate(title: String, subtitle: String): Boolean {
            showing.countDown()
            check(release.await(30, TimeUnit.SECONDS)) { "the prompt was never released" }
            onAuthenticated()
            return true
        }
    }

    @Test
    fun aPromptThatIsShowingDoesNotBlockOtherCustodyCalls() = withFilesDir { dir ->
        val phone = Phone(dir)
        phone.signing.needsAuthentication = true
        val gate = BlockingGate { phone.signing.needsAuthentication = false }
        val pool = Executors.newFixedThreadPool(2)
        try {
            val enrolling = pool.submit<DeviceKeyInfo> { phone.keyring(gate).info() }
            assertTrue("the prompt is up", gate.showing.await(10, TimeUnit.SECONDS))
            // Another caller (a request's credential lookup, the start-up check) completes meanwhile.
            val other = pool.submit<Any?> {
                val keyring = phone.keyring()
                listOf(keyring.certToken(), keyring.knownOps(), keyring.peek(), keyring.recoveryRecipient())
            }
            assertEquals(listOf(null, emptyList<String>(), null, null), other.get(5, TimeUnit.SECONDS))
            assertFalse(enrolling.isDone)
            gate.release.countDown()
            val info = enrolling.get(10, TimeUnit.SECONDS)
            assertEquals(1, phone.signing.created.get())
            assertEquals(info.deviceKey, checkNotNull(phone.keyring().peek()).deviceKey)
        } finally {
            gate.release.countDown()
            pool.shutdownNow()
        }
    }

    // ── SF-4: a first provisioning never replaces a file ─────────────────────────────────

    @Test
    fun aStatThatCannotAnswerIsNeverAFreshInstall() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        val before = installed.snapshot()
        val stateDir = installed.dir
        val keyDir = installed.seedFile.parentFile
        stateDir.setExecutable(false)
        keyDir.setExecutable(false)
        try {
            assumeFalse(
                "running as a user who can stat anything",
                installed.certFile.exists() || installed.seedFile.canRead(),
            )
            for (call in listOf<(DeviceKeyring) -> Any?>(
                { it.peek() },
                { it.info() },
                { it.keyStore() },
                { it.encryptionKey() },
                { it.certToken() },
            )) {
                val e = lost { call(phone.keyring()) }
                assertTrue("$e is retryable", e.retryable)
            }
        } finally {
            stateDir.setExecutable(true)
            keyDir.setExecutable(true)
        }
        assertEquals(before, installed.snapshot())
        assertEquals(0, phone.signing.created.get())
        assertEquals(0, phone.wrapKeys.created.get())
        assertEquals(installed.deviceKey, checkNotNull(phone.keyring().peek()).deviceKey)
    }

    @Test
    fun aFirstWriteNeverReplacesAFile() = withFilesDir { dir ->
        val target = File(dir, "secret.enc").apply { writeText("installed") }
        assertThrows(FileAlreadyExistsException::class.java) {
            writeAtomically(target, "new".encodeToByteArray(), replace = false)
        }
        assertEquals("installed", target.readText())
        assertEquals("no temp file is left", listOf("secret.enc"), dir.list().orEmpty().toList())

        val wrapKeys = FakeWrapKeys()
        val store = SealedSecretStore(FilesContext(dir), profile, wrapKeys)
        val secretFile = SealedSecretStore.secretFile(dir, profile, "enc").apply { writeText("installed") }
        assertThrows(FileAlreadyExistsException::class.java) { store.sealNew("enc", ByteArray(32)) }
        assertEquals("installed", secretFile.readText())
    }

    // ── One key present, the other not ────────────────────────────────────────────────────

    @Test
    fun aSigningKeyAloneGetsOnlyAnEncryptionKey() = withFilesDir { dir ->
        val phone = Phone(dir)
        val pub = ByteArray(32) { 3 }
        phone.signing.plant(profile.deviceAlias, pub)
        val info = phone.keyring().info()
        assertEquals(KeyRef.ed25519(pub).render(), info.deviceKey)
        assertEquals("the signing key was opened, not replaced", 0, phone.signing.created.get())
        assertEquals(1, phone.wrapKeys.created.get())
        assertFalse(info.isEnrolled)
    }

    @Test
    fun anEncryptionKeyAloneGetsOnlyASigningKey() = withFilesDir { dir ->
        val phone = Phone(dir)
        val enc = DeviceIdentity.generateEncryptionKey()
        val stateDir = File(dir, profile.stateDir).apply { mkdirs() }
        File(stateDir, "secret.enc").writeBytes(phone.wrapKeys.sealFrame(phone.encWrapAlias, enc.privateKey))
        File(stateDir, "enc.${profile.deviceAlias}.pub").writeBytes(enc.publicKey)
        val info = phone.keyring().info()
        assertEquals(
            "the encryption key was opened, not replaced",
            KeyRef.x25519(enc.publicKey).render(),
            info.deviceEncKey,
        )
        assertEquals(1, phone.signing.created.get())
        assertEquals(0, phone.wrapKeys.created.get())
    }

    @Test
    fun aLostSigningKeyBlocksMintingAnEncryptionKey() = withFilesDir { dir ->
        val phone = Phone(dir)
        phone.signing.plant(profile.deviceAlias, ByteArray(32) { 3 }, withWrapKey = false)
        assertEquals(Reason.SIGNING_WRAP_KEY_MISSING, lost { phone.keyring().encryptionKey() }.reason)
        assertFalse(File(dir, "${profile.stateDir}/secret.enc").exists())
        assertEquals(0, phone.wrapKeys.created.get())
    }

    // ── A reset that fails part-way ───────────────────────────────────────────────────────

    @Test
    fun aResetThatFailsPartWayCanBeRunAgain() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        phone.signing.deleteFailures.set(1)
        assertThrows(IOException::class.java) { phone.keyring().resetCustody() }
        assertTrue("the admission goes last, so the phone still reads as lost", installed.certFile.exists())
        assertFalse(lost { phone.keyring().peek() }.retryable)

        phone.keyring().resetCustody()
        assertFalse(installed.certFile.exists())
        assertFalse(installed.seedFile.exists())
        assertFalse(installed.secretFile.exists())
        assertNull(phone.keyring().peek())
        assertFalse(phone.keyring().info().isEnrolled)
    }

    // ── N-f: the replica is the enrolled device's ─────────────────────────────────────────

    @Test
    fun knownOpsAreEmptyWhenTheAdmissionDoesNotCount() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        installed.certFile.writeText(installed.cert.dropLast(10))
        assertEquals(emptyList<String>(), phone.keyring().knownOps())
        assertEquals(emptyList<String>(), checkNotNull(phone.keyring().peek()).knownOps)
    }

    companion object {
        @JvmStatic
        @Parameterized.Parameters(name = "{0}")
        fun profiles() = InstalledLayout.PROFILES
    }
}
