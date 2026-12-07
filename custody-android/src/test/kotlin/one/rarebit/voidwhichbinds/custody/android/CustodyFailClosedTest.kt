package one.rarebit.voidwhichbinds.custody.android

import one.rarebit.voidwhichbinds.DeviceIdentity
import one.rarebit.voidwhichbinds.KeyRef
import one.rarebit.voidwhichbinds.UserIdentity
import one.rarebit.voidwhichbinds.custody.android.CustodyLostException.Reason
import one.rarebit.voidwhichbinds.custody.android.InstalledLayout.Companion.withFilesDir
import one.rarebit.voidwhichbinds.net.Admission
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.Parameterized
import java.io.File
import java.util.concurrent.Callable
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Custody fails closed (#157 S1–S4): a key is minted only on a fresh install; any state that is
 * here but cannot be opened throws [CustodyLostException] and leaves every byte on disk as it was;
 * [DeviceKeyring.resetCustody] is the one deliberate way back; first use is serialised; and a
 * stored admission counts only while it binds this device's keys.
 */
@RunWith(Parameterized::class)
class CustodyFailClosedTest(private val profile: CustodyProfile) {

    private inner class Phone(val filesDir: File) {
        val signing = FakeSigningKeys(filesDir)
        val wrapKeys = FakeWrapKeys()
        fun keyring() = DeviceKeyring(FilesContext(filesDir), BiometricGate.None, profile, signing, wrapKeys)
        fun install() = InstalledLayout(filesDir, profile.stateDir, profile.deviceAlias)
            .plant(wrapKeys, profile.secretWrapPrefix, signing)
        val encWrapAlias get() = profile.secretWrapPrefix + "enc"
    }

    /** [block] throws custody lost for [reason], minting nothing and changing nothing on disk. */
    private fun Phone.assertLost(installed: InstalledLayout, reason: Reason, block: (DeviceKeyring) -> Any?) {
        val before = installed.snapshot()
        val e = assertThrows(CustodyLostException::class.java) { block(keyring()) }
        assertEquals(reason, e.reason)
        assertEquals("nothing on disk changed", before, installed.snapshot())
        assertEquals("no signing key was minted", 0, signing.created.get())
        assertEquals("no wrapping key was minted", 0, wrapKeys.created.get())
    }

    /** Every entry point that needs the keys, on a broken installed device. */
    private fun Phone.assertLostEverywhere(installed: InstalledLayout, reason: Reason) {
        assertLost(installed, reason) { it.peek() }
        assertLost(installed, reason) { it.info() }
        assertLost(installed, reason) { it.certToken() }
        assertLost(installed, reason) { it.identity() }
    }

    // ── S1: the X25519 key ────────────────────────────────────────────────────────────────

    @Test
    fun aSealedSecretWhoseWrapKeyIsGoneIsCustodyLost() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        phone.wrapKeys.delete(phone.encWrapAlias)
        phone.assertLostEverywhere(installed, Reason.ENCRYPTION_WRAP_KEY_MISSING)
        phone.assertLost(installed, Reason.ENCRYPTION_WRAP_KEY_MISSING) { it.encryptionKey() }
    }

    @Test
    fun aCorruptFrameIsCustodyLost() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        installed.secretFile.writeBytes(installed.sealedSecret.copyOf(7))
        phone.assertLostEverywhere(installed, Reason.ENCRYPTION_KEY_CORRUPT)
        phone.assertLost(installed, Reason.ENCRYPTION_KEY_CORRUPT) { it.encryptionKey() }
    }

    @Test
    fun anIoErrorReadingTheSecretIsCustodyLostAndChangesNothing() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        installed.secretFile.setReadable(false)
        assumeFalse("running as a user who reads anything", installed.secretFile.canRead())
        val e = assertThrows(CustodyLostException::class.java) { phone.keyring().encryptionKey() }
        assertEquals(Reason.ENCRYPTION_KEY_UNAVAILABLE, e.reason)
        assertTrue("an I/O error is retryable, never a reason to reset", e.retryable)
        installed.secretFile.setReadable(true)
        assertArrayEquals("the sealed secret is untouched", installed.sealedSecret, installed.secretFile.readBytes())
        assertArrayEquals(installed.encPub, installed.encPubFile.readBytes())
        assertEquals(0, phone.wrapKeys.created.get())
        // The fault clears; the same key opens.
        assertArrayEquals(installed.enc.privateKey, phone.keyring().encryptionKey().privateKey)
    }

    @Test
    fun aMissingSecretBesideAStoredPublicKeyIsCustodyLost() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        installed.secretFile.delete()
        phone.assertLost(installed, Reason.ENCRYPTION_KEY_MISSING) { it.encryptionKey() }
        installed.certFile.delete()
        phone.assertLost(installed, Reason.ENCRYPTION_KEY_MISSING) { it.encryptionKey() }
    }

    @Test
    fun aMissingSecretBesideAnAdmissionIsCustodyLost() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        installed.secretFile.delete()
        installed.encPubFile.delete()
        phone.assertLostEverywhere(installed, Reason.ENCRYPTION_KEY_MISSING)
    }

    // ── S1: the signing key ───────────────────────────────────────────────────────────────

    @Test
    fun aSealedSeedWhoseWrapKeyIsGoneIsCustodyLost() = withFilesDir { dir ->
        // The restore case: app data copied to a new phone, the keystore not.
        val phone = Phone(dir)
        val installed = phone.install()
        phone.signing.wrapKeys.clear()
        phone.assertLostEverywhere(installed, Reason.SIGNING_WRAP_KEY_MISSING)
        phone.assertLost(installed, Reason.SIGNING_WRAP_KEY_MISSING) { it.keyStore() }
    }

    @Test
    fun aCorruptSealedSeedIsCustodyLost() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        installed.seedFile.writeBytes(byteArrayOf(0, 0, 0, 32, 1, 2))
        phone.assertLostEverywhere(installed, Reason.SIGNING_KEY_CORRUPT)
        phone.assertLost(installed, Reason.SIGNING_KEY_CORRUPT) { it.keyStore() }
    }

    @Test
    fun anAdmissionWithNoSealedSeedIsCustodyLost() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        installed.seedFile.delete()
        phone.assertLostEverywhere(installed, Reason.SIGNING_KEY_MISSING)
        phone.assertLost(installed, Reason.SIGNING_KEY_MISSING) { it.keyStore() }
    }

    // ── S1: the deliberate way back ───────────────────────────────────────────────────────

    @Test
    fun resettingCustodyIsTheOneWayToReprovision() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        phone.signing.wrapKeys.clear()
        // A crashed write's temp file is swept too.
        File(installed.dir, ".cert.${profile.deviceAlias}.token.123.tmp").writeText("partial")
        assertThrows(CustodyLostException::class.java) { phone.keyring().info() }

        phone.keyring().resetCustody()
        assertFalse(installed.seedFile.exists())
        assertFalse(installed.secretFile.exists())
        assertFalse(installed.encPubFile.exists())
        assertFalse(installed.certFile.exists())
        assertNull(phone.wrapKeys.load(phone.encWrapAlias))
        assertTrue(installed.dir.listFiles().orEmpty().isEmpty())
        assertNull("after a reset the phone is a fresh install", phone.keyring().peek())

        val fresh = phone.keyring().info()
        assertNotEquals(installed.deviceKey, fresh.deviceKey)
        assertNotEquals(installed.deviceEncKey, fresh.deviceEncKey)
        assertFalse(fresh.isEnrolled)
        assertEquals(1, phone.signing.created.get())
        assertEquals(1, phone.wrapKeys.created.get())
    }

    // ── S3: the public key must be the private key's ──────────────────────────────────────

    @Test
    fun aStoredPublicKeyThatIsNotThePrivateKeysIsCustodyLost() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        installed.encPubFile.writeBytes(DeviceIdentity.generateEncryptionKey().publicKey)
        phone.assertLostEverywhere(installed, Reason.ENCRYPTION_KEY_MISMATCH)
        phone.assertLost(installed, Reason.ENCRYPTION_KEY_MISMATCH) { it.encryptionKey() }
    }

    @Test
    fun aMissingPublicKeyIsRecomputedFromTheSealedKeyAndWrittenBack() = withFilesDir { dir ->
        // A crash between sealing the secret and writing its public half.
        val phone = Phone(dir)
        val installed = phone.install()
        installed.encPubFile.delete()
        val key = phone.keyring().encryptionKey()
        assertArrayEquals(installed.enc.privateKey, key.privateKey)
        assertArrayEquals(installed.encPub, key.publicKey)
        assertArrayEquals(installed.encPub, installed.encPubFile.readBytes())
        assertEquals(0, phone.wrapKeys.created.get())
    }

    // ── S3: first use is serialised ───────────────────────────────────────────────────────

    @Test
    fun racingFirstUseMintsOneConsistentPair() = withFilesDir { dir ->
        val phone = Phone(dir)
        val threads = 8
        val pool = Executors.newFixedThreadPool(threads)
        try {
            val barrier = CyclicBarrier(threads)
            // Separate keyrings, as separate call sites build them.
            val tasks = List(threads) { i ->
                Callable {
                    val keyring = phone.keyring()
                    barrier.await()
                    if (i % 2 == 0) keyring.encryptionKey().publicKey.toList() else keyring.info().deviceEncKey
                }
            }
            val got = pool.invokeAll(tasks).map { it.get(30, TimeUnit.SECONDS) }
            val pubs = got.map {
                if (it is List<*>) KeyRef.x25519(ByteArray(it.size) { i -> it[i] as Byte }).render() else it
            }
            assertEquals("every caller got the same key", 1, pubs.toSet().size)
            assertEquals(1, phone.wrapKeys.created.get())
            assertEquals(1, phone.signing.created.get())
            // On disk, the public key is the sealed private key's.
            val reopened = phone.keyring().encryptionKey()
            assertEquals(pubs.first(), KeyRef.x25519(reopened.publicKey).render())
            assertArrayEquals(DeviceIdentity.encryptionKeyOf(reopened.privateKey).publicKey, reopened.publicKey)
        } finally {
            pool.shutdownNow()
        }
    }

    // ── S4: a stored admission must bind this device ──────────────────────────────────────

    @Test
    fun aTruncatedAdmissionIsNotEnrolledAndIsKept() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        val truncated = installed.cert.substring(0, installed.cert.length / 2)
        installed.certFile.writeText(truncated)
        val info = checkNotNull(phone.keyring().peek())
        assertFalse(info.isEnrolled)
        assertNull(info.userId)
        assertTrue(info.knownOps.isEmpty())
        assertNull(phone.keyring().certToken())
        assertNull(phone.keyring().userId())
        assertEquals("the file is not deleted", truncated, installed.certFile.readText())
        assertEquals(installed.deviceKey, info.deviceKey)
    }

    @Test
    fun anAdmissionForAnotherDeviceOrOtherKeysIsNotEnrolled() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        val otherDevice = KeyRef.ed25519(UserIdentity.create().userPublicKey).render()
        val otherEnc = KeyRef.x25519(DeviceIdentity.generateEncryptionKey().publicKey).render()
        for (op in listOf(
            InstalledLayout.addOp(installed.user, otherDevice, installed.deviceEncKey),
            InstalledLayout.addOp(installed.user, installed.deviceKey, otherEnc),
        )) {
            installed.certFile.writeText(op)
            assertFalse(checkNotNull(phone.keyring().peek()).isEnrolled)
            assertNull(phone.keyring().certToken())
            assertEquals(op, installed.certFile.readText())
        }
        installed.certFile.writeText(installed.cert)
        assertTrue(checkNotNull(phone.keyring().peek()).isEnrolled)
    }

    @Test
    fun anAdmissionIsSavedOnlyForThisDevicesKeys() = withFilesDir { dir ->
        val phone = Phone(dir)
        val keyring = phone.keyring()
        val info = keyring.info()
        val user = UserIdentity.create()
        val otherDevice = KeyRef.ed25519(UserIdentity.create().userPublicKey).render()
        assertThrows(IllegalArgumentException::class.java) {
            keyring.saveAdmission(Admission(InstalledLayout.addOp(user, otherDevice, info.deviceEncKey), emptyList()))
        }
        assertNull(keyring.certToken())
        val op = InstalledLayout.addOp(user, info.deviceKey, info.deviceEncKey)
        keyring.saveAdmission(Admission(op, listOf(op)))
        assertEquals(op, keyring.certToken())
        assertEquals(user.userId.render(), keyring.userId())
        assertTrue(phone.keyring().info().isEnrolled)
    }

    // ── S2: writes are atomic ─────────────────────────────────────────────────────────────

    @Test
    fun strayTempFilesFromACrashedWriteAreIgnored() = withFilesDir { dir ->
        val phone = Phone(dir)
        val installed = phone.install()
        // What a crash inside writeAtomically leaves: a partial temp file beside each target.
        for (name in listOf("cert.${profile.deviceAlias}.token", "secret.enc", "enc.${profile.deviceAlias}.pub")) {
            File(installed.dir, ".$name.4711.tmp").writeBytes(byteArrayOf(1, 2, 3))
        }
        val info = checkNotNull(phone.keyring().peek())
        assertTrue(info.isEnrolled)
        assertEquals(installed.deviceEncKey, info.deviceEncKey)
        // A later write still lands, and replaces atomically.
        phone.keyring().saveOps(listOf("a.newer.op"))
        assertTrue(phone.keyring().knownOps().containsAll(listOf(installed.cert, "a.newer.op")))
    }

    @Test
    fun anAtomicWriteLeavesNoTempFileAndReplacesTheTarget() = withFilesDir { dir ->
        val target = File(dir, "x/cert.token")
        writeAtomically(target, "one".encodeToByteArray())
        writeAtomically(target, "two".encodeToByteArray())
        assertEquals("two", target.readText())
        assertEquals(listOf("cert.token"), target.parentFile.list().orEmpty().toList())
    }

    // ── S6: the profiles' wrapping keys are separate ──────────────────────────────────────

    @Test
    fun anotherProfilesWrapKeyNeverOpensThisProfilesSecret() = withFilesDir { dir ->
        val other = InstalledLayout.PROFILES.single { it !== profile }
        val wrapKeys = FakeWrapKeys()
        val secret = ByteArray(32) { it.toByte() }
        val frame = wrapKeys.sealFrame(profile.secretWrapPrefix + "enc", secret)
        // The SAME frame in both apps' state dirs: only the wrapping key's alias can tell them apart.
        for (p in listOf(profile, other)) {
            SealedSecretStore.secretFile(dir, p, "enc").apply { parentFile.mkdirs() }.writeBytes(frame)
        }
        val context = FilesContext(dir)
        assertArrayEquals(secret, SealedSecretStore(context, profile, wrapKeys).unseal("enc"))
        val e =
            assertThrows(CustodyLostException::class.java) { SealedSecretStore(context, other, wrapKeys).unseal("enc") }
        assertEquals(Reason.ENCRYPTION_WRAP_KEY_MISSING, e.reason)
        assertArrayEquals(frame, SealedSecretStore.secretFile(dir, other, "enc").readBytes())
    }

    companion object {
        @JvmStatic
        @Parameterized.Parameters(name = "{0}")
        fun profiles() = InstalledLayout.PROFILES
    }
}
