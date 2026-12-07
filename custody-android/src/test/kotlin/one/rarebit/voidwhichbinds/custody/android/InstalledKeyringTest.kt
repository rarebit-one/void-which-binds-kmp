package one.rarebit.voidwhichbinds.custody.android

import one.rarebit.voidwhichbinds.custody.android.InstalledLayout.Companion.withFilesDir
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.Parameterized
import java.io.File

/**
 * An app updated from its own custody copy to this library opens the SAME device: the keyring,
 * built from the app's profile over the app's `filesDir`, opens the sealed signing key, the sealed
 * X25519 key, the admission, the replica and the recovery recipient where the installed build left
 * them, under the same aliases, and replaces none of them. (Here the keystore is a fake; the
 * on-device `InstalledSecretTest` opens the same layout through the real AndroidKeyStore.)
 */
@RunWith(Parameterized::class)
class InstalledKeyringTest(private val profile: CustodyProfile) {

    private fun keyring(filesDir: File, signing: FakeSigningKeys, wrapKeys: FakeWrapKeys) =
        DeviceKeyring(FilesContext(filesDir), BiometricGate.None, profile, signing, wrapKeys)

    @Test
    fun theKeyringOpensTheInstalledDeviceAndReplacesNothing() = withFilesDir { filesDir ->
        val signing = FakeSigningKeys(filesDir)
        val wrapKeys = FakeWrapKeys()
        val installed = InstalledLayout(filesDir, profile.stateDir, profile.deviceAlias)
            .plant(wrapKeys, profile.secretWrapPrefix, signing)
        val before = installed.snapshot()
        val keyring = keyring(filesDir, signing, wrapKeys)

        assertTrue(keyring.isProvisioned())
        val info = checkNotNull(keyring.peek())
        assertEquals(installed.deviceKey, info.deviceKey)
        assertEquals(installed.deviceEncKey, info.deviceEncKey)
        assertTrue(info.isEnrolled)
        assertEquals(installed.cert, info.certToken)
        assertEquals(installed.user.userId.render(), info.userId)
        assertEquals(setOf(installed.cert, installed.otherOp), info.knownOps.toSet())
        assertEquals(installed.cert, keyring.certToken())
        assertEquals(installed.recovery, keyring.recoveryRecipient())
        assertArrayEquals(installed.enc.privateKey, keyring.encryptionKey().privateKey)
        assertEquals(installed.deviceKey, keyring.keyStore().publicKey().render())
        assertEquals(installed.deviceKey, keyring.info().deviceKey)

        assertEquals("no key was minted", 0, signing.created.get())
        assertEquals("no wrapping key was minted", 0, wrapKeys.created.get())
        assertEquals("nothing on disk changed", before, installed.snapshot())
    }

    @Test
    fun theSealedSecretIsLookedUpWhereTheInstalledBuildSealedIt() = withFilesDir { filesDir ->
        val installed = InstalledLayout(filesDir, profile.stateDir, profile.deviceAlias).plant()
        val file = SealedSecretStore.secretFile(filesDir, profile, DeviceKeyring.ENC_SECRET)
        assertEquals(File(filesDir, "${profile.stateDir}/secret.enc"), file)
        assertArrayEquals(installed.sealedSecret, file.readBytes())
        assertEquals(profile.secretWrapPrefix + "enc", SealedSecretStore.wrapAlias(profile, DeviceKeyring.ENC_SECRET))
        assertTrue(SealedSecretStore(FilesContext(filesDir), profile).exists(DeviceKeyring.ENC_SECRET))
    }

    @Test
    fun aFreshInstallIsUnprovisioned() = withFilesDir { filesDir ->
        val keyring = keyring(filesDir, FakeSigningKeys(filesDir), FakeWrapKeys())
        assertFalse(keyring.isProvisioned())
        assertNull(keyring.peek())
        assertNull(keyring.certToken())
        assertNull(keyring.recoveryRecipient())
    }

    @Test
    fun aFreshInstallProvisionsOnceAndThenOpensTheSameKeys() = withFilesDir { filesDir ->
        val signing = FakeSigningKeys(filesDir)
        val wrapKeys = FakeWrapKeys()
        val first = keyring(filesDir, signing, wrapKeys).info()
        assertFalse(first.isEnrolled)
        val again = keyring(filesDir, signing, wrapKeys).info()
        assertEquals(first.deviceKey, again.deviceKey)
        assertEquals(first.deviceEncKey, again.deviceEncKey)
        assertEquals(1, signing.created.get())
        assertEquals(1, wrapKeys.created.get())
    }

    @Test
    fun clearingTheAdmissionKeepsTheKeys() = withFilesDir { filesDir ->
        val signing = FakeSigningKeys(filesDir)
        val wrapKeys = FakeWrapKeys()
        val installed = InstalledLayout(filesDir, profile.stateDir, profile.deviceAlias)
            .plant(wrapKeys, profile.secretWrapPrefix, signing)
        val keyring = keyring(filesDir, signing, wrapKeys)
        keyring.clearCert()
        assertNull(keyring.certToken())
        assertNull(keyring.recoveryRecipient())
        assertTrue(keyring.isProvisioned())
        assertTrue(File(filesDir, "${profile.stateDir}/secret.enc").exists())
        assertEquals(installed.deviceKey, checkNotNull(keyring.peek()).deviceKey)
    }

    companion object {
        @JvmStatic
        @Parameterized.Parameters(name = "{0}")
        fun profiles() = InstalledLayout.PROFILES
    }
}
