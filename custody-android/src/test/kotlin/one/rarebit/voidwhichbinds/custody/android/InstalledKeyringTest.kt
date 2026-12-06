package one.rarebit.voidwhichbinds.custody.android

import android.content.Context
import android.content.ContextWrapper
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
 * built from the app's profile over the app's `filesDir`, finds the sealed signing key, the
 * admission, the replica and the recovery recipient where the installed build left them, under
 * the same aliases. (Unsealing needs the real AndroidKeyStore: that half is the on-device
 * `InstalledSecretTest`.)
 */
@RunWith(Parameterized::class)
class InstalledKeyringTest(private val profile: CustodyProfile) {

    /** Just enough Context for the keyring's file paths: an app context and its filesDir. */
    private class FilesContext(private val dir: File) : ContextWrapper(null) {
        override fun getApplicationContext(): Context = this
        override fun getFilesDir(): File = dir
    }

    @Test
    fun theKeyringOpensTheInstalledDeviceUnderTheSameAliases() = withFilesDir { filesDir ->
        val installed = InstalledLayout(filesDir, profile.stateDir, profile.deviceAlias).plant()
        val keyring = DeviceKeyring(FilesContext(filesDir), BiometricGate.None, profile)

        assertEquals(profile.deviceAlias, keyring.alias)
        assertTrue("an installed device is provisioned, so start-up never re-keys it", keyring.isProvisioned())
        assertEquals(installed.cert, keyring.certToken())
        assertEquals(setOf(installed.cert, installed.otherOp), keyring.knownOps().toSet())
        assertEquals(installed.recovery, keyring.recoveryRecipient())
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
        val keyring = DeviceKeyring(FilesContext(filesDir), BiometricGate.None, profile)
        assertFalse(keyring.isProvisioned())
        assertNull(keyring.peek())
        assertNull(keyring.certToken())
        assertNull(keyring.recoveryRecipient())
    }

    @Test
    fun clearingTheAdmissionKeepsTheKeys() = withFilesDir { filesDir ->
        InstalledLayout(filesDir, profile.stateDir, profile.deviceAlias).plant()
        val keyring = DeviceKeyring(FilesContext(filesDir), BiometricGate.None, profile)
        keyring.clearCert()
        assertNull(keyring.certToken())
        assertNull(keyring.recoveryRecipient())
        assertTrue(keyring.isProvisioned())
        assertTrue(File(filesDir, "${profile.stateDir}/secret.enc").exists())
    }

    companion object {
        @JvmStatic
        @Parameterized.Parameters(name = "{0}")
        fun profiles() = InstalledLayout.PROFILES
    }
}
