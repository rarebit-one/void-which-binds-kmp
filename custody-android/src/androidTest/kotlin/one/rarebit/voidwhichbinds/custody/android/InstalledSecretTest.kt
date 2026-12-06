package one.rarebit.voidwhichbinds.custody.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator

/**
 * On a real AndroidKeyStore: the X25519 secret an installed build sealed — under ITS wrapping-key
 * alias, in ITS state dir, in ITS frame, all written here by hand the way each app's own copy of
 * `SealedSecretStore` did — unseals through the library's [SealedSecretStore] with that app's
 * profile, and not with the other app's. That secret is the device's encryption key: if it did
 * not open, the update would strand every enrolled phone's admission.
 *
 * The signing key half (`DeviceKeyStore`) is the root library's and unchanged; its key is
 * user-auth-gated, so it cannot be provisioned on a CI emulator without a lock screen.
 */
@RunWith(AndroidJUnit4::class)
class InstalledSecretTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val secret = ByteArray(32) { (0x40 + it).toByte() }

    /** What an installed build did on first run: a wrapping key under its alias, then the frame. */
    private fun sealAsInstalledBuild(stateDir: String, wrapAlias: String) {
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(
            wrapAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setIsStrongBoxBacked(strongBox)
            .build()
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val key = try {
            gen.init(spec(strongBox = true))
            gen.generateKey()
        } catch (_: StrongBoxUnavailableException) {
            gen.init(spec(strongBox = false))
            gen.generateKey()
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        val ct = cipher.doFinal(secret)
        val iv = cipher.iv
        fun len(n: Int) = byteArrayOf((n ushr 24).toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte())
        File(context.filesDir, stateDir).apply { mkdirs() }
            .resolve("secret.enc").writeBytes(len(iv.size) + iv + len(ct.size) + ct)
    }

    @After
    fun cleanUp() {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        for (p in listOf(CustodyProfile.HEYARR, CustodyProfile.MNEMOSYNE)) {
            runCatching { ks.deleteEntry("${p.secretWrapPrefix}enc") }
            File(context.filesDir, p.stateDir).deleteRecursively()
        }
    }

    @Test
    fun heyarrsInstalledSecretOpens() {
        sealAsInstalledBuild("heyarr-device.vwb", "heyarr.device.vwb.wrap.enc")
        assertArrayEquals(secret, SealedSecretStore(context, CustodyProfile.HEYARR).unseal("enc"))
        assertNull(SealedSecretStore(context, CustodyProfile.MNEMOSYNE).unseal("enc"))
    }

    @Test
    fun mnemosynesInstalledSecretOpens() {
        sealAsInstalledBuild("mnemosyne-device.vwb", "mnemosyne.device.vwb.wrap.enc")
        assertArrayEquals(secret, SealedSecretStore(context, CustodyProfile.MNEMOSYNE).unseal("enc"))
        assertNull(SealedSecretStore(context, CustodyProfile.HEYARR).unseal("enc"))
    }

    @Test
    fun aSecretSealedByTheLibraryOpensAgain() {
        for (p in listOf(CustodyProfile.HEYARR, CustodyProfile.MNEMOSYNE)) {
            val store = SealedSecretStore(context, p)
            store.seal("enc", secret)
            assertArrayEquals(secret, SealedSecretStore(context, p).unseal("enc"))
        }
    }
}
