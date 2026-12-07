package one.rarebit.voidwhichbinds.custody.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import one.rarebit.voidwhichbinds.DeviceKeyStore
import one.rarebit.voidwhichbinds.DeviceKeyStoreException
import one.rarebit.voidwhichbinds.KeyRef
import one.rarebit.voidwhichbinds.VoidbindAndroid
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The root library's Android `DeviceKeyStore` custody against a real AndroidKeyStore: custody,
 * open, provision's refusal, getOrCreate's open, and delete. The wrapping key here is ungated (a CI
 * emulator has no lock screen to make the real auth-bound one); none of these paths decrypts.
 */
@RunWith(AndroidJUnit4::class)
class RootKeyStoreDeviceTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val alias = "root-device-test.authorising"
    private val wrapAlias = "void-which-binds.wrap.$alias"
    private val pub = ByteArray(32) { (0x30 + it).toByte() }
    private val seedFile get() = File(File(context.filesDir, "void-which-binds"), "$alias.key")

    private fun len(n: Int) = byteArrayOf((n ushr 24).toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte())

    private fun wrapKey(): SecretKey =
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(
                KeyGenParameterSpec.Builder(wrapAlias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build(),
            )
            generateKey()
        }

    /** An installed seed: the root library's frame, sealed under [key]. */
    private fun plantSeed(key: SecretKey): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        val ct = cipher.doFinal(ByteArray(32) { 7 })
        val bytes = len(32) + pub + len(cipher.iv.size) + cipher.iv + len(ct.size) + ct
        seedFile.apply { parentFile!!.mkdirs() }.writeBytes(bytes)
        return bytes
    }

    private fun keystore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    @Before
    fun setUp() {
        VoidbindAndroid.init(context)
    }

    @After
    fun cleanUp() {
        runCatching { keystore().deleteEntry(wrapAlias) }
        seedFile.delete()
    }

    @Test
    fun anInstalledSeedIsPresentOpensAndIsNeverProvisionedOver() {
        val key = wrapKey()
        val installed = plantSeed(key)
        assertEquals(DeviceKeyStore.Custody.PRESENT, DeviceKeyStore.custody(alias))
        assertEquals(KeyRef.ed25519(pub).render(), DeviceKeyStore.open(alias).publicKey().render())
        assertEquals(KeyRef.ed25519(pub).render(), DeviceKeyStore.getOrCreate(alias, 3600).publicKey().render())
        assertThrows(DeviceKeyStoreException::class.java) { DeviceKeyStore.provision(alias, 3600) }
        assertArrayEquals("the seed is untouched", installed, seedFile.readBytes())
        // ...and so is its wrapping key: it still opens the seed it sealed.
        val iv = installed.copyOfRange(4 + 32 + 4, 4 + 32 + 4 + 12)
        val ct = installed.copyOfRange(4 + 32 + 4 + 12 + 4, installed.size)
        val sameKey = keystore().getKey(wrapAlias, null) as SecretKey
        val opened = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, sameKey, GCMParameterSpec(128, iv))
            doFinal(ct)
        }
        assertArrayEquals(ByteArray(32) { 7 }, opened)
    }

    @Test
    fun aSeedWithoutItsWrappingKeyOrOfTheWrongShapeIsNamed() {
        plantSeed(wrapKey())
        keystore().deleteEntry(wrapAlias)
        assertEquals(DeviceKeyStore.Custody.WRAP_KEY_MISSING, DeviceKeyStore.custody(alias))
        seedFile.writeBytes(len(32) + pub + len(16) + ByteArray(16) + len(48) + ByteArray(48))
        assertEquals(DeviceKeyStore.Custody.CORRUPT, DeviceKeyStore.custody(alias))
        assertThrows(DeviceKeyStoreException::class.java) { DeviceKeyStore.provision(alias, 3600) }
    }

    @Test
    fun deleteRemovesTheSeedThenItsWrappingKey() {
        plantSeed(wrapKey())
        DeviceKeyStore.delete(alias)
        assertFalse(seedFile.exists())
        assertFalse(keystore().containsAlias(wrapAlias))
        assertEquals(DeviceKeyStore.Custody.NONE, DeviceKeyStore.custody(alias))
        DeviceKeyStore.delete(alias) // idempotent
    }
}
