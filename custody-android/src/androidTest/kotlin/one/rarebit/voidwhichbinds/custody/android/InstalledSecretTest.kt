package one.rarebit.voidwhichbinds.custody.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import one.rarebit.voidwhichbinds.DeviceIdentity
import one.rarebit.voidwhichbinds.KeyRef
import one.rarebit.voidwhichbinds.MembershipOp
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * On a real AndroidKeyStore: the X25519 secret an installed build sealed — under ITS wrapping-key
 * alias, in ITS state dir, in ITS frame, all written here by hand the way each app's own copy of
 * `SealedSecretStore` did — unseals through the library's [SealedSecretStore] with that app's
 * profile, and not with the other app's. That secret is the device's encryption key: if it did
 * not open, the update would strand every enrolled phone's admission.
 *
 * The signing key half is the root library's `DeviceKeyStore`. Its real wrapping key is
 * user-auth-gated, which a CI emulator without a lock screen cannot create, so the installed seed
 * here sits under an ungated wrapping key at the same alias. Opening a key never decrypts it, so
 * that is enough to show the keyring opens an installed seed rather than provisioning over it.
 */
@RunWith(AndroidJUnit4::class)
class InstalledSecretTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val secret = ByteArray(32) { (0x40 + it).toByte() }
    private val profiles = listOf(CustodyProfile.HEYARR, CustodyProfile.MNEMOSYNE)

    private fun aesKey(alias: String): SecretKey {
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setIsStrongBoxBacked(strongBox)
            .build()
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        return try {
            gen.init(spec(strongBox = true))
            gen.generateKey()
        } catch (_: StrongBoxUnavailableException) {
            gen.init(spec(strongBox = false))
            gen.generateKey()
        }
    }

    private fun len(n: Int) = byteArrayOf((n ushr 24).toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte())

    /** The frame an installed build wrote: `len(iv) ‖ iv ‖ len(ct) ‖ ct`. */
    private fun frame(key: SecretKey, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        val ct = cipher.doFinal(plaintext)
        return len(cipher.iv.size) + cipher.iv + len(ct.size) + ct
    }

    /** What an installed build did on first run: a wrapping key under its alias, then the frame. */
    private fun sealAsInstalledBuild(stateDir: String, wrapAlias: String, plaintext: ByteArray = secret): ByteArray {
        val sealed = frame(aesKey(wrapAlias), plaintext)
        File(context.filesDir, stateDir).apply { mkdirs() }.resolve("secret.enc").writeBytes(sealed)
        return sealed
    }

    private fun store(p: CustodyProfile) = SealedSecretStore(context, p, WrapKeys.Android)

    private fun secretFile(p: CustodyProfile) = File(File(context.filesDir, p.stateDir), "secret.enc")
    private fun seedFile(p: CustodyProfile) = File(File(context.filesDir, "void-which-binds"), "${p.deviceAlias}.key")

    @After
    fun cleanUp() {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        for (p in profiles) {
            runCatching { ks.deleteEntry("${p.secretWrapPrefix}enc") }
            runCatching { ks.deleteEntry("void-which-binds.wrap.${p.deviceAlias}") }
            File(context.filesDir, p.stateDir).deleteRecursively()
            seedFile(p).delete()
            ProfileCustody.of(context.filesDir, p).opened = null
        }
    }

    /**
     * [p]'s installed secret opens with [p]'s profile. The other profile's state dir holds the SAME
     * frame, so only the wrapping key's alias stands between them: it must refuse, and touch nothing.
     */
    private fun installedSecretOpensOnlyForItsProfile(p: CustodyProfile) {
        val other = profiles.single { it !== p }
        val sealed = sealAsInstalledBuild(p.stateDir, "${p.secretWrapPrefix}enc")
        secretFile(other).apply { parentFile!!.mkdirs() }.writeBytes(sealed)

        assertArrayEquals(secret, store(p).unseal("enc"))
        val keystore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        assertNull(keystore.getKey("${other.secretWrapPrefix}enc", null))
        val missing = assertThrows(CustodyLostException::class.java) { store(other).unseal("enc") }
        assertEquals(CustodyLostException.Reason.ENCRYPTION_WRAP_KEY_MISSING, missing.reason)
        // The other app's own wrapping key exists, and must not open this frame.
        aesKey("${other.secretWrapPrefix}enc")
        val refused = assertThrows(CustodyLostException::class.java) { store(other).unseal("enc") }
        assertEquals(CustodyLostException.Reason.ENCRYPTION_KEY_UNDECRYPTABLE, refused.reason)
        assertArrayEquals(sealed, secretFile(other).readBytes())
    }

    @Test
    fun heyarrsInstalledSecretOpens() {
        assertEquals("heyarr.device.vwb.wrap.", CustodyProfile.HEYARR.secretWrapPrefix)
        assertEquals("heyarr-device.vwb", CustodyProfile.HEYARR.stateDir)
        installedSecretOpensOnlyForItsProfile(CustodyProfile.HEYARR)
    }

    @Test
    fun mnemosynesInstalledSecretOpens() {
        assertEquals("mnemosyne.device.vwb.wrap.", CustodyProfile.MNEMOSYNE.secretWrapPrefix)
        assertEquals("mnemosyne-device.vwb", CustodyProfile.MNEMOSYNE.stateDir)
        installedSecretOpensOnlyForItsProfile(CustodyProfile.MNEMOSYNE)
    }

    @Test
    fun aSecretSealedByTheLibraryOpensAgain() {
        for (p in profiles) {
            store(p).sealNew("enc", secret)
            assertArrayEquals(secret, store(p).unseal("enc"))
        }
    }

    @Test
    fun anInstalledDeviceOpensAndNothingIsReplaced() {
        for (p in profiles) {
            val devicePub = KeyRef.parse(INSTALLED_DEVICE).bytes
            val seed = len(32) + devicePub + frame(aesKey("void-which-binds.wrap.${p.deviceAlias}"), ByteArray(32))
            seedFile(p).apply { parentFile!!.mkdirs() }.writeBytes(seed)
            val enc = DeviceIdentity.encryptionKeyOf(INSTALLED_ENC_PRIVATE)
            val sealed = sealAsInstalledBuild(p.stateDir, "${p.secretWrapPrefix}enc", enc.privateKey)
            File(File(context.filesDir, p.stateDir), "enc.${p.deviceAlias}.pub").writeBytes(enc.publicKey)
            File(File(context.filesDir, p.stateDir), "cert.${p.deviceAlias}.token").writeText("$INSTALLED_CERT\n")

            val info = checkNotNull(DeviceKeyring(context, BiometricGate.None, p).peek())
            assertEquals(KeyRef.ed25519(devicePub).render(), info.deviceKey)
            assertEquals(KeyRef.x25519(enc.publicKey).render(), info.deviceEncKey)
            if (platformVerifiesEd25519()) {
                assertEquals("the installed admission still counts", INSTALLED_CERT, info.certToken)
                assertEquals(INSTALLED_USER, info.userId)
            } else {
                // This image cannot verify software Ed25519 at all, so no admission can be checked
                // (nor could one have been saved here): it reads as not enrolled, and stays on disk.
                assertNull(info.certToken)
            }
            assertEquals(
                INSTALLED_CERT,
                File(File(context.filesDir, p.stateDir), "cert.${p.deviceAlias}.token").readText().trim(),
            )
            assertArrayEquals("the sealed seed is untouched", seed, seedFile(p).readBytes())
            assertArrayEquals("the sealed secret is untouched", sealed, secretFile(p).readBytes())
        }
    }

    @Test
    fun aSealedSeedWithoutItsWrappingKeyIsCustodyLost() {
        // The restore case: app data copied onto a new phone, the keystore not.
        for (p in profiles) {
            val seed = len(32) + ByteArray(32) { 1 } + len(12) + ByteArray(12) + len(48) + ByteArray(48)
            seedFile(p).apply { parentFile!!.mkdirs() }.writeBytes(seed)
            File(context.filesDir, p.stateDir).apply {
                mkdirs()
            }.resolve("cert.${p.deviceAlias}.token").writeText("admitting.op")

            val e =
                assertThrows(CustodyLostException::class.java) { DeviceKeyring(context, BiometricGate.None, p).peek() }
            assertEquals(CustodyLostException.Reason.SIGNING_WRAP_KEY_MISSING, e.reason)
            assertArrayEquals("the sealed seed is untouched", seed, seedFile(p).readBytes())
            assertNull(
                KeyStore.getInstance("AndroidKeyStore").apply {
                    load(null)
                }.getKey("void-which-binds.wrap.${p.deviceAlias}", null),
            )
        }
    }

    /**
     * Whether this Android build can verify a software Ed25519 signature. Some emulator images
     * cannot: their `KeyFactory("Ed25519")` resolves to the AndroidKeyStore, which takes only
     * keystore keys.
     */
    private fun platformVerifiesEd25519() = runCatching { MembershipOp.verify(INSTALLED_CERT) }.isSuccess

    private companion object {
        // An enrolled device's admission, minted on the JVM with these keys and pasted here: some
        // emulator images cannot sign software Ed25519 (see platformVerifiesEd25519).
        const val INSTALLED_DEVICE = "ed25519:b9b736266435171bc0b36b28cbd6ceec1627251dfce0971476129cb2865aa4ba"
        const val INSTALLED_USER = "ed25519:b5251f7b7c2c98bbaaa624784aca57531345cb470b3180523113fc3519abadd8"
        val INSTALLED_ENC_PRIVATE = ByteArray(32) { (0x21 + it).toByte() }
        const val INSTALLED_CERT =
            "eyJ2IjozLCJ0eXAiOiJ2b2lkLXdoaWNoLWJpbmRzLm9wIiwidXNyIjoiZWQyNTUxOTpiNTI1MWY3YjdjMmM5OGJiYWFhNjI0" +
                "Nzg0YWNhNTc1MzEzNDVjYjQ3MGIzMTgwNTIzMTEzZmMzNTE5YWJhZGQ4Iiwib3AiOiJhZGQiLCJkZXYiOiJlZDI1NTE5OmI5" +
                "YjczNjI2NjQzNTE3MWJjMGIzNmIyOGNiZDZjZWVjMTYyNzI1MWRmY2UwOTcxNDc2MTI5Y2IyODY1YWE0YmEiLCJkZW5jIjoi" +
                "eDI1NTE5OjU4NjlhZmY0NTA1NDk3MzJjYmFhZWQ1ZTVkZjliMzBhNmRhMzFjYjBlNTc0MmJhZDVhZDRhMWE3NjhmMWE2N2Ii" +
                "LCJieSI6ImVkMjU1MTk6YjUyNTFmN2I3YzJjOThiYmFhYTYyNDc4NGFjYTU3NTMxMzQ1Y2I0NzBiMzE4MDUyMzExM2ZjMzUx" +
                "OWFiYWRkOCIsInByZXYiOltdLCJpYXQiOjE4MDAwMDAwMDAsImV4cCI6MTgwNzc3NjAwMH0.h7UC-x_7g93FYyT3VwgX9pkM" +
                "evCE-PLTG0c48DfZ9umt3lW-JpezjLTy4J1GNWyTXV6LwUp5bSzOqOF7NeeUDw"
    }
}
