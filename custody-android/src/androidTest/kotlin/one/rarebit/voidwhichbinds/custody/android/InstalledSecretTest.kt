package one.rarebit.voidwhichbinds.custody.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import one.rarebit.voidwhichbinds.DeviceIdentity
import one.rarebit.voidwhichbinds.KeyRef
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyFactory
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

    /** An installed device's keys, as its build left them; returns (seed, sealed secret, enc). */
    private fun plantInstalledKeys(p: CustodyProfile): Triple<ByteArray, ByteArray, DeviceIdentity.EncryptionKey> {
        val devicePub = KeyRef.parse(INSTALLED_DEVICE).bytes
        val seed = len(32) + devicePub + frame(aesKey("void-which-binds.wrap.${p.deviceAlias}"), ByteArray(32))
        seedFile(p).apply { parentFile!!.mkdirs() }.writeBytes(seed)
        val enc = DeviceIdentity.encryptionKeyOf(INSTALLED_ENC_PRIVATE)
        val sealed = sealAsInstalledBuild(p.stateDir, "${p.secretWrapPrefix}enc", enc.privateKey)
        File(File(context.filesDir, p.stateDir), "enc.${p.deviceAlias}.pub").writeBytes(enc.publicKey)
        return Triple(seed, sealed, enc)
    }

    @Test
    fun anInstalledDeviceOpensAndNothingIsReplaced() {
        for (p in profiles) {
            val (seed, sealed, enc) = plantInstalledKeys(p)
            val info = checkNotNull(DeviceKeyring(context, BiometricGate.None, p).peek())
            assertEquals(INSTALLED_DEVICE, info.deviceKey)
            assertEquals(KeyRef.x25519(enc.publicKey).render(), info.deviceEncKey)
            assertArrayEquals("the sealed seed is untouched", seed, seedFile(p).readBytes())
            assertArrayEquals("the sealed secret is untouched", sealed, secretFile(p).readBytes())
        }
    }

    /** Every file under filesDir, by path, for a byte-for-byte "nothing changed" check. */
    private fun diskSnapshot(): Map<String, List<Byte>> = context.filesDir.walkTopDown().filter { it.isFile }
        .associate { it.relativeTo(context.filesDir).path to it.readBytes().toList() }

    /**
     * An installed admission still counts, verified through the same Ed25519 path production uses
     * (the root library's, over the platform's providers).
     *
     * Some emulator images ship a Conscrypt without Ed25519: `KeyFactory("Ed25519")` falls through to
     * the AndroidKeyStore, which takes keystore keys only, so no software Ed25519 signature can be
     * verified there. Physical phones verify it (pairing in the relying-party apps goes through this
     * exact path); docs/DEVICE-TESTING.md has the release check on a phone. On such an image this
     * still asserts what the runtime can show: the installed admission reads as retryable
     * STATE_UNAVAILABLE, never as "not enrolled", and nothing on disk changes. Only the "counts as
     * enrolled" half is then skipped, by an explicit assumption.
     */
    @Test
    fun anInstalledAdmissionStillCounts() {
        val canVerify = Ed25519Check.platformVerifies()
        var asserted = 0
        for (p in profiles) {
            plantInstalledKeys(p)
            File(File(context.filesDir, p.stateDir), "cert.${p.deviceAlias}.token").writeText("$INSTALLED_CERT\n")
            if (canVerify) {
                val info = checkNotNull(DeviceKeyring(context, BiometricGate.None, p).peek())
                assertEquals(INSTALLED_CERT, info.certToken)
                assertEquals(INSTALLED_USER, info.userId)
            } else {
                val before = diskSnapshot()
                val e =
                    assertThrows(CustodyLostException::class.java) {
                        DeviceKeyring(context, BiometricGate.None, p).peek()
                    }
                assertEquals(CustodyLostException.Reason.STATE_UNAVAILABLE, e.reason)
                assertTrue("an unverifiable admission is retryable, never a loss", e.retryable)
                assertEquals("nothing on disk changed", before, diskSnapshot())
            }
            asserted++
        }
        assertEquals("both profiles were checked on one branch or the other", profiles.size, asserted)
        val provider = runCatching { KeyFactory.getInstance("Ed25519").provider.name }.getOrElse { "nothing" }
        assumeTrue(
            "this image's Conscrypt lacks Ed25519 (KeyFactory \"Ed25519\" resolves to $provider), a known " +
                "emulator-image limitation; physical phones verify it. Checked here: the admission reads as " +
                "retryable STATE_UNAVAILABLE and nothing changed. Skipped: \"counts as enrolled\", which " +
                "docs/DEVICE-TESTING.md checks on a phone before each custody release.",
            canVerify,
        )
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

    private companion object {
        // An enrolled device's admission, minted on the JVM with these keys and pasted here (it is
        // also Ed25519Check's vector): signing needs no device, verifying is what a phone does.
        const val INSTALLED_DEVICE = "ed25519:b9b736266435171bc0b36b28cbd6ceec1627251dfce0971476129cb2865aa4ba"
        const val INSTALLED_USER = "ed25519:b5251f7b7c2c98bbaaa624784aca57531345cb470b3180523113fc3519abadd8"
        val INSTALLED_ENC_PRIVATE = ByteArray(32) { (0x21 + it).toByte() }
        const val INSTALLED_CERT = Ed25519Check.VECTOR
    }
}
