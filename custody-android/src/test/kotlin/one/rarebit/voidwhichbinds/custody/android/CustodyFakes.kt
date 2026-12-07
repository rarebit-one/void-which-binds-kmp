package one.rarebit.voidwhichbinds.custody.android

import android.content.Context
import android.content.ContextWrapper
import one.rarebit.voidwhichbinds.AuthenticationRequiredException
import one.rarebit.voidwhichbinds.DeviceKeyStore
import one.rarebit.voidwhichbinds.DeviceKeyStoreException
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/** Just enough Context for custody's file paths: an app context and its filesDir. */
internal class FilesContext(private val dir: File) : ContextWrapper(null) {
    override fun getApplicationContext(): Context = this
    override fun getFilesDir(): File = dir
}

/**
 * Stands in for `android.security.KeyStoreException`, which the JVM cannot build: the verdict its
 * real accessors (`isTransientFailure`, `requiresUserAuthentication`, `ERROR_KEY_CORRUPTED`) give.
 */
internal class FakeKeyStoreError(val verdict: KeystoreVerdict) : Exception("keystore error ($verdict)")

/** The real platform mapping, plus [FakeKeyStoreError] where Android has its KeyStoreException. */
internal val FakePlatformErrors = PlatformKeystoreErrors { t ->
    (t as? FakeKeyStoreError)?.verdict ?: PlatformKeystoreErrors.Android.verdict(t)
}

/** A phone's keystore of [SealedSecretStore] wrapping keys, as software AES keys. */
internal class FakeWrapKeys : WrapKeys {
    val keys = ConcurrentHashMap<String, SecretKey>()
    val created = AtomicInteger()

    /** What looking a key up throws, if anything (`KeyStore.getKey`). */
    @Volatile var loadFailure: Exception? = null

    override val errors: PlatformKeystoreErrors get() = FakePlatformErrors

    override fun load(alias: String): SecretKey? {
        loadFailure?.let { throw it }
        return keys[alias]
    }

    override fun create(alias: String): SecretKey {
        created.incrementAndGet()
        // Widen the window a racing caller would hit without the per-profile lock.
        Thread.sleep(RACE_WINDOW_MS)
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        keys[alias] = key
        return key
    }

    override fun delete(alias: String) {
        keys.remove(alias)
    }

    /** A different key of this phone's under [alias]: what a mismatched restore leaves. */
    fun replace(alias: String) {
        keys[alias] = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    }

    /** Seal [secret] the way [SealedSecretStore] does, under [alias]'s key (created if absent). */
    fun sealFrame(alias: String, secret: ByteArray): ByteArray {
        val key = keys.getOrPut(alias) { KeyGenerator.getInstance("AES").apply { init(256) }.generateKey() }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        val ct = cipher.doFinal(secret)
        return SealedFrame.encode(cipher.iv, ct)
    }
}

/**
 * The root library's sealed signing keys, as the files `void-which-binds/<alias>.key` in the root
 * library's frame (`len ‖ pub ‖ len ‖ iv ‖ len ‖ ct`) plus a set of keystore aliases that hold a
 * wrapping key. [custody] reads them in `DeviceKeyStore.custody`'s order: a stat it cannot answer,
 * or [unavailable], is UNAVAILABLE, never NONE.
 */
internal class FakeSigningKeys(private val filesDir: File) : SigningKeys {
    val wrapKeys: MutableSet<String> = ConcurrentHashMap.newKeySet()
    val created = AtomicInteger()

    /** The keystore (or the disk) failing right now: custody reads UNAVAILABLE. */
    @Volatile var unavailable = false

    /** Until authenticated, provisioning needs a fresh user authentication, as the real seal does. */
    @Volatile var needsAuthentication = false

    /** What [sign] throws, if anything. */
    @Volatile var signFailure: Exception? = null

    /** How many [delete] calls fail before one succeeds. */
    val deleteFailures = AtomicInteger()

    fun keyFile(alias: String) = File(File(filesDir, DeviceStateFiles.LIBRARY_KEY_DIR), "$alias.key")

    /** What an installed build left: a sealed seed for [pub], and (unless not) its wrapping key. */
    fun plant(alias: String, pub: ByteArray, withWrapKey: Boolean = true) {
        keyFile(alias).apply { parentFile.mkdirs() }.writeBytes(seedFile(pub))
        if (withWrapKey) wrapKeys += alias else wrapKeys -= alias
    }

    override fun custody(alias: String): DeviceKeyStore.Custody {
        val path = keyFile(alias).toPath()
        return when {
            unavailable -> DeviceKeyStore.Custody.UNAVAILABLE

            Files.notExists(path, LinkOption.NOFOLLOW_LINKS) -> DeviceKeyStore.Custody.NONE

            runCatching { frames(Files.readAllBytes(path), 3) }.isFailure ->
                if (Files.isReadable(path)) DeviceKeyStore.Custody.CORRUPT else DeviceKeyStore.Custody.UNAVAILABLE

            alias !in wrapKeys -> DeviceKeyStore.Custody.WRAP_KEY_MISSING

            else -> DeviceKeyStore.Custody.PRESENT
        }
    }

    override fun open(alias: String): DeviceKeyStore {
        check(custody(alias) == DeviceKeyStore.Custody.PRESENT) { "open() on a key that is not present" }
        return deviceKeyStoreOf(alias, frames(keyFile(alias).readBytes(), 3)[0])
    }

    /** As `DeviceKeyStore.provision`: refuses unless custody is NONE. */
    override fun create(alias: String, userAuthValiditySeconds: Int): DeviceKeyStore {
        val state = custody(alias)
        if (state !=
            DeviceKeyStore.Custody.NONE
        ) {
            throw DeviceKeyStoreException("refusing to provision over '$alias': $state")
        }
        if (needsAuthentication) throw AuthenticationRequiredException("authenticate first")
        created.incrementAndGet()
        Thread.sleep(RACE_WINDOW_MS)
        val pub = ByteArray(32).also { SecureRandom().nextBytes(it) }
        plant(alias, pub)
        return deviceKeyStoreOf(alias, pub)
    }

    override fun delete(alias: String) {
        if (deleteFailures.getAndUpdate { maxOf(0, it - 1) } > 0) throw DeviceKeyStoreException("delete failed")
        keyFile(alias).delete()
        wrapKeys -= alias
    }

    override val errors: PlatformKeystoreErrors get() = FakePlatformErrors

    override fun sign(ks: DeviceKeyStore, message: ByteArray): ByteArray {
        signFailure?.let { throw it }
        return ByteArray(64)
    }

    override fun tier(ks: DeviceKeyStore) = KeyTier.TEE

    companion object {
        fun seedFile(pub: ByteArray): ByteArray = frame(pub) + frame(ByteArray(12)) + frame(ByteArray(48))

        private fun frame(b: ByteArray) = byteArrayOf(
            (b.size ushr 24).toByte(),
            (b.size ushr 16).toByte(),
            (b.size ushr 8).toByte(),
            b.size.toByte(),
        ) +
            b

        private fun frames(bytes: ByteArray, n: Int): List<ByteArray> {
            var i = 0
            return List(n) {
                val len = ((bytes[i].toInt() and 0xFF) shl 24) or ((bytes[i + 1].toInt() and 0xFF) shl 16) or
                    ((bytes[i + 2].toInt() and 0xFF) shl 8) or (bytes[i + 3].toInt() and 0xFF)
                i += 4
                bytes.copyOfRange(i, i + len).also { i += len }
            }
        }
    }
}

/**
 * A [DeviceKeyStore] handle for [pub], as `DeviceKeyStore.open` returns one. Its constructor is
 * private to the root library, so a JVM test reaches it reflectively; only [DeviceKeyStore.publicKey]
 * is used on the JVM.
 */
internal fun deviceKeyStoreOf(alias: String, pub: ByteArray): DeviceKeyStore =
    DeviceKeyStore::class.java.getDeclaredConstructor(String::class.java, ByteArray::class.java)
        .apply { isAccessible = true }
        .newInstance(alias, pub)

private const val RACE_WINDOW_MS = 20L
