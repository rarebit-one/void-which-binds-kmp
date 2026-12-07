package one.rarebit.voidwhichbinds.custody.android

import one.rarebit.voidwhichbinds.DeviceKeyStore
import one.rarebit.voidwhichbinds.DeviceKeyStoreException
import one.rarebit.voidwhichbinds.VoidbindAndroid
import one.rarebit.voidwhichbinds.custody.android.InstalledLayout.Companion.withFilesDir
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assume.assumeFalse
import org.junit.Test
import java.io.File

/**
 * The root library's Android `DeviceKeyStore` custody, through its real code on the JVM: there is
 * no AndroidKeyStore here, so every seed that gets as far as the keystore reads UNAVAILABLE, which
 * is itself the rule under test (a keystore that cannot be reached is never "no key"). The keystore
 * half runs on a device (`RootKeyStoreDeviceTest`).
 */
class RootKeyStoreTest {
    private val alias = "root-test.authorising"

    private fun withRoot(block: (File) -> Unit) = withFilesDir { dir ->
        VoidbindAndroid.init(FilesContext(dir))
        block(File(File(dir, "void-which-binds").apply { mkdirs() }, "$alias.key"))
    }

    private fun len(n: Int) = byteArrayOf((n ushr 24).toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte())
    private fun seed(pub: Int = 32, iv: Int = 12, ct: Int = 48) =
        len(pub) + ByteArray(pub) { 1 } + len(iv) + ByteArray(iv) { 2 } + len(ct) + ByteArray(ct) { 3 }

    @Test
    fun noFileIsNone() = withRoot { _ ->
        assertEquals(DeviceKeyStore.Custody.NONE, DeviceKeyStore.custody(alias))
        assertThrows(DeviceKeyStoreException::class.java) { DeviceKeyStore.open(alias) }
    }

    @Test
    fun aSeedOfTheWrongShapeIsCorruptAndIsNeverProvisionedOver() = withRoot { file ->
        for (bad in listOf(
            seed(iv = 0),
            seed(iv = 16),
            seed(pub = 31),
            seed(ct = 47),
            seed() + byteArrayOf(0),
            seed().copyOf(20),
        )) {
            file.writeBytes(bad)
            assertEquals(DeviceKeyStore.Custody.CORRUPT, DeviceKeyStore.custody(alias))
            assertThrows(DeviceKeyStoreException::class.java) { DeviceKeyStore.provision(alias) }
            assertArrayEquals("provision never writes over a seed", bad, file.readBytes())
        }
    }

    @Test
    fun aWellFormedSeedWhoseKeystoreCannotBeReachedIsUnavailableNeverNone() = withRoot { file ->
        // The layout every installed seed has: pub 32, iv 12, ct 48. It parses; the keystore lookup fails.
        val installed = seed()
        file.writeBytes(installed)
        assertEquals(DeviceKeyStore.Custody.UNAVAILABLE, DeviceKeyStore.custody(alias))
        assertThrows(DeviceKeyStoreException::class.java) { DeviceKeyStore.provision(alias) }
        // getOrCreate refuses to replace a key it merely could not read.
        assertThrows(DeviceKeyStoreException::class.java) { DeviceKeyStore.getOrCreate(alias, 3600) }
        assertArrayEquals(installed, file.readBytes())
    }

    @Test
    fun aSeedThatCannotBeStattedIsUnavailable() = withRoot { file ->
        file.writeBytes(seed())
        val dir = file.parentFile
        dir.setExecutable(false)
        try {
            assumeFalse("running as a user who can stat anything", file.exists())
            assertEquals(DeviceKeyStore.Custody.UNAVAILABLE, DeviceKeyStore.custody(alias))
            assertThrows(DeviceKeyStoreException::class.java) { DeviceKeyStore.provision(alias) }
        } finally {
            dir.setExecutable(true)
        }
        assertArrayEquals(seed(), file.readBytes())
    }
}
