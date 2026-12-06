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
 * The on-disk namespace, per app: an EXISTING layout (what the app's own copy wrote before this
 * library) opens as the same enrolled device, a fresh one is written in the same place, and
 * another app's or a gen1 layout is never read.
 */
@RunWith(Parameterized::class)
class DeviceStateFilesTest(private val profile: CustodyProfile) {
    private val alias = profile.deviceAlias
    private val other = InstalledLayout.PROFILES.single { it !== profile }

    @Test
    fun anInstalledBuildsStateOpensAsTheSameEnrolledDevice() = withFilesDir { filesDir ->
        val installed = InstalledLayout(filesDir, profile.stateDir, alias).plant()
        val files = DeviceStateFiles(filesDir, profile)
        assertTrue("the sealed signing key is found", files.isProvisioned())
        assertEquals(installed.cert, files.certToken())
        assertEquals(setOf(installed.cert, installed.otherOp), files.knownOps().toSet())
        assertEquals(installed.recovery, files.recoveryFile().readText())
        assertArrayEquals(installed.encPub, files.encPubFile().readBytes())
        assertArrayEquals(installed.sealedSecret, files.secretFile("enc").readBytes())
    }

    @Test
    fun theStateDirIsTheProfilesAndNothingElse() = withFilesDir { filesDir ->
        val files = DeviceStateFiles(filesDir, profile)
        assertEquals(File(filesDir, profile.stateDir), files.dir())
        assertEquals(File(filesDir, "${profile.stateDir}/cert.$alias.token"), files.certFile())
        assertEquals(File(filesDir, "${profile.stateDir}/ops.$alias.json"), files.opsFile())
        assertEquals(File(filesDir, "${profile.stateDir}/enc.$alias.pub"), files.encPubFile())
        assertEquals(File(filesDir, "${profile.stateDir}/recovery.$alias.pub"), files.recoveryFile())
        assertEquals(File(filesDir, "${profile.stateDir}/secret.enc"), files.secretFile("enc"))
        files.certFile().writeText("admitting.op\n")
        assertEquals("admitting.op", files.certToken())
        assertEquals(listOf("admitting.op"), files.knownOps())
        assertFalse(File(filesDir, other.stateDir).exists())
    }

    @Test
    fun anotherAppsAndAGen1LayoutAreIgnored() = withFilesDir { filesDir ->
        // The other app's layout, keyed under THIS app's alias to make sure the dir alone decides.
        InstalledLayout(filesDir, other.stateDir, alias).plant()
        File(filesDir, "voidbind").apply { mkdirs() }.resolve("$alias.key").writeText("gen1-sealed-seed")
        File(filesDir, profile.stateDir.removeSuffix(".vwb")).apply { mkdirs() }
            .resolve("cert.$alias.token").writeText("gen1.op")
        File(File(filesDir, "void-which-binds"), "$alias.key").delete()
        val files = DeviceStateFiles(filesDir, profile)
        assertFalse(files.isProvisioned())
        assertNull(files.certToken())
        assertTrue(files.knownOps().isEmpty())
        assertFalse(files.secretFile("enc").exists())
        assertFalse(files.encPubFile().exists())
    }

    @Test
    fun aLibraryKeyWithNoAdmissionIsReadyNotEnrolled() = withFilesDir { filesDir ->
        File(filesDir, DeviceStateFiles.LIBRARY_KEY_DIR).apply { mkdirs() }.resolve("$alias.key").writeText("gen2")
        val files = DeviceStateFiles(filesDir, profile)
        assertTrue(files.isProvisioned())
        assertNull(files.certToken())
        assertTrue(files.knownOps().isEmpty())
    }

    @Test
    fun savingTheReplicaKeepsTheAdmittingOp() = withFilesDir { filesDir ->
        val installed = InstalledLayout(filesDir, profile.stateDir, alias).plant()
        val files = DeviceStateFiles(filesDir, profile)
        files.saveOps(listOf("a.newer.op"))
        assertEquals(setOf(installed.cert, "a.newer.op"), files.knownOps().toSet())
    }

    companion object {
        @JvmStatic
        @Parameterized.Parameters(name = "{0}")
        fun profiles() = InstalledLayout.PROFILES
    }
}
