package one.rarebit.voidwhichbinds.custody.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * The identity table (#156): each value is what the app's enrolled phones already hold, so a
 * change here is a forced re-enrolment for every one of them, not a rename. If this test fails,
 * the edit is wrong — not the test.
 */
class CustodyProfileTest {

    private fun CustodyProfile.row() = listOf(stateDir, deviceAlias, secretWrapPrefix, pairScheme)

    @Test
    fun heyarrKeepsTheNamesItsInstalledBuildsUse() {
        assertEquals(
            listOf("heyarr-device.vwb", "heyarr-device.authorising", "heyarr.device.vwb.wrap.", "heyarr-mobile"),
            CustodyProfile.HEYARR.row(),
        )
    }

    @Test
    fun mnemosyneKeepsTheNamesItsInstalledBuildsUse() {
        assertEquals(
            listOf("mnemosyne-device.vwb", "mnemosyne-device.authorising", "mnemosyne.device.vwb.wrap.", "mnemosyne"),
            CustodyProfile.MNEMOSYNE.row(),
        )
    }

    @Test
    fun theTwoProfilesShareNoName() {
        val h = CustodyProfile.HEYARR.row()
        val m = CustodyProfile.MNEMOSYNE.row()
        for (i in h.indices) assert(h[i] != m[i]) { "profiles collide on ${h[i]}" }
    }

    @Test
    fun aMalformedProfileIsRefusedAtConstruction() {
        fun profile(stateDir: String = "x.vwb", alias: String = "x.authorising", scheme: String = "x") =
            CustodyProfile("x", stateDir, alias, "x.wrap.", scheme, "X")
        assertThrows(IllegalArgumentException::class.java) { profile(stateDir = "a/b") }
        assertThrows(IllegalArgumentException::class.java) { profile(stateDir = "") }
        assertThrows(IllegalArgumentException::class.java) { profile(stateDir = ".") }
        assertThrows(IllegalArgumentException::class.java) { profile(stateDir = "..") }
        assertThrows(IllegalArgumentException::class.java) { profile(stateDir = "x\u0000.vwb") }
        assertThrows(IllegalArgumentException::class.java) { profile(alias = "..") }
        assertThrows(IllegalArgumentException::class.java) { profile(alias = "../k") }
        assertThrows(IllegalArgumentException::class.java) { profile(scheme = "has space") }
        assertThrows(IllegalArgumentException::class.java) { profile(scheme = "x://") }
    }
}
