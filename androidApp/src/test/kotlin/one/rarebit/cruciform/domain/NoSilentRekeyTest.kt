package one.rarebit.cruciform.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The library's `DeviceKeyStore.getOrCreate` replaces a key whose wrapping key is missing or
 * whose file is corrupt. Cruciform must never call it (#161): the device key goes through
 * [HardwareDeviceKeys]' `open` / `provision` only. The JVM tests cannot reach the AndroidKeyStore,
 * so this reads the app's own sources (Gradle runs unit tests from the module directory).
 */
class NoSilentRekeyTest {
    @Test
    fun noCruciformSourceCallsGetOrCreate() {
        val main = File("src/main")
        assertTrue("run from the androidApp module: ${main.absolutePath}", main.isDirectory)
        val callers = main.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .filter { f -> f.readLines().any { line -> CALL.containsMatchIn(line) } }
            .map { it.relativeTo(main).path }
            .toList()
        assertEquals("getOrCreate re-keys silently; use DeviceKeys.open/provision", emptyList<String>(), callers)
    }

    private companion object {
        val CALL = Regex("""\bgetOrCreate\s*\(""")
    }
}
