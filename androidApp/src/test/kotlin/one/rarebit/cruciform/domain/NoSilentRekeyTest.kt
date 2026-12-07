package one.rarebit.cruciform.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The library's `DeviceKeyStore.getOrCreate` replaces a key whose wrapping key is missing or
 * whose file is corrupt. Cruciform must never call it (#161): the device key goes through
 * [HardwareDeviceKeys]' `open` / `provision` only, and only a confirmed reset
 * ([CustodyGate.reset]) deletes it. The JVM tests cannot reach the AndroidKeyStore, so this reads
 * the app's own sources (Gradle runs unit tests from the module directory).
 */
class NoSilentRekeyTest {
    private val main = File("src/main")

    /** Each Kotlin source under src/main as (path, lines). */
    private fun sources(): List<Pair<String, List<String>>> {
        assertTrue("run from the androidApp module: ${main.absolutePath}", main.isDirectory)
        return main.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .map { it.relativeTo(main).path to it.readLines() }
            .toList()
    }

    /** "path:line" for every line matching [pattern]. */
    private fun matches(pattern: Regex): List<String> = sources().flatMap { (path, lines) ->
        lines.withIndex().filter { pattern.containsMatchIn(it.value) }.map { "$path:${it.index + 1}" }
    }

    @Test
    fun noCruciformSourceCallsOrReferencesGetOrCreate() {
        assertEquals(
            "getOrCreate re-keys silently; use DeviceKeys.open/provision",
            emptyList<String>(),
            matches(Regex("""\bgetOrCreate\s*\(|::\s*getOrCreate\b""")),
        )
    }

    @Test
    fun onlyTheConfirmedResetDeletesTheDeviceKey() {
        val callers = matches(Regex("""deviceKeys\s*\.\s*delete\s*\(|DeviceKeys::delete"""))
        assertEquals(listOf(GATE), callers.map { it.substringBefore(':') })
        val (path, lines) = sources().single { it.first.endsWith("domain/CustodyGate.kt") }
        val line = callers.single().substringAfter(':').toInt()
        val inside = lines.subList(0, line).last { Regex("""^\s*fun \w+""").containsMatchIn(it) }
        assertTrue("$path:$line deletes outside reset(): $inside", inside.contains("fun reset("))
        // The hardware store is deleted only by HardwareDeviceKeys.delete, which reset() calls.
        val storeDeletes = matches(Regex("""DeviceKeyStore\s*\.\s*delete\s*\(|DeviceKeyStore\.Companion::delete"""))
        assertEquals(listOf(KEYS), storeDeletes.map { it.substringBefore(':') })
    }

    private companion object {
        const val GATE = "kotlin/one/rarebit/cruciform/domain/CustodyGate.kt"
        const val KEYS = "kotlin/one/rarebit/cruciform/domain/DeviceKeys.kt"
    }
}
