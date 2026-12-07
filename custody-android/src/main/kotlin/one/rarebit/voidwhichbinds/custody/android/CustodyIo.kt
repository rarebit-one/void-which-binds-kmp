package one.rarebit.voidwhichbinds.custody.android

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.concurrent.ConcurrentHashMap

/**
 * Write [bytes] to [target] so that a crash or power loss leaves either the old file or the new
 * one, never a torn one: a temp file in the same dir, synced, renamed over [target], then the dir
 * synced where the filesystem allows it. The temp file's name (`.<target>.<random>.tmp`) is never
 * one custody reads, so a temp file left behind by a crash is ignored.
 */
internal fun writeAtomically(target: File, bytes: ByteArray) {
    val dir = target.absoluteFile.parentFile.apply { mkdirs() }
    val tmp = File.createTempFile(".${target.name}.", TEMP_SUFFIX, dir)
    try {
        FileOutputStream(tmp).use { out ->
            out.write(bytes)
            out.fd.sync()
        }
        try {
            Files.move(
                tmp.toPath(),
                target.toPath(),
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING,
            )
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
        try {
            FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) }
        } catch (_: IOException) {
            // Not every filesystem lets a directory be opened to sync; the rename stands.
        }
    } finally {
        tmp.delete()
    }
}

internal const val TEMP_SUFFIX = ".tmp"

/**
 * One profile's custody within this process: the lock every key creation and state write holds,
 * so two first-use callers cannot each mint half a keypair, and the public keys once opened.
 * Keyed by the profile's state dir, so every [DeviceKeyring] and [SealedSecretStore] over the
 * same `filesDir` and profile shares it.
 */
internal class ProfileCustody private constructor() {
    /** The device's public keys as last opened or provisioned; cleared by a reset. */
    @Volatile
    var opened: PublicKeys? = null

    class PublicKeys(val deviceKey: String, val deviceEncKey: String)

    companion object {
        private val byDir = ConcurrentHashMap<String, ProfileCustody>()

        fun of(filesDir: File, profile: CustodyProfile): ProfileCustody =
            byDir.computeIfAbsent(File(filesDir, profile.stateDir).absolutePath) { ProfileCustody() }
    }
}

internal inline fun <T> ProfileCustody.locked(block: () -> T): T = synchronized(this, block)
