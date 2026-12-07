package one.rarebit.voidwhichbinds.custody.android

import java.io.File
import java.io.FileOutputStream
import java.nio.channels.FileChannel
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.concurrent.ConcurrentHashMap

/**
 * Write [bytes] to [target] so that a crash or power loss leaves either the old file or the new
 * one, never a torn one: a temp file in the same dir, synced, renamed over [target], then the dir
 * synced where the filesystem allows it. The temp file's name (`.<target>.<random>.tmp`) is never
 * one custody reads, so a temp file left behind by a crash is ignored.
 *
 * With [replace] false (a first provisioning) [target] must definitely not exist — the filesystem
 * says so, not merely a failed stat — just before the rename, or it throws
 * [FileAlreadyExistsException] and writes nothing. Callers hold the profile lock, so nothing in
 * this process can create [target] in between.
 */
internal fun writeAtomically(target: File, bytes: ByteArray, replace: Boolean = true) {
    val dir = target.absoluteFile.parentFile.apply { mkdirs() }
    val tmp = File.createTempFile(".${target.name}.", TEMP_SUFFIX, dir)
    try {
        FileOutputStream(tmp).use { out ->
            out.write(bytes)
            out.fd.sync()
        }
        if (!replace && !Files.notExists(target.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            throw FileAlreadyExistsException(target.path)
        }
        // A rename within one directory: atomic, and it replaces [target] when there is one.
        Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE)
        @Suppress("TooGenericExceptionCaught")
        try {
            FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) }
        } catch (_: Exception) {
            // Not every filesystem lets a directory be opened to sync; the rename stands.
        }
    } finally {
        tmp.delete()
    }
}

internal const val TEMP_SUFFIX = ".tmp"

/**
 * Whether this file exists, as the filesystem says. `File.exists()` reads a failed stat as
 * "absent", and custody must never treat "could not tell" as a fresh install: that case throws
 * [CustodyLostException] with [unknown], a retryable reason.
 */
internal fun File.existsOrThrow(unknown: CustodyLostException.Reason): Boolean {
    val path = toPath()
    return when {
        Files.exists(path, LinkOption.NOFOLLOW_LINKS) -> true
        Files.notExists(path, LinkOption.NOFOLLOW_LINKS) -> false
        else -> throw CustodyLostException(unknown, "cannot tell whether $name exists")
    }
}

/**
 * One profile's custody within this process: the public keys once opened, and the [lock] that
 * every key creation and state write holds, so two first-use callers cannot each mint half a
 * keypair. The lock is per `filesDir`, shared by every profile under it: profiles are kept apart
 * by their state dir, but the root library's sealed seeds all live in one `void-which-binds/` dir.
 *
 * The lock is never held across a biometric prompt (see [DeviceKeyring.keyStore]).
 */
internal class ProfileCustody private constructor(val lock: Any) {
    /** The device's public keys as last opened or provisioned; cleared by a reset. */
    @Volatile
    var opened: PublicKeys? = null

    class PublicKeys(val deviceKey: String, val deviceEncKey: String)

    companion object {
        private val locks = ConcurrentHashMap<String, Any>()
        private val byDir = ConcurrentHashMap<String, ProfileCustody>()

        private val aliasOfDir = ConcurrentHashMap<String, String>()

        /**
         * One state dir holds one device: its sealed X25519 key is named for the dir alone, so a
         * second profile with the same dir but another signing alias is refused rather than allowed
         * to share (and reset) that key.
         */
        fun of(filesDir: File, profile: CustodyProfile): ProfileCustody {
            val lock = locks.computeIfAbsent(filesDir.absolutePath) { Any() }
            val dir = File(filesDir, profile.stateDir).absolutePath
            val alias = aliasOfDir.putIfAbsent(dir, profile.deviceAlias) ?: profile.deviceAlias
            require(alias == profile.deviceAlias) {
                "state dir '${profile.stateDir}' already holds the device '$alias', not '${profile.deviceAlias}'"
            }
            return byDir.computeIfAbsent(dir) { ProfileCustody(lock) }
        }
    }
}

internal inline fun <T> ProfileCustody.locked(block: () -> T): T = synchronized(lock, block)
