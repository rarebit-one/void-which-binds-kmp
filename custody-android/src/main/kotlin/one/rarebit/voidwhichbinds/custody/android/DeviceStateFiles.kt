package one.rarebit.voidwhichbinds.custody.android

import one.rarebit.voidwhichbinds.Membership
import one.rarebit.voidwhichbinds.crypto.MiniJson
import java.io.File
import java.io.IOException

/**
 * Where this phone's device state lives on disk, under the app's `filesDir`. Pure `java.io` (no
 * Android imports), so the layout is unit-tested on the JVM.
 *
 * **Gen2 namespace (void-which-binds-go ADR-0022).** The app-owned state — the sealed X25519 enc
 * key, the admission (`cert.<alias>.token`, the admitting op), the replica (`ops.<alias>.json`)
 * and the recovery recipient — lives under the profile's [CustodyProfile.stateDir], and the root
 * library's sealed signing key under [LIBRARY_KEY_DIR] (`void-which-binds/`). Gen1 dirs are simply
 * never read: there is no migration and no detect-and-clear.
 *
 * These file names are what both apps' builds before this library wrote, byte for byte: renaming
 * one strands an enrolled phone's admission and makes it pair in again. A phone that carries two
 * apps keeps two app-private `filesDir`s anyway, but each profile's dir is its own so the names
 * never suggest the state is shared. Every file is named for the profile's signing-key alias
 * ([CustodyProfile.deviceAlias]) except the sealed secrets, which never were.
 *
 * Internal: reads here are raw (whether a stored admission still binds this device's keys is
 * [DeviceKeyring.certToken]'s question) and writes take no lock, so only [DeviceKeyring] uses
 * this, under its lock. Every write is atomic ([writeAtomically]).
 */
@Suppress("TooManyFunctions") // One accessor per file in the layout, and its atomic writer.
internal class DeviceStateFiles(private val filesDir: File, private val profile: CustodyProfile) {
    private val alias get() = profile.deviceAlias

    /** The app-owned state dir, created on first use. */
    fun dir(): File = File(filesDir, profile.stateDir).apply { mkdirs() }

    fun encPubFile() = File(dir(), "enc.$alias.pub")
    fun certFile() = File(dir(), "cert.$alias.token")
    fun opsFile() = File(dir(), "ops.$alias.json")
    fun recoveryFile() = File(dir(), "recovery.$alias.pub")

    /** A sealed secret's file ([SealedSecretStore]); same dir, and not alias-scoped. */
    fun secretFile(name: String) = File(dir(), "secret.$name")

    /** The root library's sealed signing key. */
    fun seedFile() = File(File(filesDir, LIBRARY_KEY_DIR), "$alias.key")

    /** True once the library's sealed signing key exists (no prompt to check). */
    fun isProvisioned(): Boolean = seedFile().exists()

    /**
     * The stored admitting op, as the file holds it: NOT checked against this device's keys.
     * Throws [CustodyLostException.Reason.STATE_UNAVAILABLE] when it cannot be read.
     */
    fun certToken(): String? = readText(certFile())

    /** The stored recovery recipient, as the file holds it. */
    fun recovery(): String? = readText(recoveryFile())

    /** True when an admission file is stored at all, whether or not it still verifies. */
    fun admissionStored(): Boolean = certFile().existsOrThrow(CustodyLostException.Reason.STATE_UNAVAILABLE)

    /** True when the X25519 public key file is stored. */
    fun encPubStored(): Boolean = encPubFile().existsOrThrow(CustodyLostException.Reason.ENCRYPTION_KEY_UNAVAILABLE)

    /**
     * The membership ops this device knows, in hash order: the stored replica merged with [own],
     * the admitting op the caller has checked. An unreadable replica falls back to [own] alone.
     */
    fun knownOps(own: String?): List<String> {
        val stored = runCatching {
            opsFile().takeIf { it.exists() }?.let { f ->
                (MiniJson.parseObject(f.readText())[OPS_KEY] as? List<*>)?.map { it as String }
            }
        }.getOrNull() ?: emptyList()
        return Membership.merge(stored, listOfNotNull(own))
    }

    /** Replace the replica, merged with [own] so the admitting op can never be dropped. */
    fun saveOps(ops: List<String>, own: String?) = writeAtomically(
        opsFile(),
        MiniJson.encodeObject(listOf(OPS_KEY to Membership.merge(ops, listOfNotNull(own)))).encodeToByteArray(),
    )

    fun saveCert(token: String) = writeAtomically(certFile(), token.encodeToByteArray())

    fun saveRecovery(key: String) = writeAtomically(recoveryFile(), key.encodeToByteArray())

    /** Write the X25519 public key where there is none; never replaces one. */
    fun saveNewEncPub(pub: ByteArray) = writeAtomically(encPubFile(), pub, replace = false)

    /** Temp files a crashed [writeAtomically] left (in the state dir, and the seed's beside it); never read. */
    fun strayTempFiles(): List<File> {
        fun File.temps(prefix: String) =
            listFiles { f -> f.name.startsWith(prefix) && f.name.endsWith(TEMP_SUFFIX) }?.toList().orEmpty()
        return dir().temps(".") + File(filesDir, LIBRARY_KEY_DIR).temps(".$alias.key.")
    }

    private fun readText(f: File): String? {
        if (!f.existsOrThrow(CustodyLostException.Reason.STATE_UNAVAILABLE)) return null
        return try {
            f.readText().trim().ifEmpty { null }
        } catch (e: IOException) {
            throw CustodyLostException(CustodyLostException.Reason.STATE_UNAVAILABLE, "cannot read ${f.name}", e)
        }
    }

    companion object {
        /** The root library's sealed-key dir (`DeviceKeyStore`). The library's name, not an app's. */
        const val LIBRARY_KEY_DIR = "void-which-binds"

        private const val OPS_KEY = "ops"
    }
}
