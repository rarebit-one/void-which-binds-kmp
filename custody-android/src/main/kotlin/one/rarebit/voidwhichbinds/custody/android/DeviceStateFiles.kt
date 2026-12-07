package one.rarebit.voidwhichbinds.custody.android

import one.rarebit.voidwhichbinds.Membership
import one.rarebit.voidwhichbinds.crypto.MiniJson
import java.io.File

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
 * Reads here are raw: whether a stored admission still binds this device's keys is
 * [DeviceKeyring.certToken]'s question. Every write is atomic ([writeAtomically]).
 */
@Suppress("TooManyFunctions") // One accessor per file in the layout, and its atomic writer.
class DeviceStateFiles(private val filesDir: File, private val profile: CustodyProfile) {
    private val alias get() = profile.deviceAlias

    /** The app-owned state dir, created on first use. */
    fun dir(): File = File(filesDir, profile.stateDir).apply { mkdirs() }

    fun encPubFile() = File(dir(), "enc.$alias.pub")
    fun certFile() = File(dir(), "cert.$alias.token")
    fun opsFile() = File(dir(), "ops.$alias.json")
    fun recoveryFile() = File(dir(), "recovery.$alias.pub")

    /** A sealed secret's file ([SealedSecretStore]); same dir, and not alias-scoped. */
    fun secretFile(name: String) = File(dir(), "secret.$name")

    /** True once the library's sealed signing key exists (no prompt to check). */
    fun isProvisioned(): Boolean = File(File(filesDir, LIBRARY_KEY_DIR), "$alias.key").exists()

    /**
     * The stored admitting op, as the file holds it: NOT checked against this device's keys.
     * [DeviceKeyring.certToken] is the one that decides whether the device is enrolled.
     */
    fun certToken(): String? = certFile().takeIf { it.exists() }?.readText()?.trim()?.ifEmpty { null }

    /**
     * The membership ops this device knows, in hash order. Always includes the stored admitting
     * op itself, so a replica written with the cert only still presents.
     */
    fun knownOps(): List<String> = knownOps(own = certToken())

    /** Replace the replica (merged with the stored admitting op so it can never be dropped). */
    fun saveOps(ops: List<String>) = saveOps(ops, own = certToken())

    /** True when an admission file is stored at all, whether or not it still verifies. */
    internal fun admissionStored(): Boolean = certFile().exists()

    /** The replica merged with [own], the admitting op the caller has checked. */
    internal fun knownOps(own: String?): List<String> {
        val stored = opsFile().takeIf { it.exists() }?.let { f ->
            runCatching {
                (MiniJson.parseObject(f.readText())[OPS_KEY] as? List<*>)?.map { it as String }
            }.getOrNull()
        } ?: emptyList()
        return Membership.merge(stored, listOfNotNull(own))
    }

    internal fun saveOps(ops: List<String>, own: String?) = writeAtomically(
        opsFile(),
        MiniJson.encodeObject(listOf(OPS_KEY to Membership.merge(ops, listOfNotNull(own)))).encodeToByteArray(),
    )

    internal fun saveCert(token: String) = writeAtomically(certFile(), token.encodeToByteArray())

    internal fun saveRecovery(key: String) = writeAtomically(recoveryFile(), key.encodeToByteArray())

    internal fun saveEncPub(pub: ByteArray) = writeAtomically(encPubFile(), pub)

    /** Temp files a crashed [writeAtomically] left in the state dir; never read, removed on reset. */
    internal fun strayTempFiles(): List<File> =
        dir().listFiles { f -> f.name.startsWith(".") && f.name.endsWith(TEMP_SUFFIX) }?.toList() ?: emptyList()

    companion object {
        /** The root library's sealed-key dir (`DeviceKeyStore`). The library's name, not an app's. */
        const val LIBRARY_KEY_DIR = "void-which-binds"

        private const val OPS_KEY = "ops"
    }
}
