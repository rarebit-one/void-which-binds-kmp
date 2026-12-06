package one.rarebit.voidwhichbinds.custody.android

import java.io.File
import java.nio.file.Files

/**
 * The files an installed, enrolled build of an app left under its `filesDir` BEFORE this library
 * existed — written here by hand, with literal paths, not through [DeviceStateFiles], so a test
 * that opens them proves the library reads what is really on those phones.
 *
 * The paths are each app's pre-library copy's, verbatim: `<stateDir>/enc.<alias>.pub`,
 * `cert.<alias>.token`, `ops.<alias>.json`, `recovery.<alias>.pub`, `secret.enc`, and the root
 * library's `void-which-binds/<alias>.key`.
 */
internal class InstalledLayout(val filesDir: File, val stateDir: String, val alias: String) {
    val cert = "admitting.op.$alias"
    val otherOp = "another.member.op"
    val recovery = "x25519:" + "ef".repeat(32)
    val encPub = ByteArray(32) { (it + 7).toByte() }
    val sealedSecret = byteArrayOf(0, 0, 0, 2, 9, 9, 0, 0, 0, 3, 1, 2, 3)

    fun plant(): InstalledLayout {
        File(filesDir, "void-which-binds").apply { mkdirs() }.resolve("$alias.key").writeText("sealed-seed")
        val dir = File(filesDir, stateDir).apply { mkdirs() }
        dir.resolve("cert.$alias.token").writeText("$cert\n")
        // The replica as MiniJson wrote it: compact, one key.
        dir.resolve("ops.$alias.json").writeText("""{"ops":["$otherOp","$cert"]}""")
        dir.resolve("recovery.$alias.pub").writeText(recovery)
        dir.resolve("enc.$alias.pub").writeBytes(encPub)
        dir.resolve("secret.enc").writeBytes(sealedSecret)
        return this
    }

    companion object {
        fun <T> withFilesDir(block: (File) -> T): T {
            val dir = Files.createTempDirectory("custody-files").toFile()
            try {
                return block(dir)
            } finally {
                dir.deleteRecursively()
            }
        }

        val PROFILES = listOf(CustodyProfile.HEYARR, CustodyProfile.MNEMOSYNE)
    }
}
