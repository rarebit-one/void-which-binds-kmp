package one.rarebit.voidwhichbinds.custody.android

import one.rarebit.voidwhichbinds.DeviceIdentity
import one.rarebit.voidwhichbinds.KeyRef
import one.rarebit.voidwhichbinds.MembershipOp
import one.rarebit.voidwhichbinds.UserIdentity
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
 *
 * The device is real: [cert] is an add op, signed by a genesis identity, of [devicePub] and
 * [enc]'s public key. Planted with fakes ([plant]'s arguments), the keyring can open every key.
 */
internal class InstalledLayout(val filesDir: File, val stateDir: String, val alias: String) {
    val user = UserIdentity.create()
    val devicePub: ByteArray = UserIdentity.create().userPublicKey
    val deviceKey = KeyRef.ed25519(devicePub).render()
    val enc = DeviceIdentity.generateEncryptionKey()
    val deviceEncKey = KeyRef.x25519(enc.publicKey).render()
    val cert = addOp(user, deviceKey, deviceEncKey)
    val otherOp = "another.member.op"
    val recovery = "x25519:" + "ef".repeat(32)
    val encPub: ByteArray get() = enc.publicKey

    /** An un-openable stand-in for the sealed secret, when no keystore fake is planted. */
    val opaqueSecret = byteArrayOf(0, 0, 0, 2, 9, 9, 0, 0, 0, 3, 1, 2, 3)
    lateinit var sealedSecret: ByteArray

    val dir get() = File(filesDir, stateDir)
    val secretFile get() = File(dir, "secret.enc")
    val encPubFile get() = File(dir, "enc.$alias.pub")
    val certFile get() = File(dir, "cert.$alias.token")
    val seedFile get() = File(File(filesDir, "void-which-binds"), "$alias.key")

    /**
     * Plant the layout. With [wrapKeys] the secret is really sealed under [wrapPrefix]`enc`; with
     * [signing] the seed's wrapping key is in its keystore. Without them the files are stand-ins.
     */
    fun plant(
        wrapKeys: FakeWrapKeys? = null,
        wrapPrefix: String? = null,
        signing: FakeSigningKeys? = null,
    ): InstalledLayout {
        seedFile.apply { parentFile.mkdirs() }.writeBytes(FakeSigningKeys.seedFile(devicePub))
        signing?.wrapKeys?.add(alias)
        dir.mkdirs()
        certFile.writeText("$cert\n")
        // The replica as MiniJson wrote it: compact, one key.
        File(dir, "ops.$alias.json").writeText("""{"ops":["$otherOp","$cert"]}""")
        File(dir, "recovery.$alias.pub").writeText(recovery)
        encPubFile.writeBytes(encPub)
        sealedSecret =
            if (wrapKeys != null) wrapKeys.sealFrame(checkNotNull(wrapPrefix) + "enc", enc.privateKey) else opaqueSecret
        secretFile.writeBytes(sealedSecret)
        return this
    }

    /** Every file the layout holds, by path, for a byte-for-byte "nothing changed" check. */
    fun snapshot(): Map<String, List<Byte>> = filesDir.walkTopDown().filter {
        it.isFile
    }.associate { it.relativeTo(filesDir).path to it.readBytes().toList() }

    companion object {
        fun <T> withFilesDir(block: (File) -> T): T {
            val dir = Files.createTempDirectory("custody-files").toFile()
            try {
                return block(dir)
            } finally {
                dir.setReadableRecursively()
                dir.deleteRecursively()
            }
        }

        private fun File.setReadableRecursively() = walkTopDown().forEach { it.setReadable(true) }

        /** A genesis-signed add of [deviceKey] / [deviceEncKey] to [user]'s identity. */
        fun addOp(user: UserIdentity, deviceKey: String, deviceEncKey: String): String = MembershipOp.sign(
            user.signer(),
            user.userPublicKey,
            user.userId.render(),
            MembershipOp.Kind.ADD,
            deviceKey,
            deviceEncKey,
            emptyList(),
            issuedAt = 1_800_000_000,
        )

        val PROFILES = listOf(CustodyProfile.HEYARR, CustodyProfile.MNEMOSYNE)
    }
}
