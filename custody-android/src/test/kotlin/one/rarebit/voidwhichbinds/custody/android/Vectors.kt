package one.rarebit.voidwhichbinds.custody.android

import one.rarebit.voidwhichbinds.crypto.MiniJson
import org.junit.Assert.assertEquals
import org.junit.Test
import java.security.MessageDigest

/**
 * The cross-language golden vectors, copied verbatim from the apps' copies (heyarr-kmp
 * `androidApp/src/test/resources/personalstate/vectors/`, mnemosyne-kmp
 * `custody-android/src/test/resources/vectors/`), which copied them from void-which-binds-go.
 * Regenerate at the source and re-copy into `custody-android/src/test/resources/vectors/`, then
 * update [SPACECRYPTO_SHA256] — never edit a vector by hand.
 */
internal object Vectors {
    /** SHA-256 of `spacecrypto.json` as both apps carry it: the copy here is the same bytes. */
    const val SPACECRYPTO_SHA256 = "4b0c4bcd55bc93f54cef277dc45491a38684183748827a6c4c8c022282336f2f"

    fun bytes(name: String): ByteArray = Vectors::class.java.getResourceAsStream("/vectors/$name")
        ?.readBytes()
        ?: error("missing parity vector resource: $name")

    fun spaceCrypto(): Map<String, Any> = MiniJson.parseObject(bytes("spacecrypto.json").decodeToString())

    @Suppress("UNCHECKED_CAST")
    fun objects(body: Map<String, Any>, key: String): List<Map<String, Any>> = body[key] as List<Map<String, Any>>

    fun string(obj: Map<String, Any>, key: String): String? = obj[key] as String?
}

/** The vector file is byte-identical to the apps' copies. */
class VectorPinTest {
    @Test
    fun spaceCryptoVectorsAreTheAppsBytes() {
        val digest = MessageDigest.getInstance("SHA-256").digest(Vectors.bytes("spacecrypto.json"))
        assertEquals(Vectors.SPACECRYPTO_SHA256, digest.joinToString("") { "%02x".format(it) })
    }
}
