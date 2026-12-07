package one.rarebit.voidwhichbinds

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

class DeviceIdentityTest {
    @Test
    fun theEncryptionKeyOfAPrivateKeyRecomputesItsPublicKey() {
        val generated = DeviceIdentity.generateEncryptionKey()
        val reopened = DeviceIdentity.encryptionKeyOf(generated.privateKey)
        assertContentEquals(generated.publicKey, reopened.publicKey)
        assertContentEquals(generated.privateKey, reopened.privateKey)
        generated.privateKey.fill(0)
        assertFalse(reopened.privateKey.all { it == 0.toByte() }, "the key holds its own copy")
    }

    @Test
    fun anotherPrivateKeyHasAnotherPublicKey() {
        val a = DeviceIdentity.generateEncryptionKey()
        val b = DeviceIdentity.generateEncryptionKey()
        assertFalse(DeviceIdentity.encryptionKeyOf(b.privateKey).publicKey.contentEquals(a.publicKey))
    }

    @Test
    fun aPrivateKeyMustBe32Bytes() {
        assertFailsWith<IllegalArgumentException> { DeviceIdentity.encryptionKeyOf(ByteArray(31)) }
    }
}
