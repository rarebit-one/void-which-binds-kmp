package one.rarebit.voidwhichbinds.custody.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * The sealed-secret file frame both apps' copies wrote: `len(iv) ‖ iv ‖ len(ct) ‖ ct`, lengths as
 * 4-byte big-endian counts. A file already on a phone must decode to the same (iv, ct), or the
 * X25519 key it holds is lost and the phone re-enrols.
 */
class SealedFrameTest {
    private val iv = ByteArray(12) { (0xA0 + it).toByte() }
    private val ct = ByteArray(48) { it.toByte() }

    /** The frame spelled out byte by byte, as an installed build's file holds it. */
    private val installedFile = byteArrayOf(0, 0, 0, 12) + iv + byteArrayOf(0, 0, 0, 48) + ct

    @Test
    fun anInstalledFrameDecodes() {
        val (gotIv, gotCt) = SealedFrame.decodeOrNull(installedFile)!!
        assertArrayEquals(iv, gotIv)
        assertArrayEquals(ct, gotCt)
    }

    @Test
    fun encodingIsTheInstalledFrame() {
        assertArrayEquals(installedFile, SealedFrame.encode(iv, ct))
    }

    @Test
    fun aMalformedOrMissingFrameIsNoSecret() {
        assertNull(SealedFrame.decodeOrNull(ByteArray(0)))
        assertNull(SealedFrame.decodeOrNull(byteArrayOf(0, 0, 0, 12, 1, 2)))
        assertNull(SealedFrame.decodeOrNull(byteArrayOf(-1, -1, -1, -1)))
        val dir = Files.createTempDirectory("frame").toFile()
        try {
            assertNull(SealedFrame.readOrNull(File(dir, "absent")))
        } finally {
            dir.deleteRecursively()
        }
    }
}
