package gg.scala.astra.ui.add

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * @author Luna
 * @date 2026-12-27
 */
class ImportTest {
    @Test
    fun `reads a file up to the limit and refuses a larger one`() {
        val file = ByteArray(20_000) { it.toByte() }

        assertArrayEquals(file, readLimited(file.inputStream(), limit = file.size))
        assertNull(readLimited(file.inputStream(), limit = file.size - 1))
    }
}
