package io.syn443.host

import java.nio.ByteBuffer
import org.junit.Assert.*
import org.junit.Test

class NativeOwnerReceiptTest {
    private val original = NativeOwnerReceipt(111, 9, 71, 9876543210L, 4)

    @Test fun onlyTheOriginalProcessInTheSameBootCanBeRetired() {
        val owner = checkNotNull(NativeOwnerReceipt.decode(original.encode()))
        assertArrayEquals(original.encode(), owner.encode())
        assertTrue(owner.matches(111, 9, 71, 9876543210L, 4))
        assertTrue(owner.matches(111, 9, 71, 9876543210L, 5))
        assertFalse(owner.matches(222, 9, 71, 9876543210L, 4))
        assertFalse(owner.matches(111, 10, 71, 9876543210L, 4))
        assertFalse(owner.matches(111, 9, 72, 9876543210L, 4))
        assertFalse(owner.matches(111, 9, 71, 9876543211L, 4))
        assertFalse(owner.matches(111, 9, 71, 9876543210L, 3))
        assertEquals("NativeOwnerReceipt([redacted])", owner.toString())
    }

    @Test fun invalidOwnershipEvidenceCannotAuthorizeTermination() {
        val bytes = original.encode()
        assertNull(NativeOwnerReceipt.decode(bytes + bytes))
        for (length in bytes.indices) assertNull(NativeOwnerReceipt.decode(bytes.copyOf(length)))
        for (offset in listOf(0, 4, 8, 12, 16, 24)) {
            val changed = ByteBuffer.wrap(bytes.copyOf())
            if (offset >= 16) changed.putLong(offset, -1L) else changed.putInt(offset, -1)
            assertNull(NativeOwnerReceipt.decode(changed.array()))
        }
        assertEquals(0, checkNotNull(NativeOwnerReceipt.decode(NativeOwnerReceipt(1, 0, 1, 1, 1).encode())).boot)
    }
}
