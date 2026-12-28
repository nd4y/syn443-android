package io.syn443.android

import io.syn443.android.vpn.AccountStatusUpdates
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AccountStatusUpdatesTest {
    @Test fun identicalPayloadKeepsCompositionAndFailureRevokesPermissions() {
        val updates = AccountStatusUpdates()
        val grant = JSONObject().put("profilePanel", true).put("generation", 3).toString()
        val denied = JSONObject().put("profilePanel", false).put("generation", 3).toString()
        assertTrue(requireNotNull(updates.changed(grant)).getBoolean("profilePanel"))
        assertNull(updates.changed(String(grant.toCharArray())))
        assertFalse(requireNotNull(updates.changed(denied)).getBoolean("profilePanel"))
        assertNull(updates.changed(denied))
        assertTrue(requireNotNull(updates.changed(grant)).getBoolean("profilePanel"))
        assertEquals(0, requireNotNull(updates.changed(null)).length())
        assertNull(updates.changed(null))
        assertTrue(requireNotNull(updates.changed(grant)).getBoolean("profilePanel"))
        assertEquals(0, requireNotNull(updates.changed("{")).length())
        assertNull(updates.changed("{"))
        assertTrue(requireNotNull(updates.changed(grant)).getBoolean("profilePanel"))
        assertEquals("AccountStatusUpdates([redacted])", updates.toString())
        assertTrue(requireNotNull(AccountStatusUpdates().changed(grant)).getBoolean("profilePanel"))
    }
}
