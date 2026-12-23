package com.oposite.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidCommandEngineTest {
    @Test fun androidCatalogueContainsOnlyImplementedTools() {
        assertEquals(16, AndroidToolCatalog.tools.size)
        assertEquals(11, AndroidToolCatalog.tools.count { it.mode == "OFFLINE" })
        assertEquals(5, AndroidToolCatalog.tools.count { it.mode != "OFFLINE" })
        assertTrue(AndroidToolCatalog.tools.all { it.example.isNotBlank() && it.help.isNotBlank() })
    }
    @Test fun gettingStartedCommandOpensTheGuide() {
        val result = AndroidCommandEngine.process("not sure where to start", emptySet())
        assertEquals("start", result.screen)
        assertNull(result.networkTask)
    }
    @Test fun offlineCommandRunsWithoutNetworkOrScope() {
        val result = AndroidCommandEngine.process("hash sha256 abc", emptySet())
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", result.output)
        assertNull(result.networkTask)
    }
    @Test fun passiveNetworkCommandRequiresExactScopeEntry() {
        val blocked = AndroidCommandEngine.process("lookup dns for example.com", emptySet())
        assertNull(blocked.networkTask)
        assertTrue(blocked.output.contains("authorize example.com"))
        val allowed = AndroidCommandEngine.process("lookup dns for example.com", setOf("example.com"))
        assertEquals(NetworkOperation.DNS_LOOKUP, allowed.networkTask?.operation)
        assertEquals("example.com", allowed.networkTask?.host)
    }
    @Test fun activePortCheckIsMarkedForSeparateConfirmation() {
        val result = AndroidCommandEngine.process("check example.com for open ports", setOf("example.com"))
        assertNotNull(result.networkTask)
        assertTrue(result.networkTask!!.isActive)
    }
    @Test fun scopeAdditionIsAnExplicitConfirmationRequest() {
        val result = AndroidCommandEngine.process("authorize Example.com", emptySet())
        assertEquals("example.com", result.scopeAdd)
        assertNull(result.networkTask)
    }
    @Test fun arbitraryShellTextIsNeverExecuted() {
        val result = AndroidCommandEngine.process("rm -rf /", emptySet())
        assertNull(result.networkTask)
        assertFalse(result.output.isBlank())
        assertTrue(result.output.contains("does not guess"))
    }
    @Test fun networkTargetNormalizerRejectsPathsPortsAndCredentials() {
        assertEquals("example.com", AndroidNetworkTools.normalizeHost("https://Example.com/"))
        assertEquals("192.168.1.1", AndroidNetworkTools.normalizeHost("192.168.1.1"))
        assertFails { AndroidNetworkTools.normalizeHost("https://example.com/admin") }
        assertFails { AndroidNetworkTools.normalizeHost("https://user:pass@example.com") }
        assertFails { AndroidNetworkTools.normalizeHost("example.com:443") }
    }
    private fun assertFails(action: () -> Any?) {
        try {
            action()
            throw AssertionError("Expected invalid input to be rejected.")
        } catch (_: IllegalArgumentException) { /* expected */ }
    }
}
