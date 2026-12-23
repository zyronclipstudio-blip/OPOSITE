package com.oposite.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class OfflineToolsTest {
    @Test
    fun jsonObjectIsFormattedAndValidated() {
        val formatted = OfflineTools.formatJson("""{"name":"OPOSITE","offline":true}""")
        assertTrue(formatted.contains("\n"))
        assertTrue(formatted.contains("\"offline\": true"))
    }

    @Test
    fun jsonArrayIsFormatted() {
        val formatted = OfflineTools.formatJson("""[1,2,3]""")
        assertTrue(formatted.contains("\n"))
        assertTrue(formatted.contains("3"))
    }

    @Test
    fun jsonTrailingContentIsRejected() {
        assertFails { OfflineTools.formatJson("""{"ok":true} extra""") }
    }

    @Test
    fun base64RoundTripsUtf8Text() {
        val original = "OPOSITE offline ✓"
        assertEquals(original, OfflineTools.decodeBase64(OfflineTools.encodeBase64(original)))
    }

    @Test
    fun sha256MatchesKnownVector() {
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            OfflineTools.sha256("abc")
        )
    }

    @Test
    fun urlInspectorReadsComponentsWithoutNetworkAccess() {
        val result = OfflineTools.inspectUrl("https://example.com:8443/a?q=1#part")
        assertEquals("https", result.scheme)
        assertEquals("example.com", result.host)
        assertEquals(8443, result.port)
        assertEquals("/a", result.path)
        assertEquals("q=1", result.query)
        assertEquals("part", result.fragment)
    }

    @Test
    fun subnetCalculationHandlesNormalAndSmallNetworks() {
        val normal = OfflineTools.calculateSubnet("192.168.1.10/24")
        assertEquals("192.168.1.0", normal.network)
        assertEquals("192.168.1.255", normal.broadcast)
        assertEquals("255.255.255.0", normal.netmask)
        assertEquals(254L, normal.usableHosts)

        val pointToPoint = OfflineTools.calculateSubnet("10.0.0.0/31")
        assertEquals(2L, pointToPoint.usableHosts)

        val singleHost = OfflineTools.calculateSubnet("10.0.0.7/32")
        assertEquals(1L, singleHost.usableHosts)
    }

    @Test
    fun invalidSubnetIsRejected() {
        assertFails { OfflineTools.calculateSubnet("192.168.1.300/24") }
        assertFails { OfflineTools.calculateSubnet("192.168.1.1/33") }
    }

    private fun assertFails(action: () -> Any?) {
        try {
            action()
            fail("Expected invalid input to be rejected.")
        } catch (_: IllegalArgumentException) {
            // Expected validation failure.
        }
    }
}
