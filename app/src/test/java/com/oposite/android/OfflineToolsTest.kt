package com.oposite.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class OfflineToolsTest {
    @Test fun jsonObjectIsFormattedAndValidated() {
        val formatted = OfflineTools.formatJson("""{"name":"OPOSITE","offline":true}""")
        assertTrue(formatted.contains("\n"))
        assertTrue(formatted.contains("\"offline\": true"))
    }
    @Test fun jsonArrayIsFormatted() {
        val formatted = OfflineTools.formatJson("""[1,2,3]""")
        assertTrue(formatted.contains("\n"))
        assertTrue(formatted.contains("3"))
    }
    @Test fun jsonTrailingContentIsRejected() {
        assertFails { OfflineTools.formatJson("""{"ok":true} extra""") }
    }
    @Test fun base64RoundTripsUtf8Text() {
        val original = "OPOSITE offline ✓"
        assertEquals(original, OfflineTools.decodeBase64(OfflineTools.encodeBase64(original)))
    }
    @Test fun sha256MatchesKnownVector() {
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", OfflineTools.sha256("abc"))
    }
    @Test fun urlInspectorReadsComponentsWithoutNetworkAccess() {
        val result = OfflineTools.inspectUrl("https://example.com:8443/a?q=1#part")
        assertEquals("https", result.scheme)
        assertEquals("example.com", result.host)
        assertEquals(8443, result.port)
        assertEquals("/a", result.path)
        assertEquals("q=1", result.query)
        assertEquals("part", result.fragment)
    }
    @Test fun subnetCalculationHandlesNormalAndSmallNetworks() {
        val normal = OfflineTools.calculateSubnet("192.168.1.10/24")
        assertEquals("192.168.1.0", normal.network)
        assertEquals("192.168.1.255", normal.broadcast)
        assertEquals("255.255.255.0", normal.netmask)
        assertEquals(254L, normal.usableHosts)
        assertEquals(2L, OfflineTools.calculateSubnet("10.0.0.0/31").usableHosts)
        assertEquals(1L, OfflineTools.calculateSubnet("10.0.0.7/32").usableHosts)
    }
    @Test fun ipv4ValidatorRejectsMalformedAndOutOfRangeAddresses() {
        OfflineTools.validateIpv4("192.168.1.1")
        assertFails { OfflineTools.validateIpv4("192.168.1.300") }
        assertFails { OfflineTools.validateIpv4("192.168.one.1") }
        assertFails { OfflineTools.validateIpv4("192.168.1") }
    }
    @Test fun urlCodecRoundTripsReservedAndUnicodeCharacters() {
        val input = "hello world + OPOSITE ✓"
        assertEquals(input, OfflineTools.decodeUrl(OfflineTools.encodeUrl(input)))
    }
    @Test fun hexCodecRoundTripsUtf8Text() {
        val input = "OPOSITE ✓"
        assertEquals(input, OfflineTools.decodeHex(OfflineTools.encodeHex(input)))
        assertFails { OfflineTools.decodeHex("0xz1") }
        assertFails { OfflineTools.decodeHex("abc") }
    }
    @Test fun jwtDecoderDecodesHeaderAndPayloadButDoesNotClaimVerification() {
        val header = Base64.getUrlEncoder().withoutPadding().encodeToString("""{"alg":"none","typ":"JWT"}""".toByteArray())
        val payload = Base64.getUrlEncoder().withoutPadding().encodeToString("""{"sub":"123","admin":false}""".toByteArray())
        val decoded = OfflineTools.decodeJwt("$header.$payload.signature")
        assertTrue(decoded.contains("HEADER"))
        assertTrue(decoded.contains("\"sub\": \"123\""))
        assertTrue(decoded.contains("not verified"))
        assertFails { OfflineTools.decodeJwt("not-a-jwt") }
    }
    @Test fun textStatsCountUtf8AndLines() {
        val stats = OfflineTools.textStats("hello ✓\nworld")
        assertTrue(stats.contains("Words: 2"))
        assertTrue(stats.contains("Lines: 2"))
        assertTrue(stats.contains("UTF-8 bytes:"))
    }
    @Test fun secretPatternCheckReportsLineWithoutCopyingTheSecretValue() {
        val fakeToken = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
        val result = OfflineTools.scanTextForSecrets("const token = '$fakeToken';")
        assertTrue(result.contains("GitHub token"))
        assertTrue(result.contains("line 1"))
        assertFalse(result.contains(fakeToken))
    }
    @Test fun invalidSubnetIsRejected() {
        assertFails { OfflineTools.calculateSubnet("192.168.1.300/24") }
        assertFails { OfflineTools.calculateSubnet("192.168.1.1/33") }
    }
    private fun assertFails(action: () -> Any?) {
        try {
            action()
            throw AssertionError("Expected invalid input to be rejected.")
        } catch (_: IllegalArgumentException) { /* expected */ }
    }
}
