package com.oposite.android

import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import java.net.URI
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

data class SubnetDetails(
    val address: String,
    val prefix: Int,
    val network: String,
    val broadcast: String,
    val netmask: String,
    val totalAddresses: Long,
    val usableHosts: Long
)

data class UrlDetails(
    val scheme: String,
    val host: String,
    val port: Int,
    val path: String,
    val query: String,
    val fragment: String
)

object OfflineTools {
    fun formatJson(source: String): String {
        require(source.isNotBlank()) { "Enter JSON first." }
        val tokener = JSONTokener(source)
        val value = try {
            tokener.nextValue()
        } catch (error: Exception) {
            throw IllegalArgumentException("Invalid JSON: ${error.message ?: "check the syntax"}")
        }
        require(tokener.nextClean() == '\u0000') { "Unexpected content after the JSON value." }
        return when (value) {
            is JSONObject -> value.toString(2)
            is JSONArray -> value.toString(2)
            else -> value.toString()
        }
    }

    fun encodeBase64(source: String): String =
        Base64.getEncoder().encodeToString(source.toByteArray(StandardCharsets.UTF_8))

    fun decodeBase64(source: String): String {
        require(source.isNotBlank()) { "Enter Base64 text first." }
        val compact = source.filterNot { it.isWhitespace() }
        return try {
            String(Base64.getDecoder().decode(compact), StandardCharsets.UTF_8)
        } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException("That is not valid Base64 text.")
        }
    }

    fun sha256(source: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(source.toByteArray(StandardCharsets.UTF_8))
        return digest.joinToString("") { byte -> "%02x".format(byte) }
    }

    fun inspectUrl(source: String): UrlDetails {
        require(source.isNotBlank()) { "Enter a URL first." }
        val uri = try {
            URI(source.trim())
        } catch (_: Exception) {
            throw IllegalArgumentException("That URL could not be parsed.")
        }
        require(uri.isAbsolute && !uri.host.isNullOrBlank()) {
            "Enter a complete URL, including https:// or http://."
        }
        return UrlDetails(
            scheme = uri.scheme ?: "",
            host = uri.host ?: "",
            port = uri.port,
            path = uri.rawPath.orEmpty().ifBlank { "/" },
            query = uri.rawQuery.orEmpty(),
            fragment = uri.rawFragment.orEmpty()
        )
    }

    fun calculateSubnet(source: String): SubnetDetails {
        val parts = source.trim().split("/")
        require(parts.size == 2) { "Use IPv4 CIDR format, for example 192.168.1.10/24." }
        val octets = parts[0].split(".")
        require(octets.size == 4) { "Enter a valid IPv4 address." }

        var addressValue = 0L
        for (octet in octets) {
            val value = octet.toIntOrNull()
            require(value != null && value in 0..255) {
                "Each IPv4 section must be between 0 and 255."
            }
            addressValue = (addressValue shl 8) or value.toLong()
        }

        val prefix = parts[1].toIntOrNull()
        require(prefix != null && prefix in 0..32) {
            "The CIDR prefix must be between 0 and 32."
        }

        val allBits = 0xFFFFFFFFL
        val mask = if (prefix == 0) 0L else (allBits shl (32 - prefix)) and allBits
        val network = addressValue and mask
        val broadcast = network or (allBits xor mask)
        val total = 1L shl (32 - prefix)
        val usable = when {
            prefix <= 30 -> total - 2
            prefix == 31 -> 2
            else -> 1
        }

        return SubnetDetails(
            address = parts[0],
            prefix = prefix,
            network = formatIpv4(network),
            broadcast = formatIpv4(broadcast),
            netmask = formatIpv4(mask),
            totalAddresses = total,
            usableHosts = usable
        )
    }

    private fun formatIpv4(value: Long): String =
        listOf(24, 16, 8, 0).joinToString(".") { shift ->
            ((value shr shift) and 0xFF).toString()
        }
}
