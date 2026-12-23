package com.oposite.android

import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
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
    private val secretPatterns = listOf(
        "Private key block" to Regex("-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "AWS access key ID" to Regex("\\bAKIA[0-9A-Z]{16}\\b"),
        "GitHub token" to Regex("\\bgh[pousr]_[A-Za-z0-9]{20,}\\b"),
        "Google API key" to Regex("\\bAIza[0-9A-Za-z_-]{35}\\b"),
        "Possible hard-coded credential" to Regex(
            "(?i)(?:api[_-]?key|secret|token|password)\\s*[:=]\\s*['\"]?[^\\s'\"]{12,}"
        )
    )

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
        val address = validateIpv4(parts[0])
        val prefix = parts[1].toIntOrNull()
        require(prefix != null && prefix in 0..32) {
            "The CIDR prefix must be between 0 and 32."
        }

        val allBits = 0xFFFFFFFFL
        val mask = if (prefix == 0) 0L else (allBits shl (32 - prefix)) and allBits
        val network = address and mask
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

    fun validateIpv4(source: String): Long {
        val octets = source.trim().split(".")
        require(octets.size == 4) { "Enter a valid IPv4 address." }
        var addressValue = 0L
        for (octet in octets) {
            require(octet.isNotEmpty() && octet.all(Char::isDigit)) {
                "Each IPv4 section must be a number between 0 and 255."
            }
            val value = octet.toIntOrNull()
            require(value != null && value in 0..255) {
                "Each IPv4 section must be between 0 and 255."
            }
            addressValue = (addressValue shl 8) or value.toLong()
        }
        return addressValue
    }

    fun encodeUrl(source: String): String =
        URLEncoder.encode(source, StandardCharsets.UTF_8.name())

    fun decodeUrl(source: String): String {
        require(source.isNotBlank()) { "Enter URL-encoded text first." }
        return try {
            URLDecoder.decode(source, StandardCharsets.UTF_8.name())
        } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException("That URL-encoded text is invalid.")
        }
    }

    fun encodeHex(source: String): String =
        source.toByteArray(StandardCharsets.UTF_8).joinToString("") { "%02x".format(it) }

    fun decodeHex(source: String): String {
        val compact = source.filterNot { it.isWhitespace() || it == ':' || it == '-' }
        require(compact.isNotEmpty()) { "Enter hexadecimal text first." }
        require(compact.length % 2 == 0 && compact.all { it.digitToIntOrNull(16) != null }) {
            "Hex input must contain complete pairs of hexadecimal characters."
        }
        val bytes = ByteArray(compact.length / 2) { index ->
            compact.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
        return String(bytes, StandardCharsets.UTF_8)
    }

    fun decodeJwt(source: String): String {
        val parts = source.trim().split(".")
        require(parts.size == 3 && parts.all { it.isNotBlank() }) {
            "A JWT must contain three dot-separated sections."
        }
        fun decodeSection(value: String, title: String): String {
            val decoded = try {
                Base64.getUrlDecoder().decode(value)
            } catch (_: IllegalArgumentException) {
                throw IllegalArgumentException("The JWT $title section is not valid Base64URL.")
            }
            val text = String(decoded, StandardCharsets.UTF_8)
            return try {
                val json = JSONObject(text)
                json.toString(2)
            } catch (_: Exception) {
                text
            }
        }
        return buildString {
            appendLine("HEADER")
            appendLine(decodeSection(parts[0], "header"))
            appendLine()
            appendLine("PAYLOAD")
            appendLine(decodeSection(parts[1], "payload"))
            appendLine()
            append("SIGNATURE: Present, but not verified. This tool only decodes the token.")
        }
    }

    fun textStats(source: String): String {
        val words = Regex("\\S+").findAll(source).count()
        val lines = if (source.isEmpty()) 0 else source.count { it == '\n' } + 1
        return listOf(
            "Characters: ${source.length}",
            "UTF-8 bytes: ${source.toByteArray(StandardCharsets.UTF_8).size}",
            "Words: $words",
            "Lines: $lines"
        ).joinToString("\n")
    }

    fun scanTextForSecrets(source: String): String {
        require(source.isNotBlank()) { "Paste text or source code after the command." }
        val findings = mutableListOf<String>()
        val lines = source.lines()
        for ((lineIndex, line) in lines.withIndex()) {
            for ((label, pattern) in secretPatterns) {
                if (pattern.containsMatchIn(line)) {
                    findings.add("$label on line ${lineIndex + 1}")
                }
            }
        }
        return if (findings.isEmpty()) {
            "No supported secret patterns were detected. This is a lightweight pattern check, not proof that the text contains no secrets."
        } else {
            buildString {
                appendLine("Potential secret patterns found: ${findings.size}")
                findings.distinct().forEach { appendLine("• $it") }
                append("Values are not copied into this report. Review the flagged lines locally.")
            }
        }
    }

    private fun formatIpv4(value: Long): String =
        listOf(24, 16, 8, 0).joinToString(".") { shift ->
            ((value shr shift) and 0xFF).toString()
        }
}
