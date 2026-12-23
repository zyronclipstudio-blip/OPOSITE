package com.oposite.android

import java.io.IOException
import java.net.IDN
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import javax.net.ssl.HttpsURLConnection

enum class NetworkOperation {
    DNS_LOOKUP,
    SECURITY_HEADERS,
    TLS_CERTIFICATE,
    ROBOTS_TXT,
    COMMON_PORTS
}

data class NetworkTask(
    val operation: NetworkOperation,
    val host: String
) {
    val isActive: Boolean get() = operation == NetworkOperation.COMMON_PORTS
}

object AndroidNetworkTools {
    private val commonPorts = listOf(
        22 to "SSH",
        53 to "DNS",
        80 to "HTTP",
        443 to "HTTPS",
        445 to "SMB",
        3306 to "MySQL",
        3389 to "RDP",
        5432 to "PostgreSQL",
        8080 to "HTTP-alt",
        8443 to "HTTPS-alt"
    )

    private val hostnamePattern = Regex(
        "(?i)^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
    )

    fun normalizeHost(source: String): String {
        val value = source.trim()
        require(value.isNotEmpty()) { "Enter a hostname or IP address." }
        val uri = try {
            if ("://" in value) java.net.URI(value) else java.net.URI("https://$value")
        } catch (_: Exception) {
            throw IllegalArgumentException("Enter a hostname or IP address without a path or credentials.")
        }
        require(uri.scheme.equals("https", true) || uri.scheme.equals("http", true)) {
            "Only HTTP or HTTPS target addresses are accepted."
        }
        require(uri.userInfo == null && uri.rawQuery == null && uri.rawFragment == null &&
            (uri.rawPath.isNullOrEmpty() || uri.rawPath == "/") && uri.port == -1) {
            "Enter only a hostname or IP address, without a path, port, query, or credentials."
        }
        val rawHost = uri.host?.removePrefix("[")?.removeSuffix("]")?.trimEnd('.')
            ?: throw IllegalArgumentException("That hostname or IP address is invalid.")
        require(':' !in rawHost) { "IPv6 targets are not supported by this Android build yet." }

        val host = try {
            IDN.toASCII(rawHost.lowercase(Locale.ROOT))
        } catch (_: Exception) {
            throw IllegalArgumentException("That hostname is not valid.")
        }
        val isIpv4 = host.all { it.isDigit() || it == '.' }
        if (isIpv4) {
            OfflineTools.validateIpv4(host)
        } else {
            require(hostnamePattern.matches(host)) { "Enter a valid DNS hostname." }
        }
        return host
    }

    fun execute(task: NetworkTask): String = when (task.operation) {
        NetworkOperation.DNS_LOOKUP -> lookupDns(task.host)
        NetworkOperation.SECURITY_HEADERS -> inspectSecurityHeaders(task.host)
        NetworkOperation.TLS_CERTIFICATE -> inspectCertificate(task.host)
        NetworkOperation.ROBOTS_TXT -> fetchRobots(task.host)
        NetworkOperation.COMMON_PORTS -> checkCommonPorts(task.host)
    }

    private fun lookupDns(host: String): String {
        val addresses = InetAddress.getAllByName(host).map { it.hostAddress }.distinct().sorted()
        require(addresses.isNotEmpty()) { "No DNS addresses were returned for $host." }
        return buildString {
            appendLine("DNS results for $host")
            addresses.forEach { appendLine("• $it") }
            append("Resolved by the network configured on this phone. No OPOSITE server was used.")
        }
    }

    private fun inspectSecurityHeaders(host: String): String {
        val connection = openHttps(host, "HEAD")
        try {
            val code = connection.responseCode
            val headers = listOf(
                "Strict-Transport-Security",
                "Content-Security-Policy",
                "X-Content-Type-Options",
                "X-Frame-Options",
                "Referrer-Policy",
                "Permissions-Policy"
            )
            return buildString {
                appendLine("HTTPS response: $code")
                appendLine("Security headers for $host")
                for (header in headers) {
                    val value = connection.getHeaderField(header)
                    appendLine("$header: ${value ?: "MISSING"}")
                }
                appendLine()
                append("This is a basic header check, not a full web-application scan.")
            }
        } finally {
            connection.disconnect()
        }
    }

    private fun inspectCertificate(host: String): String {
        val connection = openHttps(host, "GET")
        try {
            connection.connect()
            val certificate = connection.serverCertificates
                .filterIsInstance<X509Certificate>()
                .firstOrNull()
                ?: throw IOException("The server did not provide an X.509 certificate.")
            val digest = MessageDigest.getInstance("SHA-256")
                .digest(certificate.encoded)
                .joinToString(":") { "%02X".format(it) }
            val dateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm:ss 'UTC'", Locale.US).apply {
                timeZone = java.util.TimeZone.getTimeZone("UTC")
            }
            return buildString {
                appendLine("TLS certificate for $host")
                appendLine("Subject: ${certificate.subjectX500Principal.name}")
                appendLine("Issuer: ${certificate.issuerX500Principal.name}")
                appendLine("Valid from: ${dateFormat.format(Date(certificate.notBefore.time))}")
                appendLine("Valid until: ${dateFormat.format(Date(certificate.notAfter.time))}")
                appendLine("SHA-256 fingerprint: $digest")
                appendLine("TLS handshake: successful with Android's normal certificate checks.")
            }
        } finally {
            connection.disconnect()
        }
    }

    private fun fetchRobots(host: String): String {
        val connection = openHttps(host, "GET", "/robots.txt")
        try {
            val code = connection.responseCode
            val stream = if (code >= 400) connection.errorStream else connection.inputStream
            val body = stream?.bufferedReader()?.use { reader ->
                val output = StringBuilder()
                val buffer = CharArray(2048)
                while (output.length < 12000) {
                    val count = reader.read(buffer, 0, minOf(buffer.size, 12000 - output.length))
                    if (count <= 0) break
                    output.append(buffer, 0, count)
                }
                output.toString()
            }.orEmpty()
            return "HTTPS /robots.txt response: $code\n\n" +
                body.ifBlank { "(No response body.)" } +
                if (body.length >= 12000) "\n\n[Output limited to 12,000 characters.]" else ""
        } finally {
            connection.disconnect()
        }
    }

    private fun checkCommonPorts(host: String): String {
        val address = InetAddress.getAllByName(host).firstOrNull()
            ?: throw IOException("The hostname could not be resolved.")
        val open = mutableListOf<String>()
        for ((port, label) in commonPorts) {
            val socket = Socket()
            try {
                socket.connect(InetSocketAddress(address, port), 450)
                open.add("$port ($label)")
            } catch (_: IOException) {
                // Closed, filtered, or timed out. Only successful TCP handshakes are listed.
            } finally {
                try { socket.close() } catch (_: IOException) { }
            }
        }
        return buildString {
            appendLine("Common TCP port check for $host")
            appendLine("Address: ${address.hostAddress}")
            appendLine("Ports tested: ${commonPorts.size} fixed common ports")
            if (open.isEmpty()) {
                appendLine("No open ports were confirmed.")
            } else {
                appendLine("Open ports:")
                open.forEach { appendLine("• $it") }
            }
            append("This is a limited TCP connect check, not Nmap or a full port scan.")
        }
    }

    private fun openHttps(host: String, method: String, path: String = "/"): HttpsURLConnection {
        val connection = (URL("https://$host$path").openConnection() as HttpsURLConnection)
        connection.connectTimeout = 7000
        connection.readTimeout = 7000
        connection.requestMethod = method
        connection.instanceFollowRedirects = false
        connection.setRequestProperty("User-Agent", "OPOSITE-Android/1.0")
        connection.setRequestProperty("Accept", "*/*")
        return connection
    }
}
