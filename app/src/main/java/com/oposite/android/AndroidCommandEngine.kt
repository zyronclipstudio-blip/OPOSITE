package com.oposite.android

import java.util.Locale

data class AndroidToolInfo(
    val id: String,
    val name: String,
    val mode: String,
    val description: String,
    val example: String,
    val help: String
)

object AndroidToolCatalog {
    val tools = listOf(
        AndroidToolInfo("json", "JSON formatter", "OFFLINE", "Validate and format JSON locally.", "format json {\"enabled\":true}", "Formats JSON objects and arrays and rejects trailing or invalid content. Nothing is uploaded."),
        AndroidToolInfo("base64", "Base64 codec", "OFFLINE", "Encode text or decode Base64 text.", "encode base64 hello world", "Use 'encode base64 <text>' or 'decode base64 <value>'."),
        AndroidToolInfo("sha256", "SHA-256 hash", "OFFLINE", "Generate a SHA-256 digest from text.", "hash sha256 OPOSITE", "Use 'hash sha256 <text>'. This hashes the text you enter, not a selected file."),
        AndroidToolInfo("url", "URL inspector", "OFFLINE", "Split a URL into its components without opening it.", "inspect url https://example.com/path?q=1", "Use 'inspect url <complete URL>'. This does not contact the URL."),
        AndroidToolInfo("cidr", "IPv4 subnet calculator", "OFFLINE", "Calculate network, broadcast, netmask and host counts.", "calculate subnet 192.168.1.10/24", "Use 'calculate subnet <IPv4/CIDR>'."),
        AndroidToolInfo("ipv4", "IPv4 address validator", "OFFLINE", "Validate a dotted-decimal IPv4 address locally.", "validate ipv4 192.168.1.10", "Use 'validate ipv4 <address>'. Every section must be a decimal number from 0 to 255."),
        AndroidToolInfo("jwt", "JWT decoder", "OFFLINE", "Decode a JWT header and payload without verifying it.", "decode jwt <token>", "This only decodes the first two JWT sections. It does not validate the signature, issuer, audience or expiry."),
        AndroidToolInfo("urlcodec", "URL encoder / decoder", "OFFLINE", "Encode or decode URL component text.", "encode url hello world", "Use 'encode url <text>' or 'decode url <encoded text>'."),
        AndroidToolInfo("hex", "Hex codec", "OFFLINE", "Convert UTF-8 text to hexadecimal and back.", "encode hex OPOSITE", "Use 'encode hex <text>' or 'decode hex <hex>'."),
        AndroidToolInfo("text", "Text statistics", "OFFLINE", "Count characters, UTF-8 bytes, words and lines.", "text stats inspect this text", "Use 'text stats <text>'."),
        AndroidToolInfo("secrets", "Secret pattern check", "OFFLINE", "Look for a small set of common hard-coded secret patterns in pasted text.", "scan text for secrets <paste text>", "This is a lightweight pattern check. It can miss secrets and produce false positives; findings need manual review."),
        AndroidToolInfo("dns", "DNS lookup", "NETWORK", "Resolve a hostname using the phone's configured DNS.", "lookup dns for example.com", "Requires a connection and exact target in Scope. DNS is resolved directly from this phone."),
        AndroidToolInfo("headers", "HTTPS security headers", "NETWORK", "Read common security headers over HTTPS.", "check example.com security headers", "Requires a connection and exact target in Scope. Sends a HEAD request directly to the target and does not follow redirects."),
        AndroidToolInfo("tls", "TLS certificate inspector", "NETWORK", "Inspect the target's publicly presented TLS certificate.", "inspect tls certificate for example.com", "Requires a connection and exact target in Scope. Uses Android's standard TLS certificate validation."),
        AndroidToolInfo("robots", "robots.txt reader", "NETWORK", "Read a site's robots.txt over HTTPS.", "fetch robots.txt for example.com", "Requires a connection and exact target in Scope. Fetches only /robots.txt over HTTPS."),
        AndroidToolInfo("ports", "Common TCP port check", "ACTIVE", "Check ten fixed common TCP ports from this phone.", "check example.com for open ports", "Requires a connection, exact target in Scope and confirmation for each run. This is a limited TCP connect check, not Nmap.")
    )

    fun findTool(topic: String): AndroidToolInfo? {
        val query = topic.trim().lowercase(Locale.ROOT)
        if (query.isBlank()) return null
        return tools.firstOrNull { tool ->
            tool.id == query || tool.name.lowercase(Locale.ROOT).contains(query) ||
                tool.description.lowercase(Locale.ROOT).contains(query)
        } ?: when (query) {
            "hash", "sha" -> tools.first { it.id == "sha256" }
            "subnet", "cidr", "ip" -> tools.first { it.id == "cidr" }
            "headers", "http" -> tools.first { it.id == "headers" }
            "port", "port scan" -> tools.first { it.id == "ports" }
            "certificate", "ssl", "https" -> tools.first { it.id == "tls" }
            "jwt decode" -> tools.first { it.id == "jwt" }
            else -> null
        }
    }
}

data class EngineResult(
    val output: String,
    val networkTask: NetworkTask? = null,
    val scopeAdd: String? = null,
    val scopeRemove: String? = null,
    val screen: String? = null,
    val clearTerminal: Boolean = false
)

object AndroidCommandEngine {
    fun process(rawCommand: String, authorizedScope: Set<String>): EngineResult {
        val command = rawCommand.trim()
        if (command.isEmpty()) return EngineResult("Enter a command first.")
        val lower = command.lowercase(Locale.ROOT)

        if (lower == "help" || lower == "?") {
            return EngineResult(
                "OPOSITE Android commands\n\n" +
                    "help <tool>   Show tool instructions\n" +
                    "tools         Open the Android-compatible tool list\n" +
                    "authorize <host>   Add an exact target to Scope\n" +
                    "scope         Open authorized targets\n" +
                    "history       Open local command history\n" +
                    "status        Show device and network mode\n" +
                    "clear         Clear this terminal view\n\n" +
                    "Offline examples:\n" +
                    "  format json {\"ok\":true}\n" +
                    "  encode base64 hello\n" +
                    "  hash sha256 hello\n" +
                    "  calculate subnet 192.168.1.10/24\n" +
                    "  decode jwt <token>\n\n" +
                    "Network examples (connection + exact Scope entry required):\n" +
                    "  lookup dns for example.com\n" +
                    "  check example.com security headers\n" +
                    "  inspect tls certificate for example.com\n" +
                    "  fetch robots.txt for example.com\n" +
                    "  check example.com for open ports"
            )
        }

        if (lower.startsWith("help ")) {
            val topic = command.substringAfter(' ').trim()
            val tool = AndroidToolCatalog.findTool(topic)
                ?: return EngineResult("No Android tool matched '$topic'. Type 'tools' to see the supported list.")
            return EngineResult(
                "${tool.name} [${tool.mode}]\n\n${tool.description}\n\nHow to use:\n${tool.help}\n\nExample:\n${tool.example}"
            )
        }

        if (lower == "start" || lower == "getting started" || lower == "not sure where to start") {
            return EngineResult("Opening the getting-started guide.", screen = "start")
        }
        if (lower == "tools" || lower == "list tools" || lower == "show tools") {
            return EngineResult("Opening the Android-compatible tools list.", screen = "tools")
        }
        if (lower == "scope" || lower == "show scope" || lower == "authorized targets") {
            return EngineResult("Opening your local authorized scope.", screen = "scope")
        }
        if (lower == "history" || lower == "show history" || lower == "show my history") {
            return EngineResult("Opening local command history.", screen = "history")
        }
        if (lower == "dashboard") {
            return EngineResult("Opening device readiness.", screen = "dashboard")
        }
        if (lower == "status" || lower == "offline status") {
            return EngineResult(
                "Runtime: native Android\nLocal execution: ON\nOffline tools: available without an account or server\n" +
                    "Network tools: run directly from this phone when connected\nCloud execution: OFF\n" +
                    "Desktop scanner catalogue: not assumed compatible with Android."
            )
        }
        if (lower == "clear" || lower == "clear terminal") {
            return EngineResult("Terminal cleared.", clearTerminal = true)
        }
        if (lower == "exit" || lower == "quit") {
            return EngineResult("OPOSITE remains open. Use the Android Back button to close the app.")
        }

        val addTarget = when {
            lower.startsWith("authorize ") -> command.substringAfter(' ').trim()
            lower.startsWith("scope add ") -> command.substringAfter("scope add", "").trim()
            else -> null
        }
        if (addTarget != null) {
            val host = try {
                AndroidNetworkTools.normalizeHost(addTarget)
            } catch (error: IllegalArgumentException) {
                return EngineResult(error.message ?: "That target is invalid.")
            }
            return EngineResult("Confirm that you own $host or have explicit written permission to test it.", scopeAdd = host)
        }

        val removeTarget = when {
            lower.startsWith("scope remove ") -> command.substringAfter("scope remove", "").trim()
            lower.startsWith("remove ") && lower.endsWith(" from scope") ->
                command.substringAfter("remove").substringBeforeLast(" from scope").trim()
            else -> null
        }
        if (removeTarget != null) {
            val host = try {
                AndroidNetworkTools.normalizeHost(removeTarget)
            } catch (error: IllegalArgumentException) {
                return EngineResult(error.message ?: "That target is invalid.")
            }
            return EngineResult("Remove $host from authorized scope?", scopeRemove = host)
        }

        fun payload(prefix: String): String =
            command.substring(prefix.length).trimStart().trimEnd()

        if (lower == "format json" || lower.startsWith("format json ") || lower.startsWith("format json\n")) {
            return localResult { OfflineTools.formatJson(payload("format json")) }
        }
        if (lower.startsWith("encode base64 ")) return localResult { OfflineTools.encodeBase64(payload("encode base64")) }
        if (lower.startsWith("decode base64 ")) return localResult { OfflineTools.decodeBase64(payload("decode base64")) }
        if (lower.startsWith("hash sha256 ")) return localResult { OfflineTools.sha256(payload("hash sha256")) }
        if (lower.startsWith("inspect url ")) {
            return localResult {
                val url = OfflineTools.inspectUrl(payload("inspect url"))
                "Protocol: ${url.scheme}\nHost: ${url.host}\nPort: ${if (url.port == -1) "not specified" else url.port}\n" +
                    "Path: ${url.path}\nQuery: ${url.query.ifBlank { "none" }}\nFragment: ${url.fragment.ifBlank { "none" }}"
            }
        }
        if (lower.startsWith("calculate subnet ")) {
            return localResult {
                val subnet = OfflineTools.calculateSubnet(payload("calculate subnet"))
                "Address: ${subnet.address}/${subnet.prefix}\nNetwork: ${subnet.network}\n" +
                    "Broadcast: ${subnet.broadcast}\nNetmask: ${subnet.netmask}\n" +
                    "Total addresses: ${subnet.totalAddresses}\nUsable hosts: ${subnet.usableHosts}"
            }
        }
        if (lower.startsWith("decode jwt ")) return localResult { OfflineTools.decodeJwt(payload("decode jwt")) }
        if (lower.startsWith("encode url ")) return localResult { OfflineTools.encodeUrl(payload("encode url")) }
        if (lower.startsWith("decode url ")) return localResult { OfflineTools.decodeUrl(payload("decode url")) }
        if (lower.startsWith("encode hex ")) return localResult { OfflineTools.encodeHex(payload("encode hex")) }
        if (lower.startsWith("decode hex ")) return localResult { OfflineTools.decodeHex(payload("decode hex")) }
        if (lower.startsWith("text stats ")) return localResult { OfflineTools.textStats(payload("text stats")) }
        if (lower.startsWith("scan text for secrets ")) {
            return localResult { OfflineTools.scanTextForSecrets(payload("scan text for secrets")) }
        }
        if (lower.startsWith("validate ipv4 ")) {
            return localResult {
                val address = payload("validate ipv4")
                OfflineTools.validateIpv4(address)
                "$address is a valid IPv4 address."
            }
        }

        val networkMatch = matchNetworkCommand(command)
        if (networkMatch != null) {
            val (operation, rawHost) = networkMatch
            val host = try {
                AndroidNetworkTools.normalizeHost(rawHost)
            } catch (error: IllegalArgumentException) {
                return EngineResult(error.message ?: "That target is invalid.")
            }
            if (host !in authorizedScope) {
                return EngineResult(
                    "$host is not in your exact authorized scope.\nAdd it first with: authorize $host"
                )
            }
            return EngineResult(
                "Ready to connect directly to $host. Confirm before the request is sent.",
                networkTask = NetworkTask(operation, host)
            )
        }

        return EngineResult(
            "I didn't recognize that command. OPOSITE does not guess or execute arbitrary shell text.\n" +
                "Type 'help' for examples or 'tools' for the supported Android tool list."
        )
    }

    private fun localResult(operation: () -> String): EngineResult = try {
        EngineResult(operation())
    } catch (error: IllegalArgumentException) {
        EngineResult("Input error: ${error.message ?: "check the supplied value"}")
    } catch (_: Exception) {
        EngineResult("This operation could not process the supplied input.")
    }

    private fun matchNetworkCommand(command: String): Pair<NetworkOperation, String>? {
        val patterns = listOf(
            Regex("^lookup\\s+dns\\s+for\\s+(.+)$", RegexOption.IGNORE_CASE) to NetworkOperation.DNS_LOOKUP,
            Regex("^check\\s+(.+?)\\s+security\\s+headers$", RegexOption.IGNORE_CASE) to NetworkOperation.SECURITY_HEADERS,
            Regex("^inspect\\s+tls\\s+certificate\\s+for\\s+(.+)$", RegexOption.IGNORE_CASE) to NetworkOperation.TLS_CERTIFICATE,
            Regex("^fetch\\s+robots\\.txt\\s+for\\s+(.+)$", RegexOption.IGNORE_CASE) to NetworkOperation.ROBOTS_TXT,
            Regex("^(?:check|scan)\\s+(.+?)\\s+for\\s+open\\s+ports$", RegexOption.IGNORE_CASE) to NetworkOperation.COMMON_PORTS
        )
        for ((pattern, operation) in patterns) {
            val match = pattern.matchEntire(command.trim())
            if (match != null) return operation to match.groupValues[1].trim()
        }
        return null
    }
}
