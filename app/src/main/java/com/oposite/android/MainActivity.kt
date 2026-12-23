package com.oposite.android

import android.app.Activity
import android.app.AlertDialog
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Bundle
import android.text.InputType
import android.text.method.ScrollingMovementMethod
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

class MainActivity : Activity() {
    private val backgroundColor = Color.rgb(9, 8, 6)
    private val panelColor = Color.rgb(21, 18, 12)
    private val inputColor = Color.rgb(29, 25, 18)
    private val borderColor = Color.rgb(60, 48, 29)
    private val gold = Color.rgb(212, 175, 55)
    private val goldLight = Color.rgb(235, 205, 120)
    private val muted = Color.rgb(157, 147, 126)
    private val white = Color.rgb(243, 237, 222)
    private val green = Color.rgb(85, 190, 135)
    private val red = Color.rgb(224, 96, 96)

    private val preferences by lazy {
        getSharedPreferences("oposite_android", Context.MODE_PRIVATE)
    }
    private lateinit var pageHost: FrameLayout
    private lateinit var composer: LinearLayout
    private lateinit var commandInput: EditText
    private lateinit var runButton: Button
    private lateinit var networkStatus: TextView
    private lateinit var terminalOutput: TextView
    private lateinit var terminalScroll: ScrollView
    private val navigationButtons = linkedMapOf<String, Button>()
    private val terminalLog = StringBuilder()

    private var currentPage = "terminal"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = backgroundColor
        window.navigationBarColor = backgroundColor
        window.decorView.systemUiVisibility = 0
        terminalLog.append(
            "OPOSITE Android\n" +
                "Plain-English security workspace. Local-first, with no cloud execution.\n" +
                "Offline tools work without a connection. Network tools connect directly from this phone.\n\n" +
                "Type 'help' for commands or 'tools' to browse the Android-compatible tools.\n"
        )
        buildShell()
        renderPage()
        refreshNetworkStatus()
        showAuthorizedUseNotice()
    }

    override fun onResume() {
        super.onResume()
        if (::networkStatus.isInitialized) refreshNetworkStatus()
    }

    override fun onBackPressed() {
        if (currentPage != "terminal") {
            selectPage("terminal")
        } else {
            super.onBackPressed()
        }
    }

    private fun buildShell() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(10), dp(14), dp(10))
            setBackgroundColor(backgroundColor)
        }

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(3), 0, dp(10))
        }
        val logo = ImageView(this).apply {
            setImageResource(R.mipmap.oposite_logo_foreground)
            scaleType = ImageView.ScaleType.FIT_CENTER
        }
        header.addView(logo, LinearLayout.LayoutParams(dp(46), dp(46)))

        val brand = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(10), 0, 0, 0)
        }
        brand.addView(label("OPOSITE", 19, gold, true))
        brand.addView(label("plain-English security testing", 10, muted, false))
        header.addView(brand, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))

        networkStatus = label("OFFLINE READY", 10, green, true).apply {
            gravity = Gravity.CENTER
            setPadding(dp(9), dp(7), dp(9), dp(7))
            background = rounded(panelColor, dp(9), borderColor)
        }
        header.addView(networkStatus)
        root.addView(header)

        val navScroll = HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
        }
        val nav = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }
        val pages = listOf(
            "terminal" to "Terminal",
            "start" to "Start",
            "tools" to "Tools",
            "scope" to "Scope",
            "history" to "History",
            "dashboard" to "Dashboard",
            "settings" to "Settings"
        )
        for ((id, title) in pages) {
            val button = Button(this).apply {
                text = title
                textSize = 11f
                isAllCaps = false
                minHeight = dp(40)
                minWidth = dp(0)
                setPadding(dp(12), 0, dp(12), 0)
                setOnClickListener { selectPage(id) }
            }
            navigationButtons[id] = button
            nav.addView(button, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                dp(40)
            ).apply { marginEnd = dp(6) })
        }
        navScroll.addView(nav)
        root.addView(navScroll, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            dp(46)
        ))

        pageHost = FrameLayout(this)
        root.addView(pageHost, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            0,
            1f
        ))

        composer = buildComposer()
        root.addView(composer, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ))
        setContentView(root)
    }

    private fun buildComposer(): LinearLayout {
        val wrapper = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(8), 0, 0)
        }
        wrapper.addView(label("COMMAND", 9, muted, true).apply {
            setPadding(dp(2), 0, 0, dp(5))
            letterSpacing = 0.12f
        })
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = rounded(panelColor, dp(12), borderColor)
            setPadding(dp(8), dp(5), dp(6), dp(5))
        }
        row.addView(label("oposite>", 12, gold, true).apply {
            typeface = Typeface.MONOSPACE
            setPadding(dp(2), 0, dp(7), 0)
        })
        commandInput = EditText(this).apply {
            setTextColor(white)
            setHintTextColor(Color.rgb(125, 117, 99))
            textSize = 13f
            typeface = Typeface.MONOSPACE
            gravity = Gravity.CENTER_VERTICAL or Gravity.START
            minLines = 1
            maxLines = 3
            isSingleLine = false
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            imeOptions = android.view.inputmethod.EditorInfo.IME_FLAG_NO_EXTRACT_UI
            hint = "Type a command in plain English..."
            setPadding(0, dp(6), dp(4), dp(6))
            background = null
        }
        row.addView(commandInput, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        runButton = actionButton("Run", true) { runCommand() }
        row.addView(runButton, LinearLayout.LayoutParams(dp(64), dp(42)))
        wrapper.addView(row)
        wrapper.addView(label("Enter a command, then tap Run. No arbitrary shell commands are executed.", 10, muted, false).apply {
            setPadding(dp(2), dp(5), 0, 0)
        })
        return wrapper
    }

    private fun renderPage() {
        pageHost.removeAllViews()
        composer.visibility = if (currentPage == "terminal") View.VISIBLE else View.GONE
        val page = when (currentPage) {
            "tools" -> renderToolsPage()
            "scope" -> renderScopePage()
            "history" -> renderHistoryPage()
            "dashboard" -> renderDashboardPage()
            "settings" -> renderSettingsPage()
            else -> renderTerminalPage()
        }
        pageHost.addView(page, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT
        ))
        navigationButtons.forEach { (id, button) ->
            val selected = id == currentPage
            button.setTextColor(if (selected) Color.rgb(20, 17, 10) else gold)
            button.background = rounded(
                if (selected) gold else panelColor,
                dp(9),
                if (selected) gold else borderColor
            )
        }
        refreshNetworkStatus()
    }

    private fun renderTerminalPage(): View {
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(8), 0, 0)
        }
        layout.addView(label("OPOSITE - Android terminal", 18, white, true))
        layout.addView(label(
            "The phone version of the OPOSITE workspace. Local tools stay available offline.",
            12, muted, false
        ).apply { setPadding(0, dp(4), 0, dp(9)) })

        terminalOutput = TextView(this).apply {
            text = terminalLog.toString()
            setTextColor(white)
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
            movementMethod = ScrollingMovementMethod()
            setPadding(dp(12), dp(12), dp(12), dp(12))
            background = rounded(Color.rgb(11, 10, 8), dp(12), borderColor)
        }
        terminalScroll = ScrollView(this).apply {
            isFillViewport = true
            isVerticalScrollBarEnabled = true
            addView(terminalOutput, ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ))
        }
        layout.addView(terminalScroll, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            0,
            1f
        ))

        val examples = HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
        }
        val chips = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        for (example in listOf("help", "tools", "status", "history")) {
            val chip = actionButton(example, false) {
                commandInput.setText(example)
                commandInput.setSelection(commandInput.text.length)
            }
            chips.addView(chip, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                dp(38)
            ).apply { marginEnd = dp(7); topMargin = dp(8) })
        }
        examples.addView(chips)
        layout.addView(examples)
        return layout
    }


    private fun renderStartPage(): View {
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(8), 0, dp(16))
        }
        content.addView(label("Not sure where to start?", 18, white, true))
        content.addView(label(
            "A simple route through OPOSITE. Learn the tool, define your scope, then run only what you are allowed to test.",
            12, muted, false
        ).apply { setPadding(0, dp(5), 0, dp(14)) })

        content.addView(infoPanel("1 · SET YOUR SCOPE", "Add the exact domain or IP address you own or are authorized to assess. Network commands stay blocked until the target is saved.", gold))
        content.addView(actionButton("Open Scope", false) { selectPage("scope") }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(42)
        ).apply { bottomMargin = dp(12) })

        content.addView(infoPanel("2 · CHOOSE A TOOL", "Browse the Android-native tools. The ? button explains what each tool does, its limits, and the exact command example.", gold))
        content.addView(actionButton("Browse Tools", false) { selectPage("tools") }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(42)
        ).apply { bottomMargin = dp(12) })

        content.addView(infoPanel("3 · TRY SOMETHING OFFLINE", "Start with a local operation. It runs on this phone and does not contact a server or target.", green))
        content.addView(actionButton("Try a SHA-256 hash", true) {
            commandInput.setText("hash sha256 OPOSITE")
            commandInput.setSelection(commandInput.text.length)
            selectPage("terminal")
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(42)
        ).apply { bottomMargin = dp(12) })

        content.addView(infoPanel("4 · LEARN THE COMMANDS", "Type help for the main command guide, or help followed by a tool name for its explanation and example.", white))
        content.addView(actionButton("Open Terminal Help", false) {
            commandInput.setText("help")
            selectPage("terminal")
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(42)
        ).apply { bottomMargin = dp(12) })
        scroll.addView(content)
        return scroll
    }

    private fun renderToolsPage(): View {
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(8), 0, dp(14))
        }
        content.addView(label("Android-compatible tools", 18, white, true))
        content.addView(label(
            "Only tools implemented for this Android runtime appear here. The desktop scanner catalogue is not falsely marked as installed on a phone.",
            12, muted, false
        ).apply { setPadding(0, dp(5), 0, dp(12)) })

        for (tool in AndroidToolCatalog.tools) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(10), dp(9), dp(8), dp(9))
                background = rounded(panelColor, dp(10), borderColor)
            }
            val copy = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            copy.addView(label(tool.name, 13, white, true))
            copy.addView(label(tool.description, 10, muted, false).apply {
                setPadding(0, dp(3), 0, dp(3))
            })
            val modeColor = if (tool.mode == "OFFLINE") green else goldLight
            copy.addView(label(tool.mode, 9, modeColor, true))
            row.addView(copy, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))

            val help = actionButton("?", false) { showToolHelp(tool) }
            row.addView(help, LinearLayout.LayoutParams(dp(38), dp(38)).apply {
                marginStart = dp(5)
            })
            val use = actionButton("Use", true) {
                commandInput.setText(tool.example)
                commandInput.setSelection(commandInput.text.length)
                selectPage("terminal")
            }
            row.addView(use, LinearLayout.LayoutParams(dp(58), dp(38)).apply {
                marginStart = dp(5)
            })
            content.addView(row, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(7) })
        }
        scroll.addView(content)
        return scroll
    }

    private fun renderScopePage(): View {
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(8), 0, dp(16))
        }
        content.addView(label("Authorized scope", 18, white, true))
        content.addView(label(
            "Add only a hostname or IP address you own or have explicit written permission to test. Targets are stored on this phone; matching is exact.",
            12, muted, false
        ).apply { setPadding(0, dp(5), 0, dp(12)) })

        val input = EditText(this).apply {
            hint = "example.com or 192.168.1.10"
            setTextColor(white)
            setHintTextColor(muted)
            textSize = 13f
            setSingleLine(true)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            setPadding(dp(12), dp(10), dp(12), dp(10))
            background = rounded(inputColor, dp(10), borderColor)
        }
        content.addView(input)
        content.addView(actionButton("Add authorized target", true) {
            val raw = input.text.toString().trim()
            if (raw.isNotEmpty()) {
                val host = try {
                    AndroidNetworkTools.normalizeHost(raw)
                } catch (error: IllegalArgumentException) {
                    appendOutput("Input error: ${error.message}")
                    return@actionButton
                }
                confirmScopeAddition(host)
            }
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            dp(44)
        ).apply { topMargin = dp(8); bottomMargin = dp(15) })

        val targets = authorizedScope()
        content.addView(label("SAVED TARGETS (${targets.size})", 10, gold, true).apply {
            setPadding(0, 0, 0, dp(7))
        })
        if (targets.isEmpty()) {
            content.addView(label("No targets added yet.", 12, muted, false))
        } else {
            targets.sorted().forEach { host ->
                val row = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(dp(10), dp(8), dp(8), dp(8))
                    background = rounded(panelColor, dp(9), borderColor)
                }
                row.addView(label(host, 13, white, true), LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                row.addView(actionButton("Remove", false) {
                    AlertDialog.Builder(this@MainActivity)
                        .setTitle("Remove target")
                        .setMessage("Remove $host from this phone's authorized scope?")
                        .setNegativeButton("Cancel", null)
                        .setPositiveButton("Remove") { _, _ ->
                            val updated = authorizedScope().toMutableSet()
                            updated.remove(host)
                            saveScope(updated)
                            appendOutput("Removed $host from scope.")
                            renderPage()
                        }
                        .show()
                })
                content.addView(row, LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(7) })
            }
        }
        scroll.addView(content)
        return scroll
    }

    private fun renderHistoryPage(): View {
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(8), 0, dp(16))
        }
        content.addView(label("Local history", 18, white, true))
        content.addView(label("Recent commands and results saved on this phone only.", 12, muted, false).apply {
            setPadding(0, dp(4), 0, dp(12))
        })
        val items = readHistory()
        if (items.isEmpty()) {
            content.addView(label("No commands run yet.", 12, muted, false))
        } else {
            items.forEach { item ->
                val view = TextView(this).apply {
                    text = item
                    textSize = 11f
                    typeface = Typeface.MONOSPACE
                    setTextColor(white)
                    setTextIsSelectable(true)
                    setPadding(dp(10), dp(9), dp(10), dp(9))
                    background = rounded(panelColor, dp(9), borderColor)
                }
                content.addView(view, LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(7) })
            }
        }
        content.addView(actionButton("Clear history", false) {
            AlertDialog.Builder(this)
                .setTitle("Clear local history")
                .setMessage("Delete the saved command history from this phone?")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Clear") { _, _ ->
                    preferences.edit().remove("history").apply()
                    renderPage()
                }
                .show()
        })
        scroll.addView(content)
        return scroll
    }

    private fun renderDashboardPage(): View {
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(8), 0, dp(16))
        }
        val offlineCount = AndroidToolCatalog.tools.count { it.mode == "OFFLINE" }
        val networkCount = AndroidToolCatalog.tools.count { it.mode != "OFFLINE" }
        content.addView(label("Device readiness", 18, white, true))
        content.addView(label(
            "A quick view of what this phone can run without pretending it is a Windows or Linux machine.",
            12, muted, false
        ).apply { setPadding(0, dp(5), 0, dp(14)) })
        content.addView(infoPanel("OFFLINE TOOLS", "$offlineCount ready without internet", green))
        content.addView(infoPanel("NETWORK TOOLS", "$networkCount ready when the phone is connected", gold))
        content.addView(infoPanel("AUTHORIZED TARGETS", "${authorizedScope().size} exact target(s) saved on this phone", white))
        content.addView(infoPanel("CLOUD EXECUTION", "Disabled. Commands run on this device.", white))
        return scroll.apply { addView(content) }
    }

    private fun renderSettingsPage(): View {
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(8), 0, dp(16))
        }
        content.addView(label("Settings", 18, white, true))
        content.addView(label("Offline-first runtime", 13, gold, true).apply {
            setPadding(0, dp(12), 0, dp(4))
        })
        content.addView(label(
            "Local commands are processed on this phone. OPOSITE does not send your input, files, results or command history to a server. Network tools connect directly to the exact target you authorized and only when you run them.",
            12, muted, false
        ))
        content.addView(label("Brand", 13, gold, true).apply {
            setPadding(0, dp(16), 0, dp(4))
        })
        content.addView(label(
            "The Android app uses the OPOSITE gold-and-black logo and a phone-sized version of the desktop workspace.",
            12, muted, false
        ))
        content.addView(actionButton("Clear terminal output", false) {
            terminalLog.setLength(0)
            appendOutput("Terminal cleared.")
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            dp(44)
        ).apply { topMargin = dp(18) })
        content.addView(actionButton("Clear command history", false) {
            AlertDialog.Builder(this)
                .setTitle("Clear command history")
                .setMessage("Delete the local history saved on this phone?")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Clear") { _, _ ->
                    preferences.edit().remove("history").apply()
                    appendOutput("Local history cleared.")
                }
                .show()
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            dp(44)
        ).apply { topMargin = dp(8) })
        scroll.addView(content)
        return scroll
    }

    private fun infoPanel(title: String, value: String, color: Int): View {
        val panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(10), dp(12), dp(10))
            background = rounded(panelColor, dp(10), borderColor)
        }
        panel.addView(label(title, 9, color, true))
        panel.addView(label(value, 13, white, false).apply {
            setPadding(0, dp(4), 0, 0)
        })
        return panel.apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(8) }
        }
    }

    private fun showToolHelp(tool: AndroidToolInfo) {
        AlertDialog.Builder(this)
            .setTitle("${tool.name} · ${tool.mode}")
            .setMessage("${tool.description}\n\n${tool.help}\n\nExample:\n${tool.example}")
            .setPositiveButton("Use example") { _, _ ->
                commandInput.setText(tool.example)
                commandInput.setSelection(commandInput.text.length)
                selectPage("terminal")
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun runCommand() {
        val manager = getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager
        manager.hideSoftInputFromWindow(commandInput.windowToken, 0)
        commandInput.clearFocus()
        val command = commandInput.text.toString().trim()
        if (command.isBlank()) return
        commandInput.text.clear()
        appendOutput("oposite> $command")
        val result = AndroidCommandEngine.process(command, authorizedScope())
        if (result.clearTerminal) {
            terminalLog.setLength(0)
        }
        if (result.output.isNotBlank()) appendOutput(result.output)
        if (result.scopeAdd != null) confirmScopeAddition(result.scopeAdd)
        if (result.scopeRemove != null) {
            val host = result.scopeRemove
            AlertDialog.Builder(this)
                .setTitle("Remove target")
                .setMessage("Remove $host from your authorized scope?")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Remove") { _, _ ->
                    val updated = authorizedScope().toMutableSet()
                    updated.remove(host)
                    saveScope(updated)
                    appendOutput("Removed $host from scope.")
                }
                .show()
        }
        if (result.screen != null) selectPage(result.screen)
        if (result.networkTask != null) confirmNetworkTask(result.networkTask)
        saveHistory("COMMAND: $command\nRESULT: ${result.output}")
    }

    private fun confirmScopeAddition(host: String) {
        AlertDialog.Builder(this)
            .setTitle("Add authorized target")
            .setMessage(
                "Add $host to this phone's exact scope? Confirm only if you own this system or have explicit written permission to test it. This does not grant permission from the target owner."
            )
            .setNegativeButton("Cancel") { _, _ ->
                appendOutput("Scope addition cancelled.")
            }
            .setPositiveButton("I have permission") { _, _ ->
                val updated = authorizedScope().toMutableSet()
                updated.add(host)
                saveScope(updated)
                appendOutput("Added $host to local scope.")
                if (currentPage == "scope") renderPage()
            }
            .show()
    }

    private fun confirmNetworkTask(task: NetworkTask) {
        if (!networkAvailable()) {
            appendOutput("No internet connection is available. Offline tools still work; reconnect before running this network tool.")
            return
        }
        val detail = if (task.isActive) {
            "This will attempt TCP connections to ten fixed common ports on $task.host. It is an active check. Run it only against a target in your authorized scope."
        } else {
            "This will send a limited ${task.operation.name.lowercase().replace('_', ' ')} request directly from this phone to ${task.host}. No OPOSITE server receives the request."
        }
        AlertDialog.Builder(this)
            .setTitle(if (task.isActive) "Confirm active port check" else "Confirm network request")
            .setMessage(detail)
            .setNegativeButton("Cancel") { _, _ -> appendOutput("Network operation cancelled.") }
            .setPositiveButton("Run on this phone") { _, _ -> executeNetworkTask(task) }
            .show()
    }

    private fun executeNetworkTask(task: NetworkTask) {
        runButton.isEnabled = false
        appendOutput("Connecting directly to ${task.host}...")
        Thread {
            val result = try {
                AndroidNetworkTools.execute(task)
            } catch (error: Exception) {
                "Network operation failed: ${error.message ?: "connection or target error"}"
            }
            runOnUiThread {
                appendOutput(result)
                saveHistory("NETWORK RESULT: $result")
                runButton.isEnabled = true
                refreshNetworkStatus()
            }
        }.start()
    }

    private fun appendOutput(value: String) {
        if (value.isBlank()) return
        terminalLog.append("\n").append(value).append("\n")
        if (terminalLog.length > 40000) {
            terminalLog.delete(0, terminalLog.length - 30000)
        }
        if (::terminalOutput.isInitialized && currentPage == "terminal") {
            terminalOutput.text = terminalLog.toString()
            terminalScroll.post { terminalScroll.fullScroll(View.FOCUS_DOWN) }
        }
    }

    private fun saveHistory(entry: String) {
        val items = readHistory().toMutableList()
        items.add(0, entry)
        val json = org.json.JSONArray()
        items.take(30).forEach { json.put(it) }
        preferences.edit().putString("history", json.toString()).apply()
    }

    private fun readHistory(): List<String> {
        val source = preferences.getString("history", "[]") ?: "[]"
        return try {
            val array = org.json.JSONArray(source)
            (0 until array.length()).mapNotNull { index ->
                array.optString(index).takeIf { it.isNotBlank() }
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun authorizedScope(): Set<String> =
        preferences.getStringSet("scope", emptySet())?.toSet() ?: emptySet()

    private fun saveScope(scope: Set<String>) {
        preferences.edit().putStringSet("scope", HashSet(scope)).apply()
    }

    private fun networkAvailable(): Boolean {
        return try {
            val manager = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val network = manager.activeNetwork ?: return false
            val capabilities = manager.getNetworkCapabilities(network) ?: return false
            capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        } catch (_: Exception) {
            false
        }
    }

    private fun refreshNetworkStatus() {
        if (!::networkStatus.isInitialized) return
        val connected = networkAvailable()
        networkStatus.text = if (connected) "LOCAL + ONLINE" else "OFFLINE READY"
        networkStatus.setTextColor(if (connected) goldLight else green)
    }

    private fun showAuthorizedUseNotice() {
        if (preferences.getBoolean("accepted_authorized_use", false)) return
        AlertDialog.Builder(this)
            .setTitle("OPOSITE · authorized use only")
            .setMessage(
                "Use network tools only on systems you own or have explicit written permission to test. Add exact targets to Scope first. Active port checks ask for a separate confirmation. Offline tools can be used without an internet connection."
            )
            .setCancelable(false)
            .setNegativeButton("Close app") { _, _ -> finish() }
            .setPositiveButton("I understand") { _, _ ->
                preferences.edit().putBoolean("accepted_authorized_use", true).apply()
            }
            .show()
    }

    private fun selectPage(page: String) {
        currentPage = page
        renderPage()
    }

    private fun label(text: String, size: Int, color: Int, bold: Boolean): TextView =
        TextView(this).apply {
            this.text = text
            textSize = size.toFloat()
            setTextColor(color)
            if (bold) setTypeface(typeface, Typeface.BOLD)
        }

    private fun actionButton(text: String, primary: Boolean, action: () -> Unit): Button =
        Button(this).apply {
            this.text = text
            textSize = 11f
            isAllCaps = false
            minHeight = dp(38)
            minWidth = dp(0)
            setPadding(dp(8), dp(3), dp(8), dp(3))
            setTextColor(if (primary) Color.rgb(20, 17, 10) else gold)
            background = rounded(
                if (primary) gold else panelColor,
                dp(9),
                if (primary) gold else borderColor
            )
            setOnClickListener { action() }
        }

    private fun rounded(fill: Int, radius: Int, stroke: Int): GradientDrawable =
        GradientDrawable().apply {
            setColor(fill)
            cornerRadius = radius.toFloat()
            setStroke(dp(1), stroke)
        }

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density).toInt()
}
