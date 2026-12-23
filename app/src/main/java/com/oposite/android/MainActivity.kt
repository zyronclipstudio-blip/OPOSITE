package com.oposite.android

import android.app.Activity
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

class MainActivity : Activity() {
    private val backgroundColor = Color.rgb(9, 8, 6)
    private val panelColor = Color.rgb(20, 18, 14)
    private val inputColor = Color.rgb(29, 26, 20)
    private val gold = Color.rgb(213, 170, 72)
    private val muted = Color.rgb(174, 167, 151)
    private val white = Color.rgb(245, 241, 231)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = backgroundColor
        window.navigationBarColor = backgroundColor

        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(22), dp(18), dp(32))
            setBackgroundColor(backgroundColor)
        }
        val scroll = ScrollView(this).apply {
            isFillViewport = true
            isVerticalScrollBarEnabled = false
            addView(content)
        }

        content.addView(label("OPOSITE", 30, gold, true))
        content.addView(label("ANDROID OFFLINE TOOLS", 12, muted, true).apply {
            letterSpacing = 0.16f
            setPadding(0, dp(3), 0, dp(8))
        })
        content.addView(label(
            "Small utilities that run on this device. No account, server, or internet connection required.",
            14, muted, false
        ).apply { setPadding(0, 0, 0, dp(20)) })

        addJsonTool(content)
        addBase64Tool(content)
        addHashTool(content)
        addUrlTool(content)
        addSubnetTool(content)

        content.addView(label(
            "Local processing only. These utilities do not perform network scans.",
            12, muted, false
        ).apply {
            gravity = Gravity.CENTER
            setPadding(dp(8), dp(10), dp(8), dp(4))
        })
        setContentView(scroll)
    }

    private fun addJsonTool(parent: LinearLayout) {
        val (_, input, output, actions) = createCard(
            parent, "JSON formatter",
            "Validate JSON and format it so it is easier to read.",
            "Paste a JSON object or array here…"
        )
        actions.addView(actionButton("Format JSON") {
            runTool(input, output) { OfflineTools.formatJson(input.text.toString()) }
        }, weightedButtonParams())
    }

    private fun addBase64Tool(parent: LinearLayout) {
        val (_, input, output, actions) = createCard(
            parent, "Base64 encoder / decoder",
            "Convert text to Base64 or decode Base64 back into text.",
            "Enter text or Base64 content…"
        )
        actions.addView(actionButton("Encode") {
            runTool(input, output) { OfflineTools.encodeBase64(input.text.toString()) }
        }, weightedButtonParams())
        actions.addView(actionButton("Decode") {
            runTool(input, output) { OfflineTools.decodeBase64(input.text.toString()) }
        }, weightedButtonParams().apply { marginStart = dp(8) })
    }

    private fun addHashTool(parent: LinearLayout) {
        val (_, input, output, actions) = createCard(
            parent, "SHA-256",
            "Generate a SHA-256 hash from text entered here.",
            "Enter text to hash…"
        )
        actions.addView(actionButton("Generate SHA-256") {
            runTool(input, output) { OfflineTools.sha256(input.text.toString()) }
        }, weightedButtonParams())
    }

    private fun addUrlTool(parent: LinearLayout) {
        val (_, input, output, actions) = createCard(
            parent, "URL inspector",
            "Read the parts of a URL without opening or contacting it.",
            "https://example.com:8443/path?name=value#section"
        )
        actions.addView(actionButton("Inspect URL") {
            runTool(input, output) {
                val details = OfflineTools.inspectUrl(input.text.toString())
                buildString {
                    appendLine("Protocol: ${details.scheme}")
                    appendLine("Host: ${details.host}")
                    appendLine("Port: ${if (details.port == -1) "not specified" else details.port}")
                    appendLine("Path: ${details.path}")
                    appendLine("Query: ${details.query.ifBlank { "none" }}")
                    append("Fragment: ${details.fragment.ifBlank { "none" }}")
                }
            }
        }, weightedButtonParams())
    }

    private fun addSubnetTool(parent: LinearLayout) {
        val (_, input, output, actions) = createCard(
            parent, "IPv4 subnet calculator",
            "Calculate network, broadcast, netmask, and host counts from CIDR.",
            "192.168.1.10/24"
        )
        actions.addView(actionButton("Calculate subnet") {
            runTool(input, output) {
                val details = OfflineTools.calculateSubnet(input.text.toString())
                buildString {
                    appendLine("Address: ${details.address}/${details.prefix}")
                    appendLine("Network: ${details.network}")
                    appendLine("Broadcast: ${details.broadcast}")
                    appendLine("Netmask: ${details.netmask}")
                    appendLine("Total addresses: ${details.totalAddresses}")
                    append("Usable hosts: ${details.usableHosts}")
                }
            }
        }, weightedButtonParams())
    }

    private fun createCard(
        parent: LinearLayout,
        title: String,
        description: String,
        hint: String
    ): CardParts {
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(16), dp(16), dp(16))
            background = rounded(panelColor, dp(18), Color.rgb(62, 52, 34))
        }
        parent.addView(card, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply { bottomMargin = dp(14) })

        card.addView(label(title, 18, white, true))
        card.addView(label(description, 13, muted, false).apply {
            setPadding(0, dp(5), 0, dp(12))
        })

        val input = EditText(this).apply {
            setTextColor(white)
            setHintTextColor(Color.rgb(132, 126, 113))
            textSize = 14f
            gravity = Gravity.TOP or Gravity.START
            minLines = 2
            maxLines = 6
            setPadding(dp(12), dp(11), dp(12), dp(11))
            background = rounded(inputColor, dp(10), Color.rgb(65, 58, 44))
            this.hint = hint
            isSingleLine = false
        }
        card.addView(input, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ))

        val actions = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(10), 0, dp(10))
        }
        card.addView(actions, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ))

        val output = TextView(this).apply {
            text = "Your result will appear here."
            setTextColor(gold)
            textSize = 13f
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
            setPadding(dp(12), dp(11), dp(12), dp(11))
            background = rounded(Color.rgb(13, 12, 9), dp(10), Color.rgb(54, 47, 34))
        }
        card.addView(output, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ))
        return CardParts(card, input, output, actions)
    }

    private fun runTool(input: EditText, output: TextView, operation: () -> String) {
        hideKeyboard(input)
        output.text = try {
            operation()
        } catch (error: Exception) {
            "Error: ${error.message ?: "could not process this input"}"
        }
    }

    private fun hideKeyboard(view: View) {
        val manager = getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager
        manager.hideSoftInputFromWindow(view.windowToken, 0)
        view.clearFocus()
    }

    private fun label(text: String, size: Int, color: Int, bold: Boolean): TextView =
        TextView(this).apply {
            this.text = text
            textSize = size.toFloat()
            setTextColor(color)
            if (bold) setTypeface(typeface, Typeface.BOLD)
        }

    private fun actionButton(text: String, action: () -> Unit): Button =
        Button(this).apply {
            this.text = text
            textSize = 13f
            isAllCaps = false
            setTextColor(Color.rgb(23, 19, 11))
            background = rounded(gold, dp(10), gold)
            setPadding(dp(8), dp(5), dp(8), dp(5))
            setOnClickListener { action() }
        }

    private fun weightedButtonParams(): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)

    private fun rounded(fill: Int, radius: Int, stroke: Int): GradientDrawable =
        GradientDrawable().apply {
            setColor(fill)
            cornerRadius = radius.toFloat()
            setStroke(dp(1), stroke)
        }

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density).toInt()

    private data class CardParts(
        val card: LinearLayout,
        val input: EditText,
        val output: TextView,
        val actions: LinearLayout
    )
}
