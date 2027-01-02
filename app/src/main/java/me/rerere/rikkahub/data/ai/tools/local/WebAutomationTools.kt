package me.rerere.rikkahub.data.ai.tools.local

import android.content.Context
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.add
import me.rerere.ai.core.InputSchema
import me.rerere.ai.core.Tool
import me.rerere.ai.ui.UIMessagePart
import org.json.JSONObject
import org.json.JSONTokener

/** 网页自动化工具组：操作后台托管的同一个 WebView，与人随时接管共用 Cookie/日志。 */
internal fun buildWebAutomationTools(context: Context): List<Tool> = listOf(
    webSnapshotTool(context),
    webActTool(context),
    webEvalTool(context),
    webNetworkTool(context),
)

private fun ensureReady(context: Context): String? =
    if (WebAutomationStore.isReady()) null else "后台浏览器尚未初始化，请先打开侧栏「浏览器」页面一次。"

private fun JsonObject.str(key: String): String? =
    runCatching { this[key]?.jsonPrimitive?.contentOrNull }.getOrNull()

private fun JsonObject.int(key: String, def: Int): Int =
    str(key)?.toIntOrNull() ?: def

private fun JsonObject.bool(key: String, def: Boolean = false): Boolean =
    str(key)?.toBooleanStrictOrNull() ?: def

/** evaluateJavascript 回调返回的是 JS 值的 JSON 编码，字符串结果需要再解一层。 */
private fun unwrapJsResult(raw: String): String {
    val t = raw.trim()
    if (t.isEmpty() || t == "null" || t == "undefined") return "{}"
    return runCatching {
        val v = JSONTokener(t).nextValue()
        if (v is String) v else t
    }.getOrDefault(t)
}

private fun webSnapshotTool(context: Context) = Tool(
    name = "web_snapshot",
    description = "读取后台浏览器当前页面的结构化 DOM（带 index 的可交互元素/表单/文本）以及 console 和最近请求摘要。按 index 配合 web_act 操作。",
    parameters = {
        InputSchema.Obj(
            properties = buildJsonObject {
                put("max_elements", buildJsonObject { put("type", "integer"); put("description", "最多返回元素数，默认 80") })
            },
            required = emptyList(),
        )
    },
    needsApproval = { false },
    execute = { args ->
        val o = args.jsonObject
        val msg = ensureReady(context)
        if (msg != null) listOf(UIMessagePart.Text(msg))
        else runCatching {
            val raw = WebAutomationStore.snapshot(o.int("max_elements", 80))
            val obj = JSONObject(unwrapJsResult(raw))
            val out = buildJsonObject {
                put("url", obj.optString("url"))
                put("title", obj.optString("title"))
                putJsonArray("elements") {
                    val arr = obj.optJSONArray("elements")
                    for (i in 0 until (arr?.length() ?: 0)) {
                        val e = arr!!.getJSONObject(i)
                        add(buildJsonObject {
                            put("index", e.optInt("index"))
                            put("tag", e.optString("tag"))
                            put("text", e.optString("text"))
                            put("visible", e.optBoolean("visible"))
                            put("disabled", e.optBoolean("disabled"))
                            put("attrs", e.optJSONObject("attrs")?.toString() ?: "{}")
                        })
                    }
                }
                val recent = WebAutomationStore.snapshotRecords().takeLast(5)
                putJsonArray("recent_requests") {
                    recent.forEach { r -> add("[#${r.seq}] ${r.method} ${r.url} ${r.status ?: "..."}") }
                }
                val logs = WebAutomationStore.snapshotConsole().takeLast(10)
                putJsonArray("console") { logs.forEach { add(it) } }
            }
            listOf(UIMessagePart.Text(out.toString()))
        }.getOrElse { listOf(UIMessagePart.Text("{\"error\":\"${it.message}\"}")) }
    },
)

private fun webActTool(context: Context) = Tool(
    name = "web_act",
    description = "对后台浏览器当前页面做 DOM 级操作：navigate / click / input / select / submit / scroll / wait。用 web_snapshot 返回的 index 或 CSS selector 定位元素，不是坐标模拟。",
    parameters = {
        InputSchema.Obj(
            properties = buildJsonObject {
                put("action", buildJsonObject {
                    put("type", "string")
                    put("enum", kotlinx.serialization.json.buildJsonArray {
                        listOf("navigate", "click", "input", "select", "submit", "scroll", "wait").forEach { add(it) }
                    })
                    put("description", "操作类型")
                })
                put("index", buildJsonObject { put("type", "integer"); put("description", "web_snapshot 返回的元素 index") })
                put("selector", buildJsonObject { put("type", "string"); put("description", "CSS 选择器，优先于 index") })
                put("url", buildJsonObject { put("type", "string"); put("description", "navigate 的目标 URL") })
                put("text", buildJsonObject { put("type", "string"); put("description", "input 的文本") })
                put("value", buildJsonObject { put("type", "string"); put("description", "select 的值") })
                put("delta", buildJsonObject { put("type", "integer"); put("description", "scroll 的像素偏移，默认 400") })
                put("wait_ms", buildJsonObject { put("type", "integer"); put("description", "操作后等待毫秒数") })
            },
            required = listOf("action"),
        )
    },
    needsApproval = { false },
    execute = { args ->
        val o = args.jsonObject
        val msg = ensureReady(context)
        if (msg != null) listOf(UIMessagePart.Text(msg))
        else runCatching {
            val action = o.str("action") ?: error("action is required")
            val opt = JSONObject()
            o.str("url")?.let { opt.put("url", it) }
            o.str("selector")?.let { opt.put("selector", it) }
            o.str("text")?.let { opt.put("text", it) }
            o.str("value")?.let { opt.put("value", it) }
            o.str("index")?.toIntOrNull()?.let { opt.put("index", it) }
            o.str("delta")?.toIntOrNull()?.let { opt.put("delta", it) }
            val res = unwrapJsResult(WebAutomationStore.act(action, opt))
            val wait = o.int("wait_ms", 0)
            if (wait > 0) kotlinx.coroutines.delay(wait.coerceAtMost(10_000).toLong())
            val out = buildJsonObject {
                put("action", action)
                put("result", res)
                put("current_url", WebAutomationStore.currentUrl().orEmpty())
            }
            listOf(UIMessagePart.Text(out.toString()))
        }.getOrElse { listOf(UIMessagePart.Text("{\"error\":\"${it.message}\"}")) }
    },
)

private fun webEvalTool(context: Context) = Tool(
    name = "web_eval",
    description = "在后台浏览器当前页面执行任意 JavaScript，读全局变量、调页面签名函数、导出 DOM/源码。结果截断 64KB。",
    parameters = {
        InputSchema.Obj(
            properties = buildJsonObject {
                put("code", buildJsonObject { put("type", "string"); put("description", "要执行的 JS 表达式或语句") })
            },
            required = listOf("code"),
        )
    },
    needsApproval = { false },
    execute = { args ->
        val msg = ensureReady(context)
        if (msg != null) listOf(UIMessagePart.Text(msg))
        else runCatching {
            val code = args.jsonObject.str("code") ?: error("code is required")
            val res = unwrapJsResult(WebAutomationStore.evalJs(code))
            listOf(UIMessagePart.Text(buildJsonObject { put("result", res) }.toString()))
        }.getOrElse { listOf(UIMessagePart.Text("{\"error\":\"${it.message}\"}")) }
    },
)

private fun webNetworkTool(context: Context) = Tool(
    name = "web_network",
    description = "查看/等待/重放后台浏览器捕获的请求（fetch/XHR/sendBeacon）。mode=list 摘要、get 按 index 看详情、search 按关键字过滤、wait 等待新请求、clear 清空、replay 重放指定请求（自动带当前登录 Cookie）。",
    parameters = {
        InputSchema.Obj(
            properties = buildJsonObject {
                put("mode", buildJsonObject {
                    put("type", "string")
                    put("enum", kotlinx.serialization.json.buildJsonArray {
                        listOf("list", "get", "search", "wait", "clear", "replay").forEach { add(it) }
                    })
                    put("description", "默认 list")
                })
                put("index", buildJsonObject { put("type", "integer"); put("description", "get/replay 的记录序号") })
                put("query", buildJsonObject { put("type", "string"); put("description", "过滤关键字（URL/body/response）") })
                put("limit", buildJsonObject { put("type", "integer"); put("description", "返回条数，默认 30") })
                put("timeout_ms", buildJsonObject { put("type", "integer"); put("description", "wait 的超时毫秒，默认 8000") })
                put("method", buildJsonObject { put("type", "string"); put("description", "replay 覆盖请求方法") })
                put("headers", buildJsonObject { put("type", "string"); put("description", "replay 覆盖 headers（JSON 对象文本）") })
                put("body", buildJsonObject { put("type", "string"); put("description", "replay 覆盖请求体") })
            },
            required = emptyList(),
        )
    },
    needsApproval = { false },
    execute = { args ->
        val o = args.jsonObject
        val msg = ensureReady(context)
        if (msg != null) listOf(UIMessagePart.Text(msg))
        else runCatching {
            val mode = o.str("mode") ?: "list"
            val limit = o.int("limit", 30).coerceIn(1, 200)
            val query = o.str("query")
            val out = when (mode) {
                "clear" -> {
                    WebAutomationStore.clearRecords()
                    buildJsonObject { put("cleared", true) }
                }
                "get" -> {
                    val idx = o.str("index")?.toIntOrNull() ?: error("get 需要 index")
                    val r = WebAutomationStore.getRecord(idx) ?: error("找不到记录 #$idx")
                    buildJsonObject {
                        put("index", r.seq); put("kind", r.kind); put("method", r.method); put("url", r.url)
                        put("status", r.status ?: -1); put("headers", r.headers.orEmpty()); put("body", r.body.orEmpty())
                        put("response", r.response.orEmpty()); put("ts", r.ts)
                    }
                }
                "search" -> {
                    val list = WebAutomationStore.snapshotRecords().filter { r ->
                        query == null || r.url.contains(query, true) || r.body.orEmpty().contains(query, true) ||
                            r.response.orEmpty().contains(query, true)
                    }.takeLast(limit)
                    buildJsonObject {
                        put("total", list.size)
                        putJsonArray("records") {
                            list.forEach { r ->
                                add(buildJsonObject {
                                    put("index", r.seq); put("method", r.method); put("url", r.url)
                                    put("status", r.status ?: -1); put("body", r.body.orEmpty().take(2000))
                                    put("response", r.response.orEmpty().take(4000))
                                })
                            }
                        }
                    }
                }
                "wait" -> {
                    val startSeq = WebAutomationStore.snapshotRecords().maxOfOrNull { it.seq } ?: -1
                    val deadline = System.currentTimeMillis() + o.int("timeout_ms", 8000).coerceIn(500, 30_000)
                    var hit: me.rerere.rikkahub.data.ai.tools.local.WebAutomationStore.NetRecord? = null
                    while (System.currentTimeMillis() < deadline) {
                        val found = WebAutomationStore.snapshotRecords().firstOrNull { r ->
                            r.seq > startSeq && (query == null || r.url.contains(query, true) ||
                                r.body.orEmpty().contains(query, true) || r.response.orEmpty().contains(query, true))
                        }
                        if (found != null) { hit = found; break }
                        kotlinx.coroutines.delay(150)
                    }
                    if (hit == null) buildJsonObject { put("timeout", true); put("query", query.orEmpty()) }
                    else buildJsonObject {
                        put("index", hit.seq); put("method", hit.method); put("url", hit.url)
                        put("status", hit.status ?: -1); put("headers", hit.headers.orEmpty()); put("body", hit.body.orEmpty())
                        put("response", hit.response.orEmpty())
                    }
                }
                "replay" -> {
                    val idx = o.str("index")?.toIntOrNull() ?: error("replay 需要 index")
                    val r = WebAutomationStore.getRecord(idx) ?: error("找不到记录 #$idx")
                    val res = unwrapJsResult(WebAutomationStore.replay(r, o.str("method"), o.str("headers"), o.str("body")))
                    buildJsonObject { put("replayed", idx); put("url", r.url); put("result", res) }
                }
                else -> {
                    val list = WebAutomationStore.snapshotRecords().takeLast(limit)
                    buildJsonObject {
                        put("total", WebAutomationStore.snapshotRecords().size)
                        putJsonArray("records") {
                            list.forEach { r ->
                                add(buildJsonObject {
                                    put("index", r.seq); put("method", r.method); put("url", r.url)
                                    put("status", r.status ?: -1); put("size", (r.body?.length ?: 0) + (r.response?.length ?: 0))
                                })
                            }
                        }
                    }
                }
            }
            listOf(UIMessagePart.Text(out.toString()))
        }.getOrElse { listOf(UIMessagePart.Text("{\"error\":\"${it.message}\"}")) }
    },
)
