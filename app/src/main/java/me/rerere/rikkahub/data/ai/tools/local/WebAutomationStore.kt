package me.rerere.rikkahub.data.ai.tools.local

import android.annotation.SuppressLint
import android.os.Handler
import android.os.Looper
import android.webkit.ConsoleMessage
import android.webkit.WebChromeClient
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import android.content.Context
import android.webkit.JavascriptInterface
import android.webkit.WebView
import android.webkit.WebViewClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import java.util.ArrayDeque
import kotlin.coroutines.resume

/**
 * 后台托管 WebView 单例。
 * - WebView 由 Application context 创建，模型工具随时可操作，不要求页面置顶
 * - 用户打开 Screen.WebView() 时 attach 这个实例显示、登录；返回时只 detach 不 destroy
 * - 请求日志 / console 日志在内存环形缓冲，人机共用
 */
object WebAutomationStore {
    private const val MAX_RECORDS = 200
    private const val MAX_BODY = 65536

    data class NetRecord(
        val seq: Int,
        val kind: String,
        val method: String,
        val url: String,
        val headers: String?,
        val body: String?,
        val status: Int?,
        val response: String?,
        val ts: Long,
    )

    private var webView: WebView? = null
    private var seq = 0
    private val records = ArrayDeque<NetRecord>()
    private val console = ArrayDeque<String>()

    /** 当前 UA 模式：mobile / desktop / custom */
    @Volatile
    var uaMode: String = "mobile"
        private set

    @Volatile
    var customUa: String = ""

    var currentUrlState by mutableStateOf<String?>(null)
        private set
    var pageTitleState by mutableStateOf<String?>(null)
        private set
    var canGoBackState by mutableStateOf(false)
        private set
    var canGoForwardState by mutableStateOf(false)
        private set
    var consoleLines by mutableStateOf<List<String>>(emptyList())
        private set

    private val mainHandler = Handler(Looper.getMainLooper())

    val mobileUa: String =
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36"

    val desktopUa: String =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

    fun currentUa(): String = when (uaMode) {
        "desktop" -> desktopUa
        "custom" -> customUa.ifBlank { mobileUa }
        else -> mobileUa
    }

    /** 把 Kotlin 字符串转成合法的 JS 字符串字面量（Android org.json 没有 JSONObject.quote）。 */
    private fun jsStr(v: String): String {
        val sb = StringBuilder("\"")
        for (ch in v) when (ch) {
            '\\' -> sb.append("\\\\")
            '"' -> sb.append("\\\"")
            '\n' -> sb.append("\\n")
            '\r' -> sb.append("\\r")
            '\t' -> sb.append("\\t")
            else -> if (ch.code < 0x20) sb.append("\\u%04x".format(ch.code)) else sb.append(ch)
        }
        return sb.append('"').toString()
    }

    /** 回收策略：无页面 attach 且空闲超过 5 分钟自动 destroy，释放 WebView 的几十 MB 内存。 */
    private val idleMs = 5 * 60 * 1000L
    private var attached = false
    private var lastActiveMs = System.currentTimeMillis()
    private val idleRunnable = Runnable { checkIdleRelease() }

    fun touch() {
        lastActiveMs = System.currentTimeMillis()
        scheduleIdle()
    }

    fun setAttached(value: Boolean) {
        attached = value
        touch()
    }

    private fun scheduleIdle() {
        mainHandler.removeCallbacks(idleRunnable)
        mainHandler.postDelayed(idleRunnable, idleMs)
    }

    private fun checkIdleRelease() {
        if (attached) return
        if (System.currentTimeMillis() - lastActiveMs < idleMs) {
            scheduleIdle()
            return
        }
        release()
    }

    /** 手动或空闲回收：destroy WebView、清空日志与状态；Cookie/localStorage 仍保留在应用数据目录。 */
    fun release() {
        mainHandler.removeCallbacks(idleRunnable)
        mainHandler.post {
            val wv = synchronized(this) {
                val cur = webView
                webView = null
                cur
            }
            wv?.runCatching {
                removeJavascriptInterface(WebInjection.BRIDGE_NAME)
                stopLoading()
                loadUrl("about:blank")
                clearHistory()
                removeAllViews()
                destroy()
            }
            clearRecords()
            currentUrlState = null
            pageTitleState = null
            canGoBackState = false
            canGoForwardState = false
        }
    }

    fun isReady(): Boolean = webView != null

    fun currentUrl(): String? = currentUrlState

    @SuppressLint("SetJavaScriptEnabled", "JavascriptInterface")
    fun ensure(context: Context): WebView = synchronized(this) {
        webView?.let { return it }
        val app = context.applicationContext
        val wv = WebView(app).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowContentAccess = true
            settings.useWideViewPort = true
            settings.loadWithOverviewMode = true
            settings.userAgentString = currentUa()
        }
        wv.addJavascriptInterface(Bridge(), WebInjection.BRIDGE_NAME)
        wv.webViewClient = object : WebViewClient() {
            override fun onPageStarted(view: WebView?, url: String?, favicon: android.graphics.Bitmap?) {
                super.onPageStarted(view, url, favicon)
                syncFrom(view, url)
                runCatching { view?.evaluateJavascript(WebInjection.HOOK_JS, null) }
            }
            override fun onPageFinished(view: WebView?, url: String?) {
                super.onPageFinished(view, url)
                syncFrom(view, url)
                runCatching { view?.evaluateJavascript(WebInjection.HOOK_JS, null) }
            }
        }
        wv.webChromeClient = object : WebChromeClient() {
            override fun onConsoleMessage(message: ConsoleMessage): Boolean {
                addConsole("[${message.messageLevel().name}] ${message.message()} (${message.sourceId()}:${message.lineNumber()})")
                return true
            }
        }
        webView = wv
        wv.evaluateJavascript(WebInjection.HOOK_JS, null)
        lastActiveMs = System.currentTimeMillis()
        scheduleIdle()
        wv
    }

    /** 提供给 Screen.WebView attach 显示；返回同一个实例。 */
    fun attach(context: Context): WebView = ensure(context).also { setAttached(true) }

    /** 页面退出时只 detach，不 destroy，模型继续可操作。 */
    fun detach(wv: WebView) {
        setAttached(false)
        touch()
        runCatching {
            wv.parent?.let { p ->
                @Suppress("UNCHECKED_CAST")
                (p as? android.view.ViewGroup)?.removeView(wv)
            }
        }
    }

    fun setUa(mode: String, custom: String? = null) {
        touch()
        uaMode = when (mode.lowercase()) {
            "desktop", "pc" -> "desktop"
            "custom" -> "custom"
            else -> "mobile"
        }
        if (custom != null) customUa = custom
        webView?.settings?.userAgentString = currentUa()
        if (webView?.url?.let { it.isNotBlank() && it != "about:blank" } == true) {
            webView?.reload()
        }
    }

    private fun syncFrom(view: WebView?, url: String?) {
        currentUrlState = url ?: view?.url
        pageTitleState = view?.title
        canGoBackState = view?.canGoBack() == true
        canGoForwardState = view?.canGoForward() == true
    }

    private fun addConsole(line: String) {
        val post: () -> Unit = {
            val list = (consoleLines + line.take(2000)).takeLast(64)
            consoleLines = list
            synchronized(console) {
                console.clear(); console.addAll(list)
            }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) post() else mainHandler.post(post)
    }

    fun clearRecords() {
        synchronized(records) { records.clear() }
        synchronized(console) { console.clear() }
        consoleLines = emptyList()
        seq = 0
    }

    fun snapshotRecords(): List<NetRecord> = synchronized(records) { records.toList() }
    fun getRecord(index: Int): NetRecord? = synchronized(records) { records.firstOrNull { it.seq == index } }
    fun snapshotConsole(): List<String> = synchronized(console) { console.toList() }

    /** 在页面上下文执行 JS，10 秒超时，结果截断 64KB。 */
    suspend fun evalJs(code: String): String = withContext(Dispatchers.Main) {
        touch()
        val wv = webView ?: throw IllegalStateException("后台浏览器未初始化")
        withTimeout(10_000) {
            suspendCancellableCoroutine { cont ->
                runCatching {
                    wv.evaluateJavascript(code) { value ->
                        if (cont.isActive) cont.resume(value ?: "null")
                    }
                }.onFailure { if (cont.isActive) cont.resume("\"error: ${it.message}\"") }
            }
        }.take(MAX_BODY)
    }

    /** 执行注入的 DOM 操作函数。 */
    suspend fun act(action: String, opt: JSONObject): String {
        val js = "window.__rhAct(${jsStr(action)}, $opt)"
        return evalJs(js)
    }

    suspend fun snapshot(maxElements: Int): String = evalJs("window.__rhSnapshot($maxElements)")

    /** 按当前页面 URL 重放一条已捕获的请求（带当前 WebView Cookie）。 */
    suspend fun replay(record: NetRecord, method: String?, headers: String?, body: String?): String {
        val m = method ?: record.method
        val h = headers ?: record.headers.orEmpty()
        val b = body ?: record.body.orEmpty()
        val js = """
            (function(){
              var h = ${jsStr(h)}; try { h = JSON.parse(h); } catch(e) { h = {}; }
              var init = {method:${jsStr(m)}, headers:h, credentials:'include'};
              if (${jsStr(m)}.toUpperCase() !== 'GET' && ${jsStr(m)}.toUpperCase() !== 'HEAD') init.body = ${jsStr(b)};
              return fetch(${jsStr(record.url)}, init).then(function(r){
                return r.text().then(function(t){ return JSON.stringify({status:r.status, body:t.slice(0,65536)}); });
              }).catch(function(e){ return JSON.stringify({error:String(e)}); });
            })()
        """.trimIndent()
        return evalJs(js)
    }

    private class Bridge {
        @JavascriptInterface
        fun record(json: String) {
            try {
                val o = JSONObject(json)
                val r = NetRecord(
                    seq = seq++,
                    kind = o.optString("kind"),
                    method = o.optString("method"),
                    url = o.optString("url"),
                    headers = o.optString("headers").takeIf { it != "null" && it.isNotBlank() },
                    body = o.optString("body").takeIf { it != "null" && it.isNotBlank() },
                    status = if (o.has("status") && !o.isNull("status")) o.getInt("status") else null,
                    response = o.optString("response").takeIf { it != "null" && it.isNotBlank() },
                    ts = o.optLong("ts"),
                )
                synchronized(records) {
                    records.addLast(r)
                    while (records.size > MAX_RECORDS) records.removeFirst()
                }
            } catch (_: Exception) {}
        }

        @JavascriptInterface
        fun console(line: String) {
            synchronized(console) {
                console.addLast(line.take(2000))
                while (console.size > 64) console.removeFirst()
            }
        }
    }
}
