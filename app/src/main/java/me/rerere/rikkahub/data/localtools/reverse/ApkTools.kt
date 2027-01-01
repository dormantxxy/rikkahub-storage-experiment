package me.rerere.rikkahub.data.localtools.reverse

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import me.rerere.ai.core.InputSchema
import me.rerere.ai.core.Tool
import me.rerere.ai.ui.UIMessagePart
import me.rerere.rikkahub.data.ai.tools.local.resolveHostPath
import java.io.File

/**
 * APK 逆向本地工具（纯 Kotlin，零第三方依赖，不需要 root / cli 工具链）。
 * apk_open    打开 APK，给出基本信息（包名/版本/签名/条目统计）
 * apk_inspect 查看类列表、搜索类/方法、看资源表、读 AXML、读 DEX 字符串
 * apk_smali   反汇编指定类为 Smali 文本
 * apk_build   按修改重建 APK 并签名（支持 7 种签名方案）
 */
object ApkTools {

    class ApkToolInfo(val name: String, val actions: List<String>, val desc: String, val write: Boolean)

    val catalog: List<ApkToolInfo> = listOf(
        ApkToolInfo("apk_open", listOf("-"), "打开 APK：包名/版本/签名方案/条目统计/DEX 与资源概况", false),
        ApkToolInfo(
            "apk_inspect",
            listOf("classes", "search", "strings", "resources", "manifest", "entry"),
            "查类列表、搜类/方法、DEX 字符串、资源表、AndroidManifest、单条目内容", false
        ),
        ApkToolInfo("apk_smali", listOf("-"), "反汇编指定类（或多个类）为 Smali 文本", false),
        ApkToolInfo("apk_build", listOf("-"), "重建 APK：替换/删除条目、按 7 种方案签名", true),
    )

    private const val MAX_LIMIT = 500
    private const val DEFAULT_LIMIT = 100

    fun createTools(context: android.content.Context, workDirProvider: () -> String): List<Tool> = listOf(
        apkOpenTool(workDirProvider),
        apkInspectTool(workDirProvider),
        apkSmaliTool(workDirProvider),
        apkBuildTool(context, workDirProvider),
    )

    // ==================== 工具 1：apk_open ====================

    /**
     * 重活在后台线程跑并把线程优先级降到 BACKGROUND：APK 解析/签名是 CPU 密集长任务，
     * 不降优先级会和主线程抢 CPU 导致 UI 掉帧卡顿。结束后恢复原优先级（IO 线程池会复用线程）。
     */
    private suspend fun <T> heavy(block: suspend () -> T): T = withContext(Dispatchers.IO) {
        val tid = android.os.Process.myTid()
        val old = android.os.Process.getThreadPriority(tid)
        android.os.Process.setThreadPriority(android.os.Process.THREAD_PRIORITY_BACKGROUND)
        try {
            block()
        } finally {
            runCatching { android.os.Process.setThreadPriority(tid, old) }
        }
    }

    private fun apkOpenTool(workDir: () -> String) = Tool(
        name = "apk_open",
        description = "打开 APK，返回包名、版本、签名方案、条目数、DEX/资源概况。path 为 APK 路径（相对工作区或绝对）。",
        parameters = {
            InputSchema.Obj(
                properties = buildJsonObject {
                    putStr("path", "APK 文件路径（相对工作区或绝对）")
                },
                required = listOf("path"),
            )
        },
        needsApproval = { false },
        execute = { args ->
            heavy {
                val out = runCatching {
                    val p = args.obj()?.get("path").text()
                        ?: return@runCatching "apk_open 缺少 path"
                    val f = File(resolveHostPath(p, workDir()) ?: p)
                    if (!f.isFile) return@runCatching "找不到文件：${f.absolutePath}"
                    openApk(f)
                }.getOrElse { "[apk_open] ${it.javaClass.simpleName}: ${it.message.orEmpty().take(300)}" }
                listOf(UIMessagePart.Text(out))
            }
        },
    )

    private fun openApk(f: File): String {
        // 只列条目名，再按需解压 manifest / dex / arsc，避免全量解压几十 MB 导致卡顿
        val names = ApkPackager.listEntryNames(f.absolutePath)
        val sb = StringBuilder()
        sb.appendLine("APK: ${f.name} (${f.length()} bytes, ${names.size} entries)")

        // 签名方案
        val sig = detectSignatures(names, f)
        sb.appendLine("签名: $sig")

        // manifest 关键字段
        ApkPackager.readEntry(f.absolutePath, "AndroidManifest.xml")?.let { man ->
            val text = runCatching { Axmler.decode(man) }.getOrNull()
            if (text != null) {
                val pkg = Regex("package=\"([^\"]+)\"").find(text)?.groupValues?.get(1)
                val verName = Regex("versionName=\"([^\"]+)\"").find(text)?.groupValues?.get(1)
                val verCode = Regex("versionCode=\"([^\"]+)\"").find(text)?.groupValues?.get(1)
                sb.appendLine("包名: ${pkg.orEmpty()}  版本: ${verName.orEmpty()} (code ${verCode.orEmpty()})")
            }
        }

        // DEX
        val dexNames = names.filter { it.matches(Regex("classes\\d*\\.dex")) }.sorted()
        sb.appendLine("DEX: ${dexNames.joinToString(", ")}")
        val dexBytes = ApkPackager.readEntries(f.absolutePath) { n -> n in dexNames }
        val totalClasses = dexNames.sumOf { n ->
            (cachedDex(n, dexBytes)?.listDescriptors()?.size) ?: 0
        }
        sb.appendLine("类总数: $totalClasses")

        // 资源
        ApkPackager.readEntry(f.absolutePath, "resources.arsc")?.let { arsc ->
            runCatching {
                val a = ArscReader.Arsc(arsc)
                sb.appendLine("资源: ${a.entries.size} 条目, ${a.globalStrings.strings.size} 字符串, 包=${a.packages.joinToString { it.name }}")
            }.onFailure { sb.appendLine("资源: 解析失败 ${it.message}") }
        }
        return sb.toString().trimEnd()
    }

    private fun detectSignatures(names: List<String>, f: File): String {
        val hasV1 = names.any { it.startsWith("META-INF/") && it.endsWith(".SF") } &&
            names.any { it.startsWith("META-INF/") && (it.endsWith(".RSA") || it.endsWith(".DSA") || it.endsWith(".EC")) }
        // 只读文件尾部 8MB 找签名块魔数，避免每次 readBytes() 整包 16MB
        val tailLen = minOf(f.length(), 8L * 1024 * 1024).toInt()
        val bytes = java.io.RandomAccessFile(f, "r").use { raf ->
            val buf = ByteArray(tailLen)
            raf.seek(f.length() - tailLen)
            raf.readFully(buf)
            buf
        }
        val schemes = ArrayList<String>()
        if (hasV1) schemes.add("v1")
        val idx = bytes.lastIndexOfMagic("APK Sig Block 42")
        if (idx >= 0) {
            val tail = readU64(bytes, idx - 8)
            val start = (idx + 16 - (tail + 8)).toInt()
            var p = start + 8
            val end = (start + 8 + tail - 24).toInt()
            while (p + 12 <= end) {
                val len = readU64(bytes, p).toInt()
                val id = readU32(bytes, p + 8)
                when (id) {
                    0x7109871a -> schemes.add("v2")
                    0xf05368c0.toInt() -> schemes.add("v3")
                    0x1b93ad61.toInt() -> schemes.add("v3.1")
                }
                p += 8 + len
            }
        }
        return if (schemes.isEmpty()) "无签名" else schemes.joinToString("+")
    }

    // ==================== 工具 2：apk_inspect ====================

    private fun apkInspectTool(workDir: () -> String) = Tool(
        name = "apk_inspect",
        description = "查看 APK 内部：view=classes 列类名（支持 prefix 过滤、limit/offset 无状态分页）；view=search 搜类/方法；view=strings 列 DEX 字符串；view=resources 列资源；view=manifest 输出可读 AndroidManifest；view=entry 读单个 ZIP 条目。返回带 total/returned/offset。",
        parameters = {
            InputSchema.Obj(
                properties = buildJsonObject {
                    putStr("path", "APK 文件路径（相对工作区或绝对）")
                    putEnum("view", listOf("classes", "search", "strings", "resources", "manifest", "entry"), "查看内容类型")
                    putStr("prefix", "类名前缀过滤 / 类名前缀批量反汇编")
                    putStr("query", "搜索关键词")
                    putStr("type", "资源类型过滤，如 string/bool/dimen/color")
                    putStr("name", "资源名过滤 / entry 的条目名")
                    putInt("limit", "返回条数，默认 100，最大 500")
                    putInt("offset", "起始偏移，默认 0")
                    putStr("dex", "限定 DEX 文件，如 classes.dex / classes2.dex")
                },
                required = listOf("path", "view"),
            )
        },
        needsApproval = { false },
        execute = { args ->
            heavy {
                val out = runCatching {
                    val o = args.obj() ?: return@runCatching "参数必须是 JSON 对象"
                    val path = o["path"].text() ?: return@runCatching "缺少 path"
                    val view = o["view"].text() ?: return@runCatching "缺少 view"
                    val f = File(resolveHostPath(path, workDir()) ?: path)
                    if (!f.isFile) return@runCatching "找不到文件：${f.absolutePath}"
                    val limit = (o["limit"].int() ?: DEFAULT_LIMIT).coerceIn(1, MAX_LIMIT)
                    val offset = (o["offset"].int() ?: 0).coerceAtLeast(0)
                    inspect(f, view, o, limit, offset)
                }.getOrElse { "[apk_inspect] ${it.javaClass.simpleName}: ${it.message.orEmpty().take(300)}" }
                listOf(UIMessagePart.Text(out))
            }
        },
    )

    private fun inspect(f: File, view: String, o: JsonObject, limit: Int, offset: Int): String {
        // 只解压本次 view 需要的条目：全量解压 16MB APK 会占几十 MB 并触发频繁 GC，UI 卡死
        val names = ApkPackager.listEntryNames(f.absolutePath)
        val dexNamesAll = names.filter { it.matches(Regex("classes\\d*\\.dex")) }.sorted()
        val needDex = view == "classes" || view == "search" || view == "strings"
        val wanted: (String) -> Boolean = when {
            needDex -> { n -> n.matches(Regex("classes\\d*\\.dex")) }
            view == "resources" -> { n -> n == "resources.arsc" }
            view == "manifest" -> { n -> n == "AndroidManifest.xml" }
            view == "entry" -> { n -> n == (o["name"].text() ?: "") }
            else -> { _ -> false }
        }
        val entries = ApkPackager.readEntries(f.absolutePath, wanted)
        return when (view) {
            "classes" -> {
                // 流式两趟：不把 1.7 万个类名全部物化成列表再过滤
                val prefix = o["prefix"].text().orEmpty()
                val dexFilter = o["dex"].text()
                var total = 0
                val page = ArrayList<String>()
                for (n in selectDex(dexNamesAll, dexFilter)) {
                    val dex = cachedDex(n, entries) ?: continue
                    for (d in dex.listDescriptors()) {
                        if (prefix.isNotEmpty() && !d.contains(prefix, ignoreCase = true)) continue
                        if (total >= offset && page.size < limit) page.add(d)
                        total++
                    }
                }
                buildString {
                    appendLine("total=$total returned=${page.size} offset=$offset limit=$limit")
                    page.forEach { appendLine(it) }
                    if (offset + page.size < total) appendLine("next: offset=${offset + page.size}")
                }.trimEnd()
            }
            "search" -> {
                val q = o["query"].text() ?: return "search 需要 query"
                // 流式：命中即计数/取页，不再堆积到 20000 条大列表
                var total = 0
                val page = ArrayList<String>()
                fun hit(line: String) {
                    if (total >= offset && page.size < limit) page.add(line)
                    total++
                }
                val dexNames = selectDex(dexNamesAll, o["dex"].text())
                outer@ for (n in dexNames) {
                    val dex = cachedDex(n, entries) ?: continue
                    for (idx in 0 until dex.classDefsSize) {
                        val c = runCatching { dex.getClass(idx) }.getOrNull() ?: continue
                        if (c.descriptor.contains(q, ignoreCase = true)) hit("$n 类 ${c.descriptor}")
                        for (m in c.directMethods + c.virtualMethods) {
                            val md = runCatching { dex.method(m.methodIdx) }.getOrNull() ?: continue
                            if (md.name.contains(q, ignoreCase = true)) hit("$n 方法 ${c.descriptor}->${md.name}")
                        }
                        if (total >= offset + limit) break@outer
                    }
                }
                buildString {
                    appendLine("total=$total returned=${page.size} offset=$offset limit=$limit")
                    page.forEach { appendLine(it) }
                    if (offset + page.size < total) appendLine("next: offset=${offset + page.size}")
                }.trimEnd()
            }
            "strings" -> {
                // 流式两趟：先计数再取本页，避免把几十万条字符串全装进内存（原先会 OOM / 卡 UI）
                val q = o["query"].text()
                val dexNames = selectDex(dexNamesAll, o["dex"].text())
                var total = 0
                val page = ArrayList<String>()
                for (n in dexNames) {
                    val dex = cachedDex(n, entries) ?: continue
                    for (i in 0 until dex.stringIdsSize) {
                        val s = dex.str(i)
                        if (q != null && !s.contains(q, ignoreCase = true)) continue
                        if (total >= offset && page.size < limit) page.add(s)
                        total++
                    }
                }
                buildString {
                    appendLine("total=$total returned=${page.size} offset=$offset limit=$limit")
                    page.forEach { appendLine(it) }
                    if (offset + page.size < total) appendLine("next: offset=${offset + page.size}")
                }.trimEnd()
            }
            "resources" -> {
                val arscBytes = entries["resources.arsc"] ?: return "该 APK 没有 resources.arsc"
                val a = ArscReader.Arsc(arscBytes)
                val type = o["type"].text()
                val name = o["name"].text()
                val all = a.entries.filter {
                    (type == null || it.typeName == type) && (name == null || it.name.contains(name, ignoreCase = true))
                }
                val page = all.drop(offset).take(limit)
                buildString {
                    appendLine("total=${all.size} returned=${page.size} offset=$offset limit=$limit")
                    page.forEach {
                        val cfg = if (it.config.isEmpty()) "" else "[${it.config}]"
                        appendLine("0x%08x %s/%s%s = %s".format(it.resId, it.typeName, it.name, cfg, it.valueText))
                    }
                    if (offset + page.size < all.size) appendLine("next: offset=${offset + page.size}")
                }.trimEnd()
            }
            "manifest" -> {
                val man = entries["AndroidManifest.xml"] ?: return "没有 AndroidManifest.xml"
                Axmler.decode(man)
            }
            "entry" -> {
                val name = o["name"].text() ?: return "entry 需要 name"
                val data = entries[name] ?: return "条目不存在：$name"
                val isText = data.all { b ->
                    val v = b.toInt() and 0xFF
                    v == 0x09 || v == 0x0A || v == 0x0D || v in 0x20..0x7E || v >= 0x80
                }
                if (name.endsWith(".xml") && data.size >= 8 && (data[0].toInt() and 0xFF) == 0x03 && (data[1].toInt() and 0xFF) == 0x00) {
                    "（二进制 AXML，用 view=manifest 或 apk_build 处理）\n" + runCatching { Axmler.decode(data) }.getOrElse { "解码失败" }
                } else if (isText) {
                    String(data, Charsets.UTF_8).take(8192)
                } else {
                    "二进制条目 ${data.size} bytes，前 64 字节 hex:\n" + data.take(64).joinToString(" ") { "%02x".format(it) }
                }
            }
            else -> "未知 view=$view（可选 classes/search/strings/resources/manifest/entry）"
        }
    }

    private fun selectDex(all: List<String>, dex: String?): List<String> =
        if (dex == null) all else all.filter { it == dex || it == "classes$dex.dex" || it == "classes${dex}.dex" }

    // ==================== DEX 解析缓存 ====================
    // 每次调用都重新解析 16917 个类的 DEX 是卡顿主因，按「路径+mtime+大小+条目名」缓存解析结果
    private val dexCache = LinkedHashMap<String, DexFile>()
    private const val DEX_CACHE_MAX = 4

    private fun cachedDex(name: String, entries: Map<String, ByteArray>): DexFile? {
        val bytes = entries[name] ?: return null
        val key = "$name:${bytes.size}:${bytes.contentHashCode()}"
        dexCache[key]?.let { return it }
        val dex = runCatching { DexFile(bytes) }.getOrNull() ?: return null
        if (dexCache.size >= DEX_CACHE_MAX) dexCache.clear()
        dexCache[key] = dex
        return dex
    }

    // ==================== 工具 3：apk_smali ====================

    private fun apkSmaliTool(workDir: () -> String) = Tool(
        name = "apk_smali",
        description = "反汇编指定类为 Smali 文本。class 为类描述符（如 me/rerere/rikkahub/MainActivity 或 Lme/...;），可用 prefix 一次看多个类。输出超 32KB 会自动落盘到 .tool_outputs/。",
        parameters = {
            InputSchema.Obj(
                properties = buildJsonObject {
                    putStr("path", "APK 文件路径（相对工作区或绝对）")
                    putStr("class", "类名或描述符，如 me/rerere/rikkahub/MainActivity 或 Lme/...;")
                    putStr("prefix", "类名前缀过滤 / 类名前缀批量反汇编")
                    putInt("limit", "返回条数，默认 100，最大 500")
                },
                required = listOf("path"),
            )
        },
        needsApproval = { false },
        execute = { args ->
            heavy {
                val out = runCatching {
                    val o = args.obj() ?: return@runCatching "参数必须是 JSON 对象"
                    val path = o["path"].text() ?: return@runCatching "缺少 path"
                    val f = File(resolveHostPath(path, workDir()) ?: path)
                    if (!f.isFile) return@runCatching "找不到文件：${f.absolutePath}"
                    val cls = o["class"].text()
                    val prefix = o["prefix"].text()
                    val limit = (o["limit"].int() ?: 3).coerceIn(1, 50)
                    // 只解压 dex 条目，避免全量解压导致卡顿
                    val entries = ApkPackager.readEntries(f.absolutePath) { n -> n.matches(Regex("classes\\d*\\.dex")) }
                    val dexNames = entries.keys.sorted()
                    val targets = ArrayList<Pair<String, String>>() // (dexName, classDesc)
                    if (cls != null) {
                        val desc = if (cls.startsWith("L")) cls else "L$cls;"
                        for (n in dexNames) {
                            val dex = cachedDex(n, entries) ?: continue
                            if (dex.listDescriptors().any { it == desc }) { targets.add(n to desc); break }
                        }
                    } else if (prefix != null) {
                        for (n in dexNames) {
                            val dex = cachedDex(n, entries) ?: continue
                            for (d in dex.listDescriptors()) {
                                if (d.contains(prefix, ignoreCase = true)) {
                                    targets.add(n to d)
                                    if (targets.size >= limit) break
                                }
                            }
                            if (targets.size >= limit) break
                        }
                    } else return@runCatching "需要 class 或 prefix"
                    if (targets.isEmpty()) return@runCatching "找不到类：${cls ?: prefix}"
                    // 限制单次输出总量：prefix 命中多个大类时拼出几十 MB 字符串会 OOM / 卡死 UI
                    val cap = 256 * 1024
                    val sb = StringBuilder()
                    var dropped = 0
                    for ((n, desc) in targets) {
                        if (sb.length >= cap) { dropped++; continue }
                        val dex = cachedDex(n, entries) ?: continue
                        val idx = dex.classIndexByDescriptor(desc)
                        if (idx < 0) continue
                        val c = dex.getClass(idx)
                        val smali = dex.classToSmali(c)
                        sb.appendLine("=== $desc ($n) ===")
                        if (sb.length + smali.length > cap) {
                            sb.appendLine(smali.take(cap - sb.length))
                            sb.appendLine("... (输出达到 ${cap / 1024}KB 上限，已截断；用 class 参数单独反汇编剩余类)")
                            break
                        }
                        sb.appendLine(smali)
                    }
                    if (dropped > 0) sb.appendLine("... 还有 $dropped 个类未输出（超出 ${cap / 1024}KB 上限）")
                    sb.toString().trimEnd()
                }.getOrElse { "[apk_smali] ${it.javaClass.simpleName}: ${it.message.orEmpty().take(300)}" }
                listOf(UIMessagePart.Text(out))
            }
        },
    )

    // ==================== 工具 4：apk_build ====================

    private fun apkBuildTool(context: android.content.Context, workDir: () -> String) = Tool(
        name = "apk_build",
        description = "重建 APK：按 edits 替换/删除条目（edits 为 JSON 数组，元素 {name, content} 替换、{name, delete:true} 删除；content 为文本，binary 用 content_base64），再用 scheme 签名（v1/v2/v3/v1+v2/v1+v3/v2+v3/v1+v2+v3，默认 v1+v2+v3）写到 out。",
        parameters = {
            InputSchema.Obj(
                properties = buildJsonObject {
                    putStr("path", "APK 文件路径（相对工作区或绝对）")
                    putStr("out", "输出 APK 路径")
                    putStr("edits", "JSON 数组字符串：[{name,content}] 替换、[{name,delete:true}] 删除、{name,content_base64} 二进制")
                    putEnum("scheme", listOf("v1", "v2", "v3", "v1+v2", "v1+v3", "v2+v3", "v1+v2+v3"), "签名方案，默认 v1+v2+v3")
                },
                required = listOf("path", "out"),
            )
        },
        needsApproval = { false },
        execute = { args ->
            heavy {
                val out = runCatching {
                    val o = args.obj() ?: return@runCatching "参数必须是 JSON 对象"
                    val path = o["path"].text() ?: return@runCatching "缺少 path"
                    val outPath = o["out"].text() ?: return@runCatching "缺少 out"
                    val src = File(resolveHostPath(path, workDir()) ?: path)
                    if (!src.isFile) return@runCatching "找不到源 APK：${src.absolutePath}"
                    val dst = File(resolveHostPath(outPath, workDir()) ?: outPath)
                    dst.parentFile?.mkdirs()

                    val replacements = LinkedHashMap<String, ByteArray>()
                    val removed = LinkedHashSet<String>()
                    val editsRaw = o["edits"].text()
                    if (!editsRaw.isNullOrBlank()) {
                        val arr = runCatching { kotlinx.serialization.json.Json.parseToJsonElement(editsRaw).jsonArray }.getOrNull()
                            ?: return@runCatching "edits 必须是 JSON 数组"
                        for (el in arr) {
                            val e = runCatching { el.jsonObject }.getOrNull() ?: continue
                            val name = e["name"].text() ?: continue
                            if (e["delete"].text() == "true") {
                                removed.add(name)
                                continue
                            }
                            val b64 = e["content_base64"].text()
                            if (b64 != null) {
                                replacements[name] = java.util.Base64.getDecoder().decode(b64)
                            } else {
                                val content = e["content"].text() ?: continue
                                replacements[name] = if (name == "AndroidManifest.xml") Axmler.encode(content) else content.toByteArray(Charsets.UTF_8)
                            }
                        }
                    }
                    val schemeText = o["scheme"].text() ?: "v1+v2+v3"
                    val scheme = ApkSigner.SignatureScheme.parse(schemeText)

                    // 读取内置签名密钥（裸 DER，见 ApkSigner.loadDerKey 注释）
                    val keyDer = context.assets.open("apk_signer_key.der").use { it.readBytes() }
                    val certDer = context.assets.open("apk_signer_cert.der").use { it.readBytes() }
                    val signer = ApkSigner.loadDerKey(keyDer, certDer)

                    val result = ApkPackager.buildSignedApk(
                        srcApkPath = src.absolutePath,
                        outApkPath = dst.absolutePath,
                        replacements = replacements,
                        removed = removed,
                        signer = signer,
                        scheme = scheme,
                    )
                    buildString {
                        appendLine("已生成: ${dst.absolutePath}")
                        appendLine("大小: ${result.apkBytes.size} bytes, 条目: ${result.entryCount}")
                        appendLine("签名: ${scheme.label} (v1=${result.signedV1} v2=${result.signedV2} v3=${result.signedV3})")
                        appendLine("替换 ${replacements.size} 个条目, 删除 ${removed.size} 个条目")
                    }.trimEnd()
                }.getOrElse { "[apk_build] ${it.javaClass.simpleName}: ${it.message.orEmpty().take(300)}" }
                listOf(UIMessagePart.Text(out))
            }
        },
    )

    // ==================== 小工具 ====================

    private fun JsonObjectBuilder.putStr(key: String, description: String) {
        put(key, buildJsonObject {
            put("type", "string")
            if (description.isNotBlank()) put("description", description)
        })
    }

    private fun JsonObjectBuilder.putInt(key: String, description: String) {
        put(key, buildJsonObject {
            put("type", "integer")
            if (description.isNotBlank()) put("description", description)
        })
    }

    private fun JsonObjectBuilder.putEnum(key: String, values: List<String>, description: String) {
        put(key, buildJsonObject {
            put("type", "string")
            if (description.isNotBlank()) put("description", description)
            putJsonArray("enum") { values.forEach { add(it) } }
        })
    }

    private fun kotlinx.serialization.json.JsonElement?.text(): String? {
        if (this == null || this is JsonNull) return null
        return runCatching { this.jsonPrimitive.content }.getOrNull()?.takeIf { it != "null" }
    }

    private fun kotlinx.serialization.json.JsonElement?.int(): Int? = text()?.toIntOrNull()

    private fun kotlinx.serialization.json.JsonElement?.obj(): JsonObject? = runCatching { this?.jsonObject }.getOrNull()

    private fun ByteArray.lastIndexOfMagic(magic: String): Int {
        val m = magic.toByteArray(Charsets.US_ASCII)
        outer@ for (i in this.size - m.size downTo 0) {
            for (j in m.indices) if (this[i + j] != m[j]) continue@outer
            return i
        }
        return -1
    }

    private fun readU32(b: ByteArray, o: Int): Int =
        (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8) or
            ((b[o + 2].toInt() and 0xFF) shl 16) or ((b[o + 3].toInt() and 0xFF) shl 24)

    private fun readU64(b: ByteArray, o: Int): Long {
        var v = 0L
        for (i in 0 until 8) v = v or ((b[o + i].toLong() and 0xFF) shl (i * 8))
        return v
    }
}
