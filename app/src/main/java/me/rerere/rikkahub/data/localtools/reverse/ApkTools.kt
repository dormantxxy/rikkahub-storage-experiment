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
        ApkToolInfo("arsc_edit", listOf("-"), "修改 resources.arsc 中的简单资源值（bool/int/color/dimen/已有字符串）", true),
    )

    private const val MAX_LIMIT = 500
    private const val DEFAULT_LIMIT = 100

    fun createTools(context: android.content.Context, workDirProvider: () -> String): List<Tool> = listOf(
        apkOpenTool(workDirProvider),
        apkInspectTool(workDirProvider),
        apkSmaliTool(workDirProvider),
        apkBuildTool(context, workDirProvider),
        arscEditTool(context, workDirProvider),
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
            // 工具调用结束即回收 DEX 缓存，避免十几 MB 的 DEX 字节长期驻留堆里
            runCatching { clearDexCache() }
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
        // 逐个 DEX 取，不一次性把全部 dex 解压进堆（大 APK 有十几个 dex）。
        // 只读 header 里的 classDefsSize，不碰 listDescriptors()——那会 lazy 构建 1.7 万条描述符字符串
        val totalClasses = dexNames.sumOf { n ->
            dexOf(f, n)?.classDefsSize ?: 0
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
        description = "查看 APK 内部：view=classes 列类名（prefix 过滤、limit/offset 分页）；view=search 搜类/方法；view=strings 列 DEX 字符串；view=resources 列资源；view=manifest 输出可读 AndroidManifest；view=entry 读单条目（大文件只读开头）。返回 total/returned/offset。",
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
        // 只解压本次 view 真正要的单个条目。
        // classes/search/strings 的 dex 走 dexOf 按需读；entry 走 readEntryHead 只读开头（大条目不能整块进堆）
        val wanted: (String) -> Boolean = when (view) {
            "resources" -> { n -> n == "resources.arsc" }
            "manifest" -> { n -> n == "AndroidManifest.xml" }
            else -> { _ -> false }
        }
        val entries: Map<String, ByteArray> = if (view == "resources" || view == "manifest") {
            ApkPackager.readEntries(f.absolutePath, wanted)
        } else emptyMap()
        return when (view) {
            "classes" -> {
                // 流式两趟：不把 1.7 万个类名全部物化成列表再过滤
                val prefix = o["prefix"].text().orEmpty()
                val dexFilter = o["dex"].text()
                var total = 0
                val page = ArrayList<String>()
                for (n in selectDex(dexNamesAll, dexFilter)) {
                    val dex = dexOf(f, n) ?: continue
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
                var hasMore = false
                fun hit(line: String) {
                    if (total >= offset && page.size < limit) page.add(line)
                    total++
                }
                val dexNames = selectDex(dexNamesAll, o["dex"].text())
                outer@ for (n in dexNames) {
                    val dex = dexOf(f, n) ?: continue
                    for (idx in 0 until dex.classDefsSize) {
                        // 只取描述符与方法下标，不解析方法体：完整 getClass 会把 1.7 万个类的指令全解析出来导致 OOM
                        val (desc, methodIdx) = runCatching { dex.classSummary(idx) }.getOrNull() ?: continue
                        if (desc.contains(q, ignoreCase = true)) {
                            hit("$n 类 $desc")
                            if (total > offset + limit) { hasMore = true; break@outer }
                        }
                        for (mi in methodIdx) {
                            val md = runCatching { dex.method(mi) }.getOrNull() ?: continue
                            if (md.name.contains(q, ignoreCase = true)) {
                                hit("$n 方法 $desc->${md.name}")
                                // 多扫到 1 条才停，用来确认后面确实还有命中（不会凭空给出空 next）
                                if (total > offset + limit) { hasMore = true; break@outer }
                            }
                        }
                    }
                }
                buildString {
                    appendLine("total=$total returned=${page.size} offset=$offset limit=$limit" + if (hasMore) " (至少)" else "")
                    page.forEach { appendLine(it) }
                    if (hasMore) appendLine("next: offset=${offset + page.size}")
                }.trimEnd()
            }
            "strings" -> {
                // 流式两趟：先计数再取本页，避免把几十万条字符串全装进内存（原先会 OOM / 卡 UI）
                val q = o["query"].text()
                val dexNames = selectDex(dexNamesAll, o["dex"].text())
                var total = 0
                val page = ArrayList<String>()
                for (n in dexNames) {
                    val dex = dexOf(f, n) ?: continue
                    if (q == null) {
                        // 无过滤条件：总数就是 stringIdsSize，只解码本页那几条，
                        // 不用把十几万条字符串全解码一遍（解码是热点操作）
                        val base = total
                        val cnt = dex.stringIdsSize
                        for (i in 0 until cnt) {
                            val g = base + i
                            if (g >= offset && page.size < limit) page.add(dex.str(i))
                        }
                        total += cnt
                    } else {
                        for (i in 0 until dex.stringIdsSize) {
                            val s = dex.str(i)
                            if (!s.contains(q, ignoreCase = true)) continue
                            if (total >= offset && page.size < limit) page.add(s)
                            total++
                        }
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
                // 大条目只读开头：读一个 50MB 的 lib.so 整块进堆没意义，预览只要前几 KB
                val headLimit = 64 * 1024
                val head = entries[name]?.let { it to it.size.toLong() }
                    ?: ApkPackager.readEntryHead(f.absolutePath, name, headLimit)
                    ?: return "条目不存在：$name"
                val (data, fullSize) = head
                val isText = data.all { b ->
                    val v = b.toInt() and 0xFF
                    v == 0x09 || v == 0x0A || v == 0x0D || v in 0x20..0x7E || v >= 0x80
                }
                val truncated = fullSize > data.size
                if (name.endsWith(".xml") && data.size >= 8 && (data[0].toInt() and 0xFF) == 0x03 && (data[1].toInt() and 0xFF) == 0x00) {
                    if (truncated) "二进制 AXML 共 $fullSize bytes，超过预览上限，用 view=manifest 看完整解码"
                    else "（二进制 AXML，用 view=manifest 或 apk_build 处理）\n" + runCatching { Axmler.decode(data) }.getOrElse { "解码失败" }
                } else if (isText) {
                    String(data, Charsets.UTF_8).take(8192) + if (truncated) "\n… (共 $fullSize bytes，仅显示开头)" else ""
                } else {
                    "二进制条目 $fullSize bytes，前 64 字节 hex:\n" + data.take(64).joinToString(" ") { "%02x".format(it) }
                }
            }
            else -> "未知 view=$view（可选 classes/search/strings/resources/manifest/entry）"
        }
    }

    private fun selectDex(all: List<String>, dex: String?): List<String> =
        if (dex == null) all else all.filter { it == dex || it == "classes$dex.dex" || it == "classes${dex}.dex" }

    // ==================== DEX 解析缓存 ====================
    // 一次工具调用内复用 DEX 解析结果，调用结束由 heavy 的 finally 回收，不在进程里长期驻留。
    // 关键：按需只解压「当前这一个」DEX，不把 APK 里十几个 DEX 一次全读进堆——
    // 200MB 的 APK 有十几个 dex，全解压就是上百 MB，必 OOM。
    private val dexCache = object : LinkedHashMap<String, DexFile>(8, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, DexFile>?): Boolean = false
    }
    private var dexCacheOwner = ""      // 当前缓存属于哪个 APK
    private var dexCacheBytes = 0L      // 已缓存的 DEX 字节数
    private var dexCacheBudget = 0L     // 预算，按 APK 大小浮动

    /** 预算按 APK 大小浮动：dex 解压后约 APK 的 1.2 倍，取 2 倍，再按堆的 1/4 封顶，夹在 8–64MB。 */
    private fun dexBudgetOf(apk: File): Long {
        val heapCap = Runtime.getRuntime().maxMemory() / 4
        return (apk.length() * 2).coerceAtMost(heapCap).coerceIn(8L shl 20, 64L shl 20)
    }

    /** 按名取 DEX：命中缓存直接用，未命中只解压这一个条目。 */
    private fun dexOf(apk: File, name: String): DexFile? {
        synchronized(dexCache) {
            // 换了 APK 就整批丢弃，避免两个 APK 的 DEX 同时留在内存里
            if (dexCacheOwner != apk.absolutePath) {
                dexCache.clear()
                dexCacheBytes = 0L
                dexCacheOwner = apk.absolutePath
                dexCacheBudget = dexBudgetOf(apk)
            }
            dexCache[name]?.let { return it }
        }
        val bytes = ApkPackager.readEntry(apk.absolutePath, name) ?: return null
        val dex = runCatching { DexFile(bytes) }.getOrNull() ?: return null
        synchronized(dexCache) {
            // 单个 DEX 超过预算就不缓存（本次用完即丢），保证峰值不超过预算
            if (bytes.size <= dexCacheBudget) {
                // LRU 淘汰最老条目，直到腾得出空间（替换掉原来「超预算整批清空」的反复抖动）
                while (dexCacheBytes + bytes.size > dexCacheBudget && dexCache.isNotEmpty()) {
                    val k = dexCache.keys.firstOrNull() ?: break
                    dexCache.remove(k)?.let { dexCacheBytes -= it.data.size }
                }
                dexCache[name] = dex
                dexCacheBytes += bytes.size
            }
        }
        return dex
    }

    /** 回收 DEX 缓存。每次工具调用结束都会走这里，缓存不在进程里常驻。 */
    private fun clearDexCache() {
        synchronized(dexCache) {
            dexCache.clear()
            dexCacheBytes = 0L
            dexCacheOwner = ""
            dexCacheBudget = 0L
        }
    }

    // ==================== 工具 3：apk_smali ====================

    private fun apkSmaliTool(workDir: () -> String) = Tool(
        name = "apk_smali",
        description = "反汇编指定类为 Smali 文本。class 用斜杠形式（me/rerere/rikkahub/MainActivity）或描述符（Lme/...;），可用 prefix 一次看多个类。输出首行是 === 类描述符 (dex名) ===，整段可原样回填到 apk_build 的 smali_edits（首行会被自动忽略）。输出超 32KB 自动落盘到 .tool_outputs/。",
        parameters = {
            InputSchema.Obj(
                properties = buildJsonObject {
                    putStr("path", "APK 文件路径（相对工作区或绝对）")
                    putStr("class", "类名或描述符，如 me/rerere/rikkahub/MainActivity 或 Lme/...;")
                    putStr("prefix", "类名前缀过滤 / 类名前缀批量反汇编")
                    putInt("limit", "prefix 命中多个类时最多反汇编几个，默认 3，最大 50")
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
                    // 只列 dex 条目名，内容由 dexOf 按需单个解压（大 APK 十几个 dex 全解压会 OOM）
                    val dexNames = ApkPackager.listEntryNames(f.absolutePath)
                        .filter { it.matches(Regex("classes\\d*\\.dex")) }
                        .sorted()
                    // 带 DexFile 引用，后面反汇编直接用，不再重复 dexOf（大 APK 会重复解压同一个 dex）
                    val targets = ArrayList<Triple<String, String, DexFile>>() // (dexName, classDesc, dex)
                    if (cls != null) {
                        val desc = if (cls.startsWith("L")) cls else "L$cls;"
                        for (n in dexNames) {
                            val dex = dexOf(f, n) ?: continue
                            if (dex.classIndexByDescriptor(desc) >= 0) { targets.add(Triple(n, desc, dex)); break }
                        }
                    } else if (prefix != null) {
                        for (n in dexNames) {
                            val dex = dexOf(f, n) ?: continue
                            for (d in dex.listDescriptors()) {
                                if (d.contains(prefix, ignoreCase = true)) {
                                    targets.add(Triple(n, d, dex))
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
                    for ((n, desc, dex) in targets) {
                        if (sb.length >= cap) { dropped++; continue }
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
        description = "重建 APK：edits 替换/删除条目（JSON 数组，{name,content} 替换、{name,delete:true} 删除、{name,content_base64} 二进制）；smali_edits 改 dex 里的类代码（JSON 对象 {类描述符: smali 全文}，先用 apk_smali 拿 smali 改完回填）；so_patches 改 APK 内 .so 字节（JSON 数组 [{name,allAbi?,patches:[{offset|vaddr|symbol,delta?,bytes 或 asm,expect?,note?}]}]，先用 so_disasm 确认；allAbi=true 自动同步所有 ABI 同名 so）；再用 scheme 签名（v1/v2/v3/v1+v2/v1+v3/v2+v3/v1+v2+v3，默认 v1+v2+v3）写到 out。",
        parameters = {
            InputSchema.Obj(
                properties = buildJsonObject {
                    putStr("path", "APK 文件路径（相对工作区或绝对）")
                    putStr("out", "输出 APK 路径")
                    putStr("edits", "JSON 数组字符串：[{name,content}] 替换、[{name,delete:true}] 删除、{name,content_base64} 二进制")
                    putEnum("scheme", listOf("v1", "v2", "v3", "v1+v2", "v1+v3", "v2+v3", "v1+v2+v3"), "签名方案，默认 v1+v2+v3")
                    putStr("smali_edits", "JSON 对象字符串 {类描述符: smali 全文}，改 dex 里的类代码（如 Lme/foo/Bar;）。先用 apk_smali 拿 smali，改完回填。类不存在时按新增类处理")
                    putStr("dex", "新增类放到哪个 dex（如 2 或 classes2.dex），缺省放第一个 dex")
                    putStr("so_patches", "JSON 数组字符串：[{name:\"lib/arm64-v8a/libx.so\", allAbi?:true, patches:[{offset|vaddr|symbol, delta?, bytes:\"十六进制\" 或 asm:\"mov w0, #1; ret\", expect?,note?}]}]。allAbi=true 会同步 patch 所有 lib/*/同名.so。先用 so_disasm 确认指令字节，再改 .so 并随 APK 一起重签")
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
                                replacements[name] = if (name == "AndroidManifest.xml" || isBinaryXmlReplacement(src.absolutePath, name)) {
                                    // 必须把原 AXML 的属性 resourceId / 类型表带回去，
                                    // 否则所有 android: 属性 id 为 0，装包报 No value supplied for <android:name>
                                    val orig = ApkPackager.readEntry(src.absolutePath, name)
                                    val meta = if (orig != null) runCatching { Axmler.extractAttrMeta(orig) }.getOrDefault(emptyMap()) else emptyMap()
                                    val resIds = meta.mapValues { it.value.resId }
                                    val attrTypes = meta.mapValues { it.value.type }
                                    Axmler.encode(content, resIds, attrTypes)
                                } else content.toByteArray(Charsets.UTF_8)
                            }
                        }
                    }
                    // smali_edits：{类描述符: smali 全文}，走 DexRebuilder 重编 dex 后作为替换条目
                    val smaliRaw = o["smali_edits"].text()
                    if (!smaliRaw.isNullOrBlank()) {
                        val obj = runCatching { kotlinx.serialization.json.Json.parseToJsonElement(smaliRaw).jsonObject }.getOrNull()
                            ?: return@runCatching "smali_edits 必须是 JSON 对象 {类描述符: smali 全文}"
                        if (obj.isNotEmpty()) {
                            val dexNames = ApkPackager.listEntryNames(src.absolutePath)
                                .filter { it.matches(Regex("classes\\d*\\.dex")) }
                                .sorted()
                            // 按 dex 分组：每个类在哪个 dex 里
                            val byDex = LinkedHashMap<String, LinkedHashMap<String, String>>()
                            val notFound = ArrayList<String>()
                            val dexCache = HashMap<String, DexFile>()
                            // 类不在任何 dex 里时视为「新增类」，落到第一个 dex（DexRebuilder 支持新增）。
                            // 只有显式指定了 dex 才按那个 dex 走。
                            val dexParam = o["dex"].text()
                            val newClassDex = if (dexParam == null) {
                                dexNames.firstOrNull()   // 没指定就放第一个 dex
                            } else {
                                dexNames.firstOrNull { it == dexParam || it == "classes$dexParam.dex" || it == "classes${dexParam}.dex" }
                                    ?: return@runCatching "dex 参数无效：$dexParam（APK 里有 ${dexNames.joinToString(", ")}）"
                            }
                            for ((cls, v) in obj) {
                                val text = v.text() ?: continue
                                val desc = if (cls.startsWith("L")) cls else "L$cls;"
                                var hit: String? = null
                                for (n in dexNames) {
                                    // 不能拿 DexFile(ByteArray(0)) 当回退：构造函数读 header 就抛越界，
                                    // 会把真实错误（读不到条目 / 解析失败）盖掉。
                                    val dex = dexCache.getOrPut(n) {
                                        val bytes = runCatching { ApkPackager.readEntry(src.absolutePath, n) }.getOrNull()
                                        if (bytes == null) return@getOrPut DexFile(ByteArray(0))
                                        runCatching { DexFile(bytes) }.getOrNull() ?: DexFile(ByteArray(0))
                                    }
                                    if (runCatching { dex.classIndexByDescriptor(desc) >= 0 }.getOrDefault(false)) { hit = n; break }
                                }
                                if (hit == null) {
                                    if (newClassDex == null) notFound.add(cls)
                                    else byDex.getOrPut(newClassDex) { LinkedHashMap() }[desc] = text
                                } else {
                                    byDex.getOrPut(hit) { LinkedHashMap() }[desc] = text
                                }
                            }
                            if (notFound.isNotEmpty()) {
                                return@runCatching "这个 APK 里没有任何 classes*.dex 条目，无法改类代码：${notFound.joinToString(", ")}"
                            }
                            val conflict = byDex.keys.filter { it in replacements }
                            if (conflict.isNotEmpty()) {
                                return@runCatching "edits 与 smali_edits 冲突：${conflict.joinToString(", ")} 同时出现在两边。" +
                                    "两者都改 dex 时，edits 会先被替换掉再被 smali_edits 覆盖，请只保留一种"
                            }
                            for ((dexName, mods) in byDex) {
                                val origBytes = ApkPackager.readEntry(src.absolutePath, dexName)
                                    ?: return@runCatching "读不到 $dexName"
                                val rebuilt = DexRebuilder.rebuild(origBytes, mods)
                                replacements[dexName] = rebuilt
                            }
                        }
                    }

                    // so_patches：APK 内 .so 字节补丁（读条目 → SoFile.patch → 作为替换条目一起重签）
                    val soPatchesRaw = o["so_patches"].text()
                    val soPatchSummary = ArrayList<String>()
                    if (!soPatchesRaw.isNullOrBlank()) {
                        val arr = runCatching { kotlinx.serialization.json.Json.parseToJsonElement(soPatchesRaw).jsonArray }.getOrNull()
                            ?: return@runCatching "so_patches 必须是 JSON 数组 [{name, patches:[...]}]"
                        for ((idx, el) in arr.withIndex()) {
                            val e = runCatching { el.jsonObject }.getOrNull()
                                ?: return@runCatching "so_patches[$idx] 不是 JSON 对象"
                            val name = e["name"].text() ?: return@runCatching "so_patches[$idx] 缺少 name（APK 内条目名，如 lib/arm64-v8a/libx.so）"
                            val allAbi = e["allAbi"].text() == "true"
                            val targets = if (allAbi) {
                                val base = name.substringAfterLast('/')
                                ApkPackager.listEntryNames(src.absolutePath)
                                    .filter { it.startsWith("lib/") && it.endsWith("/$base") }
                            } else listOf(name)
                            if (targets.isEmpty()) return@runCatching "so_patches[$idx] 没有匹配到任何 .so：$name"
                            val pArr0 = runCatching { e["patches"]?.jsonArray }.getOrNull()
                                ?: return@runCatching "so_patches[$idx] 缺少 patches 数组"
                            val specs = try { SoTools.parsePatchArray(pArr0) } catch (ex: IllegalArgumentException) { return@runCatching "so_patches[$idx]：${ex.message}" }
                            // 先加载全部目标 ELF，再统一校验：跨架构同步只允许 symbol 定位（offset/vaddr 和指令编码按 ABI 不同）
                            val loaded = targets.map { target ->
                                if (target in removed) return@runCatching "so_patches 与 edits 删除冲突：$target"
                                if (target in replacements) return@runCatching "edits 与 so_patches 冲突：$target 同时出现在两边，请只保留一种"
                                val origBytes = ApkPackager.readEntry(src.absolutePath, target)
                                    ?: return@runCatching "APK 里找不到条目 $target（可用 so_open 查看 APK 内的 .so 列表）"
                                if (!SoFile.isElf(origBytes)) return@runCatching "$target 不是 ELF 文件"
                                val so = try { SoFile(origBytes) } catch (ex: SoFile.ElfException) { return@runCatching "$target 解析失败：${ex.message}" }
                                target to so
                            }
                            val machines = loaded.map { it.second.machine }.distinct()
                            if (machines.size > 1) {
                                val archDesc = loaded.joinToString(", ") { "${it.first}=${it.second.machineName}" }
                                if (specs.any { it.symbol == null }) {
                                    return@runCatching "allAbi 同步的目标包含多种架构（$archDesc）：offset/vaddr 在不同 ABI 下地址不同，补丁必须用 symbol 定位（如 symbol+delta），或按 ABI 拆成多条 so_patches"
                                }
                                if (specs.any { it.asmArch != null }) {
                                    return@runCatching "allAbi 同步的目标包含多种架构（$archDesc）：asm 指令编码与架构绑定，不能同时用于多种 ABI；请按 ABI 拆成多条，或改用 bytes"
                                }
                            }
                            for ((target, so) in loaded) {
                                try { SoTools.validateSpecsForElf(so, specs) } catch (ex: IllegalArgumentException) { return@runCatching "$target：${ex.message}" }
                                val (patchedBytes, applied) = try { so.patch(specs) } catch (ex: SoFile.ElfException) { return@runCatching "$target：${ex.message}" }
                                replacements[target] = patchedBytes
                                soPatchSummary.add("$target: ${applied.size} 处（${applied.joinToString("；") { a -> "${a.target} → offset=0x${a.offset.toString(16)} before=[${SoFile.hex(a.before)}] after=[${SoFile.hex(a.after)}]" }}）")
                            }
                        }
                    }

                    val schemeText = o["scheme"].text() ?: "v1+v2+v3"
                    val scheme = ApkSigner.SignatureScheme.parse(schemeText)

                    // 读取内置签名密钥（裸 DER，见 ApkSigner.loadDerKey 注释）
                    val keyDer = context.assets.open("apk_signer_key.der").use { it.readBytes() }
                    val certDer = context.assets.open("apk_signer_cert.der").use { it.readBytes() }
                    val signer = ApkSigner.loadDerKey(keyDer, certDer)

                    // 流式重打包：边读边写，峰值内存与 APK 大小无关（大 APK 也能改）
                    val result = ApkPackager.buildSignedApkToFile(
                        srcApkPath = src.absolutePath,
                        outApkPath = dst.absolutePath,
                        replacements = replacements,
                        removed = removed,
                        signer = signer,
                        scheme = scheme,
                    )
                    buildString {
                        appendLine("已生成: ${dst.absolutePath}")
                        appendLine("大小: ${result.outSize} bytes, 条目: ${result.entryCount}")
                        appendLine("签名: ${scheme.label} (v1=${result.signedV1} v2=${result.signedV2} v3=${result.signedV3})")
                        appendLine("替换 ${replacements.size} 个条目, 删除 ${removed.size} 个条目")
                        if (soPatchSummary.isNotEmpty()) {
                            appendLine("SO 补丁:")
                            for (line in soPatchSummary) appendLine("  $line")
                        }
                    }.trimEnd()
                }.getOrElse { "[apk_build] ${it.javaClass.simpleName}: ${it.message.orEmpty().take(300)}" }
                listOf(UIMessagePart.Text(out))
            }
        },
    )

    /** 判断替换的 .xml 在原 APK 里是不是二进制 AXML（magic 0x0003） */
    private fun isBinaryXmlReplacement(apkPath: String, name: String): Boolean {
        if (!name.endsWith(".xml", ignoreCase = true)) return false
        val orig = ApkPackager.readEntryHead(apkPath, name, 8) ?: return false
        val b = orig.first
        return b.size >= 8 && (b[0].toInt() and 0xFF) == 0x03 && (b[1].toInt() and 0xFF) == 0x00
    }

    // ==================== 工具 5：arsc_edit ====================

    private fun arscEditTool(context: android.content.Context, workDir: () -> String) = Tool(
        name = "arsc_edit",
        description = "修改 resources.arsc 中的简单资源值（bool/int/color/dimen/已在字符串池中的 string），按 resId 定位。edits 为 JSON 数组字符串 [{id:\"0x7f......\", value:\"true\", config?:\"\"}]，不填 config 时优先改 default 配置条目；再用 scheme 重新签名输出到 out。字符串池无法新增文本，只能复用已有字符串。",
        parameters = {
            InputSchema.Obj(
                properties = buildJsonObject {
                    putStr("path", "APK 文件路径（相对工作区或绝对）")
                    putStr("out", "输出 APK 路径")
                    putStr("edits", "JSON 数组字符串：[{id:\"0x7f0b0001\", value:\"false\", config?:\"\"}]，id 也支持十进制")
                    putEnum("scheme", listOf("v1", "v2", "v3", "v1+v2", "v1+v3", "v2+v3", "v1+v2+v3"), "签名方案，默认 v1+v2+v3")
                },
                required = listOf("path", "out", "edits"),
            )
        },
        needsApproval = { false },
        execute = { args ->
            heavy {
                val out = runCatching {
                    val o = args.obj() ?: return@runCatching "参数必须是 JSON 对象"
                    val path = o["path"].text() ?: return@runCatching "缺少 path"
                    val outPath = o["out"].text() ?: return@runCatching "缺少 out"
                    val editsRaw = o["edits"].text() ?: return@runCatching "缺少 edits"
                    val src = File(resolveHostPath(path, workDir()) ?: path)
                    if (!src.isFile) return@runCatching "找不到源 APK：${src.absolutePath}"
                    val dst = File(resolveHostPath(outPath, workDir()) ?: outPath)
                    dst.parentFile?.mkdirs()
                    val arr = runCatching { kotlinx.serialization.json.Json.parseToJsonElement(editsRaw).jsonArray }.getOrNull()
                        ?: return@runCatching "edits 必须是 JSON 数组"
                    val arscBytes = ApkPackager.readEntry(src.absolutePath, "resources.arsc")
                        ?: return@runCatching "APK 里没有 resources.arsc"
                    var arsc = arscBytes
                    val lines = ArrayList<String>()
                    for ((idx, el) in arr.withIndex()) {
                        val e = runCatching { el.jsonObject }.getOrNull()
                            ?: return@runCatching "edits[$idx] 不是 JSON 对象"
                        val idStr = e["id"].text() ?: return@runCatching "edits[$idx] 缺少 id"
                        val value = e["value"].text() ?: return@runCatching "edits[$idx] 缺少 value"
                        val config = e["config"].text()
                        val resId = (if (idStr.startsWith("0x") || idStr.startsWith("0X")) idStr.substring(2).toULongOrNull(16)
                            else idStr.toULongOrNull())?.toInt()
                            ?: return@runCatching "edits[$idx] id 格式非法：$idStr"
                        val a = ArscReader.Arsc(arsc)
                        val before = a.findById(resId).filter { config == null || it.config == config }.joinToString(" | ") { "${it.typeName}/${it.name}=${it.valueText}" }
                        arsc = try { a.replaceValue(resId, value, config) } catch (ex: ArscReader.ArscException) {
                            return@runCatching "edits[$idx] 0x${resId.toUInt().toString(16)}：$ex"
                        }
                        lines.add("0x${resId.toUInt().toString(16)}: $before -> $value")
                    }
                    val keyDer = context.assets.open("apk_signer_key.der").use { it.readBytes() }
                    val certDer = context.assets.open("apk_signer_cert.der").use { it.readBytes() }
                    val signer = ApkSigner.loadDerKey(keyDer, certDer)
                    val schemeText = o["scheme"].text() ?: "v1+v2+v3"
                    val scheme = ApkSigner.SignatureScheme.parse(schemeText)
                    val result = ApkPackager.buildSignedApkToFile(
                        srcApkPath = src.absolutePath, outApkPath = dst.absolutePath,
                        replacements = mapOf("resources.arsc" to arsc), signer = signer, scheme = scheme,
                    )
                    buildString {
                        appendLine("已生成: ${dst.absolutePath}")
                        appendLine("大小: ${result.outSize} bytes, 条目: ${result.entryCount}")
                        appendLine("签名: ${scheme.label} (v1=${result.signedV1} v2=${result.signedV2} v3=${result.signedV3})")
                        appendLine("ARSC 修改 ${lines.size} 处:")
                        for (l in lines) appendLine("  $l")
                    }.trimEnd()
                }.getOrElse { "[arsc_edit] ${it.javaClass.simpleName}: ${it.message.orEmpty().take(300)}" }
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
