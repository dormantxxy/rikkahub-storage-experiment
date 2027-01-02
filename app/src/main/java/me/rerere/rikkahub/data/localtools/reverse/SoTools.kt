package me.rerere.rikkahub.data.localtools.reverse

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import me.rerere.ai.core.InputSchema
import me.rerere.ai.core.Tool
import me.rerere.ai.ui.UIMessagePart
import me.rerere.rikkahub.data.ai.tools.local.resolveHostPath
import java.io.File

/**
 * .so（ELF）本地逆向工具（纯 Kotlin，零第三方依赖，不需要 root / 工具链）。
 *
 * 路线：ELF 解析定位 → 汇编确认验证点 → 字节 patch →（APK 内 .so 用 apk_build 的 so_patches 重打包重签）→ 安装验证
 *
 * so_open    打开 .so（或 APK 内的 .so），给出架构/ABI/buildId/NEEDED/导出导入/JNI_OnLoad/init_array 等
 * so_inspect 查看导出/导入/符号/节/段/字符串
 * so_disasm  按符号/虚拟地址/文件偏移反汇编（AArch64 / ARM32 / Thumb）
 * so_patch   按 offset/vaddr/symbol(+delta) 打字节补丁（可带 expect 校验），输出到新文件
 */
object SoTools {

    class SoToolInfo(val name: String, val actions: List<String>, val desc: String, val write: Boolean)

    val catalog: List<SoToolInfo> = listOf(
        SoToolInfo("so_open", listOf("-"), "打开 .so 或列出 APK 内的 .so：架构/ABI/buildId/soname/NEEDED/导出导入/JNI_OnLoad/init_array", false),
        SoToolInfo("so_inspect", listOf("exports", "imports", "symbols", "sections", "segments", "strings"), "查看导出函数、导入符号、全部符号、节表、段表、字符串", false),
        SoToolInfo("so_disasm", listOf("-"), "按符号/虚拟地址/文件偏移反汇编（AArch64 / ARM32 / Thumb）", false),
        SoToolInfo("so_patch", listOf("-"), "按 offset/vaddr/symbol(+delta) 修改 .so 字节（可带 expect 校验），输出到新文件", true),
    )

    private const val MAX_LIMIT = 500
    private const val DEFAULT_LIMIT = 100
    private const val MAX_DISASM = 400

    fun createTools(context: android.content.Context, workDirProvider: () -> String): List<Tool> = listOf(
        soOpenTool(workDirProvider),
        soInspectTool(workDirProvider),
        soDisasmTool(workDirProvider),
        soPatchTool(workDirProvider),
    )

    private suspend fun <T> heavy(block: suspend () -> T): T = withContext(Dispatchers.IO) {
        val tid = android.os.Process.myTid()
        val old = android.os.Process.getThreadPriority(tid)
        android.os.Process.setThreadPriority(tid, android.os.Process.THREAD_PRIORITY_BACKGROUND)
        try {
            block()
        } finally {
            runCatching { android.os.Process.setThreadPriority(tid, old) }
        }
    }

    // ==================== 输入解析 ====================

    /** 一次读取的结果：ELF 字节 + 来源描述 */
    private class ElfInput(val bytes: ByteArray, val label: String)

    private fun resolveFile(p: String, workDir: String): File = File(resolveHostPath(p, workDir) ?: p)

    private fun listApkLibs(apkPath: String): List<String> =
        ApkPackager.listEntryNames(apkPath).filter { it.startsWith("lib/") && it.endsWith(".so") }.sorted()

    private fun isApkFile(f: File): Boolean {
        val head = runCatching { f.inputStream().use { s ->
            val b = ByteArray(4); val n = s.read(b); if (n < 4) return@use "" else String(b, Charsets.ISO_8859_1)
        } }.getOrNull() ?: return false
        return head == "PK\u0003\u0004" || head == "PK\u0005\u0006"
    }

    /**
     * 读取 ELF 字节。path 可以是 .so / 任意 ELF，也可以是 APK（此时必须给 entry）。
     */
    private fun loadElf(path: String, entry: String?, workDir: String): ElfInput {
        val f = resolveFile(path, workDir)
        if (!f.isFile) throw IllegalArgumentException("找不到文件：${f.absolutePath}")
        if (!isApkFile(f)) {
            val bytes = f.readBytes()
            if (!SoFile.isElf(bytes)) throw IllegalArgumentException("不是 ELF 也不是 APK：${f.absolutePath}")
            return ElfInput(bytes, f.name)
        }
        if (entry.isNullOrBlank()) {
            val libs = listApkLibs(f.absolutePath)
            if (libs.isEmpty()) throw IllegalArgumentException("这个 APK 里没有 lib/**/*.so：${f.name}")
            throw IllegalArgumentException("这是 APK，需要用 entry 指定要分析的 .so（位于 lib/ 下的路径）。可用条目：\n" + libs.joinToString("\n"))
        }
        val bytes = ApkPackager.readEntry(f.absolutePath, entry)
            ?: throw IllegalArgumentException("APK 里找不到条目 $entry。可用 .so：" + listApkLibs(f.absolutePath).joinToString(", "))
        if (!SoFile.isElf(bytes)) throw IllegalArgumentException("条目 $entry 不是 ELF（magic 不符）")
        return ElfInput(bytes, "${f.name}!$entry")
    }

    private fun parseHexBytes(s: String, label: String): ByteArray {
        val cleaned = s.trim()
            .replace("0x", "", ignoreCase = true)
            .replace(Regex("[\\s,;_]"), "")
        if (cleaned.isEmpty()) throw IllegalArgumentException("$label 为空")
        if (cleaned.length % 2 != 0) throw IllegalArgumentException("$label 的十六进制长度是奇数（${cleaned.length}）：$s")
        if (!cleaned.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            throw IllegalArgumentException("$label 含非十六进制字符：$s")
        }
        val out = ByteArray(cleaned.length / 2)
        for (i in out.indices) out[i] = cleaned.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        return out
    }

    private fun parseNum(s: String?): Long? {
        val t = s?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        return try {
            when {
                t.startsWith("-0x") || t.startsWith("-0X") -> -t.substring(3).toLong(16)
                t.startsWith("0x") || t.startsWith("0X") -> t.substring(2).toLong(16)
                else -> t.toLong()
            }
        } catch (_: NumberFormatException) {
            throw IllegalArgumentException("数字格式非法：$s（支持十进制或 0x 十六进制）")
        }
    }

    /**
     * 常用汇编指令 → 机器码（纯 Kotlin，零外部工具链）。
     * 支持分号分隔多条指令，用于验证短路：mov/ret/nop/bx/movs。
     * 不覆盖的指令请直接用 bytes 十六进制。
     */
    private fun assembleAsm(asm: String): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        fun u32le(v: Int) { out.write(v and 0xFF); out.write((v ushr 8) and 0xFF); out.write((v ushr 16) and 0xFF); out.write((v ushr 24) and 0xFF) }
        fun u16le(v: Int) { out.write(v and 0xFF); out.write((v ushr 8) and 0xFF) }
        val parts = asm.split(";").map { it.trim().lowercase() }.filter { it.isNotEmpty() }
        if (parts.isEmpty()) throw IllegalArgumentException("asm 为空")
        val movRe = Regex("""^mov\s+(w|x|r)(\d+)\s*,\s*#?(-?\d+|0x[0-9a-f]+)$""")
        val movsRe = Regex("""^movs\s+r(\d+)\s*,\s*#?(-?\d+|0x[0-9a-f]+)$""")
        val bRe = Regex("""^b\s*#?(-?\d+|0x[0-9a-f]+)$""")
        val cbzRe = Regex("""^(cbz|cbnz)\s+(w|x)(\d+)\s*,\s*#?(-?\d+|0x[0-9a-f]+)$""")
        for (line in parts) {
            val clean = line.replace(Regex("""\s+"""), " ")
            when {
                clean == "ret" -> u32le(0xD65F03C0)                 // AArch64 ret
                clean == "nop" -> u32le(0xD503201F)                 // AArch64 nop
                clean == "bx lr" -> u16le(0x4770)                   // Thumb16 bx lr
                clean == "bx lr (arm)" || clean == "bx lr.a32" -> u32le(0xE12FFF1E)
                clean == "nop.w" -> u16le(0xBF00)                   // Thumb16 nop
                clean == "nop (arm)" || clean == "nop.a32" -> u32le(0xE1A00000)
                movsRe.matches(clean) -> {
                    val m = movsRe.find(clean)!!
                    val rd = m.groupValues[1].toInt()
                    val imm = parseNum(m.groupValues[2])!!.toInt()
                    if (rd !in 0..7 || imm !in 0..255) throw IllegalArgumentException("asm 不支持: $clean（Thumb movs 需 r0..r7, #0..255）")
                    u16le(0x2000 or (rd shl 8) or imm)
                }
                movRe.matches(clean) -> {
                    val m = movRe.find(clean)!!
                    val kind = m.groupValues[1]; val rd = m.groupValues[2].toInt(); val imm = parseNum(m.groupValues[3])!!.toInt()
                    when (kind) {
                        "w", "x" -> { // AArch64 movz (imm16 范围内)
                            if (rd !in 0..30 || imm !in 0..65535) throw IllegalArgumentException("asm 不支持: $clean（AArch64 movz 需 w0..w30/x0..x30, #0..65535）")
                            val base = if (kind == "w") 0x52800000 else 0xD2800000
                            u32le(base or (imm shl 5) or rd)
                        }
                        "r" -> { // ARM32 A32 mov
                            if (rd !in 0..15 || imm !in 0..255) throw IllegalArgumentException("asm 不支持: $clean（A32 mov 需 r0..r15, #0..255）")
                            u32le(0xE3A00000 or (rd shl 12) or imm)
                        }
                        else -> throw IllegalArgumentException("asm 不支持: $clean")
                    }
                }
                bRe.matches(clean) -> {
                    // AArch64 B / BL（imm26 字偏移）；支持相对字节偏移 -134217728..134217724（4 对齐）
                    val imm = parseNum(bRe.find(clean)!!.groupValues[1])!!
                    val words = imm / 4
                    if (imm % 4 != 0 || words !in -33554432..33554431) throw IllegalArgumentException("asm 不支持: $clean（B 需 4 字节对齐且在 ±128MB 内）")
                    u32le(0x14000000 or (words.toInt() and 0x03FFFFFF))
                }
                cbzRe.matches(clean) -> {
                    // AArch64 CBZ / CBNZ（imm19 字偏移）
                    val m = cbzRe.find(clean)!!
                    val op = m.groupValues[1]; val sf = if (m.groupValues[2] == "x") 1 else 0
                    val rt = m.groupValues[3].toInt(); val imm = parseNum(m.groupValues[4])!!
                    val words = imm / 4
                    if (imm % 4 != 0 || words !in -262144..262143 || rt !in 0..30) throw IllegalArgumentException("asm 不支持: $clean（CBZ/CBNZ 需 4 字节对齐、±1MB、r0..r30）")
                    val base = if (op == "cbz") 0x34000000 else 0x35000000
                    u32le(base or (sf shl 31) or ((words.toInt() and 0x7FFFF) shl 5) or rt)
                }
                else -> throw IllegalArgumentException("asm 不支持的指令: $clean（可用 mov/movs/ret/nop/bx lr/b/cbz/cbnz，复杂补丁请用 bytes 十六进制）")
            }
        }
        return out.toByteArray()
    }

    private fun parsePatch(el: JsonObject): SoFile.PatchSpec {
        val off = parseNum(el["offset"].text())
        val va = parseNum(el["vaddr"].text())
        val sym = el["symbol"].text()?.takeIf { it.isNotBlank() }
        val delta = parseNum(el["delta"].text()) ?: 0L
        val bytesHex = el["bytes"].text()?.takeIf { it.isNotBlank() }
        val asm = el["asm"].text()?.takeIf { it.isNotBlank() }
        val expectHex = el["expect"].text()?.takeIf { it.isNotBlank() }
        val note = el["note"].text().orEmpty()
        val given = listOfNotNull(off, va, sym).size
        if (given == 0) throw IllegalArgumentException("patch 需要 offset / vaddr / symbol 之一")
        if (given > 1) throw IllegalArgumentException("offset / vaddr / symbol 只能用其中一个")
        if (bytesHex != null && asm != null) throw IllegalArgumentException("bytes 和 asm 只能给一个")
        if (bytesHex == null && asm == null) throw IllegalArgumentException("patch 需要 bytes（十六进制）或 asm（汇编文本）之一")
        val patchBytes = if (asm != null) assembleAsm(asm) else parseHexBytes(bytesHex!!, "bytes")
        return SoFile.PatchSpec(
            offset = off,
            vaddr = va,
            symbol = sym,
            delta = delta,
            bytes = patchBytes,
            expect = expectHex?.let { parseHexBytes(it, "expect") },
            note = note,
        )
    }

    /** 解析 patches JSON 数组（so_patch 与 apk_build.so_patches 共用）；错误信息带下标。 */
    internal fun parsePatchArray(arr: List<kotlinx.serialization.json.JsonElement>): List<SoFile.PatchSpec> {
        val specs = ArrayList<SoFile.PatchSpec>()
        for ((i, el) in arr.withIndex()) {
            val eo = runCatching { el.jsonObject }.getOrNull()
                ?: throw IllegalArgumentException("patches[$i] 不是 JSON 对象")
            try {
                specs.add(parsePatch(eo))
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("patches[$i] 参数错误：${e.message}")
            }
        }
        if (specs.isEmpty()) throw IllegalArgumentException("patches 为空")
        return specs
    }

    // ==================== 工具 1：so_open ====================

    private fun soOpenTool(workDir: () -> String) = Tool(
        name = "so_open",
        description = "打开 .so（或 APK 内某个 .so）给出信息：文件大小/SHA-256、ELF 位数与类型、机器/ABI、buildId、SONAME/NEEDED、导出/导入数量、JNI_OnLoad、init_func/init_array、androidApi。path 为 .so 路径或 APK 路径；APK 时 entry 填 lib/ 下的条目名，不填则列出 APK 内全部 .so。",
        parameters = {
            InputSchema.Obj(
                properties = buildJsonObject {
                    putStr("path", "文件路径：.so，或包含 .so 的 APK（相对工作区或绝对）")
                    putStr("entry", "可选：APK 内的 .so 条目名（如 lib/arm64-v8a/libnative.so）；path 是 .so 时忽略")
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
                    val entry = o["entry"].text()?.takeIf { it.isNotBlank() }
                    val f = resolveFile(path, workDir())
                    if (!f.isFile) return@runCatching "找不到文件：${f.absolutePath}"
                    if (isApkFile(f)) {
                        val libs = listApkLibs(f.absolutePath)
                        val picked = entry ?: libs.singleOrNull()
                        val head = StringBuilder()
                        if (entry == null) {
                            head.appendLine("APK: ${f.name}，内含 ${libs.size} 个 .so")
                            if (libs.isEmpty()) return@runCatching head.toString().trimEnd() + "\n这个 APK 里没有 lib/**/*.so"
                            for (name in libs) {
                                val b = runCatching { ApkPackager.readEntry(f.absolutePath, name) }.getOrNull()
                                val sz = b?.size?.let { "$it bytes" } ?: "读取失败"
                                val abiDir = name.split('/').getOrNull(1).orEmpty()
                                head.appendLine("  $name  ($abiDir, $sz)")
                            }
                            if (picked == null) {
                                head.appendLine("（有多个 .so，请用 entry 指定其一，例如 entry=\"${libs.first()}\"）")
                                return@runCatching head.toString().trimEnd()
                            }
                            head.appendLine("（仅一个 .so，直接展开）")
                        }
                        val realEntry = picked ?: return@runCatching head.toString().trimEnd()
                        val bytes = ApkPackager.readEntry(f.absolutePath, realEntry)
                            ?: return@runCatching "APK 里找不到条目 $picked"
                        head.append(describeElf(bytes, "${f.name}!$realEntry", realEntry))
                        return@runCatching head.toString().trimEnd()
                    }
                    describeElf(f.readBytes(), f.name, null)
                }.getOrElse { "[so_open] ${it.javaClass.simpleName}: ${it.message.orEmpty().take(600)}" }
                listOf(UIMessagePart.Text(out))
            }
        },
    )

    private fun describeElf(bytes: ByteArray, label: String, entry: String?): String {
        val so = SoFile(bytes)
        val sb = StringBuilder()
        sb.appendLine("ELF: $label")
        sb.appendLine("大小: ${bytes.size} bytes")
        sb.appendLine("SHA-256: ${SoFile.hexCompact(java.security.MessageDigest.getInstance("SHA-256").digest(bytes))}")
        sb.appendLine("格式: ELF${so.bits} ${so.typeName}  机器: ${so.machineName}  ABI: ${so.abiName}  entry=0x${so.entry.toString(16)}")
        if (entry != null) sb.appendLine("APK 条目: $entry")
        sb.appendLine("SONAME: ${so.soname ?: "-"}")
        sb.appendLine("NEEDED(${so.needed.size}): ${if (so.needed.isEmpty()) "-" else so.needed.joinToString(", ")}")
        sb.appendLine("buildId: ${so.buildId ?: "-"}")
        sb.appendLine("androidApi: ${so.androidApi?.toString() ?: "-"}")
        sb.appendLine("节头: ${if (so.sections.isEmpty()) "无（已被抹掉/裁剪，解析走 PT_DYNAMIC 回退）" else "${so.sections.size} 个"}")
        sb.appendLine("程序头: ${so.segments.size} 个")
        val segDesc = so.segments.filter { it.type == 1 }.joinToString("; ") {
            val fl = buildString {
                if (it.readable) append('R'); if (it.writable) append('W'); if (it.executable) append('X')
            }
            "off=0x${it.offset.toString(16)} va=0x${it.vaddr.toString(16)} filesz=0x${it.filesz.toString(16)} $fl"
        }
        sb.appendLine("PT_LOAD: $segDesc")
        sb.appendLine("动态符号: ${so.dynSymbols.size}（导出函数 ${so.exportedFunctions.size}，导入符号 ${so.importedSymbols.size}）  静态符号: ${so.symtabSymbols.size}")
        val jol = so.jniOnLoad
        sb.appendLine("JNI_OnLoad: ${if (jol == null) "未导出" else "0x${jol.value.toString(16)} (size ${jol.size})"}   JNI_OnUnload: ${so.jniOnUnload?.let { "0x${it.value.toString(16)}" } ?: "未导出"}")
        sb.appendLine("DT_INIT: ${so.initFunc?.let { "0x${it.toString(16)}" } ?: "-"}   init_array(${so.initArray.size}): ${so.initArray.take(8).joinToString(", ") { "0x${it.toString(16)}" } + if (so.initArray.size > 8) ", ..." else ""}")
        sb.appendLine("反汇编: ${describeDisasmSupport(so)}")
        return sb.toString().trimEnd()
    }

    private fun describeDisasmSupport(so: SoFile): String = when (so.machine) {
        183 -> "支持（AArch64 / ARMv8.0 基线，含 NEON）"
        40 -> "支持（ARM32 整数指令 + Thumb/Thumb-2 分支与常用指令；A32 VFP/NEON 不反汇编，会以 .inst 保留原字节）"
        62, 3 -> "不支持反汇编（x86/x86_64 可定位与打补丁）"
        else -> "不支持反汇编（${so.machineName}）"
    }

    // ==================== 工具 2：so_inspect ====================

    private fun soInspectTool(workDir: () -> String) = Tool(
        name = "so_inspect",
        description = "查看 .so 内容。view=exports 导出函数（名字/虚拟地址/大小）；imports 导入符号；symbols 全部符号；sections 节表；segments 段表；strings 字符串（可按 query 过滤，min_len 默认 4）。支持 query/limit/offset 分页，输出会注明是否有更多。path 为 .so 或 APK（APK 需 entry）。",
        parameters = {
            InputSchema.Obj(
                properties = buildJsonObject {
                    putStr("path", ".so 文件路径或 APK 路径")
                    putStr("entry", "可选：APK 内的 .so 条目名")
                    putEnum(
                        "view",
                        listOf("exports", "imports", "symbols", "sections", "segments", "strings"),
                        "查看内容，默认 exports"
                    )
                    putStr("query", "可选：按名称子串过滤（不区分大小写）；strings 视图下按字符串内容过滤")
                    putInt("limit", "返回条数上限，默认 $DEFAULT_LIMIT，最大 $MAX_LIMIT")
                    putInt("offset", "跳过的条数（分页），默认 0")
                    putInt("min_len", "strings 视图最短长度，默认 4")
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
                    val entry = o["entry"].text()?.takeIf { it.isNotBlank() }
                    val view = o["view"].text()?.takeIf { it.isNotBlank() } ?: "exports"
                    val query = o["query"].text()?.takeIf { it.isNotBlank() }
                    val limit = (o["limit"].int() ?: DEFAULT_LIMIT).coerceIn(1, MAX_LIMIT)
                    val offset = (o["offset"].int() ?: 0).coerceAtLeast(0)
                    val minLen = (o["min_len"].int() ?: 4).coerceIn(1, 256)
                    val inp = loadElf(path, entry, workDir())
                    val so = SoFile(inp.bytes)
                    val sb = StringBuilder()
                    sb.appendLine("ELF: ${inp.label}  (${so.machineName}/${so.abiName}, ELF${so.bits})")
                    val q = query?.lowercase()
                    when (view) {
                        "exports" -> {
                            val all = so.exportedFunctions.filter { q == null || it.name.lowercase().contains(q) }
                            val page = all.drop(offset).take(limit)
                            sb.appendLine("导出函数: 共 ${all.size} 个" + (q?.let { "（过滤 \"$it\"）" } ?: "") + pageRange(offset, page.size))
                            for (s in page) sb.appendLine("  0x${s.value.toString(16)}  ${s.name}  (${s.size} bytes)")
                            appendMore(sb, offset, page.size, all.size)
                        }
                        "imports" -> {
                            val all = so.importedSymbols.filter { q == null || it.name.lowercase().contains(q) }
                            val page = all.drop(offset).take(limit)
                            sb.appendLine("导入符号: 共 ${all.size} 个" + pageRange(offset, page.size))
                            for (s in page) sb.appendLine("  ${s.name}")
                            appendMore(sb, offset, page.size, all.size)
                        }
                        "symbols" -> {
                            val all = so.allSymbols.filter { q == null || it.name.lowercase().contains(q) }
                            val page = all.drop(offset).take(limit)
                            sb.appendLine("符号: 共 ${all.size} 个（.symtab ${so.symtabSymbols.size} + .dynsym ${so.dynSymbols.size}）" + pageRange(offset, page.size))
                            for (s in page) {
                                val kind = if (s.fromDynsym) "dyn" else "sym"
                                sb.appendLine("  0x${s.value.toString(16)}  ${s.typeName}  ${if (s.isDefined) "def" else "und"}/$kind  ${s.name}" + if (s.size > 0) "  (${s.size} bytes)" else "")
                            }
                            appendMore(sb, offset, page.size, all.size)
                        }
                        "sections" -> {
                            val all = so.sections.filter { q == null || it.name.lowercase().contains(q) }
                            if (so.sections.isEmpty()) {
                                sb.appendLine("没有节头（已被抹掉/裁剪）；用 view=segments 看程序头。")
                            } else {
                                val page = all.drop(offset).take(limit)
                                sb.appendLine("节表: 共 ${all.size} 个" + pageRange(offset, page.size))
                                for (s in page) {
                                    sb.appendLine("  [${s.index}] ${s.name.ifEmpty { "(无名)" }} type=${s.type} addr=0x${s.addr.toString(16)} off=0x${s.offset.toString(16)} size=0x${s.size.toString(16)} flags=0x${s.flags.toString(16)}")
                                }
                                appendMore(sb, offset, page.size, all.size)
                            }
                        }
                        "segments" -> {
                            val all = so.segments.filter { q == null || it.type.toString() == q }
                            val page = all.drop(offset).take(limit)
                            sb.appendLine("程序头: 共 ${all.size} 个" + pageRange(offset, page.size))
                            for (s in page) {
                                val fl = buildString {
                                    if (s.readable) append('R'); if (s.writable) append('W'); if (s.executable) append('X')
                                }
                                sb.appendLine("  [${s.index}] ${segTypeName(s.type)} flags=$fl off=0x${s.offset.toString(16)} va=0x${s.vaddr.toString(16)} filesz=0x${s.filesz.toString(16)} memsz=0x${s.memsz.toString(16)} align=0x${s.align.toString(16)}")
                            }
                            appendMore(sb, offset, page.size, all.size)
                        }
                        "strings" -> {
                            val (found, total) = so.scanStrings(minLen, query, limit, offset)
                            sb.appendLine("字符串: 共 $total 条" + (q?.let { "（含 \"$it\"，min_len=$minLen）" } ?: "（min_len=$minLen）") + pageRange(offset, found.size))
                            for ((off, s) in found) {
                                val va = so.offsetToVaddr(off)
                                val where = if (va != null) "va=0x${va.toString(16)} " else ""
                                sb.appendLine("  off=0x${off.toString(16)} ${where}${s.take(200)}")
                            }
                            appendMore(sb, offset, found.size, total)
                        }
                        else -> return@runCatching "view 非法：$view（可选 exports/imports/symbols/sections/segments/strings）"
                    }
                    sb.toString().trimEnd()
                }.getOrElse { "[so_inspect] ${it.javaClass.simpleName}: ${it.message.orEmpty().take(600)}" }
                listOf(UIMessagePart.Text(out))
            }
        },
    )

    private fun pageRange(offset: Int, size: Int): String =
        if (size == 0) "（无匹配）" else "  显示第 ${offset + 1}..${offset + size} 条"

    private fun appendMore(sb: StringBuilder, offset: Int, size: Int, total: Int) {
        val more = offset + size < total
        if (more) sb.appendLine("  ……还有 ${total - (offset + size)} 条，用 offset=${offset + size} 继续")
        else if (size > 0) sb.appendLine("  （已到末尾）")
    }

    private fun segTypeName(t: Int): String = when (t) {
        0 -> "PT_NULL"; 1 -> "PT_LOAD"; 2 -> "PT_DYNAMIC"; 3 -> "PT_INTERP"; 4 -> "PT_NOTE"
        5 -> "PT_SHLIB"; 6 -> "PT_PHDR"; 7 -> "PT_TLS"; 0x6474e550 -> "PT_GNU_EH_FRAME"
        0x6474e551 -> "PT_GNU_STACK"; 0x6474e552 -> "PT_GNU_RELRO"; 0x6474e553 -> "PT_GNU_PROPERTY"
        else -> "PT_0x${t.toString(16)}"
    }

    // ==================== 工具 3：so_disasm ====================

    private fun soDisasmTool(workDir: () -> String) = Tool(
        name = "so_disasm",
        description = "反汇编 .so。定位方式三选一：symbol（导出/内部符号名，配合 delta 偏移）、vaddr（虚拟地址，十六进制如 0x1234）、offset（文件偏移）。count 为指令条数（默认 40，最大 $MAX_DISASM）。AArch64 支持完整基线指令与 NEON；ARM32 支持整数指令与 Thumb，A32 VFP/NEON 与 x86/x86_64 不反汇编。ARM32 的 Thumb 模式按 symbol 地址 bit0=1 自动判定，也可用 thumb 强制指定。",
        parameters = {
            InputSchema.Obj(
                properties = buildJsonObject {
                    putStr("path", ".so 文件路径或 APK 路径")
                    putStr("entry", "可选：APK 内的 .so 条目名")
                    putStr("symbol", "可选：符号名（从函数入口开始反汇编）")
                    putStr("delta", "可选：配合 symbol/vaddr 的偏移（十进制或 0x 十六进制）")
                    putStr("vaddr", "可选：虚拟地址（十进制或 0x 十六进制）")
                    putStr("offset", "可选：文件偏移（十进制或 0x 十六进制）")
                    putInt("count", "指令条数，默认 40，最大 $MAX_DISASM")
                    putEnum("thumb", listOf("auto", "true", "false"), "ARM32 是否按 Thumb 解码，默认 auto")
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
                    val entry = o["entry"].text()?.takeIf { it.isNotBlank() }
                    val inp = loadElf(path, entry, workDir())
                    val so = SoFile(inp.bytes)
                    val arch = when (so.machine) {
                        183 -> "aarch64"
                        40 -> "arm"
                        else -> return@runCatching "该 ELF 机器为 ${so.machineName}，暂不支持反汇编；可用 so_inspect / so_patch 定位与修改。"
                    }
                    val symName = o["symbol"].text()?.takeIf { it.isNotBlank() }
                    val delta = parseNum(o["delta"].text()) ?: 0L
                    val vaArg = parseNum(o["vaddr"].text())
                    val offArg = parseNum(o["offset"].text())
                    val countReq = (o["count"].int() ?: 40).coerceIn(1, MAX_DISASM)
                    val given = listOfNotNull(symName, vaArg, offArg).size
                    if (given == 0) return@runCatching "需要 symbol / vaddr / offset 之一作为起点"
                    if (given > 1) return@runCatching "symbol / vaddr / offset 只能给一个"

                    val sym = symName?.let { so.symbol(it) }
                    val thumbArg = o["thumb"].text()?.lowercase() ?: "auto"
                    val thumb: Boolean = when (arch) {
                        "arm" -> when (thumbArg) {
                            "true" -> true
                            "false" -> false
                            else -> sym != null && sym.isFunc && (sym.value and 1L) != 0L
                        }
                        else -> false
                    }
                    val (off, va, desc) = when {
                        symName != null -> so.locate(null, null, symName, delta)
                        vaArg != null -> {
                            val off0 = so.vaddrToOffset(vaArg + delta)
                                ?: return@runCatching "vaddr 0x${(vaArg + delta).toString(16)} 未映射到 PT_LOAD 文件范围" + if (so.isBssAddr(vaArg + delta)) "（在 .bss）" else ""
                            Triple(off0, vaArg + delta, "vaddr=0x${(vaArg + delta).toString(16)}")
                        }
                        else -> {
                            val o0 = offArg!!
                            if (o0 < 0 || o0 >= inp.bytes.size) return@runCatching "offset 0x${o0.toString(16)} 超出文件大小 ${inp.bytes.size}"
                            Triple(o0, so.offsetToVaddr(o0) ?: -1L, "offset=0x${o0.toString(16)}")
                        }
                    }
                    // 符号大小限制条数，避免函数结束后继续读进相邻函数
                    var cap = countReq
                    if (sym != null && sym.size > 0) {
                        val unit = if (thumb) 2 else 4
                        cap = minOf(cap, ((sym.size + unit - 1) / unit).toInt().coerceAtLeast(1))
                    }
                    val unit = if (thumb) 2 else 4
                    val remain = inp.bytes.size - off.toInt()
                    cap = minOf(cap, (remain / unit).coerceAtLeast(0))
                    if (cap <= 0) return@runCatching "起点处没有足够字节可反汇编（offset=0x${off.toString(16)}）"

                    val sb = StringBuilder()
                    sb.appendLine("ELF: ${inp.label}  ${so.machineName}/${so.abiName}  arch=$arch${if (arch == "arm") " thumb=$thumb" else ""}")
                    sb.appendLine("起点: $desc  文件偏移=0x${off.toString(16)}  虚拟地址=0x${va.toString(16)}  指令数=$cap")
                    if (sym != null) sb.appendLine("符号: ${sym.name}  value=0x${sym.value.toString(16)}  size=${sym.size}  ${sym.typeName}")
                    if (arch == "arm" && !thumb) sb.appendLine("提示: 这是 A32（ARM）解码；A32 的 VFP/NEON 协处理器指令会显示为 .inst 0x........（原字节保留，未误译）")
                    if (arch == "arm" && thumb) sb.appendLine("提示: 这是 Thumb（T16）解码；32 位 Thumb-2 仅覆盖分支与 MOVW/MOVT，其余显示 .inst.w")
                    val lines = SoDisasm.disasm(inp.bytes, off.toInt(), va, arch, thumb, cap)
                    for (l in lines) {
                        sb.appendLine("  0x%08x  %-20s  %s".format(l.addr, l.bytes.joinToString(" ") { "%02x".format(it.toInt() and 0xFF) }, l.text))
                    }
                    if (lines.isEmpty()) sb.appendLine("  （没有解出指令）")
                    sb.toString().trimEnd()
                }.getOrElse { "[so_disasm] ${it.javaClass.simpleName}: ${it.message.orEmpty().take(600)}" }
                listOf(UIMessagePart.Text(out))
            }
        },
    )

    // ==================== 工具 4：so_patch ====================

    private fun soPatchTool(workDir: () -> String) = Tool(
        name = "so_patch",
        description = "修改 .so 字节并输出到新文件（不改原文件）。patches 是 JSON 数组，每项 {offset|vaddr|symbol, delta?, bytes:\"十六进制\" 或 asm:\"mov w0, #1; ret\", expect?:\"原字节十六进制\", note?}；offset/vaddr/symbol 三选一，bytes/asm 二选一，expect 给了就先校验原字节不一致则整批失败。asm 支持 mov/movs/ret/nop/bx lr/b/cbz/cbnz；复杂指令用 bytes。path 为 .so，或 APK+entry（此时输出的是改好的单独 .so，不改 APK）。改 APK 内 .so 并重打包签名请用 apk_build 的 so_patches。",
        parameters = {
            InputSchema.Obj(
                properties = buildJsonObject {
                    putStr("path", ".so 文件路径或 APK 路径")
                    putStr("entry", "可选：path 为 APK 时的 .so 条目名")
                    putStr("out", "输出 .so 文件路径（不能与 path 相同）")
                    putStr(
                        "patches",
                        "JSON 数组字符串：[{offset|vaddr|symbol, delta?, bytes:\"1f 20 03 d5\", expect?:\"..\", note?\"\"}]"
                    )
                },
                required = listOf("path", "out", "patches"),
            )
        },
        needsApproval = { false },
        execute = { args ->
            heavy {
                val out = runCatching {
                    val o = args.obj() ?: return@runCatching "参数必须是 JSON 对象"
                    val path = o["path"].text() ?: return@runCatching "缺少 path"
                    val outPath = o["out"].text() ?: return@runCatching "缺少 out"
                    val entry = o["entry"].text()?.takeIf { it.isNotBlank() }
                    val patchesRaw = o["patches"].text() ?: return@runCatching "缺少 patches"
                    val arr = runCatching { kotlinx.serialization.json.Json.parseToJsonElement(patchesRaw).jsonArray }.getOrNull()
                        ?: return@runCatching "patches 必须是 JSON 数组"
                    val inp = loadElf(path, entry, workDir())
                    val srcFile = resolveFile(path, workDir())
                    val dst = resolveFile(outPath, workDir())
                    if (entry == null && dst.absoluteFile == srcFile.absoluteFile) {
                        return@runCatching "输出路径不能和源文件相同（不覆盖原 .so）：${dst.absolutePath}"
                    }
                    val so = SoFile(inp.bytes)
                    val specs = try { parsePatchArray(arr) } catch (e: IllegalArgumentException) { return@runCatching e.message ?: "patches 参数错误" }
                    val (patched, applied) = so.patch(specs)
                    val sha = SoFile.hexCompact(java.security.MessageDigest.getInstance("SHA-256").digest(patched))
                    dst.parentFile?.mkdirs()
                    dst.writeBytes(patched)
                    val sb = StringBuilder()
                    sb.appendLine("已生成: ${dst.absolutePath}")
                    sb.appendLine("大小: ${patched.size} bytes（原 ${inp.bytes.size}）")
                    sb.appendLine("SHA-256: $sha")
                    sb.appendLine("来源: ${inp.label}")
                    sb.appendLine("应用 ${applied.size} 条补丁:")
                    for ((i, a) in applied.withIndex()) {
                        sb.appendLine("  [${i + 1}] ${a.target}")
                        sb.appendLine("      offset=0x${a.offset.toString(16)}  vaddr=${if (a.vaddr >= 0) "0x${a.vaddr.toString(16)}" else "-"}")
                        sb.appendLine("      before: ${SoFile.hex(a.before)}")
                        sb.appendLine("      after : ${SoFile.hex(a.after)}")
                    }
                    if (isApkFile(srcFile)) {
                        sb.appendLine("提示: 这是从 APK 里抠出来单独修改的 .so；要装回 APK 请用 apk_build 的 so_patches。")
                    }
                    sb.toString().trimEnd()
                }.getOrElse { "[so_patch] ${it.javaClass.simpleName}: ${it.message.orEmpty().take(600)}" }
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
}
