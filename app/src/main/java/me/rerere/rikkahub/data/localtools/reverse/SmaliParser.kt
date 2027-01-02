package me.rerere.rikkahub.data.localtools.reverse

import java.io.ByteArrayOutputStream

/**
 * Smali 文本解析 + Dalvik 指令编码器（纯 Kotlin）。
 * 将方法体 Smali 文本编译成 code_item 字节（16 位 code unit 数组 + tries/handlers）。
 * 所有外部引用（string/type/field/method）通过 [Pool] 接口映射到 DEX 索引（支持新增池项）。
 */
object SmaliAssembler {

    interface Pool {
        fun stringIdx(s: String): Int
        fun typeIdx(desc: String): Int
        fun fieldIdx(owner: String, name: String, type: String): Int
        fun methodIdx(owner: String, name: String, params: List<String>, ret: String): Int
        fun methodProtoIdx(params: List<String>, ret: String): Int
    }

    data class ParsedMethod(
        val accessFlags: Int, val name: String, val params: List<String>, val returnType: String,
        val registersSize: Int?, val localsSize: Int? = null, val codeLines: List<String>,
        val paramNames: List<String?> = emptyList(),
    ) {
        val methodIdxKey: String get() = name + "(" + params.joinToString("") + ")" + returnType
    }

    /** 解析一个类的 Smali 文本中的所有 .method 块（返回类头 flags 供调用方更新） */
    data class ParsedClass(
        val classFlags: Int, val descriptor: String, val superDescriptor: String?,
        val interfaces: List<String>, val sourceFile: String?,
        val staticFields: List<ParsedField>, val instanceFields: List<ParsedField>,
        val methods: List<ParsedMethod>,
    )

    data class ParsedField(val flags: Int, val name: String, val type: String, val staticValue: String?, val isStatic: Boolean)

    fun parseFlags(tokens: List<String>, isClass: Boolean): Int {
        var fl = 0
        for (t in tokens) when (t) {
            "public" -> fl = fl or 0x01
            "private" -> fl = fl or 0x02
            "protected" -> fl = fl or 0x04
            "static" -> fl = fl or 0x08
            "final" -> fl = fl or 0x10
            "super", "synchronized" -> fl = fl or 0x20
            "interface" -> fl = fl or 0x200
            "volatile" -> fl = fl or 0x40
            "bridge" -> fl = fl or 0x40
            "transient" -> fl = fl or 0x80
            "varargs" -> fl = fl or 0x80
            "native" -> fl = fl or 0x100
            "abstract" -> fl = fl or 0x400
            "strictfp" -> fl = fl or 0x800
            "synthetic" -> fl = fl or 0x1000
            "constructor", "<init>" -> fl = fl or 0x10000
            "enum" -> fl = fl or 0x4000
            "annotation" -> fl = fl or 0x2000
        }
        if (isClass) {
            // class 的 super 标志位为 0x20 而非 interface
        }
        return fl
    }

    /** .locals 换算成 .registers 需要的「参数占用寄存器数」（long/double 占 2）。 */
    private fun methodLocalInsCount(params: List<String>, isStatic: Boolean): Int {
        var n = if (isStatic) 0 else 1
        for (p in params) n += if (p == "J" || p == "D") 2 else 1
        return n
    }

    fun parseClass(smali: String): ParsedClass {
        // apk_smali 的输出首行是 "=== L...; (classes.dex) ==="，末尾可能有 "... (输出达到 NKB 上限，已截断...)"。
        // 直接回填时这些行会混进来，这里统一过滤掉，免得模型还要手动删。
        val lines = smali.lines().filterNot {
            val t = it.trim()
            t.startsWith("===") || t.startsWith("... (") || t.startsWith("... 还有")
        }
        var clsFlags = 0
        var clsDesc = ""
        var superDesc: String? = null
        val ifaces = ArrayList<String>()
        var srcFile: String? = null
        val sFields = ArrayList<ParsedField>()
        val iFields = ArrayList<ParsedField>()
        val methods = ArrayList<ParsedMethod>()

        var methodOpen = false   // .method 是否已开但还没遇到 .end method
        var i = 0
        while (i < lines.size) {
            val raw = lines[i]
            val line = raw.trim()
            when {
                line.startsWith(".class") -> {
                    val parts = splitTokens(line).drop(1)
                    var desc = ""
                    val flTokens = ArrayList<String>()
                    for (p in parts) if (p.startsWith("L") || p.startsWith("[")) desc = p else flTokens.add(p)
                    clsFlags = parseFlags(flTokens, true)
                    clsDesc = desc
                }
                line.startsWith(".super") -> superDesc = line.removePrefix(".super").trim()
                line.startsWith(".implements") -> ifaces.add(line.removePrefix(".implements").trim())
                line.startsWith(".source") -> srcFile = unquote(line.removePrefix(".source").trim())
                line.startsWith(".field") -> {
                    val rest = line.removePrefix(".field").trim()
                    val eqPos = rest.indexOf(" = ")
                    val head = if (eqPos >= 0) rest.substring(0, eqPos) else rest
                    val value = if (eqPos >= 0) rest.substring(eqPos + 3).trim() else null
                    val tokens = splitTokens(head)
                    val last = tokens.last()
                    val isStatic = tokens.contains("static")
                    val name: String
                    val type: String
                    if (last.contains(':')) {
                        val c = last.indexOf(':')
                        name = last.substring(0, c)
                        type = last.substring(c + 1)
                    } else {
                        name = last
                        type = tokens.getOrElse(tokens.size - 2) { "I" }
                    }
                    val fl = parseFlags(tokens.dropLast(if (last.contains(':')) 1 else 2), false) or (if (isStatic) 0x08 else 0)
                    val pf = ParsedField(fl, name, type, value, isStatic)
                    if (isStatic) sFields.add(pf) else iFields.add(pf)
                    // 只在下一行就是 .end field 时吞掉它（循环底部还有 i++，所以这里只 +1）。
                    // 原写法无条件往后找 .end field，标准单行 `.field public x:I`（没有 .end field）
                    // 会一路吞到下一个 .end field，把中间的字段和方法全部丢掉。
                    if (i + 1 < lines.size && lines[i + 1].trim().startsWith(".end field")) i += 1
                }
                line.startsWith(".method") -> {
                    val tokens = splitTokens(line.removePrefix(".method").trim())
                    val sig = tokens.last()
                    val name: String
                    val ret: String
                    val params: List<String>
                    val pIdx = sig.indexOf('(')
                    if (pIdx >= 0) {
                        name = sig.substring(0, pIdx)
                        val pEnd = sig.indexOf(')')
                        params = parseTypeList(sig.substring(pIdx + 1, pEnd))
                        ret = sig.substring(pEnd + 1)
                    } else { name = sig; params = emptyList(); ret = "V" }
                    var flags = parseFlags(tokens.dropLast(1), false)
                    if (name == "<init>") flags = flags or 0x10000
                    val body = ArrayList<String>()
                    var regs: Int? = null
                    var localsCount: Int? = null
                    methodOpen = true
                    i++
                    while (i < lines.size && !lines[i].trim().startsWith(".end method")) {
                        val l = lines[i].trim()
                        if (l.startsWith(".registers")) regs = l.removePrefix(".registers").trim().toIntOrNull()
                        else if (l.startsWith(".locals")) {
                            // .locals N = 局部变量数（不含参数），换算需要 isStatic，记下来在 assembleMethod 里算
                            l.removePrefix(".locals").trim().toIntOrNull()?.let { localsCount = it }
                        }
                        else if (l.isNotEmpty() && !l.startsWith(".param") && !l.startsWith(".line") && !l.startsWith(".local") && !l.startsWith(".end local") && !l.startsWith(".restart local") && !l.startsWith(".prologue") && !l.startsWith(".epilogue")) {
                            body.add(l)
                        }
                        i++
                    }
                    if (i < lines.size) methodOpen = false   // 正常遇到 .end method
                    methods.add(ParsedMethod(
                        accessFlags = flags, name = name, params = params, returnType = ret,
                        registersSize = regs, localsSize = localsCount, codeLines = body,
                    ))
                }
            }
            i++
        }
        // 校验：没有 .class 描述符、或 .method/.end method 不配对，都算解析失败，直接抛出来
        // （原来静默产出空/半个类，打包后装上去才崩，很难定位）
        if (clsDesc.isEmpty()) throw IllegalArgumentException("smali 缺少 .class 行（需要一个 .class public ... Lxxx; 声明）")
        if (methodOpen) throw IllegalArgumentException("smali 里 .method 没有配对的 .end method（${clsDesc}）")
        return ParsedClass(clsFlags, clsDesc, superDesc, ifaces, srcFile, sFields, iFields, methods)
    }

    private fun parseTypeList(s: String): List<String> {
        val res = ArrayList<String>()
        var i = 0
        while (i < s.length) {
            var start = i
            while (s[i] == '[') i++
            if (s[i] == 'L') {
                val semi = s.indexOf(';', i)
                i = if (semi >= 0) semi + 1 else s.length
            } else i++
            res.add(s.substring(start, i))
        }
        return res
    }

    private fun unquote(s: String): String = if (s.startsWith("\"") && s.endsWith("\"")) DexFile.unesc(s) else s

    /** 拆分参数：双引号内的空格与逗号不拆分，逗号作分隔符（花括号/大括号内同样处理） */
    fun splitArgs(s: String): List<String> {
        val res = ArrayList<String>()
        var depth = 0
        var inStr = false
        val cur = StringBuilder()
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '\\' && inStr && i + 1 < s.length) { cur.append(c).append(s[i + 1]); i += 2; continue }
            if (c == '"') inStr = !inStr
            when {
                inStr -> cur.append(c)
                c == '{' || c == '(' -> { depth++; cur.append(c) }
                c == '}' || c == ')' -> { depth--; cur.append(c) }
                c == ',' && depth == 0 -> { res.add(cur.toString().trim()); cur.setLength(0) }
                else -> cur.append(c)
            }
            i++
        }
        if (cur.isNotBlank()) res.add(cur.toString().trim())
        return res
    }

    fun splitTokens(s: String): List<String> {
        val res = ArrayList<String>()
        var inStr = false
        val cur = StringBuilder()
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '\\' && inStr && i + 1 < s.length) { cur.append(c).append(s[i + 1]); i += 2; continue }
            if (c == '"') inStr = !inStr
            if (c.isWhitespace() && !inStr) { if (cur.isNotEmpty()) { res.add(cur.toString()); cur.setLength(0) } }
            else cur.append(c)
            i++
        }
        if (cur.isNotEmpty()) res.add(cur.toString())
        return res
    }

    // ==================== 方法体编码 ====================

    private data class InsnItem(val line: String, val label: String?, val op: DalvikOp?, val pseudoKind: Int = 0, var width: Int = 1, var pos: Int = 0)
    private data class CatchSpec(val types: List<String>, val startLabel: String, val endLabel: String, val handlerLabel: String, val groupKey: String = "")

    fun parseNumeric(s: String, bits: Int = 32): Long {
        var t = s.trim()
        if (t.endsWith("L") || t.endsWith("l")) t = t.dropLast(1)
        var neg = false
        if (t.startsWith("-")) { neg = true; t = t.substring(1) }
        else if (t.startsWith("+")) t = t.substring(1)
        val v = if (t.startsWith("0x") || t.startsWith("0X")) {
            val hex = t.substring(2)
            hex.toULong(16).toLong()
        } else t.toLongOrNull() ?: 0L
        return if (neg) -v else v
    }

    private fun floatLiteralToInt(tok: String): Int {
        val t = tok.trim()
        if (t.startsWith("0x") || t.startsWith("-0x")) return parseNumeric(t).toInt()
        return try { java.lang.Float.floatToIntBits(t.toFloat()) } catch (_: Exception) { parseNumeric(t).toInt() }
    }
    private fun doubleLiteralToLong(tok: String): Long {
        val t = tok.trim()
        if (t.startsWith("0x") || t.startsWith("-0x")) return parseNumeric(t)
        return try { java.lang.Double.doubleToLongBits(t.toDouble()) } catch (_: Exception) { parseNumeric(t) }
    }

    fun assembleMethod(method: ParsedMethod, isStatic: Boolean, pool: Pool): ByteArray {
        // 解析所有行成指令/payload/标签
        val items = ArrayList<InsnItem>()
        val labels = HashMap<String, Int>() // label -> 后续分配的 pos（先记录引用，第二遍解析）
        val catchSpecs = ArrayList<CatchSpec>()
        // payload 行单独编码
        val lines = method.codeLines
        var i = 0
        while (i < lines.size) {
            val raw = lines[i].trim()
            i++
            when {
                raw.startsWith(":") && !raw.startsWith(":.") -> {
                    items.add(InsnItem(raw, raw.substring(1), null, width = 0))
                }
                raw.startsWith(".packed-switch") -> {
                    val firstKey = parseNumeric(raw.substringAfter(".packed-switch").trim()).toInt()
                    val cases = ArrayList<Pair<Int, String>>()
                    while (i < lines.size && !lines[i].trim().startsWith(".end packed-switch")) {
                        val l = lines[i].trim()
                        if (l.startsWith(":")) cases.add(firstKey + cases.size to l.substring(1))
                        i++
                    }
                    i++ // .end
                    val sb = StringBuilder(".packed-switch $firstKey ")
                    cases.forEachIndexed { idx, c -> sb.append(if (idx == 0) "" else ",").append(c.first).append(" ").append(c.second) }
                    items.add(InsnItem(sb.toString(), null, null, pseudoKind = 1, width = 4 + cases.size * 2))
                }
                raw.startsWith(".sparse-switch") -> {
                    val cases = ArrayList<Pair<Int, String>>()
                    while (i < lines.size && !lines[i].trim().startsWith(".end sparse-switch")) {
                        val l = lines[i].trim()
                        if ("->" in l) {
                            val k = parseNumeric(l.substringBefore("->").trim()).toInt()
                            val lbl = l.substringAfter("->").trim().removePrefix(":").trim()
                            cases.add(k to lbl)
                        }
                        i++
                    }
                    i++
                    val sb = StringBuilder(".sparse-switch")
                    for (c in cases) sb.append(" ").append(c.first).append(" ").append(c.second)
                    items.add(InsnItem(sb.toString(), null, null, pseudoKind = 2, width = 2 + cases.size * 4))
                }
                raw.startsWith(".array-data") -> {
                    val ew = raw.substringAfter(".array-data").trim().toInt()
                    val vals = ArrayList<String>()
                    while (i < lines.size && !lines[i].trim().startsWith(".end array-data")) {
                        val l = lines[i].trim()
                        if (l.isNotEmpty() && !l.startsWith(":")) vals.add(l)
                        i++
                    }
                    i++
                    items.add(InsnItem(".array-data $ew " + vals.joinToString(" "), null, null, pseudoKind = 3, width = 4 + (ew * vals.size + 1) / 2))
                }
                raw.startsWith(".catch") -> {
                    // .catch LEx; {:try_start .. :try_end} :handler  （支持单行格式）
                    val open = raw.indexOf('{')
                    val close = raw.indexOf('}')
                    if (open > 0 && close > open) {
                        val before = raw.substring(0, open).trim()
                        // 范围写法是「:a .. :b :c .. :d ...」多段并列。
                        // 不能按 ".." split：`":l23 .. :l29 :l42 .. :l48"` 会切成
                        // ["l23", "l29 :l42", "l48"] —— 中间两段粘一起，标签全查不到。
                        // 正确做法：去掉 ".." 之后按空白分词，两两配对。
                        val rangeToks = raw.substring(open + 1, close).replace("..", " ")
                            .trim().split(Regex("\\s+")).map { it.trim().removePrefix(":") }
                        val handler = raw.substring(close + 1).trim().removePrefix(":").trim()
                        // .catchall 的 before 是 ".catchall"；removePrefix(".catch") 后剩 "all"，
                        // 原代码拿 "all" 去跟 ".catchall" 比，永远不相等 → 变成 catch Lall; 类。
                        val typeStr = before.removePrefix(".catchall").removePrefix(".catch").trim()
                        val type = if (before.startsWith(".catchall") || typeStr.isEmpty()) "" else typeStr
                        // 一条 .catch 可覆盖多段范围，每段生成一条 CatchSpec（合进同一个 try 组）
                        val types = if (type.isEmpty()) emptyList() else listOf(type)
                        val gk = (0 until rangeToks.size step 2)
                            .map { "${rangeToks[it]}..${rangeToks[it + 1]}" }.sorted().joinToString("|")
                        var ri = 0
                        while (ri + 1 < rangeToks.size) {
                            catchSpecs.add(CatchSpec(types, rangeToks[ri], rangeToks[ri + 1], handler, gk))
                            ri += 2
                        }
                    }
                }
                else -> {
                    val sp = raw.indexOf(' ')
                    val opName = if (sp < 0) raw else raw.substring(0, sp)
                    val op = OpCodes.byName(opName)
                    items.add(InsnItem(raw, null, op, width = op?.width ?: 1))
                }
            }
        }

        // 计算寄存器数（若未写 .registers 自动推断最大寄存器号 + insSize）
        val insParams = method.params.size + if (isStatic) 0 else 1
        val localsRegs = method.registersSize
        val maxRegHolder = AtomicInt(-1)
        val touchRegCb: (Int) -> Unit = { r -> if (r > maxRegHolder.v) maxRegHolder.v = r }

        // 收集每个 label 指向的指令下标
        var pos = 0
        val insnPosByItemIndex = IntArray(items.size)
        for (idx in items.indices) {
            val it = items[idx]
            it.pos = pos
            if (it.label != null) labels[it.label] = pos
            pos += it.width
        }
        val totalUnits = pos

        // 第一遍编码（跳转偏移先填 0 以确定宽度；goto 宽度自适应）
        // 两轮宽度迭代确保 16 位/32 位跳转不溢出
        // 宽度固定（goto 用原格式，跳转超出短距离时可由用户改用 /16 或 /32）
        pos = 0
        for (it in items) {
            it.pos = pos
            labels[it.label ?: ""] = pos
            pos += it.width
        }
        for (it in items) if (it.label != null) labels[it.label!!] = it.pos

        // switch payload 地址 -> 引用它的 switch 指令地址（DEX 规范：case 偏移相对 switch 指令地址）
        val switchBase = HashMap<Int, Int>()
        for (x in items) {
            val code = x.op?.code ?: continue
            if (code != 0x2b && code != 0x2c) continue
            val tok = x.line.substringAfterLast(',').trim().removePrefix(":")
            val target = labels[tok] ?: continue
            switchBase.putIfAbsent(target, x.pos)
        }

        val encOut = ArrayList<IntArray>()
        for (it in items) encOut.add(encodeInsn(it, it.pos, labels, pool, method, touchRegCb, switchBase))

        // 正确处理 long/double 参数占 2 个寄存器：insSize 必须按 slots 计，
        // 否则手写的 `.locals N` + J/D 参数会让 regsSize 少算，且 .registers 0 的
        // 无参实例方法会被强制抬到 1（insParamsCount 只用于 code_item.ins_size，
        // 不是 registers_size 下限）。
        var insParamsCount = if (isStatic) 0 else 1
        for (p in method.params) insParamsCount += if (p == "J" || p == "D") 2 else 1
        // .locals N 表示「局部变量 N 个，不含参数」，换算成总寄存器数要加参数占用（long/double 占 2）
        val localsAsRegs = method.localsSize?.let { it + methodLocalInsCount(method.params, isStatic) }
        // registers_size 必须 ≥ ins_size（ART/DEX 校验硬性要求）：
        // 都没写 `.registers`/`.locals`、又只用了参数寄存器 p0.. 时（空方法体 + 直接 return p0 这类），
        // 仅靠 maxRegHolder 推不出来，必须把参数槽数当下限兜底。
        // 同时 maxRegHolder 初始 -1（写了 .registers 0 的静态空方法保持 0，不被 +1 抬成 1）。
        val useRegs = maxOf(localsRegs ?: 0, localsAsRegs ?: 0, insParamsCount, maxRegHolder.v + 1)

        val units = ArrayList<Int>()
        for (arr in encOut) for (u in arr) units.add(u and 0xFFFF)
        val insnsSize = units.size

        data class TryRec(val start: Int, val count: Int, val relOff: Int)
        val triesRec = ArrayList<TryRec>()
        val rangeGroups = LinkedHashMap<String, MutableList<CatchSpec>>()
        for (c in catchSpecs) {
            rangeGroups.getOrPut(c.groupKey) { ArrayList() }.add(c)
        }
        val groupBlocks = ArrayList<Pair<Int, ByteArray>>()
        var accDataBytes = 0
        for ((_, group) in rangeGroups) {
            val block = ByteArrayOutputStream()
            val nonCatchAll = group.filter { it.types.isNotEmpty() }.distinctBy { it.types[0] }
            val catchAll = group.filter { it.types.isEmpty() }
            writeSleb(block, if (catchAll.isNotEmpty()) -nonCatchAll.size else nonCatchAll.size)
            for (sp in nonCatchAll) {
                writeUleb(block, pool.typeIdx(DexFile.toDescriptor(sp.types[0])))
                writeUleb(block, labels[sp.handlerLabel] ?: 0)
            }
            if (catchAll.isNotEmpty()) writeUleb(block, labels[catchAll[0].handlerLabel] ?: 0)
            groupBlocks.add(accDataBytes to block.toByteArray())
            accDataBytes += block.size()
        }
        var gi = 0
        for ((_, group) in rangeGroups) {
            val rel = groupBlocks[gi].first
            for (sp in group) {
                val st = labels[sp.startLabel] ?: 0
                val en = labels[sp.endLabel] ?: st
                if (en > st) triesRec.add(TryRec(st, en - st, rel))
            }
            gi++
        }
        triesRec.sortBy { it.start }
        val triesDedup = ArrayList<TryRec>()
        for (t in triesRec) {
            if (triesDedup.isEmpty() || triesDedup.last().start != t.start || triesDedup.last().count != t.count) triesDedup.add(t)
        }

        val out = ByteArrayOutputStream()
        fun w16(v: Int) { out.write(v and 0xFF); out.write((v ushr 8) and 0xFF) }
        fun w32(v: Int) { w16(v and 0xFFFF); w16((v ushr 16) and 0xFFFF) }
        w16(useRegs)
        w16(insParamsCount)
        var maxOuts = 0
        for (it in items) {
            val f = it.op?.fmt
            if (f in listOf("35c", "45cc", "3rc", "4rcc")) {
                val cnt = countRegsInBraces(it.line)
                if (cnt > maxOuts) maxOuts = cnt
            }
        }
        w16(maxOuts)
        w16(triesDedup.size)
        w32(0) // debug_info_off 置 0（省空间且不影响 ART 执行）
        w32(insnsSize)
        for (u in units) w16(u)
        if (insnsSize % 2 != 0 && triesDedup.isNotEmpty()) w16(0) // 4 字节对齐 padding
        if (triesDedup.isNotEmpty()) {
            // handler_off 相对「handler 数据区起点」（= tries 数组之后、encoded_catch_handler_list 的 size uleb 之后），
            // 也就是必须加上 uleb(handler_list_size) 的字节数。少加 1 会让 handler 指到 size uleb 本身 →
            // 反汇编时 handler 地址算成 0，生成 :l0 标签，try 表整体错位。
            val hdrBytes = ulebSizeOf(groupBlocks.size)
            for (t in triesDedup) { w32(t.start); w16(t.count); w16(hdrBytes + t.relOff) }
            writeUleb(out, groupBlocks.size)
            for (gb in groupBlocks) out.write(gb.second)
        }
        return out.toByteArray()
    }

    /** 解析 :pswitch_<十进制地址> / :sswitch_<地址> / :l<地址> / :array_data_<地址> 里内嵌的地址。 */
    private fun pswitchAddr(lbl: String): Int? {
        val m = Regex("""^(?:pswitch|sswitch|l|packed_switch|sparse_switch|array_data|try_start)_?(\d+)$""").find(lbl) ?: return null
        return m.groupValues[1].toIntOrNull()
    }

    private fun countRegsInBraces(line: String): Int {
        val s = line.substringAfter('{', "").substringBefore('}')
        val m = Regex("""v(\d+)\s*\.\.\s*v(\d+)""").find(s)
        if (m != null) return m.groupValues[2].toInt() - m.groupValues[1].toInt() + 1
        return splitArgs(s).size
    }

    private class AtomicInt(var v: Int)

    /** 一个值写成 uleb 后占几个字节。 */
    private fun ulebSizeOf(v: Int): Int { var x = v; var n = 1; while (x > 0x7F) { x = x ushr 7; n++ }; return n }

    private fun writeUleb(out: ByteArrayOutputStream, value: Int) {
        var v = value
        do {
            var b = v and 0x7F
            v = v ushr 7
            if (v != 0) b = b or 0x80
            out.write(b)
        } while (v != 0)
    }

    private fun writeSleb(out: ByteArrayOutputStream, value: Int) {
        var v = value
        var more = true
        while (more) {
            var b = v and 0x7F
            v = v shr 7
            if ((v == 0 && b and 0x40 == 0) || (v == -1 && b and 0x40 != 0)) more = false else b = b or 0x80
            out.write(b)
        }
    }

    private fun parseReg(tok: String): Int {
        val t = tok.trim()
        return when {
            t.startsWith("v") -> t.substring(1).toInt()
            t.startsWith("p") -> t.substring(1).toInt() // p0 在方法体内需换算成 v(regCount-ins+0)，下面处理
            else -> t.toIntOrNull() ?: 0
        }
    }

    private fun convertPRegs(line: String, method: ParsedMethod, isStatic: Boolean, regs: Int): String {
        val regRe = Regex("""(?<=[\s,{])p(\d+)(?=[\s,}]|$)""")
        if (!regRe.containsMatchIn(line)) return line
        // ins 是参数占用的寄存器槽数（long/double 占 2 槽、非静态加 this），不是参数个数：
        // 之前按 params.size 算，遇到 wide 参数 base 会多 1 及以上 → p0 落进 long 的后半槽。
        val ins = methodLocalInsCount(method.params, isStatic)
        val base = regs - ins
        return line.replace(regRe) { m -> "v" + (base + m.groupValues[1].toInt()) }
    }

    private fun encodeInsn(it: InsnItem, pos: Int, labels: Map<String, Int>, pool: Pool, method: ParsedMethod, touchReg: (Int) -> Unit, switchBase: Map<Int, Int>): IntArray {
        // pN 参数寄存器换算成 vN：标准 smali 用 p0/p1 指参数，方法体内必须换成绝对寄存器号。
        // convertPRegs 之前写了但从没被调用，手写 smali 的 p0/p1 会被当成 v0/v1 → 寄存器全错位。
        val useRegsForP = maxOf(method.registersSize ?: 0,
            method.localsSize?.let { it + methodLocalInsCount(method.params, (method.accessFlags and 0x08) != 0) } ?: 0)
        // convertPRegs 只在「手写标准 smali 用 pN」时生效；apk_smali 反汇编输出全是 vN，
        // 一旦对字符串字面量/类名里的 "p0" 做替换，会把 "p0" 改成 "v1"、把 "LA1/p0;" 改成 "LA1/v9;"
        // （见 LA1/C0;、LA1/F0; 回归）。只在 token 里出现真正的 pN 寄存器时才转换。
        val hasPReg = Regex("""(?<=[\s,{])p\d+(?=[\s,}]|$)""").containsMatchIn(it.line)
        val srcLine = if (hasPReg && useRegsForP > 0) convertPRegs(it.line, method, (method.accessFlags and 0x08) != 0, useRegsForP) else it.line
        val it = it.copy(line = srcLine)
        // 伪指令 payload
        if (it.pseudoKind == 1) {
            // .packed-switch firstKey key1 lbl1,key2 lbl2...
            val rest = it.line.removePrefix(".packed-switch").trim()
            val base = switchBase[pos] ?: pos
            val firstKey = parseNumeric(rest.substringBefore(' ').trim()).toInt()
            val pairs = splitArgs(rest.substringAfter(' ').trim())
            val arr = ArrayList<Int>()
            arr.add(0x0100); arr.add(pairs.size); arr.add(firstKey and 0xFFFF); arr.add((firstKey ushr 16) and 0xFFFF)
            for (p in pairs) {
                val parts = p.trim().split(Regex("\\s+"))
                // DexFile 输出的 case 目标是 :pswitch_<地址>，这个标签从不单独成行
                // （payload 段落是内联写的），所以 labels 里查不到。原代码 removePrefix("l") 又剥错了，
                // 结果 target=0 → 所有 case 都跳回方法开头，switch 逻辑全废。
                val lbl = parts.last().removePrefix(":")
                val target = labels[lbl] ?: pswitchAddr(lbl) ?: 0
                val off = target - base
                arr.add(off and 0xFFFF); arr.add((off ushr 16) and 0xFFFF)
            }
            return arr.toIntArray()
        }
        if (it.pseudoKind == 2) {
            val toks = splitTokens(it.line.removePrefix(".sparse-switch").trim())
            val base = switchBase[pos] ?: pos
            val arr = ArrayList<Int>()
            arr.add(0x0200); arr.add(toks.size / 2)
            for (k in 0 until toks.size step 2) {
                val key = parseNumeric(toks[k]).toInt()
                arr.add(key and 0xFFFF); arr.add((key ushr 16) and 0xFFFF)
            }
            for (k in 1 until toks.size step 2) {
                val lbl = toks[k].removePrefix(":")
                // 同上：:sswitch_<地址> 是内嵌地址的伪标签，labels 里没有
                val target = labels[lbl] ?: pswitchAddr(lbl) ?: 0
                val off = target - base
                arr.add(off and 0xFFFF); arr.add((off ushr 16) and 0xFFFF)
            }
            return arr.toIntArray()
        }
        if (it.pseudoKind == 3) {
            val rest = it.line.removePrefix(".array-data").trim()
            val ew = parseNumeric(rest.substringBefore(' ')).toInt()
            val vals = splitTokens(rest.substringAfter(' ').trim()).map { parseNumeric(it) }
            val bytes = ByteArray(vals.size * ew)
            for (i in vals.indices) {
                for (b in 0 until ew) bytes[i * ew + b] = (vals[i] ushr (b * 8)).toByte()
            }
            val arr = ArrayList<Int>()
            arr.add(0x0300); arr.add(ew); arr.add(vals.size and 0xFFFF); arr.add((vals.size ushr 16) and 0xFFFF)
            var i = 0
            while (i < bytes.size) {
                val lo = bytes[i].toInt() and 0xFF
                val hi = if (i + 1 < bytes.size) bytes[i + 1].toInt() and 0xFF else 0
                arr.add(lo or (hi shl 8))
                i += 2
            }
            return arr.toIntArray()
        }

        if (it.label != null) return intArrayOf()
        val op = it.op ?: return intArrayOf()
        val s = it.line
        fun lblOff(labelTok: String): Int {
            val key = labelTok.trim().removePrefix(":")
            return (labels[key] ?: 0) - pos
        }

        return when (op.fmt) {
            "10x" -> intArrayOf(op.code)
            "10t" -> {
                val t = s.substringAfter(' ').trim()
                val off = if (t.startsWith(":")) lblOff(t) else t.toInt()
                // 超 ±127 不能静默截断：原代码 off and 0xFF 直接把偏移截掉，跳转飞到别的地址，
                // 生成的 dex 能过格式自检但一跑就崩。改完代码行数变多时很容易触发。
                if (off !in -128..127) {
                    throw IllegalArgumentException("跳转偏移 $off 超出 10t 范围（±127）：$s —— 改用 goto/16（20t）或 goto/32（30t）")
                }
                intArrayOf(op.code or ((off and 0xFF) shl 8))
            }
            "11x" -> {
                val r = parseReg(s.substringAfter(' '))
                touchReg(r); intArrayOf(op.code or (r shl 8))
            }
            "11n" -> {
                val parts = splitArgs(s.substringAfter(' '))
                val r = parseReg(parts[0])
                val lit = parts.getOrElse(1) { "0x0" }.let { parseNumeric(it).toInt() }
                touchReg(r); intArrayOf(op.code or (r shl 8) or ((lit and 0xF) shl 12))
            }
            "12x" -> {
                val parts = splitArgs(s.substringAfter(' '))
                val a = parseReg(parts[0]); val b = parseReg(parts[1])
                touchReg(a); touchReg(b)
                intArrayOf(op.code or (a shl 8) or (b shl 12))
            }
            "20t" -> {
                val off = lblOff(s.substringAfter(' '))
                if (off !in -32768..32767) throw IllegalArgumentException("跳转偏移 $off 超出 20t 范围（±32767）：$s —— 改用 goto/32（30t）")
                intArrayOf(op.code, off and 0xFFFF)
            }
            "30t" -> {
                val off = lblOff(s.substringAfter(' '))
                intArrayOf(op.code, off and 0xFFFF, (off ushr 16) and 0xFFFF)
            }
            "21s" -> {
                val parts = splitArgs(s.substringAfter(' '))
                val r = parseReg(parts[0]); val lit = parseNumeric(parts[1]).toInt()
                touchReg(r); intArrayOf(op.code or (r shl 8), lit and 0xFFFF)
            }
            "21ih" -> {
                val parts = splitArgs(s.substringAfter(' '))
                val r = parseReg(parts[0]); val lit = (parseNumeric(parts[1]).toInt() ushr 16) and 0xFFFF
                touchReg(r); intArrayOf(op.code or (r shl 8), lit)
            }
            "21lh" -> {
                val parts = splitArgs(s.substringAfter(' '))
                val r = parseReg(parts[0]); val lit = (parseNumeric(parts[1]).shr(48)).toInt() and 0xFFFF
                touchReg(r); intArrayOf(op.code or (r shl 8), lit)
            }
            "21t" -> {
                val parts = splitArgs(s.substringAfter(' '))
                val r = parseReg(parts[0])
                touchReg(r)
                intArrayOf(op.code or (r shl 8), lblOff(parts[1]))
            }
            "21c", "31c" -> {
                val parts = splitArgs(s.substringAfter(' '))
                val r = parseReg(parts[0])
                touchReg(r)
                val idx = resolveRef(op.code, parts[1], pool)
                if (op.fmt == "21c") intArrayOf(op.code or (r shl 8), idx and 0xFFFF)
                else intArrayOf(op.code or (r shl 8), idx and 0xFFFF, (idx ushr 16) and 0xFFFF)
            }
            "31i" -> {
                val parts = splitArgs(s.substringAfter(' '))
                val r = parseReg(parts[0]); val lit = parseNumeric(parts[1]).toInt()
                touchReg(r)
                intArrayOf(op.code or (r shl 8), lit and 0xFFFF, (lit ushr 16) and 0xFFFF)
            }
            "51l" -> {
                val parts = splitArgs(s.substringAfter(' '))
                val r = parseReg(parts[0])
                val tok = parts[1].trim().removeSuffix("L").removeSuffix("l")
                val v = parseNumeric(tok)
                touchReg(r)
                intArrayOf(op.code or (r shl 8), (v and 0xFFFF).toInt(), ((v ushr 16) and 0xFFFF).toInt(), ((v ushr 32) and 0xFFFF).toInt(), ((v ushr 48) and 0xFFFF).toInt())
            }
            "22x" -> {
                val parts = splitArgs(s.substringAfter(' '))
                val a = parseReg(parts[0]); val b = parseReg(parts[1])
                touchReg(a); touchReg(b)
                intArrayOf(op.code or (a shl 8), b)
            }
            "32x" -> {
                val parts = splitArgs(s.substringAfter(' '))
                val a = parseReg(parts[0]); val b = parseReg(parts[1])
                touchReg(a); touchReg(b)
                intArrayOf(op.code, a, b)
            }
            "22b" -> {
                val parts = splitArgs(s.substringAfter(' '))
                val a = parseReg(parts[0]); val b = parseReg(parts[1]); val lit = parseNumeric(parts[2]).toInt()
                touchReg(a); touchReg(b)
                intArrayOf(op.code or (a shl 8), (b and 0xFF) or ((lit and 0xFF) shl 8))
            }
            "22s", "22t" -> {
                val parts = splitArgs(s.substringAfter(' '))
                val a = parseReg(parts[0]); val b = parseReg(parts[1])
                touchReg(a); touchReg(b)
                val w1 = if (op.fmt == "22t") lblOff(parts[2]) else parseNumeric(parts[2]).toInt()
                intArrayOf(op.code or (a shl 8) or (b shl 12), w1 and 0xFFFF)
            }
            "22c" -> {
                val parts = splitArgs(s.substringAfter(' '))
                val a = parseReg(parts[0]); val b = parseReg(parts[1])
                touchReg(a); touchReg(b)
                intArrayOf(op.code or (a shl 8) or (b shl 12), resolveRef(op.code, parts[2], pool))
            }
            "23x" -> {
                val parts = splitArgs(s.substringAfter(' '))
                val a = parseReg(parts[0]); val b = parseReg(parts[1]); val c = parseReg(parts[2])
                touchReg(a); touchReg(b); touchReg(c)
                intArrayOf(op.code or (a shl 8), (b and 0xFF) or ((c and 0xFF) shl 8))
            }
            "31t" -> {
                val parts = splitArgs(s.substringAfter(' '))
                val r = parseReg(parts[0])
                touchReg(r)
                // 支持标签是 :array_data_ / :packed_switch_ 或直接 :l<addr>
                val target = labels[parts[1].trim().removePrefix(":")] ?: 0
                val off = target - pos
                intArrayOf(op.code or (r shl 8), off and 0xFFFF, (off ushr 16) and 0xFFFF)
            }
            "35c" -> {
                val open = s.indexOf('{'); val close = s.indexOf('}')
                val regs = splitArgs(s.substring(open + 1, close)).filter { it.isNotBlank() }.map { parseReg(it) }
                val tail = s.substring(close + 1).trim().removePrefix(",").trim()
                val cnt = regs.size
                val g = if (cnt >= 5) regs[4] else 0
                val c0 = if (cnt > 0) regs[0] else 0
                val d = if (cnt > 1) regs[1] else 0
                val e = if (cnt > 2) regs[2] else 0
                val f = if (cnt > 3) regs[3] else 0
                for (r in regs) touchReg(r)
                val refIdx = resolveRef(op.code, tail, pool)
                val u2 = (c0 and 0xF) or ((d and 0xF) shl 4) or ((e and 0xF) shl 8) or ((f and 0xF) shl 12)
                intArrayOf(op.code or (((cnt shl 4) or g) shl 8), refIdx and 0xFFFF, u2)
            }
            "3rc" -> {
                val open = s.indexOf('{'); val close = s.indexOf('}')
                val inside = s.substring(open + 1, close).trim()
                val m = Regex("""v(\d+)\s*\.\.\s*v(\d+)""").find(inside)
                val start: Int
                val cnt: Int
                if (m != null) { start = m.groupValues[1].toInt(); cnt = m.groupValues[2].toInt() - start + 1 }
                else { val single = inside.removePrefix("v").toIntOrNull() ?: 0; start = single; cnt = if (inside.isEmpty()) 0 else 1 }
                touchReg(start); touchReg(start + (if (cnt > 0) cnt - 1 else 0))
                val tail = s.substring(close + 1).trim().removePrefix(",").trim()
                val refIdx = resolveRef(op.code, tail, pool)
                intArrayOf(op.code or (cnt shl 8), refIdx and 0xFFFF, start)
            }
            "45cc" -> {
                val open = s.indexOf('{'); val close = s.indexOf('}')
                val regs = splitArgs(s.substring(open + 1, close)).filter { it.isNotBlank() }.map { parseReg(it) }
                val tail = s.substring(close + 1).trim().removePrefix(",").split(",", ignoreCase = false).map { it.trim() }
                val partsTail = splitArgs(s.substring(close + 1).trim().removePrefix(","))
                val refIdx = resolveRef(op.code, partsTail[0], pool)
                val protoDesc = partsTail.getOrElse(1) { "()V" }
                val protoIdx = resolveProtoDesc(protoDesc, pool)
                val cnt = regs.size
                val g = if (cnt >= 5) regs[4] else 0
                val c0 = if (cnt > 0) regs[0] else 0
                val d = if (cnt > 1) regs[1] else 0
                val e = if (cnt > 2) regs[2] else 0
                val f = if (cnt > 3) regs[3] else 0
                for (r in regs) touchReg(r)
                intArrayOf(op.code or (((cnt shl 4) or g) shl 8), refIdx, (c0) or (d shl 4) or (e shl 8) or (f shl 12), protoIdx)
            }
            "4rcc" -> {
                val open = s.indexOf('{'); val close = s.indexOf('}')
                val inside = s.substring(open + 1, close).trim()
                val m = Regex("""v(\d+)\s*\.\.\s*v(\d+)""").find(inside)
                val start: Int; val cnt: Int
                if (m != null) { start = m.groupValues[1].toInt(); cnt = m.groupValues[2].toInt() - start + 1 }
                else { val single = inside.removePrefix("v").toIntOrNull() ?: 0; start = single; cnt = if (inside.isEmpty()) 0 else 1 }
                touchReg(start); touchReg(start + (if (cnt > 0) cnt - 1 else 0))
                val partsTail = splitArgs(s.substring(close + 1).trim().removePrefix(","))
                val refIdx = resolveRef(op.code, partsTail.getOrElse(0) { "" }, pool)
                val protoIdx = resolveProtoDesc(partsTail.getOrElse(1) { "()V" }, pool)
                intArrayOf(op.code or (cnt shl 8), refIdx and 0xFFFF, start, protoIdx)
            }
            else -> intArrayOf(0)
        }
    }

    private fun resolveProtoDesc(desc: String, pool: Pool): Int {
        val t = desc.trim()
        val pIdx = t.indexOf('(')
        val pEnd = t.indexOf(')')
        val params = t.substring(pIdx + 1, pEnd).let { s ->
            val res = ArrayList<String>()
            var i = 0
            while (i < s.length) {
                val st = i
                while (s[i] == '[') i++
                if (s[i] == 'L') i = s.indexOf(';', i) + 1 else i++
                res.add(s.substring(st, i))
            }
            res
        }
        val ret = t.substring(pEnd + 1)
        return pool.methodProtoIdx(params, ret)
    }

    private fun resolveRef(op: Int, raw: String, pool: Pool): Int {
        val s = raw.trim()
        return when {
            s.startsWith("\"") -> pool.stringIdx(DexFile.unesc(s))
            op in 0x52..0x6d -> {
                val arrow = s.indexOf("->")
                val colon = s.lastIndexOf(':')
                val owner = s.substring(0, arrow)
                val name = s.substring(arrow + 2, colon)
                val type = s.substring(colon + 1)
                pool.fieldIdx(owner, name, type)
            }
            op in 0x6e..0x72 || op in 0x74..0x78 || op == 0xfa || op == 0xfb -> {
                val arrow = s.indexOf("->")
                val open = s.indexOf('(', arrow)
                val close = s.indexOf(')', open)
                val owner = s.substring(0, arrow)
                val name = s.substring(arrow + 2, open)
                val paramStr = s.substring(open + 1, close)
                val params = ArrayList<String>()
                var i = 0
                while (i < paramStr.length) {
                    val st = i
                    while (i < paramStr.length && paramStr[i] == '[') i++
                    if (i < paramStr.length && paramStr[i] == 'L') i = paramStr.indexOf(';', i) + 1 else i++
                    params.add(paramStr.substring(st, i))
                }
                val ret = s.substring(close + 1)
                pool.methodIdx(owner, name, params, ret)
            }
            else -> pool.typeIdx(DexFile.toDescriptor(s))
        }
    }
}
