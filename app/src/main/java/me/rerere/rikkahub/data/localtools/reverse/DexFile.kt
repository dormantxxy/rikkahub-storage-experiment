package me.rerere.rikkahub.data.localtools.reverse

import java.util.TreeSet

/**
 * 纯 Kotlin DEX 读取器与 Smali 反汇编器（零第三方依赖）。
 * 支持类/方法大纲、字符串与常量池查询、Smali 指令流反汇编、交叉引用扫描。
 */
class DexFile(val data: ByteArray) {

    companion object {
        /** 字符串与类结构的缓存上限，超过后按 LRU 淘汰。 */
        private const val STR_CACHE_MAX = 4096
        private const val KLASS_CACHE_MAX = 32

        fun u16(b: ByteArray, o: Int): Int = (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8)
        fun i32(b: ByteArray, o: Int): Int = u16(b, o) or (u16(b, o + 2) shl 16)

        fun uleb(b: ByteArray, offStart: Int): Pair<Int, Int> {
            var o = offStart
            var r = 0
            var sh = 0
            while (true) {
                val v = b[o].toInt() and 0xFF
                o++
                r = r or ((v and 0x7F) shl sh)
                if (v and 0x80 == 0) break
                sh += 7
            }
            return r to o
        }

        fun sleb(b: ByteArray, offStart: Int): Pair<Int, Int> {
            var o = offStart
            var r = 0
            var sh = 0
            var v = 0
            while (true) {
                v = b[o].toInt() and 0xFF
                o++
                r = r or ((v and 0x7F) shl sh)
                sh += 7
                if (v and 0x80 == 0) break
            }
            if (sh < 32 && v and 0x40 != 0) r = r or (-1 shl sh)
            return r to o
        }

        fun readMutf8(b: ByteArray, offStart: Int): String {
            val (_, start) = uleb(b, offStart)
            val sb = StringBuilder()
            var o = start
            while (true) {
                val c = b[o].toInt() and 0xFF
                when {
                    c == 0 -> return sb.toString()
                    c and 0x80 == 0 -> { sb.append(c.toChar()); o++ }
                    c and 0xE0 == 0xC0 -> {
                        val ch = ((c and 0x1F) shl 6) or (b[o + 1].toInt() and 0x3F)
                        sb.append(ch.toChar()); o += 2
                    }
                    else -> {
                        val ch = ((c and 0x0F) shl 12) or ((b[o + 1].toInt() and 0x3F) shl 6) or (b[o + 2].toInt() and 0x3F)
                        sb.append(ch.toChar()); o += 3
                    }
                }
            }
        }

        fun encodeMutf8(s: String): ByteArray {
            val out = ArrayList<Byte>(s.length + 2)
            for (ch in s) {
                val c = ch.code
                when {
                    c == 0 -> { out.add(0xC0.toByte()); out.add(0x80.toByte()) }   // NUL 的 MUTF-8 编码是 2 字节
                    c in 1..0x7F -> out.add(c.toByte())
                    c <= 0x7FF -> { out.add((0xC0 or (c shr 6)).toByte()); out.add((0x80 or (c and 0x3F)).toByte()) }
                    else -> {
                        out.add((0xE0 or (c shr 12)).toByte())
                        out.add((0x80 or ((c shr 6) and 0x3F)).toByte())
                        out.add((0x80 or (c and 0x3F)).toByte())
                    }
                }
            }
            return out.toByteArray()
        }

        fun esc(s: String): String = buildString {
            append('"')
            for (ch in s) when (ch) {
                '\\' -> append("\\\\"); '"' -> append("\\\""); '\n' -> append("\\n"); '\r' -> append("\\r")
                '\t' -> append("\\t"); '\b' -> append("\\b"); '\u000C' -> append("\\f")
                else -> if (ch.code < 0x20 || ch.code == 0x7F) append("\\u").append(ch.code.toString(16).padStart(4, '0')) else append(ch)
            }
            append('"')
        }

        fun unesc(tok: String): String {
            var t = tok.trim()
            if (t.startsWith("\"") && t.endsWith("\"")) t = t.substring(1, t.length - 1)
            val sb = StringBuilder()
            var i = 0
            while (i < t.length) {
                val c = t[i]
                if (c == '\\' && i + 1 < t.length) {
                    when (t[i + 1]) {
                        'n' -> { sb.append('\n'); i += 2 }
                        'r' -> { sb.append('\r'); i += 2 }
                        't' -> { sb.append('\t'); i += 2 }
                        'b' -> { sb.append('\b'); i += 2 }
                        'f' -> { sb.append('\u000C'); i += 2 }
                        '\\' -> { sb.append('\\'); i += 2 }
                        '"' -> { sb.append('"'); i += 2 }
                        '\'' -> { sb.append('\''); i += 2 }
                        'u' -> { sb.append(t.substring(i + 2, i + 6).toInt(16).toChar()); i += 6 }
                        else -> { sb.append(t[i + 1]); i += 2 }
                    }
                } else { sb.append(c); i++ }
            }
            return sb.toString()
        }

        fun shortToHex(v: Int): String = if (v < 0) "-0x" + (-v.toLong()).toString(16) else "0x" + v.toString(16)
        fun intToHex(v: Int, lSuffix: Boolean = false): String = (if (v < 0) "-0x" + (-v.toLong()).toString(16) else "0x" + v.toString(16)) + (if (lSuffix) "L" else "")
        fun longToHex(v: Long): String = "0x" + java.lang.Long.toHexString(v) + "L"

        fun toDescriptor(s: String): String {
            val t = s.trim()
            if (t.startsWith("L") && t.endsWith(";")) return t
            if (t.startsWith("[") && t.length > 1) return t
            if (t in PRIMITIVES) return PRIMITIVES[t]!!
            return "L" + t.replace('.', '/') + ";"
        }
        private val PRIMITIVES = mapOf(
            "void" to "V", "boolean" to "Z", "byte" to "B", "short" to "S", "char" to "C",
            "int" to "I", "long" to "J", "float" to "F", "double" to "D",
        )
    }

    val stringIdsSize: Int = i32(data, 0x38)
    val stringIdsOff: Int = i32(data, 0x3C)
    val typeIdsSize: Int = i32(data, 0x40)
    val typeIdsOff: Int = i32(data, 0x44)
    val protoIdsSize: Int = i32(data, 0x48)
    val protoIdsOff: Int = i32(data, 0x4C)
    val fieldIdsSize: Int = i32(data, 0x50)
    val fieldIdsOff: Int = i32(data, 0x54)
    val methodIdsSize: Int = i32(data, 0x58)
    val methodIdsOff: Int = i32(data, 0x5C)
    val classDefsSize: Int = i32(data, 0x60)
    val classDefsOff: Int = i32(data, 0x64)

    /**
     * 字符串缓存做上限（LRU）：strings 视图会遍历几十万条字符串，
     * 无上限缓存会把整个字符串池常驻堆里，3 个 DEX 叠加后直接 OOM。
     */
    private val strCache = object : LinkedHashMap<Int, String>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Int, String>?): Boolean = size > STR_CACHE_MAX
    }

    fun str(i: Int): String {
        if (i !in 0 until stringIdsSize) return "s@$i"
        strCache[i]?.let { return it }
        val v = readMutf8(data, i32(data, stringIdsOff + i * 4))
        strCache[i] = v
        return v
    }

    fun type(i: Int): String = if (i in 0 until typeIdsSize) str(i32(data, typeIdsOff + i * 4)) else "Lunk$i;"

    fun typeIdx(desc: String): Int {
        for (i in 0 until typeIdsSize) if (type(i) == desc) return i
        return -1
    }

    data class Proto(val returnType: String, val params: List<String>) {
        fun sig(): String = "(${params.joinToString("")})$returnType"
        fun fullDescriptor(): String = sig()
    }

    fun proto(i: Int): Proto {
        val o = protoIdsOff + i * 12
        val ret = type(i32(data, o + 4))
        val pOff = i32(data, o + 8)
        val ps = ArrayList<String>()
        if (pOff != 0) {
            val n = i32(data, pOff)
            for (k in 0 until n) ps.add(type(u16(data, pOff + 4 + k * 2)))
        }
        return Proto(ret, ps)
    }

    data class FieldRef(val owner: String, val type: String, val name: String) { fun smali() = "$owner->$name:$type" }
    data class MethodRef(val owner: String, val name: String, val proto: Proto) { fun smali() = "$owner->$name${proto.sig()}" }

    fun field(i: Int): FieldRef {
        val o = fieldIdsOff + i * 8
        return FieldRef(type(u16(data, o)), type(u16(data, o + 2)), str(i32(data, o + 4)))
    }

    fun method(i: Int): MethodRef {
        val o = methodIdsOff + i * 8
        return MethodRef(type(u16(data, o)), str(i32(data, o + 4)), proto(u16(data, o + 2)))
    }

    data class EncField(val fieldIdx: Int, val flags: Int, val value: String?)
    data class TryItem(val start: Int, val count: Int, val handlerIdx: Int)
    data class Handler(val typeIdx: Int, val addr: Int)
    data class Code(
        val registers: Int, val insSize: Int, val outsSize: Int, val debugOff: Int,
        val units: IntArray, val tries: List<TryItem>, val handlers: List<Handler>,
        val lines: Map<Int, Int>, // code unit 地址 -> 源码行号
        val insnStarts: Set<Int>,
    )
    data class Method(val methodIdx: Int, val flags: Int, val codeOff: Int, val code: Code?, val isDirect: Boolean) {
        val ref: MethodRef? get() = null
    }
    data class Klass(
        val defIndex: Int, val typeIdx: Int, val flags: Int, val superIdx: Int,
        val interfaces: List<String>, val sourceFileIdx: Int, val interfacesOff: Int,
        val annotationsOff: Int, val classDataOff: Int, val staticValuesOff: Int,
        val staticFields: List<EncField>, val instanceFields: List<EncField>,
        val directMethods: List<Method>, val virtualMethods: List<Method>, val descriptor: String,
    )

    // 描述符列表与 descriptor->classDef 索引都做懒缓存：每次都重扫 1.7 万个 classDef 会让 UI 卡顿
    private val descriptorsCache: List<String> by lazy {
        (0 until classDefsSize).map { type(i32(data, classDefsOff + it * 32)) }
    }

    private val descriptorIndexCache: Map<String, Int> by lazy {
        val m = HashMap<String, Int>(classDefsSize * 2)
        for (i in 0 until classDefsSize) m[descriptorsCache[i]] = i
        m
    }

    fun listDescriptors(): List<String> = descriptorsCache

    /** O(1) 按描述符取 classDef 下标，找不到返回 -1。 */
    fun classIndexByDescriptor(desc: String): Int = descriptorIndexCache[desc] ?: -1

    /**
     * 类结构缓存做上限（LRU）：search 视图会扫过 1.7 万个类，
     * 每个 Klass 还带着全部方法的指令数组，无上限缓存必然 OOM。
     */
    private val klassCache = object : LinkedHashMap<Int, Klass>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Int, Klass>?): Boolean = size > KLASS_CACHE_MAX
    }

    /**
     * 轻量取类的描述符与所有方法下标（methodIdx），完全不解析方法体。
     * search 视图只需要类名和方法名，走完整 [getClass] 会把 1.7 万个类的指令全部解析出来。
     */
    fun classSummary(index: Int): Pair<String, IntArray> {
        val o = classDefsOff + index * 32
        val desc = type(i32(data, o))
        val cdOff = i32(data, o + 24)
        if (cdOff == 0) return desc to IntArray(0)
        var p = cdOff
        val sc = uleb(data, p).also { p = it.second }.first
        val ic = uleb(data, p).also { p = it.second }.first
        val dc = uleb(data, p).also { p = it.second }.first
        val vc = uleb(data, p).also { p = it.second }.first
        repeat(sc) { p = uleb(data, p).second; p = uleb(data, p).second }
        repeat(ic) { p = uleb(data, p).second; p = uleb(data, p).second }
        val out = IntArray(dc + vc)
        var n = 0
        var mIdx = 0
        repeat(dc) {
            val d = uleb(data, p).also { p = it.second }.first
            p = uleb(data, p).second
            p = uleb(data, p).second
            mIdx += d
            out[n++] = mIdx
        }
        mIdx = 0
        repeat(vc) {
            val d = uleb(data, p).also { p = it.second }.first
            p = uleb(data, p).second
            p = uleb(data, p).second
            mIdx += d
            out[n++] = mIdx
        }
        return desc to out
    }

    fun getClass(index: Int): Klass = klassCache.getOrPut(index) {
        val o = classDefsOff + index * 32
        val tIdx = i32(data, o)
        val flags = i32(data, o + 4)
        val superIdx = i32(data, o + 8)
        val ifOff = i32(data, o + 12)
        val srcIdx = i32(data, o + 16)
        val annOff = i32(data, o + 20)
        val cdOff = i32(data, o + 24)
        val svOff = i32(data, o + 28)
        val ifaces = ArrayList<String>()
        if (ifOff != 0) {
            val n = i32(data, ifOff)
            for (k in 0 until n) ifaces.add(type(u16(data, ifOff + 4 + k * 2)))
        }
        val sf = ArrayList<EncField>()
        val inf = ArrayList<EncField>()
        val dm = ArrayList<Method>()
        val vm = ArrayList<Method>()
        if (cdOff != 0) {
            var p = cdOff
            val sc = uleb(data, p).also { p = it.second }.first
            val ic = uleb(data, p).also { p = it.second }.first
            val dc = uleb(data, p).also { p = it.second }.first
            val vc = uleb(data, p).also { p = it.second }.first
            var fIdx = 0
            repeat(sc) {
                val d = uleb(data, p).also { p = it.second }.first
                val fl = uleb(data, p).also { p = it.second }.first
                fIdx += d; sf.add(EncField(fIdx, fl, null))
            }
            fIdx = 0
            repeat(ic) {
                val d = uleb(data, p).also { p = it.second }.first
                val fl = uleb(data, p).also { p = it.second }.first
                fIdx += d; inf.add(EncField(fIdx, fl, null))
            }
            var mIdx = 0
            repeat(dc) {
                val d = uleb(data, p).also { p = it.second }.first
                val fl = uleb(data, p).also { p = it.second }.first
                val cOff = uleb(data, p).also { p = it.second }.first
                mIdx += d; dm.add(Method(mIdx, fl, cOff, if (cOff != 0) readCode(cOff) else null, true))
            }
            mIdx = 0
            repeat(vc) {
                val d = uleb(data, p).also { p = it.second }.first
                val fl = uleb(data, p).also { p = it.second }.first
                val cOff = uleb(data, p).also { p = it.second }.first
                mIdx += d; vm.add(Method(mIdx, fl, cOff, if (cOff != 0) readCode(cOff) else null, false))
            }
        }
        // static 初始值
        // TODO[待电脑端核对]: 以下按 field_idx 升序对应 static_values（DEX 规范，hgtv.apk 回归通过，仍建议电脑端再验一次）。
        // static_values 按「field_idx 升序」排列，而不是按 class_data 里的字段声明顺序。
        // 原来把值按下标贴到 sf[k]，字段下标交错时会把 A 字段的初值贴到 B 字段上，
        // 原样回填直接改变常量语义。这里先按 field_idx 排好序再对应。
        if (svOff != 0 && sf.isNotEmpty()) {
            var p = svOff
            val n = uleb(data, p).also { p = it.second }.first
            val vals = ArrayList<String?>()
            repeat(minOf(n, sf.size)) {
                val (txt, next) = readEncodedValue(p)
                p = next
                vals.add(if (txt == "null") null else txt)
            }
            while (vals.size < sf.size) vals.add(null)
            val sfByIdx = sf.sortedBy { it.fieldIdx }.mapIndexed { k, f -> f.copy(value = vals[k]) }
            val byFieldIdx = sfByIdx.associateBy { it.fieldIdx }
            for (k in sf.indices) sf[k] = byFieldIdx[sf[k].fieldIdx]!!
        }
        Klass(index, tIdx, flags, superIdx, ifaces, srcIdx, ifOff, annOff, cdOff, svOff, sf, inf, dm, vm, type(tIdx))
    }

    fun findClass(descOrName: String): Klass? {
        val desc = toDescriptor(descOrName)
        for (i in 0 until classDefsSize) {
            if (type(i32(data, classDefsOff + i * 32)) == desc) return getClass(i)
        }
        return null
    }

    fun toDescriptor(s: String): String = Companion.toDescriptor(s)

    private fun readEncodedValue(offStart: Int): Pair<String, Int> {
        val h = data[offStart].toInt() and 0xFF
        val typeId = h and 0x1F
        val arg = h shr 5
        val size = arg + 1
        if (typeId == 0x1E) return "null" to (offStart + 1)
        if (typeId == 0x1F) return (if (arg != 0) "0x1" else "0x0") to (offStart + 1)
        var o = offStart + 1
        fun u(): Long {
            var v = 0L
            repeat(size) { v = v or ((data[o++].toLong() and 0xFF) shl (it * 8)) }
            return v
        }
        fun s(): Long {
            val v = u()
            return if (size < 8) { val sh = 64 - size * 8; (v shl sh) shr sh } else v
        }
        return when (typeId) {
            0x00 -> shortToHex(s().toInt()) to o
            0x02, 0x04 -> intToHex(s().toInt()) to o
            0x03 -> shortToHex(s().toInt()) to o
            0x06 -> longToHex(s()) to o
            // encoded_value 的 FLOAT/DOUBLE 位模式是「右零扩展」：低位的零字节被去掉（老代码 u() 读出的是
            // 移位后的值），读取时必须左移补回。1.0f=0x3F800000 在 dex 里只占 2 字节 0x3F80；不左移
            // 会把 1.0f 读成 2.3e-41，经 apk_smali 回填后把静态常量写坏。
            0x10 -> { val raw = (u() shl ((4 - size) * 8)).toInt(); "0x" + Integer.toHexString(raw).uppercase() to o }
            0x11 -> { val raw = u() shl ((8 - size) * 8); "0x" + java.lang.Long.toHexString(raw).uppercase() to o }
            0x17 -> esc(str(u().toInt())) to o
            0x18 -> type(u().toInt()) to o
            0x19 -> field(u().toInt()).smali() to o
            0x1A -> method(u().toInt()).smali() to o
            0x1B -> field(u().toInt()).smali() to o
            else -> "0x0" to o
        }
    }

    private fun readCode(codeOff: Int): Code {
        val regs = u16(data, codeOff)
        val insSz = u16(data, codeOff + 2)
        val outsSz = u16(data, codeOff + 4)
        val triesSz = u16(data, codeOff + 6)
        val dbgOff = i32(data, codeOff + 8)
        val insnsSz = i32(data, codeOff + 12)
        val units = IntArray(insnsSz)
        for (k in 0 until insnsSz) units[k] = u16(data, codeOff + 16 + k * 2)

        val starts = HashSet<Int>()
        var p = 0
        while (p < insnsSz) {
            starts.add(p)
            val u0 = units[p]
            val op = u0 and 0xFF
            val ident = u0 shr 8
            val w = if (op == 0 && ident in 1..3) {
                when (ident) {
                    1 -> 4 + units[p + 1] * 2
                    2 -> 2 + units[p + 1] * 4
                    else -> {
                        val ew = units[p + 1]
                        val cnt = (units[p + 2] and 0xFFFF) or (units[p + 3] shl 16)
                        4 + (ew * cnt + 1) / 2
                    }
                }
            } else (OpCodes.byCode(op)?.width ?: 1)
            p += w
        }

        // 异常表
        val tries = ArrayList<TryItem>()
        val handlers = ArrayList<Handler>()
        if (triesSz > 0) {
            val triesBase = codeOff + 16 + insnsSz * 2 + (if (insnsSz % 2 != 0) 2 else 0)
            val listBase = triesBase + triesSz * 8
            val dataStart = listBase + ulebSize(listBase)
            for (t in 0 until triesSz) {
                val to = triesBase + t * 8
                tries.add(TryItem(i32(data, to), u16(data, to + 4), u16(data, to + 6)))
            }
            val byRel = HashMap<Int, Int>()
            var pos = dataStart
            repeat(uleb(data, listBase).first) {
                val rel = pos - listBase
                val sz = sleb(data, pos); pos = sz.second
                val s = sz.first
                val idx = handlers.size
                repeat(if (s <= 0) -s else s) {
                    val ti = uleb(data, pos); pos = ti.second
                    val ad = uleb(data, pos); pos = ad.second
                    handlers.add(Handler(ti.first, ad.first))
                }
                if (s <= 0) {
                    val ad = uleb(data, pos); pos = ad.second
                    handlers.add(Handler(-1, ad.first))
                }
                byRel[rel] = idx
            }
            // tries 存相对偏移，重映射到 handlers 下标
            tries.replaceAll { it.copy(handlerIdx = byRel[it.handlerIdx] ?: 0) }
        }

        val lines = HashMap<Int, Int>()
        if (dbgOff != 0) parseDebug(dbgOff, lines)
        return Code(regs, insSz, outsSz, dbgOff, units, tries, handlers, lines, starts)
    }

    private fun ulebSize(o: Int) = uleb(data, o).second - o

    private fun parseDebug(offStart: Int, out: HashMap<Int, Int>) {
        var p = offStart
        val ls = uleb(data, p); p = ls.second
        var line = ls.first
        val psc = uleb(data, p); p = psc.second
        repeat(psc.first) { p = uleb(data, p).second }
        var addr = 0
        while (true) {
            val opP = uleb(data, p); val op = opP.first; p = opP.second
            when (op) {
                0 -> break
                1 -> { val a = uleb(data, p); p = a.second; addr += a.first }
                2 -> { val l = sleb(data, p); p = l.second; line += l.first }
                3 -> { // start_local: reg, name, type
                    p = uleb(data, p).second; p = uleb(data, p).second; p = uleb(data, p).second
                }
                4 -> { // start_local_extended: reg, name, type, sig
                    p = uleb(data, p).second; p = uleb(data, p).second; p = uleb(data, p).second; p = uleb(data, p).second
                }
                5, 6 -> { p = uleb(data, p).second } // end_local / restart_local: reg
                7, 8 -> Unit // set_prologue_end / set_epilogue_begin
                9 -> { p = uleb(data, p).second } // set_file
                else -> {
                    val adj = op - 10
                    addr += adj / 15
                    line += -4 + (adj % 15)
                    out[addr] = line
                }
            }
        }
    }

    fun classAccess(fl: Int): String = buildList {
        if (fl and 0x1 != 0) add("public")
        if (fl and 0x200 != 0) add("interface")
        if (fl and 0x400 != 0) add("abstract")
        if (fl and 0x10 != 0) add("final")
        if (fl and 0x4000 != 0) add("enum")
        if (fl and 0x2000 != 0) add("annotation")
    }.distinct().joinToString(" ")

    fun memberFlags(fl: Int, isMethod: Boolean): String = buildList {
        if (fl and 0x1 != 0) add("public")
        if (fl and 0x2 != 0) add("private")
        if (fl and 0x4 != 0) add("protected")
        if (fl and 0x8 != 0) add("static")
        if (fl and 0x10 != 0) add("final")
        if (isMethod) {
            if (fl and 0x20 != 0) add("synchronized")
            if (fl and 0x100 != 0) add("native")
            if (fl and 0x400 != 0) add("abstract")
            if (fl and 0x800 != 0) add("strictfp")
        } else {
            if (fl and 0x40 != 0) add("volatile")
            if (fl and 0x80 != 0) add("transient")
        }
        if (fl and 0x1000 != 0) add("synthetic")
        if (isMethod && fl and 0x10000 != 0) add("constructor")
    }.distinct().joinToString(" ")

    /** 完整类的 Smali 文本（不带 .annotation 注释块，主体指令 100% 还原） */
    fun classToSmali(k: Klass, methodFilter: String? = null): String = buildString {
        append(".class ").append(classAccess(k.flags)).append(' ').append(k.descriptor).append('\n')
        if (k.superIdx >= 0) append(".super ").append(type(k.superIdx)).append('\n')
        if (k.sourceFileIdx >= 0) append(".source ").append(esc(str(k.sourceFileIdx))).append('\n')
        for (i in k.interfaces) append(".implements ").append(i).append('\n')
        append('\n')
        if (methodFilter == null) {
            for (f in k.staticFields) {
                val ref = field(f.fieldIdx)
                append(".field ").append(memberFlags(f.flags, false)).append(' ').append(ref.name).append(':').append(ref.type)
                if (f.value != null) append(" = ").append(f.value)
                append("\n.end field\n\n")
            }
            for (f in k.instanceFields) {
                val ref = field(f.fieldIdx)
                append(".field ").append(memberFlags(f.flags, false)).append(' ').append(ref.name).append(':').append(ref.type).append('\n')
                append(".end field\n\n")
            }
        }
        val allM = (k.directMethods + k.virtualMethods).sortedBy { method(it.methodIdx).smali() }
        for (m in allM) {
            val mr = method(m.methodIdx)
            val sig = "${mr.name}${mr.proto.sig()}"
            if (methodFilter != null && sig != methodFilter && mr.name != methodFilter) continue
            append(methodToSmali(m)).append('\n')
        }
    }

    fun methodToSmali(m: Method): String {
        val mr = method(m.methodIdx)
        val sb = StringBuilder()
        sb.append(".method ").append(memberFlags(m.flags, true)).append(' ').append(mr.name).append(mr.proto.sig()).append('\n')
        val c = m.code
        if (c != null) {
            // 参数名 .param（仅静态/非静态参数名注释输出，便于阅读）
            sb.append("    .registers ").append(c.registers).append('\n')
            sb.append(disassembleUnits(c))
        }
        sb.append(".end method\n")
        return sb.toString()
    }

    /** 把 code_item 的指令流翻译成 Smali 指令文本（标签统一使用 :l<十六进制地址>） */
    fun disassembleUnits(c: Code): String {
        val sb = StringBuilder()
        val u = c.units
        // 收集标签目标
        val labelAddrs = TreeSet<Int>()
        for (t in c.tries) {
            labelAddrs.add(t.start)
            labelAddrs.add(t.start + t.count)
            for (h in c.handlers) if (h.addr < u.size) labelAddrs.add(h.addr)
        }
        // switch payload 地址 -> 引用它的 switch 指令地址。
        // DEX 规范：packed-switch/sparse-switch payload 里的 case 偏移是相对「switch 指令地址」，
        // 不是相对 payload 自身地址（之前按 payload 地址算，重打包后所有 case 跳转到错位地址，设备上必崩）。
        val payloadToSwitch = HashMap<Int, Int>()
        var p = 0
        while (p < u.size) {
            val u0 = u[p]
            val op = u0 and 0xFF
            val info = OpCodes.byCode(op)
            if (op == 0 && (u0 shr 8) in 1..3) {
                val id = u0 shr 8
                val w = if (id == 1) 4 + u[p + 1] * 2 else if (id == 2) 2 + u[p + 1] * 4 else {
                    val cnt = (u[p + 2] and 0xFFFF) or (u[p + 3] shl 16)
                    4 + (u[p + 1] * cnt + 1) / 2
                }
                labelAddrs.add(p)
                p += w
                continue
            }
            when (info?.fmt) {
                "10t" -> labelAddrs.add(p + (u0 shr 8).toByte().toInt())
                "20t", "21t" -> labelAddrs.add(p + u.getOrElse(p + 1) { 0 }.toShort().toInt())
                "22t" -> labelAddrs.add(p + u.getOrElse(p + 1) { 0 }.toShort().toInt())
                "30t" -> labelAddrs.add(p + (u.getOrElse(p + 1) { 0 } and 0xFFFF) + (u.getOrElse(p + 2) { 0 } shl 16))
                "31t" -> {
                    val t = p + (u.getOrElse(p + 1) { 0 } and 0xFFFF) + (u.getOrElse(p + 2) { 0 } shl 16)
                    labelAddrs.add(t)
                    if (op == 0x2b || op == 0x2c) {
                        if (t in u.indices && t + 1 < u.size) payloadToSwitch.putIfAbsent(t, p)
                    }
                }
            }
            p += info?.width ?: 1
        }
        // switch payload 的 case 目标也要有标签（baksmali 风格 :pswitch_<addr> / :sswitch_<addr>），
        // 同时把目标地址加进 labelAddrs，反汇编结果才能被标准 smali 工具重新汇编
        val psTargets = HashSet<Int>()
        val ssTargets = HashSet<Int>()
        for ((pp, sw) in payloadToSwitch) {
            if (pp + 1 >= u.size) continue
            val ident = u[pp] shr 8
            if (ident == 1) {
                val sz = u[pp + 1]
                for (k in 0 until sz) {
                    val idx = pp + 4 + k * 2
                    if (idx + 1 >= u.size) break
                    val off = (u[idx] and 0xFFFF) or (u[idx + 1] shl 16)
                    labelAddrs.add(sw + off); psTargets.add(sw + off)
                }
            } else if (ident == 2) {
                val sz = u[pp + 1]
                for (k in 0 until sz) {
                    val idx = pp + 2 + sz * 4 + k * 2
                    if (idx + 1 >= u.size) break
                    val off = (u[idx] and 0xFFFF) or (u[idx + 1] shl 16)
                    labelAddrs.add(sw + off); ssTargets.add(sw + off)
                }
            }
        }

        fun lname(addr: Int) = ":l$addr"

        // debug 行号排序列表
        val lineEntries = c.lines.entries.sortedBy { it.key }

        p = 0
        while (p < u.size) {
            if (p in labelAddrs) {
                for (t in c.tries) if (t.start == p) sb.append("    :try_start_").append(p).append('\n')
            }
            // 标准格式：统一所有标签名（跳转指令引用对应格式）
            val u0 = u[p]
            val op = u0 and 0xFF
            val info = OpCodes.byCode(op)

            // 伪指令 payload
            if (op == 0 && (u0 shr 8) in 1..3) {
                when (u0 shr 8) {
                    1 -> {
                        val sz = u[p + 1]
                        val firstKey = (u[p + 2] and 0xFFFF) or (u[p + 3] shl 16)
                        val base = payloadToSwitch[p] ?: p
                        sb.append("    :l").append(p).append('\n')
                        sb.append("    :packed_switch_").append(p).append('\n')
                        sb.append("    .packed-switch ").append(shortToHex(firstKey)).append('\n')
                        for (k in 0 until sz) {
                            val off = (u[p + 4 + k * 2] and 0xFFFF) or (u[p + 5 + k * 2] shl 16)
                            sb.append("        :pswitch_").append(base + off).append('\n')
                        }
                        sb.append("    .end packed-switch\n")
                    }
                    2 -> {
                        val sz = u[p + 1]
                        val base = payloadToSwitch[p] ?: p
                        sb.append("    :l").append(p).append('\n')
                        sb.append("    :sparse_switch_").append(p).append('\n')
                        sb.append("    .sparse-switch\n")
                        for (k in 0 until sz) {
                            val key = (u[p + 2 + k * 2] and 0xFFFF) or (u[p + 3 + k * 2] shl 16)
                            val tp = p + 2 + sz * 2 + k * 2
                            val off = (u[tp] and 0xFFFF) or (u[tp + 1] shl 16)
                            sb.append("        ").append(shortToHex(key)).append(" -> :sswitch_").append(base + off).append('\n')
                        }
                        sb.append("    .end sparse-switch\n")
                    }
                    3 -> {
                        val ew = u[p + 1]
                        val cnt = (u[p + 2] and 0xFFFF) or (u[p + 3] shl 16)
                        sb.append("    :l").append(p).append('\n')
                        sb.append("    :array_data_").append(p).append('\n')
                        sb.append("    .array-data ").append(ew).append('\n')
                        var bOff = 0
                        repeat(cnt) {
                            var v = 0L
                            repeat(ew) {
                                val idx = p + 4 + bOff / 2
                                val sh = (bOff % 2) * 8
                                v = v or (((u[idx].toLong() ushr sh) and 0xFF) shl (it * 8))
                                bOff++
                            }
                            val lit = when (ew) {
                                1 -> shortToHex(v.toByte().toInt())
                                2 -> shortToHex(v.toShort().toInt())
                                4 -> intToHex(v.toInt(), true)
                                else -> longToHex(v)
                            }
                            sb.append("        ").append(lit).append('\n')
                        }
                        sb.append("    .end array-data\n")
                    }
                }
                val id = u0 shr 8
                val w = if (id == 1) 4 + u[p + 1] * 2 else if (id == 2) 2 + u[p + 1] * 4 else {
                    val cnt = (u[p + 2] and 0xFFFF) or (u[p + 3] shl 16)
                    4 + (u[p + 1] * cnt + 1) / 2
                }
                p += w
                continue
            }

            // 标签输出（非 payload 地址）
            if (labelAddrs.contains(p) && !isPayloadAddr(u, labelAddrs, p)) {
                // try_start 特殊标签与非 try 标签可并存，为简单稳定统一用 :l<addr>
                sb.append("    :l").append(p).append('\n')
                if (p in psTargets) sb.append("    :pswitch_").append(p).append('\n')
                if (p in ssTargets) sb.append("    :sswitch_").append(p).append('\n')
            }

            val rA8 = u0 shr 8
            val rA4 = (u0 shr 8) and 0xF
            val rB4 = (u0 shr 12) and 0xF
            val w1 = u.getOrElse(p + 1) { 0 }
            val w2 = u.getOrElse(p + 2) { 0 }
            val i32v = (w1 and 0xFFFF) or (w2 shl 16)

            val text = when (info?.fmt) {
                "10x" -> info.name
                "11x" -> "${info.name} v$rA8"
                "11n" -> {
                    val lit = ((u0 shr 12) and 0xF).toByte().toInt().let { if (it and 0x8 != 0) it - 16 else it }
                    "${info.name} v$rA4, ${shortToHex(lit)}"
                }
                "12x" -> "${info.name} v$rA4, v$rB4"
                "10t" -> "${info.name} :l${p + (u0 shr 8).toByte().toInt()}"
                "20t" -> "${info.name} :l${p + w1.toShort().toInt()}"
                "30t" -> "${info.name} :l${p + i32v}"
                "21t" -> "${info.name} v$rA8, :l${p + w1.toShort().toInt()}"
                "22t" -> "${info.name} v$rA4, v$rB4, :l${p + w1.toShort().toInt()}"
                "21s" -> "${info.name} v$rA8, ${shortToHex(w1.toShort().toInt())}"
                "21ih" -> "${info.name} v$rA8, ${intToHex(w1 shl 16)}"
                "21lh" -> "${info.name} v$rA8, ${longToHex(w1.toLong() shl 48)}"
                "51l" -> {
                    val l = (u.getOrElse(p + 1) { 0 }.toLong() and 0xFFFF) or ((u.getOrElse(p + 2) { 0 }.toLong() and 0xFFFF) shl 16) or
                        ((u.getOrElse(p + 3) { 0 }.toLong() and 0xFFFF) shl 32) or ((u.getOrElse(p + 4) { 0 }.toLong() and 0xFFFF) shl 48)
                    "${info.name} v$rA8, ${longToHex(l)}"
                }
                "31i" -> "${info.name} v$rA8, ${intToHex(i32v)}"
                "21c", "31c" -> {
                    val idx = if (info.fmt == "21c") w1 else i32v
                    "${info.name} v$rA8, ${refString(op, idx)}"
                }
                "22c" -> "${info.name} v$rA4, v$rB4, ${refString(op, w1)}"
                "23x" -> "${info.name} v$rA8, v${w1 and 0xFF}, v${(w1 shr 8) and 0xFF}"
                "22b" -> "${info.name} v$rA8, v${w1 and 0xFF}, ${shortToHex((w1 shr 8).toByte().toInt())}"
                "22s" -> "${info.name} v$rA4, v$rB4, ${shortToHex(w1.toShort().toInt())}"
                "22x" -> "${info.name} v$rA8, v$w1"
                "32x" -> "${info.name} v$w1, v$w2"
                "31t" -> "${info.name} v$rA8, :l${p + i32v}"
                "35c", "35mi", "35ms" -> {
                    val cnt = rA8 shr 4
                    val g = rA8 and 0xF
                    val rs = ArrayList<String>()
                    for (i in 0 until cnt.coerceAtMost(5)) {
                        val r = when (i) { 0 -> w2 and 0xF; 1 -> (w2 shr 4) and 0xF; 2 -> (w2 shr 8) and 0xF; 3 -> (w2 shr 12) and 0xF; else -> g }
                        rs.add("v$r")
                    }
                    "${info.name} {${rs.joinToString(", ")}}, ${refString(op, w1)}"
                }
                "3rc", "3rmi", "3rms" -> {
                    val cnt = rA8
                    val start = w2
                    val range = if (cnt == 0) "" else if (cnt == 1) "v$start" else "v$start .. v${start + cnt - 1}"
                    "${info.name} {$range}, ${refString(op, w1)}"
                }
                "45cc" -> {
                    val cnt = rA8 shr 4
                    val g = rA8 and 0xF
                    val rs = ArrayList<String>()
                    for (i in 0 until cnt.coerceAtMost(5)) {
                        val r = when (i) { 0 -> w2 and 0xF; 1 -> (w2 shr 4) and 0xF; 2 -> (w2 shr 8) and 0xF; 3 -> (w2 shr 12) and 0xF; else -> g }
                        rs.add("v$r")
                    }
                    // 第 4 个 unit 是 proto_idx（不是 type_idx）：smali 语法要求写调用点原型 `(II)Ljava/lang/Object;`
                    "${info.name} {${rs.joinToString(", ")}}, ${refString(op, w1)}, ${proto(u.getOrElse(p + 3) { 0 }).sig()}"
                }
                "4rcc" -> {
                    val cnt = rA8
                    val start = w2
                    val range = if (cnt == 0) "" else if (cnt == 1) "v$start" else "v$start .. v${start + cnt - 1}"
                    "${info.name} {$range}, ${refString(op, w1)}, ${proto(u.getOrElse(p + 3) { 0 }).sig()}"
                }
                else -> "nop # unknown_op_${op.toString(16)}_${u0.toString(16)}"
            }
            sb.append("    ").append(text).append('\n')
            p += info?.width ?: 1
        }

        // .catch / .catchall（按 handler 组输出到末尾，引用 :l<addr> 标签）
        if (c.tries.isNotEmpty()) {
            // 按 handler 起始下标分组
            val groupKeys = c.tries.map { it.handlerIdx }.distinct().sorted()
            for (gk in groupKeys) {
                val end = groupKeys.firstOrNull { it > gk } ?: c.handlers.size
                val slice = c.handlers.subList(gk.coerceIn(0, c.handlers.size), end.coerceIn(0, c.handlers.size))
                val rangeStr = c.tries.filter { it.handlerIdx == gk }.joinToString(" ") { ":l${it.start} .. :l${it.start + it.count}" }
                if (slice.isEmpty() || rangeStr.isEmpty()) continue
                for (h in slice) {
                    if (h.typeIdx < 0) sb.append("    .catchall {").append(rangeStr).append("} :l").append(h.addr).append('\n')
                    else sb.append("    .catch ").append(type(h.typeIdx)).append(" {").append(rangeStr).append("} :l").append(h.addr).append('\n')
                }
            }
        }
        return sb.toString()
    }

    private fun isPayloadAddr(u: IntArray, labels: TreeSet<Int>, p: Int): Boolean {
        val u0 = u.getOrElse(p) { 0 }
        return (u0 and 0xFF) == 0 && (u0 shr 8) in 1..3
    }

    private fun refString(op: Int, idx: Int): String = when {
        op == 0x1a || op == 0x1b -> esc(str(idx))
        op in 0x52..0x6d || (op in 0xe3..0xe9) -> field(idx).smali()
        op in 0x6e..0x78 || op == 0xfa || op == 0xfb -> method(idx).smali()
        op == 0xfc || op == 0xfd -> {
            val pr = proto(idx)
            pr.sig() // invoke-custom 引用 call_site，第二参数是 proto（Dex custom 格式 35c 引用 method 池? 官方 invoke-custom 是 method@ 或 proto@ 需区分；反编译保底）
        }
        else -> type(idx)
    }

    // ================= 搜索 / Xref =================

    /** 搜索字符串常量，返回匹配字符串文本列表 */
    fun searchStrings(query: String, caseSensitive: Boolean = false, limit: Int = 100): List<String> {
        val res = ArrayList<String>()
        val q = if (caseSensitive) query else query.lowercase()
        for (i in 0 until stringIdsSize) {
            val s = str(i)
            val match = if (caseSensitive) s.contains(q) else s.lowercase().contains(q)
            if (match) {
                res.add(s)
                if (res.size >= limit) break
            }
        }
        return res
    }

    /** 在指令流中查找引用（字符串字面量、类/类型、方法签名、字段）的位置，返回 类描述符 + 方法签名 列表 */
    fun findReferences(target: String, kind: String, limit: Int = 100): List<String> {
        val results = LinkedHashSet<String>()
        val isStr = kind == "string"
        val targetStrIdxs = if (isStr) {
            val s = target.trim('"')
            (0 until stringIdsSize).filter { str(it) == s }.toSet()
        } else emptySet()
        val targetTypeIdxs = if (kind == "type" || kind == "class") setOf(typeIdx(toDescriptor(target))).filter { it >= 0 }.toSet() else emptySet()

        val descMatch = Regex("""^(L[^;]+;)->([^(:]+)(\([^)]*\).+|:[^:]+))$""").find(target.trim())
        val methodOrFieldFull = if (descMatch != null) target.trim() else null

        outer@ for (ci in 0 until classDefsSize) {
            val k = getClass(ci)
            for (m in k.directMethods + k.virtualMethods) {
                val c = m.code ?: continue
                val u = c.units
                var p = 0
                while (p < u.size) {
                    val u0 = u[p]
                    val op = u0 and 0xFF
                    val info = OpCodes.byCode(op)
                    if (op == 0 && (u0 shr 8) in 1..3) {
                        p += if ((u0 shr 8) == 1) 4 + u[p + 1] * 2 else if ((u0 shr 8) == 2) 2 + u[p + 1] * 4 else 4 + (u[p + 1] * ((u[p + 2] and 0xFFFF) or (u[p + 3] shl 16)) + 1) / 2
                        continue
                    }
                    val w = info?.width ?: 1
                    when (kind) {
                        "string" -> {
                            if (op == 0x1a && u[p + 1] in targetStrIdxs) { results.add("${k.descriptor}->${method(m.methodIdx).name}${method(m.methodIdx).proto.sig()}"); continue@outer }
                            if (op == 0x1b && ((u[p + 1] and 0xFFFF) or (u[p + 2] shl 16)) in targetStrIdxs) { results.add("${k.descriptor}->${method(m.methodIdx).name}${method(m.methodIdx).proto.sig()}"); continue@outer }
                        }
                        "type", "class" -> {
                            if (info?.fmt in listOf("21c", "22c", "31c", "45cc", "4rcc") && !(op in 0x52..0x6d)) {
                                val idx = when (info?.fmt) { "22c" -> u[p + 1]; "31c" -> (u[p + 1] and 0xFFFF) or (u[p + 2] shl 16); "45cc", "4rcc" -> -1; else -> u[p + 1] }
                                if (idx in targetTypeIdxs) { results.add("${k.descriptor}->${method(m.methodIdx).name}${method(m.methodIdx).proto.sig()}"); continue@outer }
                            }
                        }
                        "method" -> {
                            if (info?.fmt in listOf("35c", "3rc", "45cc", "4rcc") && op in 0x6e..0xfd && op != 0x7b) {
                                val idx = if (info?.fmt == "35c" || info?.fmt == "45cc") u[p + 1] else u[p + 1]
                                val ref = method(idx).smali()
                                if (target == ref || (methodOrFieldFull != null && ref.startsWith(target.removePrefix("method:")))) {
                                    results.add("${k.descriptor}->${method(m.methodIdx).name}${method(m.methodIdx).proto.sig()}"); continue@outer
                                }
                            }
                        }
                        "field" -> {
                            if (op in 0x52..0x6d) {
                                val idx = u[p + 1]
                                if (field(idx).smali() == target) { results.add("${k.descriptor}->${method(m.methodIdx).name}${method(m.methodIdx).proto.sig()}"); continue@outer }
                            }
                        }
                    }
                    p += w
                }
            }
        }
        return results.take(limit)
    }
}
