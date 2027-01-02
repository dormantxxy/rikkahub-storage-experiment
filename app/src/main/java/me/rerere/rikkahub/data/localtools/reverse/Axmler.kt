package me.rerere.rikkahub.data.localtools.reverse

import java.io.ByteArrayOutputStream

/**
 * 纯 Kotlin AXML（Android 二进制 XML）解码 / 编码器（零第三方依赖）。
 * 支持 AndroidManifest.xml 与 res/**/*.xml 的解码为可读文本、文本重新编码回二进制 AXML。
 * 资源引用（@0x7f010001）以 "0x7f010001" 形式保留，回编时按 0x01000000 以上识别为资源引用。
 */
object Axmler {

    private const val CHUNK_STRING_POOL = 0x0001
    private const val CHUNK_XML = 0x0003
    private const val CHUNK_START_NS = 0x0100
    private const val CHUNK_END_NS = 0x0101
    private const val CHUNK_START_ELEM = 0x0102
    private const val CHUNK_END_ELEM = 0x0103
    private const val CHUNK_CDATA = 0x0104
    private const val CHUNK_RESOURCE_MAP = 0x0180

    // Res_value 数据类型
    private const val TYPE_NULL = 0x00
    private const val TYPE_REFERENCE = 0x01
    private const val TYPE_ATTRIBUTE = 0x02
    private const val TYPE_STRING = 0x03
    private const val TYPE_FLOAT = 0x04
    private const val TYPE_DIMENSION = 0x05
    private const val TYPE_FRACTION = 0x06
    private const val TYPE_INT_DEC = 0x10
    private const val TYPE_INT_HEX = 0x11
    private const val TYPE_INT_BOOLEAN = 0x12
    private const val TYPE_INT_COLOR_ARGB8 = 0x1c
    private const val TYPE_INT_COLOR_RGB8 = 0x1d
    private const val TYPE_INT_COLOR_ARGB4 = 0x1e
    private const val TYPE_INT_COLOR_RGB4 = 0x1f

    private fun u16(b: ByteArray, o: Int) = (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8)
    private fun u32(b: ByteArray, o: Int) = u16(b, o) or (u16(b, o + 2) shl 16)

    class AxmlException(msg: String) : RuntimeException(msg)

    // ==================== 解码 ====================

    private class StringPool(val strings: List<String>, val styles: List<IntArray>) {
        fun get(i: Int): String = if (i in strings.indices) strings[i] else ""
    }

    private fun readStringPool(b: ByteArray, off: Int): StringPool {
        val count = u32(b, off + 8)
        val styleCount = u32(b, off + 12)
        val flags = u32(b, off + 16)
        val stringsStart = u32(b, off + 20)
        val isUtf8 = (flags and (1 shl 8)) != 0
        val offsets = IntArray(count) { u32(b, off + 28 + it * 4) }
        val base = off + stringsStart
        val strings = ArrayList<String>(count)
        for (i in 0 until count) {
            val so = base + offsets[i]
            if (isUtf8) {
                // 先读 UTF-16 长度（1~2 字节 uleb 风格），再读 UTF-8 字节长度
                var p = so
                var u16len = b[p].toInt() and 0xFF
                if (u16len and 0x80 != 0) u16len = ((u16len and 0x7F) shl 8) or (b[p + 1].toInt() and 0xFF).let { p++; it }
                p++
                var u8len = b[p].toInt() and 0xFF
                if (u8len and 0x80 != 0) { u8len = ((u8len and 0x7F) shl 8) or (b[p + 1].toInt() and 0xFF); p++ }
                p++
                strings.add(String(b, p, minOf(u8len, b.size - p), Charsets.UTF_8))
            } else {
                var p = so
                var len = u16(b, p)
                p += 2
                if (len and 0x8000 != 0) {
                    len = ((len and 0x7FFF) shl 16) or u16(b, p)
                    p += 2
                }
                strings.add(String(b, p, len * 2, Charsets.UTF_16LE))
            }
        }
        val styles = ArrayList<IntArray>()
        if (styleCount > 0) {
            // 样式表（span）保留原始 offsets，不做语义解析（回编不保留样式）
        }
        return StringPool(strings, styles)
    }

    fun decode(axml: ByteArray): String {
        if (axml.size < 8 || u16(axml, 0) != CHUNK_XML) throw AxmlException("不是合法的 AXML 文件")
        val sb = StringBuilder()
        var p = u16(axml, 2)
        var pool: StringPool? = null
        var resMap = IntArray(0)
        val nsStack = ArrayList<Pair<String?, String>>() // (prefix, uri)
        val elemStack = ArrayList<String>()
        var indent = 0

        fun esc(s: String): String = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;")
        fun attrName(nsUri: String?, name: String): String = if (nsUri.isNullOrEmpty()) name else "app:$name"

        while (p + 8 <= axml.size) {
            val type = u16(axml, p)
            val hdrSize = u16(axml, p + 2)
            val chunkSize = u32(axml, p + 4)
            if (chunkSize < 8) break
            when (type) {
                CHUNK_STRING_POOL -> pool = readStringPool(axml, p)
                CHUNK_RESOURCE_MAP -> {
                    val n = (chunkSize - hdrSize) / 4
                    resMap = IntArray(n) { u32(axml, p + hdrSize + it * 4) }
                }
                CHUNK_START_NS -> {
                    val prefix = pool?.get(u32(axml, p + hdrSize)) ?: ""
                    val uri = pool?.get(u32(axml, p + hdrSize + 4)) ?: ""
                    nsStack.add(prefix to uri)
                }
                CHUNK_END_NS -> {
                    if (nsStack.isNotEmpty()) nsStack.removeAt(nsStack.size - 1)
                }
                CHUNK_START_ELEM -> {
                    val nsIdx = u32(axml, p + hdrSize)
                    val nameIdx = u32(axml, p + hdrSize + 4)
                    val attrStart = u16(axml, p + hdrSize + 8)
                    val attrSize = u16(axml, p + hdrSize + 10)
                    val attrCount = u16(axml, p + hdrSize + 12)
                    val name = pool?.get(nameIdx) ?: "?"
                    val nsUri = if (nsIdx != -1 && nsIdx != 0xFFFFFFFF.toInt()) pool?.get(nsIdx) else null
                    sb.append("  ".repeat(indent)).append("<").append(name)
                    // 命名空间声明
                    if (indent == 0) {
                        for ((pfx, uri) in nsStack) sb.append(" xmlns:").append(pfx).append("=\"").append(esc(uri)).append("\"")
                        if (nsStack.isEmpty()) sb.append(" xmlns:android=\"http://schemas.android.com/apk/res/android\"")
                    }
                    val attrBase = p + hdrSize + attrStart
                    for (i in 0 until attrCount) {
                        val ao = attrBase + i * attrSize
                        val aNs = u32(axml, ao)
                        val aName = u32(axml, ao + 4)
                        val aRaw = u32(axml, ao + 8)
                        val aType = axml[ao + 15].toInt() and 0xFF
                        val aData = u32(axml, ao + 16)
                        val attrNameStr = pool?.get(aName) ?: "?"
                        val nsUriAttr = if (aNs != 0xFFFFFFFF.toInt()) pool?.get(aNs) else null
                        // 属性名必须带命名空间前缀（android:name 而不是 name）。
                        // 否则 encode() 解析时拿不到 ns，重新编码后属性丢了 resourceId，
                        // 装包会报 "No value supplied for <android:name>"。
                        val pfx = if (nsUriAttr == null) null
                            else nsStack.lastOrNull { it.second == nsUriAttr }?.first
                                ?: if (nsUriAttr == "http://schemas.android.com/apk/res/android") "android" else null
                        val fullAttrName = if (pfx != null) "$pfx:$attrNameStr" else attrNameStr
                        val valueText = formatValue(aType, aData, aRaw, pool, resMap)
                        sb.append(" ").append(fullAttrName).append("=\"").append(esc(valueText)).append("\"")
                    }
                    sb.append(">\n")
                    elemStack.add(name)
                    indent++
                }
                CHUNK_END_ELEM -> {
                    indent = maxOf(0, indent - 1)
                    val nameIdx = u32(axml, p + hdrSize + 4)
                    val name = pool?.get(nameIdx) ?: "?"
                    if (elemStack.isNotEmpty()) elemStack.removeAt(elemStack.size - 1)
                    sb.append("  ".repeat(indent)).append("</").append(name).append(">\n")
                }
                CHUNK_CDATA -> {
                    val txtIdx = u32(axml, p + hdrSize)
                    val txt = pool?.get(txtIdx) ?: ""
                    sb.append("  ".repeat(indent)).append(esc(txt)).append("\n")
                }
            }
            p += chunkSize
        }
        return sb.toString()
    }

    private fun formatValue(type: Int, data: Int, rawIdx: Int, pool: StringPool?, resMap: IntArray): String = when (type) {
        TYPE_NULL -> ""
        TYPE_STRING -> pool?.get(data) ?: ""
        TYPE_REFERENCE -> "0x" + data.toUInt().toString(16)
        TYPE_ATTRIBUTE -> "?0x" + data.toUInt().toString(16)
        TYPE_FLOAT -> java.lang.Float.intBitsToFloat(data).toString()
        TYPE_INT_DEC -> "0x" + data.toUInt().toString(16)
        TYPE_INT_HEX -> "0x" + data.toUInt().toString(16)
        TYPE_INT_BOOLEAN -> if (data != 0) "true" else "false"
        TYPE_DIMENSION, TYPE_FRACTION -> decodeComplex(data, type == TYPE_FRACTION)
        in TYPE_INT_COLOR_ARGB8..TYPE_INT_COLOR_RGB4 -> "#" + data.toUInt().toString(16).padStart(8, '0')
        else -> if (rawIdx != 0xFFFFFFFF.toInt() && pool != null) pool.get(rawIdx) else "0x" + data.toUInt().toString(16)
    }

    private fun decodeComplex(data: Int, isFraction: Boolean): String {
        val radix = (data ushr 4) and 0x3
        val mantissa = data shr 8
        val unit = data and 0xF
        val mult = when (radix) { 0 -> 1.0 / (1 shl 8); 1 -> 1.0 / (1 shl 15); 2 -> 1.0 / (1 shl 23); else -> 1.0 / (1 shl 31) }
        val value = mantissa * mult
        val suffix = if (isFraction) {
            when (unit) { 0 -> "%"; 1 -> "%p"; else -> "%" }
        } else when (unit) {
            0 -> "px"; 1 -> "dp"; 2 -> "sp"; 3 -> "pt"; 4 -> "in"; 5 -> "mm"; else -> "px"
        }
        return formatFloat(value) + suffix
    }

    private fun formatFloat(v: Double): String {
        if (v == Math.floor(v) && !v.isInfinite() && kotlin.math.abs(v) < 1e15) return v.toLong().toString()
        return v.toString()
    }

    // ==================== 编码 ====================

    class Attr(val nsUri: String?, val name: String, val value: String, val resourceId: Int = 0)

    /** 把解码出来的文本 XML 重新编码为二进制 AXML（保留资源 ID 映射） */
    /**
     * 从原始 AXML 抓出「属性名 -> resourceId」映射。
     *
     * 为什么必须有：AXML 里 android:name / android:exported 这类属性是靠 resourceId 被系统识别的
     * （resMap chunk 按属性出现顺序存 id）。encode() 的 resIds 传空的话所有属性 resourceId 都是 0，
     * resMap chunk 干脆不写，安装时报 "No value supplied for <android:name>"。
     * 所以改 manifest 文本再编码时，必须把原文件的这张表带回去。
     */
    /** 属性的元信息：resourceId 与原始 Res_value 类型。 */
    data class AttrMeta(val resId: Int, val type: Int)

    fun extractResIds(axml: ByteArray): Map<String, Int> = extractAttrMeta(axml).mapValues { it.value.resId }

    /**
     * 抓「属性名 -> (resourceId, 原始类型)」。
     *
     * 为什么类型也要带回来：decode 把 TYPE_INT_DEC 也输出成 "0x25"（和 HEX 长得一样），
     * encode 只能按 0x 前缀猜成 HEX。类型一变，系统解析就变味了
     * （实测 platformBuildVersionCode 从 DEC 变 HEX 后装包报 "Requires development platform 0x25"）。
     */
    fun extractAttrMeta(axml: ByteArray): Map<String, AttrMeta> {
        // 第一趟：拿到 resMap（按属性出现顺序的 resourceId 数组）
        var resMap = IntArray(0)
        var p = u16(axml, 2)
        while (p + 8 <= axml.size) {
            val type = u16(axml, p)
            val hdrSize = u16(axml, p + 2)
            val chunkSize = u32(axml, p + 4)
            if (chunkSize < 8) break
            if (type == CHUNK_RESOURCE_MAP) {
                val n = (chunkSize - hdrSize) / 4
                resMap = IntArray(n) { u32(axml, p + hdrSize + it * 4) }
                break
            }
            p += chunkSize
        }
        if (resMap.isEmpty()) return emptyMap()

        // 第二趟：按属性出现顺序把 resMap 的下标对回属性名，同时记下原始类型
        val out = HashMap<String, AttrMeta>()
        var pool: StringPool? = null
        p = u16(axml, 2)
        while (p + 8 <= axml.size) {
            val type = u16(axml, p)
            val hdrSize = u16(axml, p + 2)
            val chunkSize = u32(axml, p + 4)
            if (chunkSize < 8) break
            when (type) {
                CHUNK_STRING_POOL -> pool = readStringPool(axml, p)
                CHUNK_START_ELEM -> {
                    val attrStart = u16(axml, p + hdrSize + 8)
                    val attrSize = u16(axml, p + hdrSize + 10)
                    val attrCount = u16(axml, p + hdrSize + 12)
                    val attrBase = p + hdrSize + attrStart
                    for (i in 0 until attrCount) {
                        val ao = attrBase + i * attrSize
                        val aName = u32(axml, ao + 4)
                        val aType = axml[ao + 15].toInt() and 0xFF
                        val nm = pool?.get(aName) ?: continue
                        // resMap 按字符串池索引映射：resMap[aNameIdx] = 该属性的 resourceId
                        // （实测核对原文件：versionCode nameIdx=18 ↔ resMap[18]=0x0101021b 完全吻合）。
                        // 注意：pool[148]=platformBuildVersionCode 的 resMap[148]=0（超出 41 长度），
                        // 说明它本来就没有 resourceId —— 不能给它补 id，补了系统就解析错，
                        // 装包报 "Requires development platform 0x25"。
                        val id = resMap.getOrNull(aName) ?: 0
                        if (id != 0) out.putIfAbsent(nm, AttrMeta(id, aType))
                    }
                }
            }
            p += chunkSize
        }
        return out
    }

    // TODO[待电脑端核对]: resIds / attrTypes 目前按裸属性名索引，android:name 与自定义 name
    // 可能串号。不能直接改成 "ns|name" 作 key：AXML 的 CHUNK_RESOURCE_MAP 是按字符串池里
    // 裸属性名的 pool 索引映射的（见 493 行 resMapIds），改 key 会让 resMap 错位导致装包失败。
    // 正确方向：保持字符串池里裸名不变，extra 一张「(nsUri, name) -> resourceId」表，
    // 写 StartElem 属性时按 nsIdx+nameIdx 查这张表；attrTypes 同理。
    fun encode(xmlText: String, resIds: Map<String, Int> = emptyMap(), attrTypes: Map<String, Int> = emptyMap()): ByteArray {
        // 解析成事件流
        val events = ArrayList<Any>()
        val stringPool = LinkedHashSet<String>()
        val resourceIds = ArrayList<Int>()

        fun intern(s: String): Int {
            val list = stringPool.toList()
            val idx = list.indexOf(s)
            if (idx >= 0) return idx
            stringPool.add(s)
            return stringPool.size - 1
        }
        // 使用索引表方式（稳定）
        val poolList = ArrayList<String>()
        val poolMap = HashMap<String, Int>()
        fun pool(s: String): Int = poolMap.getOrPut(s) { poolList.add(s); poolList.size - 1 }

        // 事件: StartNs(prefix,uri) / Start(elemName, attrs) / End(elemName) / Text
        data class StartElem(val name: String, val attrs: List<Attr>)
        data class EndElem(val name: String)
        data class TextEv(val text: String)

        val nsDeclared = LinkedHashMap<String, String>()
        var i = 0
        val n = xmlText.length
        while (i < n) {
            when {
                xmlText[i] == '<' && xmlText.startsWith("<?", i) -> { i = xmlText.indexOf("?>", i) + 2 }
                xmlText[i] == '<' && xmlText.startsWith("<!--", i) -> { i = xmlText.indexOf("-->", i) + 3 }
                xmlText[i] == '<' && xmlText.startsWith("</", i) -> {
                    val end = xmlText.indexOf('>', i)
                    val name = xmlText.substring(i + 2, end).trim()
                    events.add(EndElem(name))
                    i = end + 1
                }
                xmlText[i] == '<' -> {
                    // 解析起始标签（支持属性值中的引号）
                    var j = i + 1
                    val nameSb = StringBuilder()
                    while (j < n && !xmlText[j].isWhitespace() && xmlText[j] != '>' && xmlText[j] != '/') nameSb.append(xmlText[j++])
                    val attrs = ArrayList<Attr>()
                    var selfClose = false
                    while (j < n) {
                        while (j < n && xmlText[j].isWhitespace()) j++
                        if (j < n && xmlText[j] == '/') { selfClose = true; j++; continue }
                        if (j < n && xmlText[j] == '>') { j++; break }
                        // 属性名
                        val aStart = j
                        while (j < n && xmlText[j] != '=' && !xmlText[j].isWhitespace()) j++
                        val aNameFull = xmlText.substring(aStart, j)
                        while (j < n && xmlText[j].isWhitespace()) j++
                        if (j < n && xmlText[j] == '=') j++
                        while (j < n && xmlText[j].isWhitespace()) j++
                        val quote = if (j < n) xmlText[j] else '"'
                        if (quote == '"' || quote == '\'') j++
                        val vStart = j
                        while (j < n && xmlText[j] != quote) j++
                        val aVal = unesc(xmlText.substring(vStart, j))
                        if (j < n) j++
                        if (aNameFull.startsWith("xmlns:")) {
                            nsDeclared[aNameFull.removePrefix("xmlns:")] = aVal
                        } else {
                            // 除了 android:，其它前缀（app:/tools:/自定义）也必须保留命名空间 uri，
                            // 否则回编后属性丢掉 nsUri 变成无命名空间属性，语义改变。
                            val colon = aNameFull.indexOf(':')
                            val pfx = if (colon > 0) aNameFull.substring(0, colon) else null
                            val ns = when {
                                pfx == null -> null
                                pfx == "android" -> "http://schemas.android.com/apk/res/android"
                                else -> nsDeclared[pfx]   // 从已声明的 xmlns 里查 uri，查不到则保持 null
                            }
                            val plainName = if (colon > 0) aNameFull.substring(colon + 1) else aNameFull
                            attrs.add(Attr(ns, plainName, aVal))
                        }
                    }
                    events.add(StartElem(nameSb.toString(), attrs))
                    if (selfClose) events.add(EndElem(nameSb.toString()))
                    i = j
                }
                else -> {
                    val nextLt = xmlText.indexOf('<', i)
                    val txt = xmlText.substring(i, if (nextLt < 0) n else nextLt).trim()
                    if (txt.isNotEmpty()) events.add(TextEv(txt))
                    i = if (nextLt < 0) n else nextLt
                }
            }
        }

        // 第一遍：收集所有字符串与资源 ID。
        // 关键顺序：aapt 会把「带 resourceId 的属性名」放在字符串池最前面，
        // 因为 resMap chunk 是「按字符串池索引」映射的（resMap[i] = pool[i] 的 resourceId）。
        // 顺序不对 → resMap 全错位 → 系统读到错属性，装包报 "Requires development platform 0x25"。
        // 实测核对（原文件 pool[0..40]）：theme=0x01010000, label=0x01010001, icon=0x01010002,
        // name=0x01010003, permission=0x01010006 ... 完全是按 resourceId 升序排列的。
        val withResId = ArrayList<String>()
        for (ev in events) {
            if (ev !is StartElem) continue
            for (a in ev.attrs) {
                if ((a.resourceId != 0 || resIds[a.name] != null) && a.name !in withResId) withResId.add(a.name)
            }
        }
        // 按 resourceId 升序排，和 aapt 一致
        withResId.sortBy { resIds[it] ?: 0x7FFFFFFF }
        for (nm in withResId) pool(nm)
        for ((pfx, uri) in nsDeclared) { pool(pfx); pool(uri) }
        for (ev in events) when (ev) {
            is StartElem -> {
                pool(ev.name)
                for (a in ev.attrs) {
                    pool(a.name)
                    if (a.nsUri != null) pool(a.nsUri)
                    // 只有真的按字符串编码的值才进池。整数/布尔值原文件是不进池的，
                    // 全塞进去会让池里多出 "0x25" 这类条目，池索引与 resMap 错位。
                    // 非字符串类型的值不进池（引用 0x7f..、布尔 true/false、整数都不进）。
                    // 判断依据看值本身：原文件里这些值本来就不在池里。
                    val v = a.value.trim()
                    // 原类型明确是 TYPE_STRING 的值无条件入池（哪怕长得像 true/0x..），
                    // 否则 encodeAttrValue 的 TYPE_STRING 分支会拿到 poolMap[t]==null 写出 -1 索引。
                    val isStringVal = attrTypes[a.name] == TYPE_STRING ||
                        !(v == "true" || v == "false" || v == "TRUE" || v == "FALSE" ||
                        v.startsWith("0x") || v.startsWith("0X") || v.startsWith("?") || v.startsWith("#") ||
                        v.startsWith("@") || (v.toDoubleOrNull() != null && (v.contains('.') || v.startsWith("-"))))
                    if (isStringVal) pool(a.value)
                }
            }
            is EndElem -> pool(ev.name)
            is TextEv -> pool(ev.text)
        }
        // android 命名空间 uri 一定要在池里
        val androidNs = "http://schemas.android.com/apk/res/android"
        if (nsDeclared.containsValue(androidNs) || events.any { it is StartElem && it.attrs.any { a -> a.nsUri == androidNs } }) pool(androidNs)

        // 构建 chunk 字节
        val out = ByteArrayOutputStream()
        fun w8(v: Int) { out.write(v and 0xFF) }
        fun w16(v: Int) { w8(v); w8(v ushr 8) }
        fun w32(v: Int) { w16(v and 0xFFFF); w16((v ushr 16) and 0xFFFF) }

        // 先构建字符串池 chunk（需要先知道全部字符串，二次生成）
        // 这里采用先构建事件字节（带占位索引）的方式，最后再回填 string pool
        // 简化：先构建完整字符串池，再构建事件 chunk
        val strPoolChunk = buildStringPool(poolList)

        // 事件 chunk
        val body = ByteArrayOutputStream()
        fun bw8(v: Int) { body.write(v and 0xFF) }
        fun bw16(v: Int) { bw8(v); bw8(v ushr 8) }
        fun bw32(v: Int) { bw16(v and 0xFFFF); bw16((v ushr 16) and 0xFFFF) }

        fun writeStartNs(prefix: String, uri: String) {
            bw16(CHUNK_START_NS); bw16(16); bw32(24)
            bw32(1); bw32(-1) // lineNumber, comment
            bw32(poolMap[prefix] ?: 0); bw32(poolMap[uri] ?: 0)
        }
        fun writeEndNs(prefix: String, uri: String) {
            bw16(CHUNK_END_NS); bw16(16); bw32(24)
            bw32(1); bw32(-1)
            bw32(poolMap[prefix] ?: 0); bw32(poolMap[uri] ?: 0)
        }
        // 开头写命名空间声明
        for ((pfx, uri) in nsDeclared) writeStartNs(pfx, uri)

        for (ev in events) when (ev) {
            is StartElem -> {
                val attrs = ev.attrs
                bw16(CHUNK_START_ELEM); bw16(16); bw32(36 + attrs.size * 20)
                bw32(1); bw32(-1)
                bw32(-1) // ns
                bw32(poolMap[ev.name] ?: 0)
                bw16(20); bw16(20); bw16(attrs.size); bw16(0); bw16(0); bw16(0)
                for (a in attrs) {
                    val nsIdx = if (a.nsUri != null) (poolMap[a.nsUri] ?: -1) else -1
                    bw32(nsIdx)
                    bw32(poolMap[a.name] ?: 0)
                    // 值
                    // 原文件有这个属性的类型就照原样编（INT_DEC 别变成 INT_HEX），否则按值猜
                    val forcedType = attrTypes[a.name]
                    val (type, data, rawIdx) = encodeAttrValue(a.value, poolList, poolMap, forcedType)
                    bw32(rawIdx)
                    bw16(8); bw8(0); bw8(type)
                    bw32(data)
                }
            }
            is EndElem -> {
                bw16(CHUNK_END_ELEM); bw16(16); bw32(24)
                bw32(1); bw32(-1)
                bw32(-1); bw32(poolMap[ev.name] ?: 0)
            }
            is TextEv -> {
                bw16(CHUNK_CDATA); bw16(16); bw32(28)
                bw32(1); bw32(-1)
                bw32(poolMap[ev.text] ?: 0)
                bw16(8); bw8(0); bw8(TYPE_NULL)
                bw32(0)
            }
        }
        for ((pfx, uri) in nsDeclared) writeEndNs(pfx, uri)

        // 资源 ID 映射 chunk。
        // 规则（实测核对过）：resMap 按「属性名首次出现顺序」排列，
        // 长度只覆盖到最后一个有 resourceId 的属性为止（原文件 44 个去重属性 / 41 个 id）。
        // 写成字符串池索引或者按每次出现都塞一个，都会让 id 错位 →
        // 系统读到错误属性，装包报 "Requires development platform 0x25"。
        val resMapIds = IntArray(poolList.size)
        for (idx in poolList.indices) {
            resMapIds[idx] = resIds[poolList[idx]] ?: 0
        }
        var resMapLen = resMapIds.size
        while (resMapLen > 0 && resMapIds[resMapLen - 1] == 0) resMapLen--
        val resMapChunk = ByteArrayOutputStream()
        if (resMapLen > 0) {
            fun rm8(v: Int) { resMapChunk.write(v and 0xFF) }
            fun rm16(v: Int) { rm8(v); rm8(v ushr 8) }
            fun rm32(v: Int) { rm16(v and 0xFFFF); rm16((v ushr 16) and 0xFFFF) }
            rm16(CHUNK_RESOURCE_MAP); rm16(8); rm32(8 + resMapLen * 4)
            for (i in 0 until resMapLen) rm32(resMapIds[i])
        }

        // 总装
        val bodyBytes = body.toByteArray()
        val rmBytes = resMapChunk.toByteArray()
        val total = 8 + strPoolChunk.size + rmBytes.size + bodyBytes.size
        w16(CHUNK_XML); w16(8); w32(total)
        out.write(strPoolChunk)
        out.write(rmBytes)
        out.write(bodyBytes)
        return out.toByteArray()
    }

    private fun encodeAttrValue(v: String, poolList: List<String>, poolMap: Map<String, Int>, forcedType: Int? = null): Triple<Int, Int, Int> {
        val t = v.trim()
        // 有原始类型就以它为准：decode 把 INT_DEC 也写成 "0x25"，不指定的话会被猜成 INT_HEX
        if (forcedType != null) {
            when (forcedType) {
                TYPE_INT_DEC -> {
                    val u = if (t.startsWith("0x") || t.startsWith("0X")) t.substring(2).toULongOrNull(16)?.toInt()
                        else t.toIntOrNull()
                    if (u != null) return Triple(TYPE_INT_DEC, u, -1)
                }
                TYPE_INT_HEX -> {
                    val u = if (t.startsWith("0x") || t.startsWith("0X")) t.substring(2).toULongOrNull(16)?.toInt()
                        else t.toIntOrNull()
                    if (u != null) return Triple(TYPE_INT_HEX, u, -1)
                }
                TYPE_INT_BOOLEAN -> {
                    if (t == "true") return Triple(TYPE_INT_BOOLEAN, -1, -1)
                    if (t == "false") return Triple(TYPE_INT_BOOLEAN, 0, -1)
                }
                // 原类型是引用 / 字符串 / 颜色 / 尺寸等时必须照原类型编，
                // 否则按值猜会变成 INT_BOOLEAN / INT_HEX，属性语义就变了。
                TYPE_REFERENCE -> {
                    val u = if (t.startsWith("0x") || t.startsWith("0X")) t.substring(2).toULongOrNull(16)?.toInt()
                        else t.removePrefix("@").toIntOrNull()
                    if (u != null) return Triple(TYPE_REFERENCE, u, -1)
                }
                TYPE_ATTRIBUTE -> {
                    val u = t.removePrefix("?").removePrefix("0x").toULongOrNull(16)?.toInt()
                    if (u != null) return Triple(TYPE_ATTRIBUTE, u, -1)
                }
                TYPE_STRING -> {
                    val idx = poolMap[t]
                    // 兜底：池里没有就落到下面按值猜（仍按字符串编码），绝不写 -1 索引
                    if (idx != null) return Triple(TYPE_STRING, idx, idx)
                }
                TYPE_FLOAT -> {
                    val f = t.toFloatOrNull() ?: if (t.startsWith("0x")) java.lang.Float.intBitsToFloat(t.substring(2).toULongOrNull(16)?.toInt() ?: 0) else null
                    if (f != null) return Triple(TYPE_FLOAT, java.lang.Float.floatToIntBits(f), -1)
                }
                in TYPE_INT_COLOR_ARGB8..TYPE_INT_COLOR_RGB4 -> {
                    val hex = t.removePrefix("#")
                    val u = hex.toULongOrNull(16)?.toInt()
                    if (u != null) return Triple(forcedType, u, -1)
                }
            }
        }
        return when {
            t.isEmpty() -> Triple(TYPE_NULL, 0, -1)
            t == "true" -> Triple(TYPE_INT_BOOLEAN, -1, -1)
            t == "false" -> Triple(TYPE_INT_BOOLEAN, 0, -1)
            t.startsWith("0x") || t.startsWith("0X") -> {
                val u = t.substring(2).toULongOrNull(16)?.toInt() ?: 0
                if (u >= 0x01000000) Triple(TYPE_REFERENCE, u, -1) else Triple(TYPE_INT_HEX, u, -1)
            }
            t.startsWith("?") -> {
                val u = t.removePrefix("?").removePrefix("0x").toULongOrNull(16)?.toInt() ?: 0
                Triple(TYPE_ATTRIBUTE, u, -1)
            }
            t.startsWith("#") -> {
                val hex = t.substring(1)
                val u = hex.toULongOrNull(16)?.toInt() ?: 0
                val type = when (hex.length) { 8 -> TYPE_INT_COLOR_ARGB8; 6 -> TYPE_INT_COLOR_RGB8; 4 -> TYPE_INT_COLOR_ARGB4; else -> TYPE_INT_COLOR_RGB4 }
                Triple(type, u, -1)
            }
            // 解码器输出 int 一律用 0x 十六进制，所以纯十进制数字来自字符串值，这里按字符串处理
            t.toFloatOrNull() != null && t.contains('.') -> Triple(TYPE_FLOAT, java.lang.Float.floatToIntBits(t.toFloat()), -1)
            else -> {
                val idx = poolMap[t] ?: -1
                Triple(TYPE_STRING, idx, idx)
            }
        }
    }

    private fun buildStringPool(strings: List<String>): ByteArray {
        val offsets = IntArray(strings.size)
        val data = ByteArrayOutputStream()
        for ((i, s) in strings.withIndex()) {
            offsets[i] = data.size()
            val utf8 = s.toByteArray(Charsets.UTF_8)
            // UTF-8 编码：先写 UTF-16 长度（1~2 字节），再写 UTF-8 字节长度（1~2 字节）
            fun writeLen(len: Int) {
                if (len > 0x7FFF) { data.write((len shr 8) or 0x80); data.write(len and 0xFF) }
                else data.write(len)
            }
            writeLen(s.length)
            writeLen(utf8.size)
            data.write(utf8)
            data.write(0)
        }
        while (data.size() % 4 != 0) data.write(0)
        val dataBytes = data.toByteArray()
        val headerSize = 28
        val stringsStart = headerSize + strings.size * 4
        val total = stringsStart + dataBytes.size
        val out = ByteArrayOutputStream()
        fun w16(v: Int) { out.write(v and 0xFF); out.write((v ushr 8) and 0xFF) }
        fun w32(v: Int) { w16(v and 0xFFFF); w16((v ushr 16) and 0xFFFF) }
        w16(CHUNK_STRING_POOL); w16(headerSize); w32(total)
        w32(strings.size); w32(0) // styleCount = 0
        w32(1 shl 8) // UTF-8 flag
        w32(stringsStart); w32(0)
        for (o in offsets) w32(o)
        out.write(dataBytes)
        return out.toByteArray()
    }

    private fun unesc(s: String): String = s
        .replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"")
        .replace("&apos;", "'").replace("&amp;", "&")
}
