package me.rerere.rikkahub.data.localtools.reverse

/**
 * 纯 Kotlin resources.arsc 解析器（零第三方依赖）。
 * 支持：列出资源 ID / 名称 / 值、按 ID 或名称查询、替换简单资源值（字符串 / 布尔 / 整数 / 颜色 / 尺寸）。
 */
object ArscReader {

    private fun u16(b: ByteArray, o: Int) = (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8)
    private fun u32(b: ByteArray, o: Int) = u16(b, o) or (u16(b, o + 2) shl 16)

    class ArscException(msg: String) : RuntimeException(msg)

    class StringPool(
        val strings: List<String>,
        val utf8: Boolean,
        val offsets: IntArray,
        val chunkOff: Int,
        val chunkSize: Int,
    ) {
        fun get(i: Int) = if (i in strings.indices) strings[i] else ""
    }

    class ResValue(val type: Int, val data: Int)

    class ResEntry(
        val resId: Int,          // 0xPPTTEEEE
        val name: String,        // 资源名
        val typeName: String,    // string / bool / integer / color / dimen ...
        val config: String,      // 配置限定符（默认空 = default）
        val value: ResValue,
        val valueText: String,   // 解码后的文本
        val entryFileOff: Int,   // 文件内条目偏移（用于原地改写）
        val isComplex: Boolean = false,
        val isCompact: Boolean = false,
    )

    class PackageInfo(
        val id: Int, val name: String, val pkgOff: Int, val pkgSize: Int,
        val typeStrings: StringPool, val keyStrings: StringPool,
        val typeIdOffset: Int,
    )

    class Arsc(val bytes: ByteArray) {
        val globalStrings: StringPool
        val packages: List<PackageInfo>
        val entries: List<ResEntry>

        init {
            if (bytes.size < 12 || u16(bytes, 0) != 0x0002) throw ArscException("不是合法的 resources.arsc")
            val hdrSize = u16(bytes, 2)
            var p = hdrSize
            var gs: StringPool? = null
            val pkgs = ArrayList<PackageInfo>()
            val list = ArrayList<ResEntry>()
            while (p + 8 <= bytes.size) {
                val t = u16(bytes, p); val hs = u16(bytes, p + 2); val sz = u32(bytes, p + 4)
                if (sz < 8) break
                when (t) {
                    0x0001 -> if (gs == null) gs = readStringPool(bytes, p, sz)
                    0x0200 -> {
                        val pkg = readPackage(bytes, p, sz)
                        pkgs.add(pkg)
                    }
                }
                p += sz
            }
            globalStrings = gs ?: StringPool(emptyList(), true, IntArray(0), 0, 0)
            packages = pkgs
            // 解析所有资源条目
            for (pkg in pkgs) parsePackageEntries(bytes, pkg, globalStrings, list)
            entries = list
        }

        private fun readStringPool(b: ByteArray, off: Int, chunkSize: Int): StringPool {
            val count = u32(b, off + 8)
            val flags = u32(b, off + 16)
            val stringsStart = u32(b, off + 20)
            val isUtf8 = (flags and (1 shl 8)) != 0
            val offsets = IntArray(count) { u32(b, off + 28 + it * 4) }
            val base = off + stringsStart
            val strs = ArrayList<String>(count)
            for (i in 0 until count) {
                val so = base + offsets[i]
                if (so !in b.indices) { strs.add(""); continue }
                if (isUtf8) {
                    var p = so
                    var l1 = b[p].toInt() and 0xFF
                    if (l1 and 0x80 != 0) { l1 = ((l1 and 0x7F) shl 8) or (b[p + 1].toInt() and 0xFF); p++ }
                    p++
                    var l2 = b[p].toInt() and 0xFF
                    if (l2 and 0x80 != 0) { l2 = ((l2 and 0x7F) shl 8) or (b[p + 1].toInt() and 0xFF); p++ }
                    p++
                    strs.add(String(b, p, minOf(l2, maxOf(0, b.size - p)), Charsets.UTF_8))
                } else {
                    var p = so
                    var len = u16(b, p); p += 2
                    if (len and 0x8000 != 0) { len = ((len and 0x7FFF) shl 16) or u16(b, p); p += 2 }
                    strs.add(String(b, p, minOf(len, maxOf(0, (b.size - p) / 2)) * 2, Charsets.UTF_16LE))
                }
            }
            return StringPool(strs, isUtf8, offsets, off, chunkSize)
        }

        private fun readPackage(b: ByteArray, off: Int, size: Int): PackageInfo {
            val pkgId = u32(b, off + 8)
            val name = String(b, off + 12, 256, Charsets.UTF_16LE).substringBefore('\u0000')
            val typeStringsOff = u32(b, off + 12 + 256)
            val keyStringsOff = u32(b, off + 12 + 256 + 8)
            val typeIdOffset = if (size >= 288) u32(b, off + 284) else 0
            val typePool = if (typeStringsOff != 0) readStringPool(b, off + typeStringsOff, u32(b, off + typeStringsOff + 4)) else StringPool(emptyList(), true, IntArray(0), 0, 0)
            val keyPool = if (keyStringsOff != 0) readStringPool(b, off + keyStringsOff, u32(b, off + keyStringsOff + 4)) else StringPool(emptyList(), true, IntArray(0), 0, 0)
            return PackageInfo(pkgId, name, off, size, typePool, keyPool, typeIdOffset)
        }

        private fun parsePackageEntries(b: ByteArray, pkg: PackageInfo, gs: StringPool, out: MutableList<ResEntry>) {
            var p = pkg.pkgOff + u16(b, pkg.pkgOff + 2)
            val end = pkg.pkgOff + pkg.pkgSize
            while (p + 8 <= end && p + 8 <= b.size) {
                val t = u16(b, p); val hs = u16(b, p + 2); val sz = u32(b, p + 4)
                if (sz < 8) break
                if (t == 0x0201) { // RES_TABLE_TYPE_TYPE
                    val typeId = b[p + 8].toInt() and 0xFF
                    val flags = b[p + 9].toInt() and 0xFF
                    val entryCount = u32(b, p + 12)
                    val entriesStart = u32(b, p + 16)
                    val configSize = u32(b, p + 20)
                    val configText = describeConfig(b, p + 20)
                    val typeName = pkg.typeStrings.get(typeId - 1 - pkg.typeIdOffset)
                    val isSparse = (flags and 0x01) != 0
                    val isOffset16 = (flags and 0x02) != 0
                    val entriesBase = p + entriesStart
                    // 解析 entry offsets
                    val entryOffsets = LinkedHashMap<Int, Int>() // entryIndex -> 绝对偏移
                    if (isSparse) {
                        // sparse: 每项 4 字节 (idx u16, offset u16*4)
                        val n = entryCount
                        for (i in 0 until n) {
                            val eo = p + hs + i * 4
                            if (eo + 4 > b.size) break
                            val idx = u16(b, eo)
                            val off = u16(b, eo + 2) * 4
                            entryOffsets[idx] = entriesBase + off
                        }
                    } else if (isOffset16) {
                        for (i in 0 until entryCount) {
                            val eo = p + hs + i * 2
                            if (eo + 2 > b.size) break
                            val raw = u16(b, eo)
                            // offset16 格式里 0xFFFF 才是 NO_ENTRY（不是 0；0 是第一条 entry 的合法偏移）
                            if (raw != 0xFFFF) entryOffsets[i] = entriesBase + raw * 4
                        }
                    } else {
                        for (i in 0 until entryCount) {
                            val eo = p + hs + i * 4
                            if (eo + 4 > b.size) break
                            val off = u32(b, eo)
                            // 只有 0xFFFFFFFF 是 NO_ENTRY。off == 0 表示第一条 entry（就在 entriesBase），
                            // 原代码把 off==0 也跳过 → 每个 type chunk 的 entry 0 永远查不到。
                            if (off != 0xFFFFFFFF.toInt()) entryOffsets[i] = entriesBase + off
                        }
                    }
                    for ((entryIdx, eo) in entryOffsets) {
                        if (eo + 8 > b.size) continue
                        val entrySize = u16(b, eo)
                        val entryFlags = u16(b, eo + 2)
                        val keyIdx = u32(b, eo + 4)
                        val keyName = pkg.keyStrings.get(keyIdx)
                        val resId = (pkg.id shl 24) or (typeId shl 16) or (entryIdx and 0xFFFF)
                        val isComplex = (entryFlags and 0x0001) != 0
                        val isCompact = (entryFlags and 0x0008) != 0
                        if (isCompact) {
                            // compact entry: 4 字节内联 Res_value
                            val dataType = entryFlags ushr 8
                            val data = keyIdx // 在 compact 格式中 keyIdx 字段位置是 data
                            out.add(ResEntry(resId, keyName, typeName, configText, ResValue(dataType and 0xFF, data), decodeValue(ResValue(dataType and 0xFF, data), gs), eo, false, true))
                        } else if (isComplex) {
                            out.add(ResEntry(resId, keyName, typeName, configText, ResValue(-1, 0), "<complex>", eo, true, false))
                        } else {
                            val valueOff = eo + entrySize
                            if (valueOff + 8 <= b.size) {
                                val dataType = b[valueOff + 3].toInt() and 0xFF
                                val data = u32(b, valueOff + 4)
                                val v = ResValue(dataType, data)
                                out.add(ResEntry(resId, keyName, typeName, configText, v, decodeValue(v, gs), eo))
                            }
                        }
                    }
                }
                p += sz
            }
        }

        private fun describeConfig(b: ByteArray, off: Int): String {
            val size = u32(b, off)
            if (size <= 4) return ""
            val parts = ArrayList<String>()
            // 语言/国家
            if (size >= 12) {
                val lang0 = b[off + 8].toInt().toChar(); val lang1 = b[off + 9].toInt().toChar()
                if (lang0 != '\u0000' && lang0.code in 32..126) {
                    val lang = if (lang1 != '\u0000') "$lang0$lang1" else "$lang0"
                    parts.add(lang)
                }
                val c0 = b[off + 10].toInt().toChar(); val c1 = b[off + 11].toInt().toChar()
                if (c0 != '\u0000' && c0.code in 32..126) parts.add(if (c1 != '\u0000') "$c0$c1" else "$c0")
            }
            if (size >= 16) {
                val density = u16(b, off + 14)
                if (density != 0) parts.add("density=${density}")
            }
            if (size >= 28) {
                val sdk = u16(b, off + 24)
                if (sdk != 0) parts.add("sdk=$sdk")
            }
            return parts.joinToString("-")
        }

        fun decodeValue(v: ResValue, gs: StringPool): String = when (v.type) {
            0x00 -> "null"
            0x01 -> "@0x" + v.data.toUInt().toString(16)
            0x02 -> "?0x" + v.data.toUInt().toString(16)
            0x03 -> gs.get(v.data)
            0x04 -> java.lang.Float.intBitsToFloat(v.data).toString()
            0x10 -> v.data.toString()
            0x11 -> "0x" + v.data.toUInt().toString(16)
            0x12 -> if (v.data != 0) "true" else "false"
            0x1c, 0x1d, 0x1e, 0x1f -> "#" + v.data.toUInt().toString(16).padStart(8, '0')
            0x05, 0x06 -> decodeComplex(v.data, v.type == 0x06)
            else -> "0x" + v.data.toUInt().toString(16)
        }

        private fun decodeComplex(data: Int, isFraction: Boolean): String {
            val radix = (data ushr 4) and 0x3
            val mantissa = data shr 8
            val unit = data and 0xF
            // aapt/aapt2 的实际编码：data = (mantissa << 8) | (radix << 4) | unit，
            // RADIX_MULTS = {1, 1/128, 1/32768, 1/8388608}（radix=0 表示整数 ×1）。
            val mult = when (radix) { 0 -> 1.0; 1 -> 1.0 / (1 shl 7); 2 -> 1.0 / (1 shl 15); else -> 1.0 / (1 shl 23) }
            val v = mantissa * mult
            val suffix = if (isFraction) "%" else when (unit) { 0 -> "px"; 1 -> "dp"; 2 -> "sp"; 3 -> "pt"; 4 -> "in"; 5 -> "mm"; else -> "px" }
            return (if (v == Math.floor(v) && !v.isInfinite()) v.toLong().toString() else v.toString()) + suffix
        }

        fun findById(resId: Int): List<ResEntry> = entries.filter { it.resId == resId }
        fun findByName(name: String): List<ResEntry> = entries.filter { it.name == name }

        /** 列出所有资源条目（可按类型过滤），返回 "resId type/name[config] = value" 格式 */
        fun list(typeFilter: String? = null, nameFilter: String? = null, limit: Int = 200): List<String> {
            val res = ArrayList<String>()
            for (e in entries) {
                if (typeFilter != null && e.typeName != typeFilter) continue
                if (nameFilter != null && !e.name.contains(nameFilter, ignoreCase = true)) continue
                val cfg = if (e.config.isEmpty()) "" else "[${e.config}]"
                res.add("0x%08x %s/%s%s = %s".format(e.resId, e.typeName, e.name, cfg, e.valueText))
                if (res.size >= limit) break
            }
            return res
        }

        /**
         * 原地修改一个简单资源值（返回修改后的 arsc 字节）。
         * 仅支持 default 配置下的简单条目（非 complex、非 compact），写入原 Res_value 的 data 字段。
         */
        fun replaceValue(resId: Int, newText: String, configFilter: String? = null): ByteArray {
            val candidates = entries.filter { it.resId == resId && !it.isComplex && !it.isCompact }
            if (candidates.isEmpty()) throw ArscException("找不到可修改的资源 0x${resId.toUInt().toString(16)}（不存在或为 complex/compact 条目）")
            val target = if (configFilter == null) {
                // 未指定 config 时优先改 default 配置条目，避免误改某个限定符（如 -night / -zh）条目
                candidates.firstOrNull { it.config.isEmpty() } ?: candidates.first()
            } else {
                candidates.firstOrNull { it.config == configFilter }
                    ?: throw ArscException("资源 0x${resId.toUInt().toString(16)} 没有 config=\"$configFilter\" 的条目（可用配置：${candidates.joinToString(", ") { if (it.config.isEmpty()) "default" else it.config }}）")
            }
            val out = bytes.copyOf()
            val entryOff = target.entryFileOff
            val entrySize = u16(out, entryOff)
            val valueOff = entryOff + entrySize
            // 解析新值
            val (newType, newData) = parseNewValue(newText, target.value.type, globalStrings)
            out[valueOff + 3] = (newType and 0xFF).toByte()
            out[valueOff + 4] = (newData and 0xFF).toByte()
            out[valueOff + 5] = ((newData ushr 8) and 0xFF).toByte()
            out[valueOff + 6] = ((newData ushr 16) and 0xFF).toByte()
            out[valueOff + 7] = ((newData ushr 24) and 0xFF).toByte()
            return out
        }

        /**
         * 把浮点数编码成 Res_value 的 complex（dimension/fraction）data：
         * data = (mantissa << 8) | (radix << 4) | unit，实际值 = mantissa * RADIX_MULTS[radix]。
         * 依次尝试 4 档精度，取误差最小且 mantissa 落在 24 位有符号范围内的方案。
         */
        private fun encodeComplex(num: Double, unit: Int): Int {
            val mults = doubleArrayOf(1.0, 128.0, 32768.0, 8388608.0)
            var bestData = 0
            var bestErr = Double.MAX_VALUE
            for ((radix, mult) in mults.withIndex()) {
                val m = Math.round(num * mult)
                if (m < -0x800000L || m > 0x7FFFFFL) continue
                val err = Math.abs(m / mult - num)
                if (err < bestErr) { bestErr = err; bestData = ((m.toInt() shl 8) and -256) or (radix shl 4) or (unit and 0xF) }
            }
            if (bestErr == Double.MAX_VALUE) throw ArscException("数值 $num 超出 dimension 可表示范围")
            // 允许的量级误差：相对 1e-4（换算成绝对值），避免 16.000000000000001 这种被拒
            if (bestErr > Math.max(1e-3, Math.abs(num) * 1e-4)) throw ArscException("数值 $num 无法精确表示为 dimension")
            return bestData
        }

        private fun parseNewValue(text: String, oldType: Int, gs: StringPool): Pair<Int, Int> {
            val t = text.trim()
            // 按原类型优先解释；格式不符时抛错，绝不静默写成 0/false
            when (oldType) {
                0x12 -> {
                    val b = when (t.lowercase()) { "true", "1" -> -1; "false", "0" -> 0; else -> throw ArscException("bool 资源只接受 true/false/1/0：$t") }
                    return 0x12 to b
                }
                0x10, 0x11 -> {
                    val lt = t.lowercase()
                    val parsed = if (lt.startsWith("0x") || lt.startsWith("-0x")) t.toLongOrNull(0) else t.toLongOrNull()
                    if (parsed == null || parsed < Int.MIN_VALUE || parsed > 0xFFFFFFFFL) throw ArscException("整数值非法（需在 32 位范围内）：$t")
                    return oldType to parsed.toInt()
                }
                0x1c, 0x1d, 0x1e, 0x1f -> {
                    val hex = t.removePrefix("#")
                    if (hex.isEmpty() || hex.length > 8 || hex.any { it.digitToIntOrNull(16) == null }) throw ArscException("颜色值非法（应如 #ff112233 或 #112233）：$t")
                    val v = hex.toULong(16).toInt()
                    return oldType to v
                }
                0x03 -> {
                    // 字符串值：在全局池里找已有字符串，找不到则报错（不改池）
                    val idx = gs.strings.indexOf(t)
                    if (idx >= 0) return 0x03 to idx
                    throw ArscException("字符串值「$t」不在现有字符串池中（本实现不改写字符串池；请改用已有字符串，或改 AXML 文本资源）")
                }
                0x05 -> { // dimension
                    val m = Regex("^(-?[0-9]+(?:\\.[0-9]+)?)(px|dp|dip|sp|pt|in|mm)$").find(t.lowercase())
                        ?: throw ArscException("dimension 资源格式应如 16dp / 1.5sp：$t")
                    val num = m.groupValues[1].toDoubleOrNull() ?: throw ArscException("dimension 数值非法：$t")
                    val unit = when (m.groupValues[2]) { "px" -> 0; "dp", "dip" -> 1; "sp" -> 2; "pt" -> 3; "in" -> 4; "mm" -> 5; else -> 0 }
                    return 0x05 to encodeComplex(num, unit)
                }
                0x06 -> { // fraction（如 50%）
                    val m = Regex("""^(-?[0-9]+(?:\.[0-9]+)?)%$""").find(t)
                        ?: throw ArscException("fraction 资源格式应如 50%：$t")
                    val num = m.groupValues[1].toDoubleOrNull() ?: throw ArscException("fraction 数值非法：$t")
                    return 0x06 to encodeComplex(num, 0)
                }
            }
            // 兜底按文本类型猜（0x00 null 等其它旧类型，或跨类型赋值）
            if (t == "true" || t == "false") return 0x12 to (if (t == "true") -1 else 0)
            if (t.startsWith("#")) {
                val v = t.removePrefix("#").toULongOrNull(16)?.toInt() ?: throw ArscException("颜色值非法：$t")
                return 0x1c to v
            }
            if (t.lowercase().let { it.startsWith("0x") || it.startsWith("-0x") }) {
                val v = t.toLongOrNull(0)
                if (v == null || v < Int.MIN_VALUE || v > 0xFFFFFFFFL) throw ArscException("十六进制整数非法（需在 32 位范围内）：$t")
                return 0x11 to v.toInt()
            }
            t.toLongOrNull()?.let { if (it in Int.MIN_VALUE..Int.MAX_VALUE) return 0x10 to it.toInt() else throw ArscException("整数超出 int 范围：$t") }
            val idx = gs.strings.indexOf(t)
            if (idx >= 0) return 0x03 to idx
            throw ArscException("无法解析资源值「$t」")
        }
    }
}
