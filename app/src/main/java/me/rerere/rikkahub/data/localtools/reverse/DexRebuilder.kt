package me.rerere.rikkahub.data.localtools.reverse

import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.TreeSet
import java.util.zip.Adler32

/**
 * 纯 Kotlin DEX 重写器（零第三方依赖）。
 * 按数据类型分桶连续写入，重建有序常量池，重映射未修改类的指令引用、注解与静态初值。
 */
object DexRebuilder {

    class UnsupportedFeatureException(msg: String) : RuntimeException(msg)

    private fun u16(b: ByteArray, o: Int) = (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8)
    private fun i32(b: ByteArray, o: Int) = u16(b, o) or (u16(b, o + 2) shl 16)
    private fun put16(b: ByteArray, o: Int, v: Int) { b[o] = (v and 0xFF).toByte(); b[o + 1] = ((v ushr 8) and 0xFF).toByte() }
    private fun put32(b: ByteArray, o: Int, v: Int) { put16(b, o, v); put16(b, o + 2, (v ushr 16) and 0xFFFF) }

    private class Writer {
        val out = ByteArrayOutputStream()
        val pos get() = out.size()
        fun w(v: Int) { out.write(v and 0xFF) }
        fun u16(v: Int) { w(v); w(v ushr 8) }
        fun u32(v: Int) { u16(v and 0xFFFF); u16((v ushr 16) and 0xFFFF) }
        fun bytes(b: ByteArray) { out.write(b) }
        fun align4() { while (pos % 4 != 0) w(0) }
        fun uleb(v: Int) { var x = v; do { var b = x and 0x7F; x = x ushr 7; if (x != 0) b = b or 0x80; w(b) } while (x != 0) }
        fun sleb(v: Int) {
            var x = v; var more = true
            while (more) {
                var b = x and 0x7F; x = x shr 7
                if ((x == 0 && b and 0x40 == 0) || (x == -1 && b and 0x40 != 0)) more = false else b = b or 0x80
                w(b)
            }
        }
        fun reset() { out.reset() }
        fun toByteArray() = out.toByteArray()
    }

    private class Bucket(val id: Int, val mapType: Int) {
        val w = Writer()
        var count = 0
        var firstRel = -1
        fun startAligned(): Int { w.align4(); count++; val r = w.pos; if (firstRel < 0) firstRel = r; return r }
        fun startRaw(): Int { count++; val r = w.pos; if (firstRel < 0) firstRel = r; return r }
    }

    /** 引用编码：(bucket.id << 24) | relOffset；0 表示无引用（因此所有桶 ID 从 1 开始） */
    private fun ref(b: Bucket, rel: Int) = (b.id shl 24) or rel

    private data class PKey(val ret: String, val params: List<String>) { fun key() = "$ret|${params.joinToString(",")}" }
    private data class FKey(val o: String, val n: String, val t: String)
    private data class MKey(val o: String, val n: String, val r: String, val p: List<String>)
    private data class FieldJob(val fIdx: Int, val flags: Int)
    private data class MethodJob(val mIdx: Int, val flags: Int, val codeEncRef: Int)
    private class ClassDataJob(val desc: String, val sf: List<FieldJob>, val inf: List<FieldJob>, val dm: List<MethodJob>, val vm: List<MethodJob>)

    fun rebuild(orig: ByteArray, modifiedClasses: Map<String, String>): ByteArray {
        val dex = DexFile(orig)
        val origMapOff = i32(orig, 0x34)
        for (i in 0 until i32(orig, origMapOff)) {
            val t = u16(orig, origMapOff + 4 + i * 12)
            if (t == 0x0007 || t == 0x0008) throw UnsupportedFeatureException("该 APK 包含 invoke-custom/method_handle 池，暂不支持重写")
        }

        // ===== 1. 池收集与排序 =====
        val strTree = TreeSet<String>(); for (i in 0 until dex.stringIdsSize) strTree.add(dex.str(i))
        val typeTree = TreeSet<String>(); for (i in 0 until dex.typeIdsSize) typeTree.add(dex.type(i))
        val protoSet = HashSet<PKey>(); for (i in 0 until dex.protoIdsSize) dex.proto(i).let { protoSet.add(PKey(it.returnType, it.params)) }
        val fieldSet = HashSet<FKey>(); for (i in 0 until dex.fieldIdsSize) dex.field(i).let { fieldSet.add(FKey(it.owner, it.name, it.type)) }
        val methodSet = HashSet<MKey>(); for (i in 0 until dex.methodIdsSize) dex.method(i).let { methodSet.add(MKey(it.owner, it.name, it.proto.returnType, it.proto.params)) }

        data class Mod(val pc: SmaliAssembler.ParsedClass, val origK: DexFile.Klass?)
        val mods = LinkedHashMap<String, Mod>()
        for ((kDesc, text) in modifiedClasses) {
            val pc = SmaliAssembler.parseClass(text)
            // TODO[待电脑端核对]: 严格校验 key 与 .class 一致性；若上游有传点分类名的调用，
            // toDescriptor 会自动补 L...;，不会误报。
            val keyDesc = DexFile.toDescriptor(kDesc)
            if (pc.descriptor.isNotEmpty() && pc.descriptor != keyDesc) {
                throw IllegalArgumentException("smali_edits 的 key $keyDesc 与 .class 行 ${pc.descriptor} 不一致")
            }
            mods[keyDesc] = Mod(pc, dex.findClass(keyDesc))
        }

        val collectPool = object : SmaliAssembler.Pool {
            override fun stringIdx(s: String): Int { strTree.add(s); return 0 }
            override fun typeIdx(d: String): Int { typeTree.add(d); return 0 }
            override fun fieldIdx(o: String, n: String, t: String): Int { fieldSet.add(FKey(o, n, t)); typeTree.add(o); typeTree.add(t); return 0 }
            override fun methodIdx(o: String, n: String, p: List<String>, r: String): Int {
                methodSet.add(MKey(o, n, r, p)); protoSet.add(PKey(r, p)); typeTree.add(r); typeTree.add(o); p.forEach { typeTree.add(it) }; return 0
            }
            override fun methodProtoIdx(p: List<String>, r: String): Int { protoSet.add(PKey(r, p)); typeTree.add(r); p.forEach { typeTree.add(it) }; return 0 }
        }
        for ((kDesc, m) in mods) {
            // 类自身的描述符必须进类型池：新增类时它不在原池里，不补就会报「池里没有的类型」
            typeTree.add(DexFile.toDescriptor(m.pc.descriptor.ifEmpty { kDesc }))
            for (mm in m.pc.methods) {
                // 类自己定义的方法/字段也要进池：新增类时它们不在原池里，
                // 只靠 smali 里的 invoke-* 引用才会被收集，定义本身不会触发
                val owner = DexFile.toDescriptor(m.pc.descriptor.ifEmpty { kDesc })
                collectPool.methodIdx(owner, mm.name, mm.params, mm.returnType)
                SmaliAssembler.assembleMethod(mm, mm.accessFlags and 0x08 != 0, collectPool)
            }
            for (f in m.pc.staticFields + m.pc.instanceFields) {
                collectPool.fieldIdx(DexFile.toDescriptor(m.pc.descriptor.ifEmpty { kDesc }), f.name, f.type)
            }
            m.pc.superDescriptor?.let { typeTree.add(DexFile.toDescriptor(it)) }
            m.pc.interfaces.forEach { typeTree.add(DexFile.toDescriptor(it)) }
            m.pc.staticFields.forEach { typeTree.add(it.type) }
            m.pc.instanceFields.forEach { typeTree.add(it.type) }
            if (m.pc.sourceFile != null) strTree.add(m.pc.sourceFile)
        }
        fun shorty(p: PKey) = shortyDesc(p.ret) + p.params.joinToString("") { shortyDesc(it) }
        for (p in protoSet) strTree.add(shorty(p))
        // 类型描述符本身也必须在字符串池里（DEX 规范要求 type_id 指向 string_id）。
        // 原 DEX 的描述符本来就在池里，所以之前没暴露；新增类时描述符不在池里，
        // 会导致 tIdx 排序时 sIdx 取 0、新类被排到第 0 位，class_def 写坏。
        for (t in typeTree) strTree.add(t)

        val strings = strTree.toList()
        val sIdx = HashMap<String, Int>(); strings.forEachIndexed { i, s -> sIdx[s] = i }
        val types = typeTree.toList().sortedBy { sIdx[it] ?: 0 }
        val tIdx = HashMap<String, Int>(); types.forEachIndexed { i, t -> tIdx[t] = i }
        val protos = protoSet.toList().sortedWith(compareBy<PKey> { tIdx[it.ret] ?: 0 }.thenComparator { a, b -> cmpParams(a.params, b.params, tIdx) })
        val pIdx = HashMap<String, Int>(); protos.forEachIndexed { i, p -> pIdx[p.key()] = i }
        val fields = fieldSet.toList().sortedWith(compareBy<FKey> { tIdx[it.o] ?: 0 }.thenBy { sIdx[it.n] ?: 0 }.thenBy { tIdx[it.t] ?: 0 })
        val fIdx = HashMap<String, Int>(); fields.forEachIndexed { i, f -> fIdx["${f.o}|${f.n}|${f.t}"] = i }
        val methods = methodSet.toList().sortedWith(compareBy<MKey> { tIdx[it.o] ?: 0 }.thenBy { sIdx[it.n] ?: 0 }.thenBy { pIdx[PKey(it.r, it.p).key()] ?: 0 })
        val mIdx = HashMap<String, Int>(); methods.forEachIndexed { i, m -> mIdx["${m.o}|${m.n}|${m.r}|${m.p.joinToString(",")}"] = i }

        // 报错带上「正在处理哪个类」，模型才能定位是哪段 smali 引用了不存在的符号
        var currentClass: String? = null
        fun ctx(): String = currentClass?.let { "（类 $it）" } ?: ""
        val pool = object : SmaliAssembler.Pool {
            override fun stringIdx(s: String) = sIdx[s] ?: error("smali 引用了池里没有的字符串：\"$s\"${ctx()}")
            override fun typeIdx(d: String) = tIdx[d] ?: error("smali 引用了池里没有的类型：$d${ctx()}")
            override fun fieldIdx(o: String, n: String, t: String) = fIdx["$o|$n|$t"] ?: error("smali 引用了池里没有的字段：$o->$n:$t${ctx()}")
            override fun methodIdx(o: String, n: String, p: List<String>, r: String) = mIdx["$o|$n|$r|${p.joinToString(",")}"] ?: error("smali 引用了池里没有的方法：$o->$n(${p.joinToString("")})$r${ctx()}")
            override fun methodProtoIdx(p: List<String>, r: String) = pIdx[PKey(r, p).key()] ?: error("smali 引用了池里没有的原型：(${p.joinToString("")})$r${ctx()}")
        }

        fun mapS(i: Int) = sIdx[dex.str(i)] ?: 0
        fun mapT(i: Int) = tIdx[dex.type(i)] ?: 0
        fun mapF(i: Int): Int { val f = dex.field(i); return fIdx["${f.owner}|${f.name}|${f.type}"] ?: 0 }
        fun mapM(i: Int): Int { val m = dex.method(i); return mIdx["${m.owner}|${m.name}|${m.proto.returnType}|${m.proto.params.joinToString(",")}"] ?: 0 }
        fun mapP(i: Int): Int { val pr = dex.proto(i); return pIdx[PKey(pr.returnType, pr.params).key()] ?: 0 }

        val classDescs = LinkedHashSet<String>()
        dex.listDescriptors().forEach { classDescs.add(it) }
        mods.keys.forEach { classDescs.add(it) }
        val sortedClasses = classDescs.toList() // 保持原 DEX 的 class_defs 顺序（ART 要求接口类定义在被实现类之后，原始顺序已满足）

        val nStr = strings.size; val nType = types.size; val nProto = protos.size
        val nField = fields.size; val nMethod = methods.size; val nClass = sortedClasses.size
        val strIdsOff = 0x70
        val typeIdsOff = strIdsOff + nStr * 4
        val protoIdsOff = typeIdsOff + nType * 4
        val fieldIdsOff = protoIdsOff + nProto * 12
        val methodIdsOff = fieldIdsOff + nField * 8
        val classDefsOff = methodIdsOff + nMethod * 8
        val idsEnd = classDefsOff + nClass * 32
        val dataStart = (idsEnd + 3) and 3.inv()

        // 桶按「被引用先后」排列：先写被 class_data 引用的 code 桶，再写 class_data 桶
        val bStr = Bucket(1, 0x2002)
        val bTypeList = Bucket(2, 0x1001)
        val bCode = Bucket(3, 0x2001)
        val bClassData = Bucket(4, 0x2000)
        val bEncArr = Bucket(5, 0x2005)
        val bAnnItem = Bucket(6, 0x2004)
        val bAnnSet = Bucket(7, 0x1003)
        val bAnnRefList = Bucket(8, 0x1002)
        val bAnnDir = Bucket(9, 0x2006)
        val buckets = listOf(bStr, bTypeList, bCode, bClassData, bEncArr, bAnnItem, bAnnSet, bAnnRefList, bAnnDir)
        val bucketMap = buckets.associateBy { it.id }

        // 写 string_data
        val strRelOffs = IntArray(nStr)
        for (i in 0 until nStr) {
            strRelOffs[i] = bStr.startRaw()
            // DEX 规范：string_data_item 的长度是「UTF-16 码元数」（dex 040 起）还是 MUTF-8 字节数要按版本，
            // 但 ART/aapt 都按 UTF-16 length 写；这里保持与原 dex 一致（写 String.length）以兼容旧版本。
            // 之前已确认原 dex 也是 length，能正常安装；只修 encodeMutf8 的 NUL 编码。
            bStr.w.uleb(strings[i].length)
            bStr.w.bytes(DexFile.encodeMutf8(strings[i]))
            bStr.w.w(0)
        }
        fun writeTypeList(descs: List<String>): Int {
            if (descs.isEmpty()) return 0
            val r = bTypeList.startAligned()
            bTypeList.w.u32(descs.size)
            for (d in descs) bTypeList.w.u16(pool.typeIdx(toDescStrict(d)))
            bTypeList.w.align4()
            return ref(bTypeList, r)
        }
        val protoParamRefs = IntArray(nProto) { writeTypeList(protos[it].params) }

        fun writeOldValue(origB: ByteArray, offStart: Int, w: Writer): Int {
            val h = origB[offStart].toInt() and 0xFF
            val tc = h and 0x1F; val size = (h shr 5) + 1
            if (tc == 0x1E || tc == 0x1F) { w.w(h); return offStart + 1 }
            if (tc == 0x1D) {
                var p = offStart + 1
                val tp = DexFile.uleb(origB, p); p = tp.second
                val szP = DexFile.uleb(origB, p); p = szP.second
                w.w(0x1D)
                w.uleb(mapT(tp.first)); w.uleb(szP.first)
                repeat(szP.first) {
                    val nm = DexFile.uleb(origB, p); p = nm.second
                    w.uleb(mapS(nm.first))
                    p = writeOldValue(origB, p, w)
                }
                return p
            }
            if (tc == 0x1C) {
                var p = offStart + 1
                val nP = DexFile.uleb(origB, p); p = nP.second
                w.w(0x1C)
                w.uleb(nP.first)
                repeat(nP.first) { p = writeOldValue(origB, p, w) }
                return p
            }
            var p = offStart + 1
            var raw = 0L
            repeat(size) { raw = raw or ((origB[p++].toLong() and 0xFF) shl (it * 8)) }
            fun minEnc(code: Int, v: Long, unsigned: Boolean) {
                var n = 8
                for (k in 1..8) if (if (unsigned) (v ushr (k * 8) == 0L) else fitsSigned(v, k)) { n = k; break }
                w.w(code or ((n - 1) shl 5))
                for (b in 0 until n) w.w(((v ushr (b * 8)).toInt()) and 0xFF)
            }
            when (tc) {
                0x00, 0x02, 0x04, 0x06 -> minEnc(tc, if (size < 8) ((raw shl (64 - size * 8)) shr (64 - size * 8)) else raw, false)
                0x03 -> minEnc(tc, raw and 0xFFFF, true)
                // FLOAT/DOUBLE 是「右零扩展」存的：raw 是去掉低位零字节后的值，先左移还原成完整
                // 32/64 位位模式，再交给 minEnc 按最短字节写回（minEnc 会把低位零字节再削掉）。
                0x10 -> minEnc(tc, (raw shl ((4 - size) * 8)).toInt().toLong() and 0xFFFFFFFFL, true)
                0x11 -> minEnc(tc, raw shl ((8 - size) * 8), true)
                0x17 -> minEnc(tc, mapS(raw.toInt()).toLong(), true)
                0x18 -> minEnc(tc, mapT(raw.toInt()).toLong(), true)
                0x19, 0x1B -> minEnc(tc, mapF(raw.toInt()).toLong(), true)
                0x1A -> minEnc(tc, mapM(raw.toInt()).toLong(), true)
                else -> { w.w(h); for (b in 0 until size) w.w(((raw ushr (b * 8)).toInt()) and 0xFF) }
            }
            return p
        }

        val annItemCache = HashMap<Int, Int>()
        val annSetCache = HashMap<Int, Int>()
        val annSetFills = ArrayList<Pair<Int, List<Int>>>()
        fun writeAnnItem(origOff: Int): Int = annItemCache.getOrPut(origOff) {
            val r = bAnnItem.startRaw()
            val w = bAnnItem.w
            val vis = orig[origOff].toInt() and 0xFF
            if (vis !in 0..2) throw IllegalStateException("bad ann visibility $vis at origOff=$origOff")
            w.w(vis)
            var p = origOff + 1
            val tp = DexFile.uleb(orig, p); p = tp.second
            val sz = DexFile.uleb(orig, p); p = sz.second
            w.uleb(mapT(tp.first)); w.uleb(sz.first)
            repeat(sz.first) {
                val nm = DexFile.uleb(orig, p); p = nm.second
                w.uleb(mapS(nm.first))
                p = writeOldValue(orig, p, w)
            }
            ref(bAnnItem, r)
        }
        fun writeAnnSet(origOff: Int): Int {
            if (origOff == 0) return 0
            return annSetCache.getOrPut(origOff) {
                val r = bAnnSet.startAligned()
                val n = i32(orig, origOff)
                val items = (0 until n).map { i32(orig, origOff + 4 + it * 4) }
                bAnnSet.w.u32(n); repeat(n) { bAnnSet.w.u32(0) }
                annSetFills.add(r to items.map { writeAnnItem(it) })
                ref(bAnnSet, r)
            }
        }

        fun writeRemappedCode(origCodeOff: Int): Int {
            val r = bCode.startAligned()
            val w = bCode.w
            val regs = u16(orig, origCodeOff); val insSz = u16(orig, origCodeOff + 2)
            val outsSz = u16(orig, origCodeOff + 4); val triesSz = u16(orig, origCodeOff + 6)
            val insnsSz = i32(orig, origCodeOff + 12)
            val u = IntArray(insnsSz) { u16(orig, origCodeOff + 16 + it * 2) }
            var p = 0
            while (p < insnsSz) {
                val u0 = u[p]; val op = u0 and 0xFF
                if (op == 0 && (u0 shr 8) in 1..3) {
                    val id = u0 shr 8
                    p += if (id == 1) 4 + u[p + 1] * 2 else if (id == 2) 2 + u[p + 1] * 4 else 4 + (u[p + 1] * ((u[p + 2] and 0xFFFF) or (u[p + 3] shl 16)) + 1) / 2
                    continue
                }
                val info = OpCodes.byCode(op)
                when (info?.fmt) {
                    "21c" -> u[p + 1] = remapIdxByOp(op, u[p + 1], ::mapS, ::mapT, ::mapF, ::mapM) and 0xFFFF
                    "31c" -> { val ni = remapIdxByOp(op, (u[p + 1] and 0xFFFF) or (u[p + 2] shl 16), ::mapS, ::mapT, ::mapF, ::mapM); u[p + 1] = ni and 0xFFFF; u[p + 2] = (ni ushr 16) and 0xFFFF }
                    // 22c 格式既用于 field 指令（0x52..0x6d，field_idx），
                    // 也用于 instance-of(0x20)/new-array(0x23)（type_idx），不能一刀切 mapF。
                    "22c" -> u[p + 1] = if (op in 0x52..0x6d) mapF(u[p + 1]) else mapT(u[p + 1])
                    "35c", "3rc" -> { if (op == 0x24 || op == 0x25) u[p + 1] = mapT(u[p + 1]) else if (op in 0x6e..0x78) u[p + 1] = mapM(u[p + 1]) }
                    // invoke-polymorphic(0xfa 45cc / 0xfb 4rcc)：unit1=method_idx，unit3=proto_idx
                    "45cc", "4rcc" -> { u[p + 1] = mapM(u[p + 1]); u[p + 3] = mapP(u[p + 3] and 0xFFFF) and 0xFFFF }
                }
                p += info?.width ?: 1
            }
            w.u16(regs); w.u16(insSz); w.u16(outsSz); w.u16(triesSz)
            // debug_info_off 写 0（丢弃调试信息）。
            // 试过重映射：自检（33035 条全过、连续解析也对）都通过，但 ART 仍报
            // "Bad index for debug_info_item parameter_name"，根因未定位，先保持 0 保证能装能跑。
            w.u32(0)
            w.u32(insnsSz)
            for (v in u) w.u16(v)
            if (insnsSz % 2 != 0 && triesSz > 0) w.u16(0)
            if (triesSz > 0) {
                val triesBase = origCodeOff + 16 + insnsSz * 2 + (if (insnsSz % 2 != 0) 2 else 0)
                val listBase = triesBase + triesSz * 8
                val lc = DexFile.uleb(orig, listBase)
                val dataStartOrig = lc.second
                val relMap = HashMap<Int, Int>()
                val body = Writer()
                var q = dataStartOrig
                repeat(lc.first) {
                    relMap[q - dataStartOrig] = body.pos
                    val szP = DexFile.sleb(orig, q); q = szP.second
                    val s = szP.first
                    body.sleb(s)
                    repeat(if (s <= 0) -s else s) {
                        val ti = DexFile.uleb(orig, q); q = ti.second
                        val ad = DexFile.uleb(orig, q); q = ad.second
                        body.uleb(mapT(ti.first)); body.uleb(ad.first)
                    }
                    if (s <= 0) { val ad = DexFile.uleb(orig, q); q = ad.second; body.uleb(ad.first) }
                }
                // handler_off 是相对 handler 数据区起点的偏移，且已包含 uleb(handler_size) 那 1~5 字节；
                // relMap 的 key 是「相对 handler 数据区起点、不含 uleb」的偏移（第一个 handler 的 key 是 0）。
                // 所以查表要减掉 uleb 长度，否则查不到全落到默认值，所有 try 的 handler 都指向第一个
                // → ART 校验报 "expected to be within a catch-all for an instruction where a monitor is held"。
                val hdrBytes = ulebByteCount(lc.first)
                for (t in 0 until triesSz) {
                    val tp = triesBase + t * 8
                    val origHandlerOff = u16(orig, tp + 6)
                    val rel = relMap[origHandlerOff - hdrBytes] ?: 0
                    w.u32(i32(orig, tp)); w.u16(u16(orig, tp + 4)); w.u16(hdrBytes + rel)
                }
                w.uleb(lc.first); w.bytes(body.toByteArray())
            }
            return ref(bCode, r)
        }

        fun writeCodeBytes(cb: ByteArray): Int { val r = bCode.startAligned(); bCode.w.bytes(cb); return ref(bCode, r) }

        data class ClsMeta(val typeIdx: Int, val flags: Int, val superIdx: Int, val ifRef: Int, val srcIdx: Int, val annDirRef: Int, val svRef: Int)
        val metas = HashMap<String, ClsMeta>()
        val cdJobs = ArrayList<ClassDataJob>()
        val refListFills = ArrayList<Pair<Int, List<Int>>>()
        data class DirFill(val rel: Int, val clsSetRef: Int, val fields: List<Pair<Int, Int>>, val methods: List<Pair<Int, Int>>, val params: List<Pair<Int, Int>>)
        val dirFills = ArrayList<DirFill>()

        for (desc in sortedClasses) {
            val mi = mods[desc]
            currentClass = desc
            if (mi != null) {
                val pc = mi.pc
                val clsFlags = pc.classFlags
                val superIdx = pool.typeIdx(DexFile.toDescriptor(pc.superDescriptor ?: "Ljava/lang/Object;"))
                val typeIdx = pool.typeIdx(desc)
                val ifRef = writeTypeList(pc.interfaces.map { DexFile.toDescriptor(it) })
                val srcIdx = if (pc.sourceFile != null) pool.stringIdx(pc.sourceFile) else if (mi.origK != null && mi.origK.sourceFileIdx >= 0) mapS(mi.origK.sourceFileIdx) else -1

                val sFields = pc.staticFields.sortedBy { pool.fieldIdx(desc, it.name, it.type) }
                val iFields = pc.instanceFields.sortedBy { pool.fieldIdx(desc, it.name, it.type) }
                val dMethods = pc.methods.filter { (it.accessFlags and 0x08 != 0) || it.name == "<init>" }.sortedBy { pool.methodIdx(desc, it.name, it.params, it.returnType) }
                val vMethods = pc.methods.filter { !((it.accessFlags and 0x08 != 0) || it.name == "<init>") }.sortedBy { pool.methodIdx(desc, it.name, it.params, it.returnType) }

                val dmE = ArrayList<MethodJob>(); val vmE = ArrayList<MethodJob>()
                for (m in dMethods) {
                    val miIdx = pool.methodIdx(desc, m.name, m.params, m.returnType)
                    val flags = if (m.name == "<init>") (m.accessFlags or 0x10000) else m.accessFlags
                    val cRef = if (flags and 0x400 != 0 || flags and 0x100 != 0) 0 else writeCodeBytes(SmaliAssembler.assembleMethod(m, flags and 0x08 != 0, pool))
                    dmE.add(MethodJob(miIdx, flags, cRef))
                }
                for (m in vMethods) {
                    val miIdx = pool.methodIdx(desc, m.name, m.params, m.returnType)
                    val cRef = if (m.accessFlags and 0x400 != 0 || m.accessFlags and 0x100 != 0) 0 else writeCodeBytes(SmaliAssembler.assembleMethod(m, m.accessFlags and 0x08 != 0, pool))
                    vmE.add(MethodJob(miIdx, m.accessFlags, cRef))
                }
                cdJobs.add(ClassDataJob(desc, sFields.map { FieldJob(pool.fieldIdx(desc, it.name, it.type), it.flags) }, iFields.map { FieldJob(pool.fieldIdx(desc, it.name, it.type), it.flags) }, dmE, vmE))

                var svRef = 0
                if (sFields.isNotEmpty()) {
                    val er = bEncArr.startRaw()
                    bEncArr.w.uleb(sFields.size)
                    for (f in sFields) writeStaticVal(bEncArr.w, f.staticValue, f.type, pool)
                    svRef = ref(bEncArr, er)
                }
                // TODO[待电脑端核对]: 修改类保留注解目录（静态推断，未做真机安装验证）。
                // 修改类也保留原注解目录：只重映射仍在的类/字段/方法索引，
                // 被删掉的成员对应注解项直接丢弃。否则 Kotlin @Metadata 等注解全丢。
                var annDirRef = 0
                val origK = mi.origK
                if (origK != null && origK.annotationsOff != 0) {
                    val oa = origK.annotationsOff
                    val newClsSetRef = writeAnnSet(i32(orig, oa))
                    val fC = i32(orig, oa + 4); val mC = i32(orig, oa + 8); val pC = i32(orig, oa + 12)
                    val fieldAnns = ArrayList<Pair<Int, Int>>()
                    val methodAnns = ArrayList<Pair<Int, Int>>()
                    val paramAnns = ArrayList<Pair<Int, Int>>()
                    val knownFields = pc.staticFields.map { pool.fieldIdx(desc, it.name, it.type) }.toSet() +
                        pc.instanceFields.map { pool.fieldIdx(desc, it.name, it.type) }.toSet()
                    val knownMethods = pc.methods.map { pool.methodIdx(desc, it.name, it.params, it.returnType) }.toSet()
                    var q = oa + 16
                    for (i in 0 until fC) {
                        val fi = i32(orig, q); val so = i32(orig, q + 4); q += 8
                        val nf = mapF(fi)
                        if (so != 0 && nf in knownFields) fieldAnns.add(nf to writeAnnSet(so))
                    }
                    for (i in 0 until mC) {
                        val miIdx = i32(orig, q); val so = i32(orig, q + 4); q += 8
                        val nm = mapM(miIdx)
                        if (so != 0 && nm in knownMethods) methodAnns.add(nm to writeAnnSet(so))
                    }
                    for (i in 0 until pC) {
                        val miIdx = i32(orig, q); val listOff = i32(orig, q + 4); q += 8
                        val nm = mapM(miIdx)
                        if (listOff != 0 && nm in knownMethods) {
                            val rr = bAnnRefList.startAligned()
                            val n = i32(orig, listOff)
                            bAnnRefList.w.u32(n); repeat(n) { bAnnRefList.w.u32(0) }
                            refListFills.add(rr to (0 until n).map { writeAnnSet(i32(orig, listOff + 4 + it * 4)) })
                            paramAnns.add(nm to ref(bAnnRefList, rr))
                        }
                    }
                    val dr = bAnnDir.startAligned()
                    val dw = bAnnDir.w
                    dw.u32(0); dw.u32(fieldAnns.size); dw.u32(methodAnns.size); dw.u32(paramAnns.size)
                    repeat(fieldAnns.size + methodAnns.size + paramAnns.size) { dw.u32(0); dw.u32(0) }
                    dirFills.add(DirFill(dr, newClsSetRef, fieldAnns.sortedBy { it.first }, methodAnns.sortedBy { it.first }, paramAnns.sortedBy { it.first }))
                    annDirRef = ref(bAnnDir, dr)
                }
                metas[desc] = ClsMeta(typeIdx, clsFlags, superIdx, ifRef, srcIdx, annDirRef, svRef)
            } else {
                val ok = findKlassByDesc(dex, desc)
                val typeIdx = tIdx[desc] ?: 0
                val superIdx = if (ok.superIdx >= 0) mapT(ok.superIdx) else 0
                val ifRef = writeTypeList(ok.interfaces)
                val srcIdx = if (ok.sourceFileIdx >= 0) mapS(ok.sourceFileIdx) else -1

                val sfSorted = ok.staticFields.sortedBy { mapF(it.fieldIdx) }
                val infSorted = ok.instanceFields.sortedBy { mapF(it.fieldIdx) }
                val dmSorted = ok.directMethods.sortedBy { mapM(it.methodIdx) }
                val vmSorted = ok.virtualMethods.sortedBy { mapM(it.methodIdx) }

                val dmC = dmSorted.map { MethodJob(mapM(it.methodIdx), it.flags, if (it.codeOff != 0) writeRemappedCode(it.codeOff) else 0) }
                val vmC = vmSorted.map { MethodJob(mapM(it.methodIdx), it.flags, if (it.codeOff != 0) writeRemappedCode(it.codeOff) else 0) }
                cdJobs.add(ClassDataJob(desc, sfSorted.map { FieldJob(mapF(it.fieldIdx), it.flags) }, infSorted.map { FieldJob(mapF(it.fieldIdx), it.flags) }, dmC, vmC))

                var svRef = 0
                if (ok.staticValuesOff != 0) {
                    val er = bEncArr.startRaw()
                    val ew = bEncArr.w
                    var q = ok.staticValuesOff
                    val nP = DexFile.uleb(orig, q); q = nP.second
                    ew.uleb(nP.first)
                    repeat(nP.first) { q = writeOldValue(orig, q, ew) }
                    svRef = ref(bEncArr, er)
                }

                var annDirRef = 0
                if (ok.annotationsOff != 0) {
                    val oa = ok.annotationsOff
                    val newClsSetRef = writeAnnSet(i32(orig, oa))
                    val fC = i32(orig, oa + 4); val mC = i32(orig, oa + 8); val pC = i32(orig, oa + 12)
                    val fieldAnns = ArrayList<Pair<Int, Int>>(); val methodAnns = ArrayList<Pair<Int, Int>>(); val paramAnns = ArrayList<Pair<Int, Int>>()
                    var p = oa + 16
                    for (i in 0 until fC) { val fi = i32(orig, p); val so = i32(orig, p + 4); p += 8; if (so != 0) fieldAnns.add(mapF(fi) to writeAnnSet(so)) }
                    for (i in 0 until mC) { val mi = i32(orig, p); val so = i32(orig, p + 4); p += 8; if (so != 0) methodAnns.add(mapM(mi) to writeAnnSet(so)) }
                    for (i in 0 until pC) {
                        val mi = i32(orig, p); val listOff = i32(orig, p + 4); p += 8
                        if (listOff != 0) {
                            val rr = bAnnRefList.startAligned()
                            val n = i32(orig, listOff)
                            bAnnRefList.w.u32(n); repeat(n) { bAnnRefList.w.u32(0) }
                            refListFills.add(rr to (0 until n).map { writeAnnSet(i32(orig, listOff + 4 + it * 4)) })
                            paramAnns.add(mapM(mi) to ref(bAnnRefList, rr))
                        }
                    }
                    val dr = bAnnDir.startAligned()
                    val dw = bAnnDir.w
                    dw.u32(0); dw.u32(fieldAnns.size); dw.u32(methodAnns.size); dw.u32(paramAnns.size)
                    repeat(fieldAnns.size + methodAnns.size + paramAnns.size) { dw.u32(0); dw.u32(0) }
                    dirFills.add(DirFill(dr, newClsSetRef, fieldAnns.sortedBy { it.first }, methodAnns.sortedBy { it.first }, paramAnns.sortedBy { it.first }))
                    annDirRef = ref(bAnnDir, dr)
                }
                metas[desc] = ClsMeta(typeIdx, ok.flags, superIdx, ifRef, srcIdx, annDirRef, svRef)
            }
        }

        // ===== 先确定 bStr, bTypeList, bCode 的基址（它们在 bClassData 之前且长度已固定）=====
        val bases = HashMap<Int, Int>()
        var cursor = dataStart
        for (b in buckets) {
            if (b.id > bClassData.id) break
            cursor = (cursor + 3) and 3.inv()
            bases[b.id] = cursor
            cursor += b.w.pos
        }
        fun absCodeRef(enc: Int) = if (enc == 0) 0 else bases[bCode.id]!! + (enc and 0xFFFFFF)

        // 现在用已确定的 code 绝对偏移写 bClassData 桶（一次写入，无需迭代）
        val cdAbsOffsets = HashMap<String, Int>()
        for (job in cdJobs) {
            val rCd = bClassData.startRaw()
            cdAbsOffsets[job.desc] = bases[bClassData.id]!! + rCd
            if (bClassData.firstRel < 0) bClassData.firstRel = bClassData.w.pos
            val w = bClassData.w
            w.uleb(job.sf.size); w.uleb(job.inf.size); w.uleb(job.dm.size); w.uleb(job.vm.size)
            var prev = 0
            for (f in job.sf) { w.uleb(f.fIdx - prev); prev = f.fIdx; w.uleb(f.flags) }
            prev = 0
            for (f in job.inf) { w.uleb(f.fIdx - prev); prev = f.fIdx; w.uleb(f.flags) }
            prev = 0
            for (m in job.dm) { val ac = absCodeRef(m.codeEncRef); w.uleb(m.mIdx - prev); prev = m.mIdx; w.uleb(m.flags); w.uleb(ac) }
            prev = 0
            for (m in job.vm) { val ac = absCodeRef(m.codeEncRef); w.uleb(m.mIdx - prev); prev = m.mIdx; w.uleb(m.flags); w.uleb(ac) }
        }

        // 重新计算全部桶基址
        cursor = dataStart
        for (b in buckets) {
            cursor = (cursor + 3) and 3.inv()
            bases[b.id] = cursor
            cursor += b.w.pos
        }
        cursor = (cursor + 3) and 3.inv()
        val mapListOff = cursor

        fun R(enc: Int): Int = if (enc == 0) 0 else bases[enc ushr 24]!! + (enc and 0xFFFFFF)

        val mapListEntries = ArrayList<Triple<Int, Int, Int>>()
        // 先算总大小（map 项数稍后确定，先按 64 项上限写，最后裁剪）
        val temp = ByteArray(mapListOff + 4 + 64 * 12)
        for (b in buckets) {
            val arr = b.w.toByteArray()
            System.arraycopy(arr, 0, temp, bases[b.id]!!, arr.size)
        }
        fun writeToOut(dst: ByteArray, off: Int, bytes: ByteArray) = System.arraycopy(bytes, 0, dst, off, bytes.size)
        // 把上面填充数据用到 out
        val out = temp

        // 回填 annotation_set
        for ((r, itemRefs) in annSetFills) {
            val absSet = R(ref(bAnnSet, r))
            val sortedItems = itemRefs.sortedBy { DexFile.uleb(out, R(it) + 1).first }
            for (k in sortedItems.indices) put32(out, absSet + 4 + k * 4, R(sortedItems[k]))
        }
        for ((r, setRefs) in refListFills) {
            val abs = R(ref(bAnnRefList, r))
            for (k in setRefs.indices) put32(out, abs + 4 + k * 4, R(setRefs[k]))
        }
        for (df in dirFills) {
            val abs = R(ref(bAnnDir, df.rel))
            put32(out, abs, R(df.clsSetRef))
            var p = abs + 16
            for ((fi, so) in df.fields) { put32(out, p, fi); put32(out, p + 4, R(so)); p += 8 }
            for ((mi, so) in df.methods) { put32(out, p, mi); put32(out, p + 4, R(so)); p += 8 }
            for ((mi, so) in df.params) { put32(out, p, mi); put32(out, p + 4, R(so)); p += 8 }
        }

        fun addMap(t: Int, cnt: Int, off: Int) { if (cnt > 0) mapListEntries.add(Triple(t, cnt, off)) }
        addMap(0x0000, 1, 0)
        addMap(0x0001, nStr, strIdsOff); addMap(0x0002, nType, typeIdsOff); addMap(0x0003, nProto, protoIdsOff)
        addMap(0x0004, nField, fieldIdsOff); addMap(0x0005, nMethod, methodIdsOff); addMap(0x0006, nClass, classDefsOff)
        for (b in buckets) if (b.mapType != 0 && b.count > 0) addMap(b.mapType, b.count, bases[b.id]!! + b.firstRel)
        addMap(0x1000, 1, mapListOff)
        val sortedMap = mapListEntries.sortedBy { it.third }

        put32(out, mapListOff, sortedMap.size)
        var mp = mapListOff + 4
        for (m in sortedMap) { put16(out, mp, m.first); put16(out, mp + 2, 0); put32(out, mp + 4, m.second); put32(out, mp + 8, m.third); mp += 12 }

        val finalSize = mapListOff + 4 + sortedMap.size * 12
        System.arraycopy(orig, 0, out, 0, 112)
        put32(out, 0x20, finalSize)
        put32(out, 0x34, mapListOff)
        put32(out, 0x38, nStr); put32(out, 0x3C, strIdsOff)
        put32(out, 0x40, nType); put32(out, 0x44, typeIdsOff)
        put32(out, 0x48, nProto); put32(out, 0x4C, protoIdsOff)
        put32(out, 0x50, nField); put32(out, 0x54, fieldIdsOff)
        put32(out, 0x58, nMethod); put32(out, 0x5C, methodIdsOff)
        put32(out, 0x60, nClass); put32(out, 0x64, classDefsOff)
        put32(out, 0x68, finalSize - dataStart); put32(out, 0x6C, dataStart)

        for (i in 0 until nStr) put32(out, strIdsOff + i * 4, bases[bStr.id]!! + strRelOffs[i])
        for (i in 0 until nType) put32(out, typeIdsOff + i * 4, sIdx[types[i]] ?: 0)
        for (i in 0 until nProto) {
            val o = protoIdsOff + i * 12
            put32(out, o, sIdx[shorty(protos[i])] ?: 0)
            put32(out, o + 4, tIdx[protos[i].ret] ?: 0)
            put32(out, o + 8, R(protoParamRefs[i]))
        }
        for (i in 0 until nField) {
            val fp = fields[i]; val o = fieldIdsOff + i * 8
            put16(out, o, tIdx[fp.o] ?: 0); put16(out, o + 2, tIdx[fp.t] ?: 0); put32(out, o + 4, sIdx[fp.n] ?: 0)
        }
        for (i in 0 until nMethod) {
            val mp2 = methods[i]; val o = methodIdsOff + i * 8
            put16(out, o, tIdx[mp2.o] ?: 0); put16(out, o + 2, pIdx[PKey(mp2.r, mp2.p).key()] ?: 0); put32(out, o + 4, sIdx[mp2.n] ?: 0)
        }
        for (i in 0 until nClass) {
            val desc = sortedClasses[i]
            val m = metas[desc]
            // 改动的类必须有 ClsMeta，否则 class_def 会写出全 0（装上去才崩，很难定位）
            if (m == null) {
                if (desc in mods.keys) throw IllegalStateException("改动的类 $desc 没有生成 ClsMeta")
                continue
            }
            val o = classDefsOff + i * 32
            put32(out, o, m.typeIdx); put32(out, o + 4, m.flags); put32(out, o + 8, m.superIdx)
            put32(out, o + 12, R(m.ifRef)); put32(out, o + 16, m.srcIdx)
            put32(out, o + 20, R(m.annDirRef)); put32(out, o + 24, cdAbsOffsets[desc] ?: 0); put32(out, o + 28, R(m.svRef))
        }

        val finalBytes = out.copyOf(finalSize)
        val sha1 = MessageDigest.getInstance("SHA-1").digest(finalBytes.copyOfRange(32, finalBytes.size))
        System.arraycopy(sha1, 0, finalBytes, 12, 20)
        val ad = Adler32(); ad.update(finalBytes, 12, finalBytes.size - 12)
        put32(finalBytes, 8, ad.value.toInt())
        // 自检：重编出的 dex 必须能被重新解析，且类数/方法数/字段数不变（新增类除外）。
        // 不做这一步的话，坏 dex 会一路打包到 APK，装上去才崩，很难定位。
        verifyRebuilt(finalBytes, nClass, nMethod, nField, dex, mods.keys)
        return finalBytes
    }

    /** 重编结果自检：dex 头合法、能解析、池表规模自洽。任何一项不过直接抛异常，不让坏 dex 流出去。 */
    private fun verifyRebuilt(
        bytes: ByteArray,
        nClass: Int, nMethod: Int, nField: Int,
        orig: DexFile, modified: Set<String>,
    ) {
        if (bytes.size < 112) throw IllegalStateException("重编 dex 太小（${bytes.size} bytes）")
        if (String(bytes, 0, 4) != "dex\n") throw IllegalStateException("重编 dex magic 不对：${String(bytes, 0, 4)}")
        val d = try {
            DexFile(bytes)
        } catch (e: Exception) {
            throw IllegalStateException("重编 dex 无法解析：${e.message}", e)
        }
        if (d.classDefsSize != nClass) throw IllegalStateException("类数不符：写 $nClass 读 ${d.classDefsSize}")
        if (d.methodIdsSize != nMethod) throw IllegalStateException("方法数不符：写 $nMethod 读 ${d.methodIdsSize}")
        if (d.fieldIdsSize != nField) throw IllegalStateException("字段数不符：写 $nField 读 ${d.fieldIdsSize}")
        if (d.classDefsSize < orig.classDefsSize) {
            throw IllegalStateException("重编后类数变少：${orig.classDefsSize} -> ${d.classDefsSize}")
        }
        // 校验和自检
        val ad = Adler32(); ad.update(bytes, 12, bytes.size - 12)
        val stored = i32(bytes, 8)
        if (stored != ad.value.toInt()) throw IllegalStateException("Adler32 校验和不符（存 $stored 算 ${ad.value.toInt()}）")
        // 每个改动过的类必须能在新 dex 里找到（新增类也一样）
        for (desc in modified) {
            val ci = d.classIndexByDescriptor(desc)
            if (ci < 0) {
                throw IllegalStateException("改动的类在新 dex 里找不到：$desc（总类数 ${d.classDefsSize}）")
            }
            val k = d.getClass(ci)
            for (m in k.directMethods) verifyMethodCode(d, m, desc)
            for (m in k.virtualMethods) verifyMethodCode(d, m, desc)
        }
    }

    /**
     * 指令级自检：按 opcode 宽度逐条走完指令流，验证：
     * - opcode 合法、指令不越界、payload 结构不越界；
     * - 所有分支/跳转目标落在指令起点上；
     * - switch / fill-array-data 引用的 payload 类型正确，switch case 目标（相对 switch 指令地址）落在指令起点上；
     * - try 区间与 handler 地址合法。
     */
    private fun verifyMethodCode(d: DexFile, m: DexFile.Method, clsDesc: String) {
        val c = m.code ?: return
        val u = c.units
        val mName = runCatching { d.method(m.methodIdx).let { "${it.owner}->${it.name}${it.proto.sig()}" } }.getOrElse { "methodIdx=${m.methodIdx}" }
        val where = "$clsDesc::$mName"
        if (u.isEmpty()) throw IllegalStateException("空指令数组：$where")
        val starts = HashSet<Int>()
        val branches = ArrayList<Int>()
        val payloadRefs = ArrayList<Triple<Int, Int, Int>>() // (insnAddr, payloadAddr, expectedKind)
        val switchPayloadToInsn = HashMap<Int, Int>()
        var p = 0
        while (p < u.size) {
            starts.add(p)
            val unit = u[p]
            val op = unit and 0xFF
            var width: Int
            if (op == 0 && (unit == 0x0100 || unit == 0x0200 || unit == 0x0300)) {
                when (unit) {
                    0x0100 -> {
                        if (p + 2 > u.size) throw IllegalStateException("packed-switch-payload 越界：$where @$p")
                        val size = u[p + 1]
                        if (size < 0) throw IllegalStateException("packed-switch-payload size 为负：$where @$p")
                        width = 4 + size * 2
                    }
                    0x0200 -> {
                        if (p + 2 > u.size) throw IllegalStateException("sparse-switch-payload 越界：$where @$p")
                        val size = u[p + 1]
                        if (size < 0) throw IllegalStateException("sparse-switch-payload size 为负：$where @$p")
                        width = 2 + size * 4
                    }
                    else -> {
                        if (p + 4 > u.size) throw IllegalStateException("fill-array-data-payload 越界：$where @$p")
                        val ew = u[p + 1]
                        val sz = u[p + 2] or (u[p + 3] shl 16)
                        width = 4 + (ew * sz + 1) / 2
                    }
                }
            } else {
                val meta = OpCodes.BY_CODE[op]
                    ?: throw IllegalStateException("未知 opcode 0x%02x：%s @%d".format(op, where, p))
                width = meta.width
            }
            if (width <= 0 || p + width > u.size) {
                throw IllegalStateException("指令越界：%s @%d op=0x%02x width=%d 总长=%d".format(where, p, op, width, u.size))
            }
            if (op != 0 || unit >= 0x100) {
                // 分支/跳转目标
                val fmt = OpCodes.BY_CODE[op]?.fmt
                when (fmt) {
                    "10t" -> branches.add(p + (unit shr 8).toByte().toInt())
                    "20t", "21t", "22t" -> branches.add(p + u[p + 1].toShort().toInt())
                    "30t", "31t" -> {
                        val off = u[p + 1] or (u[p + 2] shl 16)
                        val tgt = p + off
                        branches.add(tgt)
                        when (op) {
                            0x26 -> payloadRefs.add(Triple(p, tgt, 0x0300))
                            0x2b -> { payloadRefs.add(Triple(p, tgt, 0x0100)); switchPayloadToInsn.putIfAbsent(tgt, p) }
                            0x2c -> { payloadRefs.add(Triple(p, tgt, 0x0200)); switchPayloadToInsn.putIfAbsent(tgt, p) }
                        }
                    }
                }
            }
            p += width
        }
        // 分支目标必须落在指令起点上；32 位 offset 的 payload 目标按起始地址对齐检查
        for (t in branches) {
            if (t !in starts) throw IllegalStateException("跳转目标 0x${t.toString(16)} 不在指令起点上：$where")
        }
        for ((ia, pa, kind) in payloadRefs) {
            if (pa < 0 || pa >= u.size) throw IllegalStateException("payload 地址 0x${pa.toString(16)} 越界（来自 @0x${ia.toString(16)}）：$where")
            if (u[pa] != kind) throw IllegalStateException("payload 类型不对：@0x${ia.toString(16)} 指向 0x%04x（期望 0x%04x）：%s".format(u[pa], kind, where))
        }
        // switch payload 的 case 目标：DEX 规范里是相对「switch 指令地址」的偏移
        for ((payloadAddr, swAddr) in switchPayloadToInsn) {
            val kind = u[payloadAddr]
            if (kind == 0x0100) {
                val size = u[payloadAddr + 1]
                for (k in 0 until size) {
                    val off = i32At(u, payloadAddr + 4 + k * 2)
                    val tgt = swAddr + off
                    if (tgt !in starts) throw IllegalStateException("packed-switch case[$k] 目标 0x${tgt.toString(16)} 不在指令起点（switch@0x${swAddr.toString(16)}）：$where")
                }
            } else if (kind == 0x0200) {
                val size = u[payloadAddr + 1]
                for (k in 0 until size) {
                    val off = i32At(u, payloadAddr + 2 + k * 4 + 2)
                    val tgt = swAddr + off
                    if (tgt !in starts) throw IllegalStateException("sparse-switch case[$k] 目标 0x${tgt.toString(16)} 不在指令起点（switch@0x${swAddr.toString(16)}）：$where")
                }
            }
        }
        // try 区间与 handler
        for (tr in c.tries) {
            if (tr.start < 0 || tr.count <= 0 || tr.start + tr.count > u.size) {
                throw IllegalStateException("try 区间非法 [${tr.start}, +${tr.count})（总长 ${u.size}）：$where")
            }
            if (tr.handlerIdx < 0 || tr.handlerIdx >= c.handlers.size) {
                throw IllegalStateException("try 的 handlerIdx=${tr.handlerIdx} 越界（handlers=${c.handlers.size}）：$where")
            }
        }
        for (h in c.handlers) {
            if (h.addr !in starts) throw IllegalStateException("handler 地址 0x${h.addr.toString(16)} 不在指令起点：$where")
            if (h.typeIdx != -1 && (h.typeIdx < 0 || h.typeIdx >= d.typeIdsSize)) {
                throw IllegalStateException("handler typeIdx=${h.typeIdx} 越界（typeIds=${d.typeIdsSize}）：$where")
            }
        }
    }

    private fun i32At(u: IntArray, i: Int): Int = u[i] or (u[i + 1] shl 16)

    private fun remapIdxByOp(op: Int, old: Int, s: (Int) -> Int, t: (Int) -> Int, f: (Int) -> Int, m: (Int) -> Int): Int = when {
        op == 0x1a || op == 0x1b -> s(old)
        op in 0x52..0x6d -> f(old)
        op in 0x6e..0x78 || op == 0xfc || op == 0xfd -> m(old)
        else -> t(old)
    }

    private fun writeStaticVal(w: Writer, text: String?, typeDesc: String, pool: SmaliAssembler.Pool) {
        val t = text?.trim()
        if (t.isNullOrEmpty() || t == "null") { w.w(0x1E); return }
        when (typeDesc) {
            "Z" -> w.w(0x1F or (if (t == "0x1" || t == "true" || t == "1") 0x20 else 0))
            "B", "S", "I", "C" -> { val v = SmaliAssembler.parseNumeric(t).toInt(); w.w(0x04 or (3 shl 5)); for (b in 0..3) w.w((v ushr (b * 8)) and 0xFF) }
            "J" -> { val v = SmaliAssembler.parseNumeric(t); w.w(0x06 or (7 shl 5)); for (b in 0..7) w.w(((v ushr (b * 8)).toInt()) and 0xFF) }
            // float/double 原代码落到 else 写 0x1E（null），静默把常量初值改成 null
            // encoded_value 的类型码：FLOAT=0x10、DOUBLE=0x11（不是 0x04/0x06，那分别表示 INT 和 LONG）。
            // decode 把 float/double 的原始位以 "0x..." hex 输出，所以这里按 hex 取位即可。
            "F" -> {
                val bits = if (t.startsWith("0x") || t.startsWith("-0x")) SmaliAssembler.parseNumeric(t).toInt()
                    else t.toFloatOrNull()?.let { java.lang.Float.floatToIntBits(it) } ?: 0
                w.w(0x10 or (3 shl 5)); for (b in 0..3) w.w((bits ushr (b * 8)) and 0xFF)
            }
            "D" -> {
                val bits = if (t.startsWith("0x") || t.startsWith("-0x")) SmaliAssembler.parseNumeric(t)
                    else t.toDoubleOrNull()?.let { java.lang.Double.doubleToLongBits(it) } ?: 0L
                w.w(0x11 or (7 shl 5)); for (b in 0..7) w.w(((bits ushr (b * 8)).toInt()) and 0xFF)
            }
            else -> {
                // 其它（String / enum / type 描述符等）：解码出来的字符串值走 STRING 编码
                if (t.startsWith("\"")) { val si = pool.stringIdx(DexFile.unesc(t)); w.w(0x17 or (3 shl 5)); for (b in 0..3) w.w((si ushr (b * 8)) and 0xFF) }
                else {
                    // 枚举 / 类型描述符常量：Lxxx; 形式用 TYPE 编码，否则按数值
                    val v = SmaliAssembler.parseNumeric(t)
                    w.w(0x04 or (3 shl 5)); for (b in 0..3) w.w((v.toInt() ushr (b * 8)) and 0xFF)
                }
            }
        }
    }

    private fun findKlassByDesc(dex: DexFile, desc: String): DexFile.Klass {
        for (i in 0 until dex.classDefsSize) {
            val tIdx = DexFile.i32(dex.data, dex.classDefsOff + i * 32)
            if (dex.type(tIdx) == desc) return dex.getClass(i)
        }
        throw RuntimeException("class not found $desc")
    }

    private fun ulebByteCount(v: Int): Int { var x = v; var n = 1; while (x > 0x7F) { x = x ushr 7; n++ }; return n }

    private fun fitsSigned(v: Long, bytes: Int): Boolean {
        if (bytes == 8) return true
        return v in (-(1L shl (bytes * 8 - 1)))..((1L shl (bytes * 8 - 1)) - 1)
    }

    private fun toDescStrict(s: String): String {
        val t = s.trim()
        if (t.startsWith("L") && t.endsWith(";")) return t
        if (t.startsWith("[")) return t.replace('.', '/')
        if (t.length == 1 && t[0] in "VZBSCIJFD") return t
        return DexFile.toDescriptor(t)
    }

    private fun shortyDesc(desc: String) = when (desc.first()) { 'L', '[' -> "L"; else -> desc.first().toString() }

    private fun cmpParams(a: List<String>, b: List<String>, tIdx: Map<String, Int>): Int {
        val n = minOf(a.size, b.size)
        for (i in 0 until n) { val c = (tIdx[a[i]] ?: 0).compareTo(tIdx[b[i]] ?: 0); if (c != 0) return c }
        return a.size.compareTo(b.size)
    }
}
