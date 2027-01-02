package me.rerere.rikkahub.data.localtools.reverse

import java.security.MessageDigest

/**
 * 纯 Kotlin ELF（.so）解析 / 地址定位 / 字节补丁器（零第三方依赖，不需要 root / 工具链）。
 *
 * 覆盖 Android 上会遇到的 ELF 形态：
 * - ELF32 / ELF64，小端（Android 全部是小端；大端直接拒绝）；
 * - 有节头（普通 NDK / APK 里的 .so）和「节头被抹掉」（加固壳常见）两种情况：
 *   程序头（PT_LOAD / PT_DYNAMIC / PT_NOTE）始终可读，.dynsym 在节头缺失时走 PT_DYNAMIC 定位；
 * - vaddr ↔ 文件偏移换算走 PT_LOAD，不依赖节头；
 * - 补丁定位：offset / vaddr / symbol(+delta) 三种方式，可带 expect（原字节）校验，防止补丁落错地方。
 *
 * 不在这里做的事：反汇编（见 [SoDisasm]）、APK 内条目读取与重打包签名（见 ApkPackager / ApkTools）。
 */
class SoFile(val data: ByteArray) {

    class ElfException(message: String) : Exception(message)

    data class Segment(
        val index: Int, val type: Int, val flags: Int,
        val offset: Long, val vaddr: Long, val paddr: Long,
        val filesz: Long, val memsz: Long, val align: Long,
    ) {
        val readable: Boolean get() = (flags and 4) != 0
        val writable: Boolean get() = (flags and 2) != 0
        val executable: Boolean get() = (flags and 1) != 0
    }

    data class Section(
        val index: Int, val name: String, val type: Int, val flags: Long,
        val addr: Long, val offset: Long, val size: Long,
        val link: Int, val info: Int, val entsize: Long, val align: Long,
    )

    data class Symbol(
        val name: String, val value: Long, val size: Long,
        val info: Int, val other: Int, val shndx: Int, val fromDynsym: Boolean,
    ) {
        /** STT_*：0 NOTYPE / 1 OBJECT / 2 FUNC / 3 SECTION / 4 FILE / 6 TLS / 10 IFUNC */
        val type: Int get() = info and 0xF
        val bind: Int get() = info ushr 4
        val isFunc: Boolean get() = type == 2
        val isDefined: Boolean get() = shndx != 0
        val typeName: String
            get() = when (type) {
                0 -> "NOTYPE"; 1 -> "OBJECT"; 2 -> "FUNC"; 3 -> "SECTION"; 4 -> "FILE"; 6 -> "TLS"; 10 -> "IFUNC"
                else -> "TYPE_$type"
            }
    }

    /** 一次补丁的定位与内容。三个定位字段三选一：offset 优先，其次 vaddr，最后 symbol(+delta)。 */
    data class PatchSpec(
        val offset: Long? = null,
        val vaddr: Long? = null,
        val symbol: String? = null,
        val delta: Long = 0,
        val bytes: ByteArray,
        val expect: ByteArray? = null,
        val note: String = "",
        /** 非空表示 bytes 由 asm 汇编而来：a64 / a32 / thumb16（用于校验与目标 ELF 架构一致） */
        val asmArch: String? = null,
    )

    data class AppliedPatch(
        val target: String,
        val offset: Long,
        val vaddr: Long,
        val before: ByteArray,
        val after: ByteArray,
    )

    // ==================== ELF 头 ====================

    val bits: Int
    val is64: Boolean
    val eType: Int
    val machine: Int
    val entry: Long
    val phoff: Long
    val shoff: Long
    val flags: Long

    // ==================== 基本字段 ====================

    val machineName: String get() = when (machine) {
        183 -> "aarch64"
        40 -> "arm"
        62 -> "x86_64"
        3 -> "x86"
        243 -> "riscv64"
        8 -> "mips"
        20 -> "ppc"
        21 -> "ppc64"
        else -> "machine_$machine"
    }

    /** Android ABI 目录名（lib/<abi>/xxx.so） */
    val abiName: String get() = when (machine) {
        183 -> "arm64-v8a"
        40 -> "armeabi-v7a"
        62 -> "x86_64"
        3 -> "x86"
        243 -> "riscv64"
        else -> machineName
    }

    val typeName: String get() = when (eType) {
        1 -> "REL"
        2 -> "EXEC"
        3 -> "DYN(PIE)"   // 现代 Android .so 全是 PIE 共享库
        4 -> "CORE"
        else -> "TYPE_$eType"
    }

    val segments: List<Segment>
    val sections: List<Section>

    init {
        if (data.size < 52) throw ElfException("文件太小（${data.size} bytes），不是 ELF")
        if (data[0] != 0x7F.toByte() || data[1] != 'E'.code.toByte() || data[2] != 'L'.code.toByte() || data[3] != 'F'.code.toByte()) {
            throw ElfException("不是 ELF 文件（magic 不符）")
        }
        val cls = data[4].toInt() and 0xFF
        if (cls != 1 && cls != 2) throw ElfException("ELF EI_CLASS=$cls 非法")
        bits = if (cls == 2) 64 else 32
        is64 = bits == 64
        val dataEnc = data[5].toInt() and 0xFF
        if (dataEnc != 1) throw ElfException("只支持小端 ELF（EI_DATA=$dataEnc）")
        if (is64 && data.size < 64) throw ElfException("ELF64 头部被截断（${data.size} bytes）")

        eType = u16(16)
        machine = u16(18)
        if (is64) {
            entry = u64(24); phoff = u64(32); shoff = u64(40)
            flags = u32(48)
            // e_ehsize=52, e_phentsize=54, e_phnum=56, e_shentsize=58, e_shnum=60, e_shstrndx=62
        } else {
            entry = u32(24); phoff = u32(28); shoff = u32(32)
            flags = u32(36)
        }
        val phentsize = u16(if (is64) 54 else 42)
        var phnum = u16(if (is64) 56 else 44)
        val shentsize = u16(if (is64) 58 else 46)
        var shnum = u16(if (is64) 60 else 48)
        var shstrndx = u16(if (is64) 62 else 50)

        // 节头 0 里可能放着扩展计数（>= 0xFF00 时）
        if (shoff != 0L && shentsize.toLong() >= (if (is64) 64 else 40)) {
            if (shnum == 0 || shstrndx == 0xFFFF || phnum == 0xFFFF) {
                val s0 = shoff
                if (shnum == 0) shnum = if (is64) u64(s0 + 32).toInt() else u32(s0 + 20).toInt()
                if (shstrndx == 0xFFFF) shstrndx = if (is64) u32(s0 + 40).toInt() else u32(s0 + 24).toInt()
                if (phnum == 0xFFFF) phnum = if (is64) u32(s0 + 44).toInt() else u32(s0 + 28).toInt()
            }
        }

        // 程序头
        val segs = ArrayList<Segment>()
        if (phoff != 0L && phnum > 0) {
            val need = (if (is64) 56 else 32)
            if (phentsize < need) throw ElfException("e_phentsize=$phentsize 非法")
            if (phoff < 0 || phoff + phnum.toLong() * phentsize > data.size) throw ElfException("程序头表越界")
            for (i in 0 until phnum) {
                val o = phoff + i.toLong() * phentsize
                if (is64) {
                    segs.add(
                        Segment(
                            i, u32(o).toInt(), u32(o + 4).toInt(),
                            u64(o + 8), u64(o + 16), u64(o + 24), u64(o + 32), u64(o + 40), u64(o + 48),
                        )
                    )
                } else {
                    segs.add(
                        Segment(
                            i, u32(o).toInt(), u32(o + 24).toInt(),
                            u32(o + 4), u32(o + 8), u32(o + 12), u32(o + 16), u32(o + 20), u32(o + 28),
                        )
                    )
                }
            }
        }
        segments = segs

        // 节头
        val secs = ArrayList<Section>()
        if (shoff != 0L && shnum > 0) {
            val need = if (is64) 64 else 40
            if (shentsize < need) throw ElfException("e_shentsize=$shentsize 非法")
            if (shoff < 0 || shoff + shnum.toLong() * shentsize > data.size) throw ElfException("节头表越界")
            // 先读原始字段
            val raw = ArrayList<LongArray>(shnum)
            for (i in 0 until shnum) {
                val o = shoff + i.toLong() * shentsize
                raw.add(
                    if (is64) longArrayOf(
                        u32(o), u32(o + 4), u64(o + 8), u64(o + 16), u64(o + 24), u64(o + 32),
                        u32(o + 40), u32(o + 44), u64(o + 48), u64(o + 56),
                    ) else longArrayOf(
                        u32(o), u32(o + 4), u32(o + 8), u32(o + 12), u32(o + 16), u32(o + 20),
                        u32(o + 24), u32(o + 28), u32(o + 32), u32(o + 36),
                    )
                )
            }
            // 节名表
            var names = ByteArray(0)
            if (shstrndx in 0 until shnum) {
                val st = raw[shstrndx]
                val off = st[4]; val sz = st[5]
                if (off >= 0 && sz >= 0 && off + sz <= data.size) names = data.copyOfRange(off.toInt(), (off + sz).toInt())
            }
            for (i in 0 until shnum) {
                val r = raw[i]
                val nameOff = r[0].toInt()
                secs.add(
                    Section(
                        index = i,
                        name = readCStr(names, nameOff),
                        type = r[1].toInt(),
                        flags = r[2],
                        addr = r[3],
                        offset = r[4],
                        size = r[5],
                        link = r[6].toInt(),
                        info = r[7].toInt(),
                        align = r[8],
                        entsize = r[9],
                    )
                )
            }
        }
        sections = secs

        // 基本合法性：至少一个 PT_LOAD
        if (segments.none { it.type == 1 }) throw ElfException("没有 PT_LOAD 段，不是可加载 ELF")
    }

    // ==================== 原始读取（带越界检查） ====================

    private fun need(o: Long, len: Int) {
        if (o < 0 || len < 0 || o + len > data.size) throw ElfException("读取越界：offset=0x${o.toString(16)} len=$len size=${data.size}")
    }

    fun u8(o: Long): Int { need(o, 1); return data[o.toInt()].toInt() and 0xFF }

    fun u16(o: Long): Int { need(o, 2); val i = o.toInt(); return (data[i].toInt() and 0xFF) or ((data[i + 1].toInt() and 0xFF) shl 8) }

    fun u32(o: Long): Long {
        need(o, 4); val i = o.toInt()
        return (data[i].toLong() and 0xFF) or ((data[i + 1].toLong() and 0xFF) shl 8) or
            ((data[i + 2].toLong() and 0xFF) shl 16) or ((data[i + 3].toLong() and 0xFF) shl 24)
    }

    fun u64(o: Long): Long {
        need(o, 8); val i = o.toInt()
        var v = 0L
        for (k in 0 until 8) v = v or ((data[i + k].toLong() and 0xFF) shl (k * 8))
        return v
    }

    fun readAt(offset: Long, len: Int): ByteArray {
        need(offset, len)
        return data.copyOfRange(offset.toInt(), offset.toInt() + len)
    }

    // ==================== 地址换算 ====================

    /** vaddr → 文件偏移：遍历 PT_LOAD，只有落在 p_filesz 内才有文件字节（.bss 返回 null）。 */
    fun vaddrToOffset(vaddr: Long): Long? {
        for (s in segments) {
            if (s.type != 1) continue
            if (vaddr >= s.vaddr && vaddr < s.vaddr + s.filesz) return s.offset + (vaddr - s.vaddr)
        }
        return null
    }

    /** 文件偏移 → vaddr（同样是 PT_LOAD 的 filesz 范围）。 */
    fun offsetToVaddr(offset: Long): Long? {
        for (s in segments) {
            if (s.type != 1) continue
            if (offset >= s.offset && offset < s.offset + s.filesz) return s.vaddr + (offset - s.offset)
        }
        return null
    }

    /** 地址落在 PT_LOAD 的 memsz 但超出 filesz（.bss / 运行期零填充区）——不可 patch。 */
    fun isBssAddr(vaddr: Long): Boolean {
        for (s in segments) {
            if (s.type != 1) continue
            if (vaddr >= s.vaddr + s.filesz && vaddr < s.vaddr + s.memsz) return true
        }
        return false
    }

    fun isExecAddr(vaddr: Long): Boolean {
        for (s in segments) {
            if (s.type != 1) continue
            if (vaddr >= s.vaddr && vaddr < s.vaddr + s.memsz) return s.executable
        }
        return false
    }

    // ==================== 节 / 段查询 ====================

    fun section(name: String): Section? = sections.firstOrNull { it.name == name }

    fun sectionAt(vaddr: Long): Section? =
        sections.firstOrNull { it.addr != 0L && vaddr >= it.addr && vaddr < it.addr + it.size }

    // ==================== 动态段（PT_DYNAMIC） ====================

    private val dynTags: Map<Int, List<Long>> by lazy {
        val m = HashMap<Int, ArrayList<Long>>()
        val seg = segments.firstOrNull { it.type == 2 }
        if (seg != null) {
            val ent = if (is64) 16 else 8
            var p = seg.offset
            val end = minOf(seg.offset + seg.filesz, data.size.toLong())
            while (p + ent <= end) {
                val tag: Long
                val value: Long
                if (is64) { tag = u64(p); value = u64(p + 8) } else { tag = u32(p); value = u32(p + 4) }
                if (tag == 0L) break
                m.getOrPut(tag.toInt()) { ArrayList() }.add(value)
                p += ent
            }
        }
        m
    }

    private fun dynValue(tag: Int): Long? = dynTags[tag]?.firstOrNull()

    /** DT_STRTAB 对应的 .dynstr 文件偏移（节头缺失时用它） */
    private val dynStrOffset: Long? by lazy {
        val strtabVaddr = dynValue(5) ?: return@lazy null
        vaddrToOffset(strtabVaddr)
    }

    private fun dynStrAt(off: Long): String {
        val base = dynStrOffset ?: return ""
        val start = base + off
        if (start < 0 || start >= data.size) return ""
        var e = start.toInt()
        while (e < data.size && data[e].toInt() != 0) e++
        return String(data, start.toInt(), e - start.toInt(), Charsets.UTF_8)
    }

    val soname: String? by lazy { dynValue(14)?.let { dynStrAt(it) }?.takeIf { it.isNotEmpty() } }

    val needed: List<String> by lazy {
        (dynTags[1] ?: emptyList()).map { dynStrAt(it) }.filter { it.isNotEmpty() }
    }

    /** .note.gnu.build-id 的 16 进制串（Android linker 和 CRT 会用它做完整性校验/符号定位） */
    val buildId: String? by lazy {
        // 先看节，再扫 PT_NOTE
        section(".note.gnu.build-id")?.let { s ->
            if (s.type == 7 && s.size > 16) {
                val n = parseNoteBuildId(s.offset, s.size)
                if (n != null) return@lazy n
            }
        }
        for (seg in segments) {
            if (seg.type != 4) continue
            val n = parseNoteBuildId(seg.offset, seg.filesz)
            if (n != null) return@lazy n
        }
        null
    }

    private fun parseNoteBuildId(off: Long, size: Long): String? {
        var p = off
        val end = off + size
        if (off < 0 || end > data.size) return null
        while (p + 12 <= end) {
            val namesz = u32(p).toInt()
            val descsz = u32(p + 4).toInt()
            val type = u32(p + 8).toInt()
            var q = p + 12
            val nameEnd = q + namesz
            if (nameEnd > end) break
            val name = String(data, q.toInt(), (namesz - 1).coerceAtLeast(0), Charsets.US_ASCII)
            q = (nameEnd + 3) and 3L.inv()
            val descEnd = q + descsz
            if (descEnd > end) break
            if (name == "GNU" && type == 3 && descsz in 1..64) {
                val sb = StringBuilder()
                for (i in 0 until descsz) sb.append("%02x".format(data[(q + i).toInt()].toInt() and 0xFF))
                return sb.toString()
            }
            q = (descEnd + 3) and 3L.inv()
            p = q
        }
        return null
    }

    /** .note.android.ident 里的目标 API level（NDK 编译时写入） */
    val androidApi: Int? by lazy {
        fun scan(off: Long, size: Long): Int? {
            var p = off
            val end = minOf(off + size, data.size.toLong())
            if (off < 0) return null
            while (p + 12 <= end) {
                val namesz = u32(p).toInt()
                val descsz = u32(p + 4).toInt()
                val type = u32(p + 8).toInt()
                var q = p + 12
                val nameEnd = q + namesz
                if (nameEnd > end) break
                val name = String(data, q.toInt(), (namesz - 1).coerceAtLeast(0), Charsets.US_ASCII)
                q = (nameEnd + 3) and 3L.inv()
                val descEnd = q + descsz
                if (descEnd > end) break
                if (name == "Android" && type == 1 && descsz >= 4) return u32(q).toInt()
                q = (descEnd + 3) and 3L.inv()
                p = q
            }
            return null
        }
        section(".note.android.ident")?.let { s -> scan(s.offset, s.size)?.let { return@lazy it } }
        for (seg in segments) {
            if (seg.type == 4) scan(seg.offset, seg.filesz)?.let { return@lazy it }
        }
        null
    }

    // ==================== 符号表 ====================

    private fun readCStr(buf: ByteArray, off: Int): String {
        if (off < 0 || off >= buf.size) return ""
        var e = off
        while (e < buf.size && buf[e].toInt() != 0) e++
        return String(buf, off, e - off, Charsets.UTF_8)
    }

    private fun parseSymbolTable(tableOff: Long, tableSize: Long, entSize: Int, strOff: Long, strSize: Long, isDyn: Boolean): List<Symbol> {
        val ent = if (entSize >= (if (is64) 24 else 16)) entSize else if (is64) 24 else 16
        if (tableOff < 0 || tableSize <= 0 || tableOff + tableSize > data.size) return emptyList()
        if (strOff < 0 || strOff + strSize > data.size) return emptyList()
        val count = (tableSize / ent).toInt()
        val out = ArrayList<Symbol>(count)
        val strBuf = data.copyOfRange(strOff.toInt(), (strOff + strSize).toInt())
        for (i in 0 until count) {
            val o = tableOff + i.toLong() * ent
            val nameOff: Int
            val value: Long
            val size: Long
            val info: Int
            val other: Int
            val shndx: Int
            if (is64) {
                nameOff = u32(o).toInt()
                info = u8(o + 4); other = u8(o + 5); shndx = u16(o + 6)
                value = u64(o + 8); size = u64(o + 16)
            } else {
                nameOff = u32(o).toInt()
                value = u32(o + 4); size = u32(o + 8)
                info = u8(o + 12); other = u8(o + 13); shndx = u16(o + 14)
            }
            out.add(Symbol(readCStr(strBuf, nameOff), value, size, info, other, shndx, isDyn))
        }
        return out
    }

    /** 动态符号表：节头在就读 .dynsym；节头被抹掉时走 PT_DYNAMIC（DT_SYMTAB + DT_STRTAB，个数从 DT_HASH / 重定位推）。 */
    val dynSymbols: List<Symbol> by lazy {
        val sec = sections.firstOrNull { it.type == 11 } // SHT_DYNSYM
        if (sec != null) {
            val strSec = sections.getOrNull(sec.link)?.takeIf { it.type == 3 }
            val strOff = strSec?.offset ?: dynStrOffset
            val strSize = strSec?.size ?: (data.size.toLong() - (strOff ?: 0))
            if (strOff != null) {
                val list = parseSymbolTable(sec.offset, sec.size, sec.entsize.toInt(), strOff, strSize, true)
                if (list.isNotEmpty()) return@lazy list
            }
        }
        // PT_DYNAMIC 回退
        val symtabVaddr = dynValue(6) ?: return@lazy emptyList()
        val strtabVaddr = dynValue(5) ?: return@lazy emptyList()
        val symOff = vaddrToOffset(symtabVaddr) ?: return@lazy emptyList()
        val strOff = vaddrToOffset(strtabVaddr) ?: return@lazy emptyList()
        val strSize = (dynValue(10) ?: (data.size.toLong() - strOff))
        val ent = (dynValue(11) ?: (if (is64) 24L else 16L)).toInt()
        var count = 0
        // DT_HASH: nbucket, nchain(=符号数)
        dynValue(4)?.let { hashVaddr ->
            val ho = vaddrToOffset(hashVaddr)
            if (ho != null && ho + 8 <= data.size) count = u32(ho + 4).toInt()
        }
        // GNU_HASH 推算（无 DT_HASH 时）
        if (count == 0) dynValue(0x6ffffef5)?.let { ghVaddr ->
            val go = vaddrToOffset(ghVaddr)
            if (go != null && go + 16 <= data.size) {
                val nbuckets = u32(go).toInt()
                val symoffset = u32(go + 4).toInt()
                val bloomSize = u32(go + 8).toInt()
                val bucketsOff = go + 16 + bloomSize.toLong() * (if (is64) 8 else 4)
                val chainsOff = bucketsOff + nbuckets.toLong() * 4
                var maxSym = symoffset
                for (b in 0 until nbuckets) {
                    val bo = bucketsOff + b.toLong() * 4
                    if (bo + 4 > data.size) break
                    val idx = u32(bo).toInt()
                    if (idx < symoffset) continue
                    var cur = idx
                    var guard = 0
                    while (guard++ < 100000) {
                        val co = chainsOff + (cur - symoffset).toLong() * 4
                        if (co + 4 > data.size) break
                        val h = u32(co)
                        if (cur + 1 > maxSym) maxSym = cur + 1
                        if (h and 1L != 0L) break
                        cur++
                    }
                }
                count = maxSym
            }
        }
        if (count <= 0) return@lazy emptyList()
        val tableSize = count.toLong() * ent
        parseSymbolTable(symOff, tableSize, ent, strOff, strSize, true)
    }

    /** 静态符号表（.symtab，未 strip 的库才有）。 */
    val symtabSymbols: List<Symbol> by lazy {
        val sec = sections.firstOrNull { it.type == 2 } ?: return@lazy emptyList()
        val strSec = sections.getOrNull(sec.link) ?: return@lazy emptyList()
        parseSymbolTable(sec.offset, sec.size, sec.entsize.toInt(), strSec.offset, strSec.size, false)
    }

    /** 全部符号：.symtab 在前（名字/大小更全），.dynsym 补充。 */
    val allSymbols: List<Symbol> by lazy {
        val out = ArrayList<Symbol>()
        val seen = HashSet<String>()
        for (s in symtabSymbols) if (s.name.isNotEmpty() && seen.add(s.name)) out.add(s)
        for (s in dynSymbols) if (s.name.isNotEmpty() && seen.add(s.name)) out.add(s)
        out
    }

    fun symbol(name: String): Symbol? {
        symtabSymbols.firstOrNull { it.name == name && it.isDefined }?.let { return it }
        dynSymbols.firstOrNull { it.name == name && it.isDefined }?.let { return it }
        return null
    }

    /** 关键入口符号 */
    val jniOnLoad: Symbol? get() = symbol("JNI_OnLoad")
    val jniOnUnload: Symbol? get() = symbol("JNI_OnUnload")

    /** 导出函数（.dynsym 里已定义、GLOBAL/WEAK 的 FUNC），按地址排序 */
    val exportedFunctions: List<Symbol> by lazy {
        dynSymbols.filter { it.isFunc && it.isDefined && it.value != 0L }
            .sortedWith(compareBy({ it.value }, { it.name }))
    }

    /** 导入符号（.dynsym 里未定义的外部函数/变量），按名字排序 */
    val importedSymbols: List<Symbol> by lazy {
        dynSymbols.filter { !it.isDefined && it.name.isNotEmpty() }
            .sortedBy { it.name }
    }

    // ==================== init_array / init ====================

    val initFunc: Long? by lazy { dynValue(12) }

    val initArray: List<Long> by lazy {
        val out = ArrayList<Long>()
        val sec = sections.firstOrNull { it.type == 14 } // SHT_INIT_ARRAY
        if (sec != null && sec.addr != 0L) {
            val off = vaddrToOffset(sec.addr) ?: return@lazy out
            val step = if (is64) 8 else 4
            var p = off
            while (p + step <= off + sec.size) {
                val v = if (is64) u64(p) else u32(p)
                if (v != 0L) out.add(v)
                p += step
            }
            if (out.isNotEmpty()) return@lazy out
        }
        val addr = dynValue(25) ?: return@lazy out
        val size = dynValue(27) ?: 0L
        val off = vaddrToOffset(addr) ?: return@lazy out
        val step = if (is64) 8 else 4
        var p = off
        while (p + step <= off + size && p + step <= data.size) {
            val v = if (is64) u64(p) else u32(p)
            if (v != 0L) out.add(v)
            p += step
        }
        out
    }

    // ==================== 字符串扫描 ====================

    /**
     * 扫 ASCII 字符串（用于找 "root"/"frida"/"signature"/"proxy" 等校验点文字）。
     * 优先只扫只读数据节（.rodata/.data/.data.rel.ro 等），节缺失时扫整个 PT_LOAD 可读段。
     */
    fun scanStrings(minLen: Int = 4, query: String? = null, limit: Int = 100, offset: Int = 0): Pair<List<Pair<Long, String>>, Int> {
        val ranges = ArrayList<Pair<Long, Long>>() // offset, size
        val dataSecs = sections.filter { it.type == 1 && it.flags and 2L != 0L && it.flags and 4L == 0L } // SHF_ALLOC 且非 EXECINSTR
        if (dataSecs.isNotEmpty()) {
            for (s in dataSecs) if (s.offset + s.size <= data.size) ranges.add(s.offset to s.size)
        } else {
            val nonExec = segments.filter { it.type == 1 && it.readable && !it.executable }
            val pick = if (nonExec.isNotEmpty()) nonExec else segments.filter { it.type == 1 && it.readable }
            for (s in pick) if (s.offset < data.size) ranges.add(s.offset to minOf(s.filesz, data.size - s.offset))
        }
        val found = ArrayList<Pair<Long, String>>()
        val q = query?.lowercase()
        var total = 0
        for ((start, size) in ranges) {
            var p = start
            val end = start + size
            while (p < end) {
                val b = data[p.toInt()].toInt() and 0xFF
                if (b in 0x20..0x7E || b == 0x09) {
                    val s0 = p
                    while (p < end && (data[p.toInt()].toInt() and 0xFF).let { it in 0x20..0x7E || it == 0x09 }) p++
                    val len = (p - s0).toInt()
                    if (len >= minLen) {
                        val s = String(data, s0.toInt(), len, Charsets.US_ASCII)
                        if (q == null || s.lowercase().contains(q)) {
                            if (total >= offset && found.size < limit) found.add(s0 to s)
                            total++
                        }
                    }
                } else p++
            }
        }
        return found to total
    }

    // ==================== 补丁 ====================

    /**
     * 解析定位。返回 (文件偏移, vaddr, 目标描述)。
     * 找不到符号 / 地址没映射到文件 / 落在 .bss 都会抛 [ElfException]，绝不让补丁静默落空。
     */
    fun locate(offset: Long?, vaddr: Long?, symbol: String?, delta: Long): Triple<Long, Long, String> {
        if (offset != null) {
            if (offset < 0 || offset >= data.size) throw ElfException("offset 0x${offset.toString(16)} 超出文件大小 ${data.size}")
            val va = offsetToVaddr(offset) ?: -1L
            return Triple(offset, va, "offset=0x${offset.toString(16)}")
        }
        if (vaddr != null) {
            val target = vaddr + delta
            val off = vaddrToOffset(target)
                ?: throw ElfException(
                    if (isBssAddr(target)) "vaddr 0x${target.toString(16)} 在 .bss（运行期零填充区），没有文件字节可改"
                    else "vaddr 0x${target.toString(16)} 未映射到任何 PT_LOAD 文件范围"
                )
            return Triple(off, target, "vaddr=0x${target.toString(16)}")
        }
        if (symbol != null) {
            val s = symbol(symbol) ?: throw ElfException(unknownSymbolMessage(symbol))
            var va = s.value
            // ARM32 Thumb 函数符号的 bit0 是模式位，不是地址的一部分
            if (machine == 40 && s.isFunc && (va and 1L) != 0L) va = va and 1L.inv()
            val target = va + delta
            val off = vaddrToOffset(target)
                ?: throw ElfException("符号 $symbol 地址 0x${target.toString(16)} 未映射到 PT_LOAD 文件范围（可能在 .bss）")
            return Triple(off, target, "symbol=$symbol+0x${delta.toString(16)} → vaddr=0x${target.toString(16)}")
        }
        throw ElfException("patch 需要 offset / vaddr / symbol 之一")
    }

    private fun unknownSymbolMessage(name: String): String {
        val near = allSymbols.filter { it.name.contains(name, ignoreCase = true) || name.contains(it.name, ignoreCase = true) }
            .filter { it.name.isNotEmpty() }
            .distinctBy { it.name }
            .take(8)
            .map { it.name }
        return if (near.isEmpty()) "找不到符号：$name（可用 so_inspect view=exports/imports/symbols 查看）"
        else "找不到符号：$name；相近符号：${near.joinToString(", ")}"
    }

    /** 校验并应用一组补丁到副本，返回（新字节，每条补丁的前后字节）。任一补丁失败整批不生效（抛异常）。 */
    fun patch(specs: List<PatchSpec>): Pair<ByteArray, List<AppliedPatch>> {
        if (specs.isEmpty()) throw ElfException("没有要应用的 patch")
        val out = data.copyOf()
        val applied = ArrayList<AppliedPatch>()
        for ((i, sp) in specs.withIndex()) {
            if (sp.bytes.isEmpty()) throw ElfException("第 ${i + 1} 条 patch 字节为空")
            val (off, va, desc) = locate(sp.offset, sp.vaddr, sp.symbol, sp.delta)
            if (off + sp.bytes.size > out.size) throw ElfException("$desc：补丁越界（offset=0x${off.toString(16)} len=${sp.bytes.size} size=${out.size}）")
            val oi = off.toInt()
            val before = out.copyOfRange(oi, oi + sp.bytes.size)
            val exp = sp.expect
            if (exp != null) {
                if (exp.isEmpty()) throw ElfException("第 ${i + 1} 条 patch 的 expect 为空")
                val act = out.copyOfRange(oi, oi + exp.size)
                if (!act.contentEquals(exp)) {
                    throw ElfException(
                        "$desc：expect 不匹配，期望 ${hex(exp)}，实际 ${hex(act)}（先用 so_disasm 确认要改的指令字节）"
                    )
                }
            }
            System.arraycopy(sp.bytes, 0, out, oi, sp.bytes.size)
            applied.add(AppliedPatch(desc + if (sp.note.isNotBlank()) " (${sp.note})" else "", off, va, before, sp.bytes.copyOf()))
        }
        return out to applied
    }

    fun sha256(): String = hex(MessageDigest.getInstance("SHA-256").digest(data))

    companion object {
        fun isElf(b: ByteArray): Boolean =
            b.size >= 4 && b[0] == 0x7F.toByte() && b[1] == 'E'.code.toByte() && b[2] == 'L'.code.toByte() && b[3] == 'F'.code.toByte()

        fun hex(b: ByteArray): String = b.joinToString(" ") { "%02x".format(it.toInt() and 0xFF) }

        fun hexCompact(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
    }
}
