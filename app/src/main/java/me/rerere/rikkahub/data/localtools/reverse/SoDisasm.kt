package me.rerere.rikkahub.data.localtools.reverse

/**
 * 纯 Kotlin 的机器码反汇编器（零第三方依赖）。
 *
 * 支持：
 * - AArch64（arm64-v8a）：整数运算 / 位操作 / 除法 / 乘加 / 访存（含寄存器对、独占、获取释放）/ 分支 /
 *   系统寄存器 / 标量浮点 / 常用 NEON 向量指令；
 * - ARM（A32）与 Thumb（常见 16 位编码 + BL/B.W/MOVW/MOVT 等常用 32 位编码）。
 *
 * 设计原则：
 * - 只解码掩码完全匹配的编码；任何不认识 / 未覆盖 / 非法的编码一律返回 null，
 *   调用方输出 `.inst 0x........`（Thumb 为 `.inst.n/.inst.w`），绝不猜指令名。
 * - 输出格式对齐 GNU / capstone 的 UAL 风格：助记符小写、#0..#9 十进制其余 0x 十六进制、
 *   分支与 PC 相对寻址输出绝对目标地址。
 */
object SoDisasm {

    data class Line(val addr: Long, val bytes: ByteArray, val text: String, val decoded: Boolean)

    /** 该架构是否支持反汇编（false 时调用方只提供 lookup / patch，不假装能反汇编）。 */
    fun supports(arch: String): Boolean = arch == "aarch64" || arch == "arm"

    /** 反汇编入口。[offset] 为 [data] 内起始偏移，[vaddr] 为该偏移对应的虚拟地址，[thumb] 仅 ARM 有意义。 */
    fun disasm(data: ByteArray, offset: Int, vaddr: Long, arch: String, thumb: Boolean, count: Int): List<Line> {
        val out = ArrayList<Line>(count.coerceAtMost(256))
        var p = offset
        var pc = vaddr
        var n = 0
        while (n < count && p >= 0 && p < data.size) {
            if (arch == "aarch64") {
                if (p + 4 > data.size) break
                val w = u32(data, p)
                val t = decodeA64(w, pc)
                out.add(Line(pc, data.copyOfRange(p, p + 4), t ?: ".inst 0x%08x".format(w), t != null))
                p += 4; pc += 4; n++
            } else if (arch == "arm") {
                if (thumb) {
                    if (p + 2 > data.size) break
                    val hw0 = (data[p].toInt() and 0xFF) or ((data[p + 1].toInt() and 0xFF) shl 8)
                    if ((hw0 ushr 11) >= 0x1D) {
                        if (p + 4 > data.size) break
                        val hw1 = (data[p + 2].toInt() and 0xFF) or ((data[p + 3].toInt() and 0xFF) shl 8)
                        val w = (hw0 shl 16) or hw1
                        val t = decodeThumb32(hw0, hw1, pc)
                        out.add(Line(pc, data.copyOfRange(p, p + 4), t ?: ".inst.w 0x%08x".format(w), t != null))
                        p += 4; pc += 4; n++
                    } else {
                        val t = decodeThumb16(hw0, pc)
                        out.add(Line(pc, data.copyOfRange(p, p + 2), t ?: ".inst.n 0x%04x".format(hw0), t != null))
                        p += 2; pc += 2; n++
                    }
                } else {
                    if (p + 4 > data.size) break
                    val w = u32(data, p)
                    val t = decodeArm(w, pc)
                    out.add(Line(pc, data.copyOfRange(p, p + 4), t ?: ".inst 0x%08x".format(w), t != null))
                    p += 4; pc += 4; n++
                }
            } else break
        }
        return out
    }

    private fun u32(d: ByteArray, p: Int): Int =
        (d[p].toInt() and 0xFF) or ((d[p + 1].toInt() and 0xFF) shl 8) or
            ((d[p + 2].toInt() and 0xFF) shl 16) or ((d[p + 3].toInt() and 0xFF) shl 24)

    // ==================== 格式化小工具 ====================

    private val CONDS = arrayOf("eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv")

    private fun hexL(v: Long): String =
        if (v < 0) "-0x" + java.lang.Long.toHexString(-v) else "0x" + java.lang.Long.toHexString(v)

    /** 立即数：#0..#9 十进制，其余十六进制（与 capstone 一致）。 */
    private fun imm(v: Long): String = if (v in -9..9) "#$v" else "#" + hexL(v)

    private fun immU(v: Long): String = if (v in 0..9) "#$v" else "#0x" + java.lang.Long.toHexString(v)

    private fun num(v: Long): String = if (v in -9..9) v.toString() else hexL(v)

    /** 分支 / PC 相对目标：绝对地址（负数按 64 位无符号十六进制打印，与 capstone 一致）。 */
    private fun tgt(v: Long): String =
        if (v in 0..9) "#$v" else if (v >= 0) "#0x" + java.lang.Long.toHexString(v) else "#0x" + java.lang.Long.toHexString(v)

    private fun sext(v: Int, bits: Int): Int = (v shl (32 - bits)) shr (32 - bits)

    // ==================== AArch64 ====================

    private fun xn(n: Int, sf: Int): String =
        if (sf != 0) (if (n == 31) "xzr" else "x$n") else (if (n == 31) "wzr" else "w$n")

    private fun xsp(n: Int, sf: Int): String =
        if (n == 31) (if (sf != 0) "sp" else "wsp") else if (sf != 0) "x$n" else "w$n"

    private fun xr(n: Int, sf: Int): String = if (sf != 0) (if (n == 31) "xzr" else "x$n") else (if (n == 31) "wzr" else "w$n")

    private fun fpReg(n: Int, type: Int): String = when (type) {
        0 -> "s$n"; 1 -> "d$n"; else -> "h$n"
    }

    private fun shName(t: Int): String = when (t) { 0 -> "lsl"; 1 -> "lsr"; 2 -> "asr"; else -> "ror" }

    private fun shiftSuffix(type: Int, amt: Int): String =
        if (amt == 0 && type == 0) "" else ", ${shName(type)} #$amt"

    private fun rorN(v: Long, r: Int, width: Int): Long {
        if (width >= 64) {
            val rr = r and 63
            return if (rr == 0) v else (v ushr rr) or (v shl (64 - rr))
        }
        val mask = (1L shl width) - 1
        val rr = r and (width - 1)
        val x = v and mask
        return if (rr == 0) x else ((x ushr rr) or (x shl (width - rr))) and mask
    }

    private fun decodeBitMask(n: Int, imms: Int, immr: Int, is64: Boolean): Long? {
        val width = if (is64) 64 else 32
        if (!is64 && n != 0) return null
        val combined = (n shl 6) or (imms.inv() and 0x3F)
        if (combined == 0) return null
        val len = 31 - Integer.numberOfLeadingZeros(combined)
        if (len < 1) return null
        val esize = 1 shl len
        if (esize > width) return null
        val levels = esize - 1
        val s = imms and levels
        val r = immr and levels
        if (s == levels) return null
        var welem = if (s + 1 >= 64) -1L else (1L shl (s + 1)) - 1
        welem = rorN(welem, r, esize)
        var res = 0L
        var i = 0
        while (i < width) { res = res or (welem shl i); i += esize }
        return if (is64) res else (res and 0xFFFFFFFFL)
    }

    private fun bitfieldAlias(opc: Int, sf: Int, immr: Int, imms: Int, rn: Int, rd: Int): String? {
        val width = if (sf != 0) 64 else 32
        if (immr >= width || imms >= width) return null
        val rdS = xr(rd, sf)
        val rnS = xr(rn, sf)
        return when (opc) {
            0 -> when { // SBFM
                immr == 0 && imms == 7 && sf == 0 -> "sxtb $rdS, ${xr(rn, 0)}"
                immr == 0 && imms == 15 -> "sxth $rdS, ${xr(rn, 0)}"
                immr == 0 && imms == 31 && sf == 1 -> "sxtw $rdS, ${xr(rn, 0)}"
                imms == width - 1 -> "asr $rdS, $rnS, #${numU(immr)}"
                imms < immr -> "sbfiz $rdS, $rnS, #${numU((width - immr) and (width - 1))}, #${numU(imms + 1)}"
                else -> "sbfx $rdS, $rnS, #${numU(immr)}, #${numU(imms - immr + 1)}"
            }
            2 -> when { // UBFM
                immr == 0 && imms == 7 && sf == 0 -> "uxtb $rdS, ${xr(rn, 0)}"
                immr == 0 && imms == 15 -> "uxth $rdS, ${xr(rn, 0)}"
                imms == width - 1 -> "lsr $rdS, $rnS, #${numU(immr)}"
                imms < immr -> if (immr == imms + 1) "lsl $rdS, $rnS, #${numU((width - immr) and (width - 1))}"
                else "ubfiz $rdS, $rnS, #${numU((width - immr) and (width - 1))}, #${numU(imms + 1)}"
                else -> "ubfx $rdS, $rnS, #${numU(immr)}, #${numU(imms - immr + 1)}"
            }
            1 -> when { // BFM
                imms < immr -> "bfi $rdS, $rnS, #${numU((width - immr) and (width - 1))}, #${numU(imms + 1)}"
                else -> "bfxil $rdS, $rnS, #${numU(immr)}, #${numU(imms - immr + 1)}"
            }
            else -> null
        }
    }

    private fun numU(v: Int): String = if (v in 0..9) v.toString() else "0x" + Integer.toHexString(v)

    /** 解码一条 AArch64 指令；不认识 / 非法编码返回 null（调用方输出 .inst）。 */
    fun decodeA64(w: Int, pc: Long): String? {
        val sf = (w ushr 31) and 1
        val rd = w and 0x1F
        val rn = (w ushr 5) and 0x1F
        val rm = (w ushr 16) and 0x1F
        val ra = (w ushr 10) and 0x1F
        val grp = (w ushr 25) and 0xF

        // ---------- PC 相对：ADR / ADRP ----------
        if ((w and 0x1F000000) == 0x10000000) {
            val immlo = (w ushr 29) and 3
            val immhi = (w ushr 5) and 0x7FFFF
            var im = ((immhi shl 2) or immlo).toLong()
            if (im and (1L shl 20) != 0L) im = im or (-1L shl 21)
            return if (sf == 1) "adrp ${xn(rd, 1)}, ${tgt((pc and -4096L) + (im shl 12))}"
            else "adr ${xn(rd, 1)}, ${tgt(pc + im)}"
        }

        // ---------- 数据加工 - 立即数 ----------
        if (grp == 8 || grp == 9) {
            // ADD / SUB (imm)
            if ((w and 0x1F000000) == 0x11000000) {
                val op = (w ushr 30) and 1
                val S = (w ushr 29) and 1
                val sh = (w ushr 22) and 3
                if (sh > 1) return null
                val imm12 = ((w ushr 10) and 0xFFF).toLong()
                val v = imm12 shl (if (sh == 1) 12 else 0)
                val immS = if (sh == 1) "${immU(imm12)}, lsl #12" else immU(imm12)
                val rnS = xsp(rn, sf)
                val rdS = if (S == 1) xn(rd, sf) else xsp(rd, sf)
                return when {
                    S == 1 && op == 0 && rd == 31 -> "cmn $rnS, $immS"
                    S == 1 && op == 1 && rd == 31 -> "cmp $rnS, $immS"
                    op == 0 && S == 0 && v == 0L && rn == 31 && rd != 31 -> "mov $rdS, ${xsp(31, sf)}"
                    else -> "${if (op == 0) "add" else "sub"}${if (S == 1) "s" else ""} $rdS, $rnS, $immS"
                }
            }
            // 逻辑 (imm)
            if ((w and 0x1F800000) == 0x12000000) {
                val opc = (w ushr 29) and 3
                val N = (w ushr 22) and 1
                val immr = (w ushr 16) and 0x3F
                val imms = (w ushr 10) and 0x3F
                val m = decodeBitMask(N, imms, immr, sf == 1) ?: return null
                val nm = when (opc) { 0 -> "and"; 1 -> "orr"; 2 -> "eor"; else -> "ands" }
                val movAlias = opc == 1 && rn == 31
                val signedImm = sf == 1 && m < 0 && (opc == 3 || movAlias)
                val ms = if (signedImm) "#" + hexL(m) else immU(m)
                val rnS = xn(rn, sf)
                val rdS = if (opc == 3) xn(rd, sf) else xsp(rd, sf)
                return when {
                    movAlias -> "mov $rdS, $ms"
                    opc == 3 && rd == 31 -> "tst $rnS, $ms"
                    else -> "$nm $rdS, $rnS, $ms"
                }
            }
            // MOVN / MOVZ / MOVK
            if ((w and 0x1F800000) == 0x12800000) {
                val opc = (w ushr 29) and 3
                if (opc == 1) return null
                val hw = (w ushr 21) and 3
                if (sf == 0 && hw >= 2) return null
                val imm16 = ((w ushr 5) and 0xFFFF).toLong()
                val pos = hw * 16
                when (opc) {
                    2 -> return "mov ${xr(rd, sf)}, ${imm(movAliasVal(0, imm16.toInt(), pos, sf == 1))}"
                    0 -> return "mov ${xr(rd, sf)}, ${imm(movAliasVal(1, imm16.toInt(), pos, sf == 1))}"
                    else -> return "movk ${xr(rd, sf)}, ${immU(imm16)}" + (if (hw != 0) ", lsl #$pos" else "")
                }
            }
            // 位域
            if ((w and 0x1F800000) == 0x13000000) {
                val opc = (w ushr 29) and 3
                val N = (w ushr 22) and 1
                if (N != sf) return null
                val immr = (w ushr 16) and 0x3F
                val imms = (w ushr 10) and 0x3F
                return bitfieldAlias(opc, sf, immr, imms, rn, rd)
            }
            // EXTR
            if ((w and 0x7FA00000) == 0x13800000) {
                if (((w ushr 22) and 1) != sf) return null
                val imms = (w ushr 10) and 0x3F
                val width = if (sf != 0) 64 else 32
                if (imms >= width) return null
                return if (rn == rm) "ror ${xr(rd, sf)}, ${xr(rn, sf)}, #${numU(imms)}"
                else "extr ${xr(rd, sf)}, ${xr(rn, sf)}, ${xr(rm, sf)}, #${numU(imms)}"
            }
            return null
        }

        // ---------- 分支 / 异常 / 系统 ----------
        if (grp == 10 || grp == 11) {
            val top6 = w ushr 26
            if (top6 == 0b000101 || top6 == 0b100101) {
                val imm26 = sext(w and 0x3FFFFFF, 26)
                return "${if (top6 == 0b000101) "b" else "bl"} ${tgt(pc + (imm26 shl 2))}"
            }
            if ((w and 0xFF000010.toInt()) == 0x54000000) {
                val cond = w and 0xF
                val imm19 = sext((w ushr 5) and 0x7FFFF, 19)
                return "b.${CONDS[cond]} ${tgt(pc + (imm19 shl 2))}"
            }
            if ((w and 0x7E000000) == 0x34000000) {
                val op = (w ushr 24) and 1
                val imm19 = sext((w ushr 5) and 0x7FFFF, 19)
                return "${if (op == 0) "cbz" else "cbnz"} ${xn(rd, sf)}, ${tgt(pc + (imm19 shl 2))}"
            }
            if ((w and 0x7E000000) == 0x36000000) {
                val op = (w ushr 24) and 1
                val b5 = (w ushr 31) and 1
                val b40 = (w ushr 19) and 0x1F
                val bitpos = (b5 shl 5) or b40
                val imm14 = sext((w ushr 5) and 0x3FFF, 14)
                return "${if (op == 0) "tbz" else "tbnz"} ${xn(rd, if (bitpos < 32) 0 else 1)}, #${numU(bitpos)}, ${tgt(pc + (imm14 shl 2))}"
            }
            if ((w and 0xFFFFFC1F.toInt()) == 0xD61F0000.toInt()) return "br ${xr(rn, 1)}"
            if ((w and 0xFFFFFC1F.toInt()) == 0xD63F0000.toInt()) return "blr ${xr(rn, 1)}"
            if ((w and 0xFFFFFC1F.toInt()) == 0xD65F0000.toInt()) return if (rn == 30) "ret" else "ret ${xr(rn, 1)}"
            if ((w and 0xFFE0001F.toInt()) == 0xD4000001.toInt()) return "svc #${(w ushr 5) and 0xFFFF}"
            if ((w and 0xFFE0001F.toInt()) == 0xD4000002.toInt()) return "hvc #${(w ushr 5) and 0xFFFF}"
            if ((w and 0xFFE0001F.toInt()) == 0xD4000003.toInt()) return "smc #${(w ushr 5) and 0xFFFF}"
            if ((w and 0xFFE0001F.toInt()) == 0xD4200000.toInt()) return "brk #${(w ushr 5) and 0xFFFF}"
            if ((w and 0xFFE0001F.toInt()) == 0xD4400000.toInt()) return "hlt #${(w ushr 5) and 0xFFFF}"
            if (w == 0xD69F03E0.toInt()) return "eret"
            if (w == 0xD6BF03E0.toInt()) return "drps"
            if ((w and 0xFFC00000.toInt()) == 0xD5000000.toInt()) return decodeSystem(w)
            return null
        }

        // ---------- 数据加工 - 寄存器 ----------
        if (grp == 5 || grp == 13) {
            // 逻辑 (移位寄存器)
            if ((w and 0x1F000000) == 0x0A000000) {
                val opc = (w ushr 29) and 3
                val shift = (w ushr 22) and 3
                val N = (w ushr 21) and 1
                val imm6 = (w ushr 10) and 0x3F
                if (sf == 0 && imm6 >= 32) return null
                if (shift == 3 && imm6 == 0) return null
                val sh = shiftSuffix(shift, imm6)
                val base = when (opc) {
                    0 -> if (N == 0) "and" else "bic"
                    1 -> if (N == 0) "orr" else "orn"
                    2 -> if (N == 0) "eor" else "eon"
                    else -> if (N == 0) "ands" else "bics"
                }
                if (opc == 1 && N == 0 && rn == 31) {
                    return if (shift == 0 && imm6 == 0) "mov ${xr(rd, sf)}, ${xr(rm, sf)}"
                    else "${shName(shift)} ${xr(rd, sf)}, ${xr(rm, sf)}, #$imm6"
                }
                if (opc == 1 && N == 1 && rn == 31) return "mvn ${xr(rd, sf)}, ${xr(rm, sf)}$sh"
                if (opc == 3 && rd == 31) return "tst ${xr(rn, sf)}, ${xr(rm, sf)}$sh"
                return "$base ${xr(rd, sf)}, ${xr(rn, sf)}, ${xr(rm, sf)}$sh"
            }
            // 加/减 (移位寄存器)
            if ((w and 0x1F200000) == 0x0B000000) {
                val op = (w ushr 30) and 1
                val S = (w ushr 29) and 1
                val shift = (w ushr 22) and 3
                val imm6 = (w ushr 10) and 0x3F
                if (sf == 0 && imm6 >= 32) return null
                if (shift == 3) return null
                val sh = shiftSuffix(shift, imm6)
                return when {
                    S == 1 && rd == 31 -> "${if (op == 0) "cmn" else "cmp"} ${xr(rn, sf)}, ${xr(rm, sf)}$sh"
                    op == 1 && rn == 31 -> "${if (S == 1) "negs" else "neg"} ${xr(rd, sf)}, ${xr(rm, sf)}$sh"
                    op == 0 -> "add${if (S == 1) "s" else ""} ${xr(rd, sf)}, ${xr(rn, sf)}, ${xr(rm, sf)}$sh"
                    else -> "sub${if (S == 1) "s" else ""} ${xr(rd, sf)}, ${xr(rn, sf)}, ${xr(rm, sf)}$sh"
                }
            }
            // 加/减 (扩展寄存器)
            if ((w and 0x1F200000) == 0x0B200000) {
                val op = (w ushr 30) and 1
                val S = (w ushr 29) and 1
                if (((w ushr 22) and 3) != 0) return null
                val option = (w ushr 13) and 7
                val imm3 = (w ushr 10) and 7
                if (imm3 > 4) return null
                if (option < 3 && imm3 > 0) return null
                val extName = when (option) {
                    0 -> "uxtb"; 1 -> "uxth"; 2 -> "uxtw"; 3 -> "uxtx"
                    4 -> "sxtb"; 5 -> "sxth"; 6 -> "sxtw"; else -> "sxtx"
                }
                val rmS = if (sf == 1 && (option == 3 || option == 7)) "x$rm" else "w$rm"
                val ext = if (imm3 == 0) ", $extName" else ", $extName #${numU(imm3)}"
                val base = when {
                    S == 1 && rd == 31 -> return "${if (op == 0) "cmn" else "cmp"} ${xsp(rn, sf)}, ${rmS}$ext"
                    op == 0 -> "add${if (S == 1) "s" else ""}"
                    else -> "sub${if (S == 1) "s" else ""}"
                }
                return "$base ${if (S == 1) xr(rd, sf) else xsp(rd, sf)}, ${xsp(rn, sf)}, ${rmS}$ext"
            }
            // ADC / SBC / ADCS / SBCS
            if ((w and 0x1FE0FC00) == 0x1A000000) {
                val op = (w ushr 30) and 1
                val S = (w ushr 29) and 1
                if (op == 1 && rn == 31) {
                    return "${if (S == 1) "ngcs" else "ngc"} ${xr(rd, sf)}, ${xr(rm, sf)}"
                }
                return "${if (op == 0) "adc" else "sbc"}${if (S == 1) "s" else ""} ${xr(rd, sf)}, ${xr(rn, sf)}, ${xr(rm, sf)}"
            }
            // 条件比较 CCMP / CCMN
            if ((w and 0x3FE00410) == 0x3A400000) {
                val op = (w ushr 30) and 1
                val isImm = ((w ushr 11) and 1) == 1
                val nzcv = w and 0xF
                val cond = (w ushr 12) and 0xF
                val opnd = if (isImm) "#${numU((w ushr 16) and 0x1F)}" else xr(rm, sf)
                return "${if (op == 1) "ccmp" else "ccmn"} ${xr(rn, sf)}, $opnd, #$nzcv, ${CONDS[cond]}"
            }
            // 条件选择 CSEL / CSINC / CSINV / CSNEG
            if ((w and 0x3FE00800) == 0x1A800000) {
                val op = (w ushr 30) and 1
                val op2 = (w ushr 10) and 1
                val cond = (w ushr 12) and 0xF
                val invCond = cond xor 1
                val nm = when { op == 0 && op2 == 0 -> "csel"; op == 0 -> "csinc"; op2 == 0 -> "csinv"; else -> "csneg" }
                if (cond != 14 && cond != 15) {
                    if (op == 0 && op2 == 1 && rn == 31 && rm == 31) return "cset ${xr(rd, sf)}, ${CONDS[invCond]}"
                    if (op == 1 && op2 == 0 && rn == 31 && rm == 31) return "csetm ${xr(rd, sf)}, ${CONDS[invCond]}"
                    if (rn == rm) {
                        if (op == 0 && op2 == 1) return "cinc ${xr(rd, sf)}, ${xr(rn, sf)}, ${CONDS[invCond]}"
                        if (op == 1 && op2 == 0) return "cinv ${xr(rd, sf)}, ${xr(rn, sf)}, ${CONDS[invCond]}"
                        if (op == 1 && op2 == 1) return "cneg ${xr(rd, sf)}, ${xr(rn, sf)}, ${CONDS[invCond]}"
                    }
                }
                return "$nm ${xr(rd, sf)}, ${xr(rn, sf)}, ${xr(rm, sf)}, ${CONDS[cond]}"
            }
            // 数据加工 2 源
            if ((w and 0x7FE00000) == 0x1AC00000) {
                val opcode = (w ushr 10) and 0x3F
                return when (opcode) {
                    2 -> "udiv ${xr(rd, sf)}, ${xr(rn, sf)}, ${xr(rm, sf)}"
                    3 -> "sdiv ${xr(rd, sf)}, ${xr(rn, sf)}, ${xr(rm, sf)}"
                    8 -> "lsl ${xr(rd, sf)}, ${xr(rn, sf)}, ${xr(rm, sf)}"
                    9 -> "lsr ${xr(rd, sf)}, ${xr(rn, sf)}, ${xr(rm, sf)}"
                    10 -> "asr ${xr(rd, sf)}, ${xr(rn, sf)}, ${xr(rm, sf)}"
                    11 -> "ror ${xr(rd, sf)}, ${xr(rn, sf)}, ${xr(rm, sf)}"
                    else -> null
                }
            }
            // 数据加工 1 源
            if ((w and 0x7FE00000) == 0x5AC00000) {
                val opcode = (w ushr 10) and 0x3F
                return when (opcode) {
                    0 -> "rbit ${xr(rd, sf)}, ${xr(rn, sf)}"
                    1 -> "rev16 ${xr(rd, sf)}, ${xr(rn, sf)}"
                    2 -> if (sf == 1) "rev32 ${xr(rd, 1)}, ${xr(rn, 1)}" else "rev ${xr(rd, 0)}, ${xr(rn, 0)}"
                    3 -> if (sf == 1) "rev ${xr(rd, 1)}, ${xr(rn, 1)}" else null
                    4 -> "clz ${xr(rd, sf)}, ${xr(rn, sf)}"
                    5 -> "cls ${xr(rd, sf)}, ${xr(rn, sf)}"
                    else -> null
                }
            }
            // 数据加工 3 源
            if ((w and 0x1F000000) == 0x1B000000) {
                if (((w ushr 29) and 3) != 0) return null
                val op31 = (w ushr 21) and 7
                val o0 = (w ushr 15) and 1
                return when {
                    op31 == 0 -> {
                        val w2 = xr(rd, sf)
                        if (ra == 31) "${if (o0 == 0) "mul" else "mneg"} $w2, ${xr(rn, sf)}, ${xr(rm, sf)}"
                        else "${if (o0 == 0) "madd" else "msub"} $w2, ${xr(rn, sf)}, ${xr(rm, sf)}, ${xr(ra, sf)}"
                    }
                    (op31 == 1 || op31 == 5) && sf == 1 -> {
                        val u = if (op31 == 1) "s" else "u"
                        if (ra == 31) "${u}m${if (o0 == 0) "ull" else "negl"} x$rd, w$rn, w$rm"
                        else "${u}${if (o0 == 0) "maddl" else "msubl"} x$rd, w$rn, w$rm, x$ra"
                    }
                    op31 == 2 && o0 == 0 && sf == 1 -> "smulh x$rd, x$rn, x$rm"
                    op31 == 6 && o0 == 0 && sf == 1 -> "umulh x$rd, x$rn, x$rm"
                    else -> null
                }
            }
            return null
        }

        // ---------- 加载 / 存储 ----------
        if (grp == 4 || grp == 6 || grp == 12 || grp == 14) {
            if ((w and 0xBE000000.toInt()) == 0x0C000000) return decodeNeonStructure(w)
            return decodeLoadStoreA64(w, pc)
        }

        // ---------- 标量浮点 / 高级 SIMD ----------
        if (grp == 7 || grp == 15) return decodeSimdFpA64(w)

        return null
    }

    /** MOVZ / MOVN 的 `mov rd, #imm` 别名值；[isMovn] 为 true 时取反。 */
    private fun movAliasVal(isMovn: Int, imm16: Int, shift: Int, is64: Boolean): Long {
        val mask = if (is64) -1L else 0xFFFFFFFFL
        var v = (imm16.toLong() and 0xFFFFL) shl shift
        v = v and mask
        if (isMovn == 1) v = v.inv() and mask
        if (!is64 && (v and 0x80000000L) != 0L) v = v or (-1L shl 32)
        return v
    }

    private fun decodeSystem(w: Int): String? {
        // HINT
        if ((w and 0xFFFFF01F.toInt()) == 0xD503201F.toInt()) {
            return when ((w ushr 5) and 0x7F) {
                0 -> "nop"; 1 -> "yield"; 2 -> "wfe"; 3 -> "wfi"; 4 -> "sev"; 5 -> "sevl"; 6 -> "dgh"
                else -> null
            }
        }
        // DSB / DMB / ISB / CLREX / SB
        if ((w and 0xFFFFF09F.toInt()) == 0xD503309F.toInt()) return "dsb " + barrierOpt((w ushr 8) and 0xF)
        if ((w and 0xFFFFF09F.toInt()) == 0xD50330BF.toInt()) return "dmb " + barrierOpt((w ushr 8) and 0xF)
        if ((w and 0xFFFFF0FF.toInt()) == 0xD50330DF.toInt()) return "isb"
        if ((w and 0xFFFFF0FF.toInt()) == 0xD503305F.toInt()) return "clrex"
        if ((w and 0xFFFFF0FF.toInt()) == 0xD50330FF.toInt()) return "sb"
        // MSR (immediate)
        if ((w and 0xFFF8F01F.toInt()) == 0xD500401F.toInt()) {
            val crm = (w ushr 8) and 0xF
            val sel = (w ushr 5) and 7
            val nm = when (sel) {
                4 -> "tco"; 5 -> "spsel"; 6 -> "daifset"; 7 -> "daifclr"; else -> return null
            }
            return "msr $nm, #${num(crm.toLong())}"
        }
        // MRS / MSR (register)
        if ((w and 0xFFF00000.toInt()) == 0xD5300000.toInt()) return "mrs ${xr(w and 0x1F, 1)}, ${sysRegName(w)}"
        if ((w and 0xFFF00000.toInt()) == 0xD5100000.toInt()) return "msr ${sysRegName(w)}, ${xr(w and 0x1F, 1)}"
        return null
    }

    private fun sysRegName(w: Int): String {
        val op0 = (w ushr 19) and 3
        val op1 = (w ushr 16) and 7
        val crn = (w ushr 12) and 0xF
        val crm = (w ushr 8) and 0xF
        val op2 = (w ushr 5) and 7
        val key = (op0 shl 15) or (op1 shl 12) or (crn shl 8) or (crm shl 4) or op2
        return SYS_REGS[key] ?: "s${op0}_${op1}_c${crn}_c${crm}_${op2}"
    }

    private fun k(op0: Int, op1: Int, crn: Int, crm: Int, op2: Int) =
        (op0 shl 15) or (op1 shl 12) or (crn shl 8) or (crm shl 4) or op2

    private val SYS_REGS: Map<Int, String> = mapOf(
        k(3, 3, 4, 2, 0) to "nzcv",
        k(3, 3, 4, 2, 1) to "daif",
        k(3, 3, 4, 4, 0) to "fpcr",
        k(3, 3, 4, 4, 1) to "fpsr",
        k(3, 3, 13, 0, 2) to "tpidr_el0",
        k(3, 3, 13, 0, 3) to "tpidrro_el0",
        k(3, 0, 13, 0, 4) to "tpidr_el1",
        k(3, 3, 14, 0, 0) to "cntfrq_el0",
        k(3, 3, 14, 0, 2) to "cntvct_el0",
        k(3, 3, 14, 1, 0) to "cntpct_el0",
        k(3, 3, 0, 0, 1) to "ctr_el0",
        k(3, 3, 0, 0, 7) to "dczid_el0",
        k(3, 0, 0, 0, 0) to "midr_el1",
        k(3, 0, 0, 0, 5) to "mpidr_el1",
        k(3, 0, 0, 0, 6) to "revidr_el1",
        k(3, 0, 1, 0, 0) to "sctlr_el1",
        k(3, 0, 2, 0, 0) to "ttbr0_el1",
        k(3, 0, 2, 0, 1) to "ttbr1_el1",
        k(3, 0, 2, 0, 2) to "tcr_el1",
        k(3, 0, 10, 2, 0) to "mair_el1",
        k(3, 0, 12, 0, 0) to "vbar_el1",
        k(3, 0, 4, 0, 0) to "spsr_el1",
        k(3, 0, 4, 0, 1) to "elr_el1",
        k(3, 0, 5, 2, 0) to "esr_el1",
        k(3, 0, 6, 0, 0) to "far_el1",
        k(3, 0, 13, 0, 1) to "contextidr_el1",
        k(3, 0, 4, 1, 0) to "sp_el0",
        k(3, 4, 4, 1, 0) to "sp_el1",
        k(3, 0, 1, 0, 1) to "actlr_el1",
        k(3, 0, 1, 0, 2) to "cpacr_el1",
        k(3, 0, 1, 2, 1) to "trfcr_el1",
        k(3, 4, 0, 0, 0) to "sctlr_el2",
        k(3, 4, 1, 0, 0) to "hcr_el2",
        k(3, 4, 2, 0, 0) to "ttbr0_el2",
        k(3, 4, 12, 0, 0) to "vbar_el2",
        k(3, 4, 4, 0, 0) to "spsr_el2",
        k(3, 4, 4, 0, 1) to "elr_el2",
        k(3, 4, 4, 1, 0) to "sp_el2",
        k(3, 0, 0, 4, 0) to "id_aa64pfr0_el1",
        k(3, 0, 0, 4, 1) to "id_aa64pfr1_el1",
        k(3, 0, 0, 4, 4) to "id_aa64zfr0_el1",
        k(3, 0, 0, 5, 0) to "id_aa64dfr0_el1",
        k(3, 0, 0, 5, 1) to "id_aa64dfr1_el1",
        k(3, 0, 0, 6, 0) to "id_aa64isar0_el1",
        k(3, 0, 0, 6, 1) to "id_aa64isar1_el1",
        k(3, 0, 0, 7, 0) to "id_aa64mmfr0_el1",
        k(3, 0, 0, 7, 1) to "id_aa64mmfr1_el1",
        k(3, 0, 0, 7, 2) to "id_aa64mmfr2_el1",
    )

    private fun barrierOpt(v: Int): String = when (v) {
        0x1 -> "oshld"; 0x2 -> "oshst"; 0x3 -> "osh"
        0x5 -> "nshld"; 0x6 -> "nshst"; 0x7 -> "nsh"
        0x9 -> "ishld"; 0xA -> "ishst"; 0xB -> "ish"
        0xD -> "ld"; 0xE -> "st"; 0xF -> "sy"
        else -> "0x${Integer.toHexString(v)}"
    }

    // ---------- A64 访存 ----------

    /** 按 size / opc / V 生成访存基础助记符；非法组合返回 null。 */
    private fun ldstBase(isVec: Boolean, size: Int, opc: Int): String? {
        if (!isVec) {
            return when (size) {
                0 -> when (opc) { 0 -> "strb"; 1 -> "ldrb"; else -> "ldrsb" }
                1 -> when (opc) { 0 -> "strh"; 1 -> "ldrh"; else -> "ldrsh" }
                2 -> when (opc) { 0 -> "str"; 1 -> "ldr"; 2 -> "ldrsw"; else -> null }
                3 -> when (opc) { 0 -> "str"; 1 -> "ldr"; else -> null }
                else -> null
            }
        }
        return when (opc) {
            0, 2 -> "str"
            1, 3 -> "ldr"
            else -> null
        }
    }

    private fun ldstRt(isVec: Boolean, size: Int, opc: Int, rt: Int): String {
        if (!isVec) {
            val is64 = size == 3 || opc == 2
            return xr(rt, if (is64) 1 else 0)
        }
        return if (opc >= 2) "q$rt" else when (size) { 0 -> "b$rt"; 1 -> "h$rt"; 2 -> "s$rt"; else -> "d$rt" }
    }

    private fun variantName(base: String, mode: Int): String {
        if (mode == 0) return base // 普通
        return when (mode) {
            1 -> when (base) { // unscaled (u)
                "ldr" -> "ldur"; "str" -> "stur"; "ldrb" -> "ldurb"; "strb" -> "sturb"
                "ldrsb" -> "ldursb"; "ldrh" -> "ldurh"; "strh" -> "sturh"; "ldrsh" -> "ldursh"; "ldrsw" -> "ldursw"
                else -> base
            }
            2 -> when (base) { // unprivileged (tr)
                "ldr" -> "ldtr"; "str" -> "sttr"; "ldrb" -> "ldtrb"; "strb" -> "sttrb"
                "ldrsb" -> "ldtrsb"; "ldrh" -> "ldtrh"; "strh" -> "sttrh"; "ldrsh" -> "ldtrsh"; "ldrsw" -> "ldtrsw"
                else -> base
            }
            else -> base
        }
    }

    private fun prfopName(v: Int): String {
        val type = (v ushr 3) and 3
        val target = (v ushr 1) and 3
        val policy = v and 1
        if (type == 3 || target == 3) return ""
        val t = when (type) { 0 -> "ld"; 1 -> "li"; else -> "st" }
        val l = when (target) { 0 -> "l1"; 1 -> "l2"; else -> "l3" }
        val p = if (policy == 1) "strm" else "keep"
        return "p$t$l$p"
    }

    private fun decodeLoadStoreA64(w: Int, pc: Long): String? {
        val size = (w ushr 30) and 3
        val rt = w and 0x1F
        val rn = (w ushr 5) and 0x1F
        val V = (w ushr 26) and 1
        val isVec = V == 1

        // 1) 加载/存储 寄存器对（LDP / STP / LDPSW / LDNP / STNP）
        if ((w and 0x3A000000) == 0x28000000) {
            val opc = (w ushr 30) and 3
            val mode = (w ushr 23) and 7
            val L = (w ushr 22) and 1
            if (mode != 0 && mode != 1 && mode != 2 && mode != 3) return null
            if (isVec && opc == 3) return null
            if (!isVec && opc == 3) return null
            if (!isVec && opc == 1 && (L == 0 || mode == 0)) return null
            val imm7 = sext((w ushr 15) and 0x7F, 7).toLong()
            val rt2 = (w ushr 10) and 0x1F
            if (rt == rt2 && L == 1) return null
            if (mode != 0 && (rn == rt || rn == rt2)) return null
            val scale = when {
                isVec -> when (opc) { 0 -> 2; 1 -> 3; else -> 4 }
                opc == 1 -> 2
                opc >= 2 -> 3
                else -> 2
            }
            val off = imm7 shl scale
            val nm: String
            val regName: (Int) -> String
            if (isVec) {
                nm = if (mode == 0) (if (L == 1) "ldnp" else "stnp") else if (L == 1) "ldp" else "stp"
                regName = when (opc) { 0 -> { r -> "s$r" }; 1 -> { r -> "d$r" }; else -> { r -> "q$r" } }
            } else if (opc == 1) {
                nm = "ldpsw"
                regName = { r -> xr(r, 1) }
            } else {
                nm = if (mode == 0) (if (L == 1) "ldnp" else "stnp") else (if (L == 1) "ldp" else "stp")
                regName = if (opc == 0) { r -> xr(r, 0) } else { r -> xr(r, 1) }
            }
            val addr = when (mode) {
                1 -> "[${xsp(rn, 1)}], ${imm(off)}"
                3 -> "[${xsp(rn, 1)}, ${imm(off)}]!"
                else -> if (off == 0L) "[${xsp(rn, 1)}]" else "[${xsp(rn, 1)}, ${imm(off)}]"
            }
            return "$nm ${regName(rt)}, ${regName(rt2)}, $addr"
        }

        // 2) 加载寄存器（literal）：LDR / LDRSW / PRFM
        if ((w and 0x3B000000) == 0x18000000) {
            val opc = (w ushr 30) and 3
            val imm19 = sext((w ushr 5) and 0x7FFFF, 19)
            val target = pc + (imm19 shl 2)
            if (isVec) {
                if (opc == 3) return null
                val reg = when (opc) { 0 -> "s$rt"; 1 -> "d$rt"; else -> "q$rt" }
                return "ldr $reg, ${tgt(target)}"
            }
            return when (opc) {
                0 -> "ldr ${xr(rt, 0)}, ${tgt(target)}"
                1 -> "ldr ${xr(rt, 1)}, ${tgt(target)}"
                2 -> "ldrsw ${xr(rt, 1)}, ${tgt(target)}"
                else -> "prfm ${prfopName(rt)}, ${tgt(target)}"
            }
        }

        // 3) 无符号立即数偏移
        if ((w and 0x3B000000) == 0x39000000) {
            val opc = (w ushr 22) and 3
            if (isVec && opc >= 2 && size != 0) return null
            if (!isVec && size >= 2 && opc == 3) return null
            val imm12 = ((w ushr 10) and 0xFFF).toLong()
            val scale = if (isVec && opc >= 2) 4 else size
            val off = imm12 shl scale
            val addr = if (off == 0L) "[${xsp(rn, 1)}]" else "[${xsp(rn, 1)}, ${imm(off)}]"
            if (!isVec && size == 3 && opc == 2) return "prfm ${prfopName(rt)}, $addr"
            val base = ldstBase(isVec, size, opc) ?: return null
            return "$base ${ldstRt(isVec, size, opc, rt)}, $addr"
        }

        // 4) unscaled / post-index / unprivileged / pre-index
        if ((w and 0x3B200000) == 0x38000000) {
            val opc = (w ushr 22) and 3
            if (isVec && opc >= 2 && size != 0) return null
            if (!isVec && size >= 2 && opc == 3) return null
            val imm9 = sext((w ushr 12) and 0x1FF, 9).toLong()
            val mode = (w ushr 10) and 3
            if (isVec && mode == 2) return null
            if (!isVec && size == 3 && opc == 2) {
                if (mode != 0) return null
                return "prfum ${prfopName(rt)}, [${xsp(rn, 1)}, ${imm(imm9)}]"
            }
            val base0 = ldstBase(isVec, size, opc) ?: return null
            val rtS = ldstRt(isVec, size, opc, rt)
            return when (mode) {
                0 -> "${variantName(base0, 1)} $rtS, [${xsp(rn, 1)}, ${imm(imm9)}]"
                1 -> "$base0 $rtS, [${xsp(rn, 1)}], ${imm(imm9)}"
                2 -> "${variantName(base0, 2)} $rtS, [${xsp(rn, 1)}, ${imm(imm9)}]"
                else -> "$base0 $rtS, [${xsp(rn, 1)}, ${imm(imm9)}]!"
            }
        }

        // 5) 寄存器偏移
        if ((w and 0x3B200C00) == 0x38200800) {
            val opc = (w ushr 22) and 3
            if (isVec && opc >= 2 && size != 0) return null
            if (!isVec && size >= 2 && opc == 3) return null
            val base = if (!isVec && size == 3 && opc == 2) "prfm" else ldstBase(isVec, size, opc) ?: return null
            val option = (w ushr 13) and 7
            if (option != 2 && option != 3 && option != 6 && option != 7) return null
            val S = (w ushr 12) and 1
            val rm2 = (w ushr 16) and 0x1F
            val rtS = if (base == "prfm") prfopName(rt) else ldstRt(isVec, size, opc, rt)
            val ext = when (option) { 2 -> "uxtw"; 3 -> "lsl"; 6 -> "sxtw"; else -> "sxtx" }
            val rmS = xr(rm2, if (option == 3 || option == 7) 1 else 0)
            val scale = if (isVec && opc >= 2) 4 else size
            val shiftPart = when {
                option == 3 -> if (S == 1) ", lsl #$scale" else ""
                else -> ", $ext" + (if (S == 1) " #$scale" else "")
            }
            return "$base $rtS, [${xsp(rn, 1)}, $rmS$shiftPart]"
        }

        // 6) 独占 / 获取-释放
        if ((w and 0x3F000000) == 0x08000000) {
            if (isVec) return null
            val L = (w ushr 22) and 1
            val o2 = (w ushr 23) and 1
            val o1 = (w ushr 21) and 1
            val rs = (w ushr 16) and 0x1F
            val o0 = (w ushr 15) and 1
            val rt2 = (w ushr 10) and 0x1F
            val szn = when (size) { 0 -> "b"; 1 -> "h"; else -> "" }
            val rtS = if (size == 3) "x$rt" else "w$rt"
            if (o2 == 1 && o1 == 0) {
                if (rs == 31 && rt2 == 31 && o0 == 1) {
                    return "${if (L == 1) "ldar" else "stlr"}$szn $rtS, [${xsp(rn, 1)}]"
                }
                return null
            }
            if (o2 == 0 && o1 == 1) {
                // 独占寄存器对：LDXP/LDAXP/STXP/STLXP（size 仅 32/64 位）
                if (size > 1) return null
                val acq = o0 == 1
                val r1 = xr(rt, size)
                val r2 = xr(rt2, size)
                val base = xsp(rn, 1)
                return if (L == 1) "${if (acq) "ldaxp" else "ldxp"} $r1, $r2, [$base]"
                else "${if (acq) "stlxp" else "stxp"} w$rs, $r1, $r2, [$base]"
            }
            if (o2 != 0 || o1 != 0) return null
            val acq = o0 == 1
            return if (L == 1) {
                "${if (acq) "ldaxr" else "ldxr"}$szn $rtS, [${xsp(rn, 1)}]"
            } else "${if (acq) "stlxr" else "stxr"}$szn w$rs, $rtS, [${xsp(rn, 1)}]"
        }

        return null
    }

    // ---------- 标量浮点 / SIMD ----------

    private fun decodeSimdFpA64(w: Int): String? {
        val type = (w ushr 22) and 3

        // 1-source：FMOV/FABS/FNEG/FSQRT/FRINT*/FCVT 精度转换
        if ((w and 0xFF200000.toInt()) == 0x1E200000 && (w and 0x7C00) == 0x4000 && type != 2) {
            val opcode = (w ushr 15) and 0x3F
            val rn2 = (w ushr 5) and 0x1F
            val rd2 = w and 0x1F
            val rdS = fpReg(rd2, type)
            val rnS = fpReg(rn2, type)
            return when (opcode) {
                0 -> "fmov $rdS, $rnS"
                1 -> "fabs $rdS, $rnS"
                2 -> "fneg $rdS, $rnS"
                3 -> "fsqrt $rdS, $rnS"
                4 -> if (type != 0) "fcvt s$rd2, ${fpReg(rn2, type)}" else null
                5 -> if (type == 0) "fcvt d$rd2, ${fpReg(rn2, type)}" else null
                7 -> if (type == 0 || type == 1) "fcvt h$rd2, ${fpReg(rn2, type)}" else null
                8 -> "frintn $rdS, $rnS"
                9 -> "frintp $rdS, $rnS"
                10 -> "frintm $rdS, $rnS"
                11 -> "frintz $rdS, $rnS"
                12 -> "frinta $rdS, $rnS"
                13 -> "frintx $rdS, $rnS"
                14 -> "frinix $rdS, $rnS"
                15 -> "frinti $rdS, $rnS"
                else -> null
            }
        }

        // 浮点 <-> 整数转换：scvtf / ucvtf / fcvtzs / fcvtzu / fcvtns ... / fcvtas
        if ((w and 0x7F20FC00) == 0x1E200000 && type != 2) {
            val sf = (w ushr 31) and 1
            val rmode = (w ushr 19) and 3
            val opcode = (w ushr 16) and 7
            val rn2 = (w ushr 5) and 0x1F
            val rd2 = w and 0x1F
            val intD = if (sf == 1) "x$rd2" else "w$rd2"
            val fpRn = fpReg(rn2, type)
            val intRnS = if (sf == 1) "x$rn2" else "w$rn2"
            return when (opcode) {
                0, 1 -> {
                    val u = opcode == 1
                    val nm = when (rmode) {
                        0 -> if (u) "fcvtnu" else "fcvtns"
                        1 -> if (u) "fcvtpu" else "fcvtps"
                        2 -> if (u) "fcvtmu" else "fcvtms"
                        else -> if (u) "fcvtzu" else "fcvtzs"
                    }
                    "$nm $intD, $fpRn"
                }
                2 -> if (rmode == 0) "scvtf ${fpReg(rd2, type)}, $intRnS" else null
                3 -> if (rmode == 0) "ucvtf ${fpReg(rd2, type)}, $intRnS" else null
                4, 5 -> {
                    if (rmode != 0) return null
                    val u = opcode == 5
                    "${if (u) "fcvtau" else "fcvtas"} $intD, $fpRn"
                }
                else -> null
            }
        }

        // FMOV 通用寄存器 <-> 浮点
        if ((w and 0x7F3FFC00) == 0x1E260000) {
            val sf = (w ushr 31) and 1
            if (type != 0 && type != 1) return null
            if ((sf == 1) != (type == 1)) return null
            val opcode = (w ushr 16) and 0x1F
            val rn2 = (w ushr 5) and 0x1F
            val rd2 = w and 0x1F
            return when (opcode) {
                6 -> "fmov ${if (sf == 1) "x$rd2" else "w$rd2"}, ${fpReg(rn2, type)}"
                7 -> "fmov ${fpReg(rd2, type)}, ${if (sf == 1) "x$rn2" else "w$rn2"}"
                else -> null
            }
        }

        // FMOV 浮点立即数
        if ((w and 0xFF201FE0.toInt()) == 0x1E201000 && type != 2) {
            val imm8 = (w ushr 13) and 0xFF
            val bits = if (type == 0) 32 else 64
            val v = fpImm8(imm8, bits)
            return "fmov ${fpReg(w and 0x1F, type)}, #%.8f".format(v)
        }

        // 标量浮点 2 源
        if ((w and 0xFF200C00.toInt()) == 0x1E200800 && type != 2) {
            val opcode = (w ushr 12) and 0xF
            val rm2 = (w ushr 16) and 0x1F
            val rn2 = (w ushr 5) and 0x1F
            val rd2 = w and 0x1F
            val rdS = fpReg(rd2, type); val rnS = fpReg(rn2, type); val rmS = fpReg(rm2, type)
            return when (opcode) {
                0 -> "fmul $rdS, $rnS, $rmS"
                1 -> "fdiv $rdS, $rnS, $rmS"
                2 -> "fadd $rdS, $rnS, $rmS"
                3 -> "fsub $rdS, $rnS, $rmS"
                4 -> "fmax $rdS, $rnS, $rmS"
                5 -> "fmin $rdS, $rnS, $rmS"
                6 -> "fmaxnm $rdS, $rnS, $rmS"
                7 -> "fminnm $rdS, $rnS, $rmS"
                8 -> "fnmul $rdS, $rnS, $rmS"
                else -> null
            }
        }

        // FCMP / FCMPE
        if ((w and 0xFF200C00.toInt()) == 0x1E200000 && type != 2 && ((w ushr 12) and 0xF) == 2) {
            val E = ((w ushr 4) and 1) == 1
            val zero = ((w ushr 3) and 1) == 1
            val rn2 = (w ushr 5) and 0x1F
            val rm2 = (w ushr 16) and 0x1F
            val nm = if (E) "fcmpe" else "fcmp"
            val rnS = fpReg(rn2, type)
            return if (zero) "$nm $rnS, #0.0" else "$nm $rnS, ${fpReg(rm2, type)}"
        }

        // FCCMP / FCCMPE
        if ((w and 0xFF200C00.toInt()) == 0x1E200400 && type != 2) {
            val E = ((w ushr 4) and 1) == 1
            val cond = (w ushr 12) and 0xF
            val rm2 = (w ushr 16) and 0x1F
            val rn2 = (w ushr 5) and 0x1F
            val nzcv = w and 0xF
            return "fccmp${if (E) "e" else ""} ${fpReg(rn2, type)}, ${fpReg(rm2, type)}, #${numU(nzcv)}, ${CONDS[cond]}"
        }

        // FCSEL
        if ((w and 0xFF200C00.toInt()) == 0x1E200C00 && type != 2) {
            val rm2 = (w ushr 16) and 0x1F
            val cond = (w ushr 12) and 0xF
            val rn2 = (w ushr 5) and 0x1F
            val rd2 = w and 0x1F
            return "fcsel ${fpReg(rd2, type)}, ${fpReg(rn2, type)}, ${fpReg(rm2, type)}, ${CONDS[cond]}"
        }

        // 浮点 3 源：FMADD / FMSUB / FNMADD / FNMSUB
        if ((w and 0xFF000000.toInt()) == 0x1F000000 && type != 2) {
            val o1 = (w ushr 21) and 1
            val o0 = (w ushr 15) and 1
            val rm2 = (w ushr 16) and 0x1F
            val ra2 = (w ushr 10) and 0x1F
            val rn2 = (w ushr 5) and 0x1F
            val rd2 = w and 0x1F
            val nm = when {
                o1 == 0 && o0 == 0 -> "fmadd"; o1 == 0 -> "fmsub"; o1 == 1 && o0 == 0 -> "fnmadd"; else -> "fnmsub"
            }
            return "$nm ${fpReg(rd2, type)}, ${fpReg(rn2, type)}, ${fpReg(rm2, type)}, ${fpReg(ra2, type)}"
        }

        return decodeNeonA64(w)
    }

    /** FMOV 立即数展开：value = (-1)^sign * (1 + frac/16) * 2^(exp - bias)，exp 按 VFPExpandImm 展开。 */
    private fun fpImm8(imm8: Int, bits: Int): Double {
        val sign = (imm8 ushr 7) and 1
        val b6 = (imm8 ushr 6) and 1
        val b54 = (imm8 ushr 4) and 3
        val frac = imm8 and 0xF
        val ebits = if (bits == 32) 8 else 11
        val bias = if (bits == 32) 127 else 1023
        val top = 1 - b6
        val mid = if (b6 == 1) ((1 shl (ebits - 3)) - 1) else 0
        val exp = (top shl (ebits - 1)) or (mid shl 2) or b54
        val m = 1.0 + frac / 16.0
        val v = m * Math.pow(2.0, (exp - bias).toDouble())
        return if (sign == 1) -v else v
    }

    private fun vecType(size: Int, q: Boolean): String = when (size) {
        0 -> if (q) "16b" else "8b"
        1 -> if (q) "8h" else "4h"
        2 -> if (q) "4s" else "2s"
        else -> if (q) "2d" else "1d"
    }

    private fun eName(size: Int): String = when (size) { 0 -> "b"; 1 -> "h"; 2 -> "s"; else -> "d" }

    private fun fpVecType(szBit: Int, q: Boolean): String? =
        if (szBit == 0) vecType(2, q) else if (q) "2d" else null

    private fun decodeNeonA64(w: Int): String? {
        // 结构访存：LD1-4 / ST1-4 / LD1R-4R / 单通道
        if ((w and 0xBE000000.toInt()) == 0x0C000000) return decodeNeonStructure(w)
        // EXT：op(bit29)=1；TBL/TBX：op=0，bit15=0, bits14:13=len, bit12=tbl/tbx
        if ((w and 0xBFE08000.toInt()) == 0x2E000000) {
            val q = ((w ushr 30) and 1) == 1
            val rd = w and 0x1F; val rn = (w ushr 5) and 0x1F; val rm = (w ushr 16) and 0x1F
            val ltype = if (q) "16b" else "8b"
            val imm4 = (w ushr 11) and 0xF
            if (!q && imm4 >= 8) return null
            return "ext v$rd.$ltype, v$rn.$ltype, v$rm.$ltype, #${numU(imm4)}"
        }
        if ((w and 0xBFE08C00.toInt()) == 0x0E000000) {
            val q = ((w ushr 30) and 1) == 1
            val rd = w and 0x1F; val rn = (w ushr 5) and 0x1F; val rm = (w ushr 16) and 0x1F
            val len = (w ushr 13) and 3
            val op = (w ushr 12) and 1
            val ltype = if (q) "16b" else "8b"
            if (!q && len != 0) return null
            if (rn + len + 1 > 32) return null
            val regs = (0..len).joinToString(", ") { "v${rn + it}.$ltype" }
            return "${if (op == 0) "tbl" else "tbx"} v$rd.$ltype, {$regs}, v$rm.$ltype"
        }
        // 复制类：DUP / UMOV / SMOV / INS
        if ((w and 0x9FE30000.toInt()) == 0x0E000000) {
            val Q = (w ushr 30) and 1
            val q = Q == 1
            val op = (w ushr 29) and 1
            val rd = w and 0x1F; val rn = (w ushr 5) and 0x1F
            val imm5 = (w ushr 16) and 0x1F
            val op6 = (w ushr 10) and 0x3F
            if (imm5 == 0) return null
            val size = Integer.numberOfTrailingZeros(imm5)
            if (size > 3) return null
            val sName = eName(size)
            val type = vecType(size, q)
            val idx = imm5 ushr (size + 1)
            val elems = (if (q) 128 else 64) / (8 shl size)
            val genSrc = xr(rn, if (size == 3) 1 else 0)
            return when {
                op == 0 && op6 == 1 -> {
                    if (idx >= elems) return null
                    "dup v$rd.$type, v$rn.$sName[$idx]"
                }
                op == 0 && op6 == 3 -> "dup v$rd.$type, $genSrc"
                op == 0 && op6 == 7 -> {
                    if (idx >= elems) return null
                    "mov v$rd.$sName[$idx], $genSrc"
                }
                op == 0 && op6 == 0b001111 -> {
                    if (idx >= elems) return null
                    "mov ${xr(rd, if (q || size == 3) 1 else 0)}, v$rn.$sName[$idx]"
                }
                op == 0 && op6 == 0b001011 -> {
                    if (size == 3 || idx >= elems) return null
                    "smov ${xr(rd, Q)}, v$rn.$sName[$idx]"
                }
                op == 1 && op6 == 0b010001 -> {
                    if (idx >= elems) return null
                    val imm4 = (w ushr 11) and 0xF
                    if (imm4 and ((1 shl size) - 1) != 0) return null
                    val idx2 = imm4 ushr size
                    if (idx2 >= elems) return null
                    "mov v$rd.$sName[$idx], v$rn.$sName[$idx2]"
                }
                else -> null
            }
        }
        // 三同：0 Q U 01110 size 1 Rm opcode 1 Rn Rd
        if ((w and 0x9F200400.toInt()) == 0x0E200400) return decodeNeonThreeSame(w)
        // 三异（长度）：bit21=1, bit10=0
        if ((w and 0x9F200C00.toInt()) == 0x0E200000) return decodeNeonThreeDiff(w)
        // 按元素：bits28:24=01111, bit10=0
        if ((w and 0x9F000400.toInt()) == 0x0F000000) return decodeNeonByElement(w)
        // 二寄存器杂项：0 Q U 01110 size 10000 opcode 10 Rn Rd
        if ((w and 0x9F3E0C00.toInt()) == 0x0E200800) return decodeNeonTwoRegMisc(w)
        // 跨通道归约：0 Q U 01110 size 11000 opcode 10 Rn Rd
        if ((w and 0x9F3E0C00.toInt()) == 0x0E300800) return decodeNeonAcross(w)
        // 修改立即数 MOVI / MVNI / ORR / BIC / FMOV
        if ((w and 0x9FF80C00.toInt()) == 0x0F000400) return decodeNeonModImm(w)
        // 移位（立即数）：0 Q U 011110 immh immb opcode 1 Rn Rd
        if ((w and 0x9F800400.toInt()) == 0x0F000400) return decodeNeonShiftImm(w)
        return null
    }

    private fun decodeNeonStructure(w: Int): String? {
        val Q = (w ushr 30) and 1
        val q = Q == 1
        val bit24 = (w ushr 24) and 1
        val bit23 = (w ushr 23) and 1
        val L = (w ushr 22) and 1
        val R = (w ushr 21) and 1
        val rm5 = (w ushr 16) and 0x1F
        val opc = (w ushr 13) and 7
        val S12 = (w ushr 12) and 1
        val size = (w ushr 10) and 3
        val rn = (w ushr 5) and 0x1F
        val rt = w and 0x1F

        fun tail(total: Int): String? = when {
            bit23 == 0 -> if (rm5 == 0) "" else null
            rm5 == 31 -> ", #$total"
            else -> ", x$rm5"
        }

        if (bit24 == 0) {
            if (R != 0) return null
            // 多结构（或 S=1&opc=3 的单结构 1 寄存器）
            val name: String
            val nRegs: Int
            if (S12 == 1) {
                if (opc != 3) return null
                name = if (L == 1) "ld1" else "st1"
                nRegs = 1
            } else {
                when (opc) {
                    0 -> { name = if (L == 1) "ld4" else "st4"; nRegs = 4 }
                    1 -> { name = if (L == 1) "ld1" else "st1"; nRegs = 4 }
                    2 -> { name = if (L == 1) "ld3" else "st3"; nRegs = 3 }
                    3 -> { name = if (L == 1) "ld1" else "st1"; nRegs = 3 }
                    4 -> { name = if (L == 1) "ld2" else "st2"; nRegs = 2 }
                    5 -> { name = if (L == 1) "ld1" else "st1"; nRegs = 2 }
                    else -> return null
                }
            }
            if (rt + nRegs > 32) return null
            val type = vecType(size, q)
            val regs = (0 until nRegs).joinToString(", ") { "v${rt + it}.$type" }
            val total = nRegs * (if (q) 16 else 8)
            val t = tail(total) ?: return null
            return "$name {$regs}, [${xsp(rn, 1)}]$t"
        }

        // bit24=1：单结构 / 单通道 / 复制
        val isRep = (opc and 0b110) == 0b110
        if (isRep) {
            if (L == 0 || S12 != 0) return null
            val type = vecType(size, q)
            val nRegs = (if ((opc and 1) == 0) 1 else 3) + R
            if (rt + nRegs > 32) return null
            val regs = (0 until nRegs).joinToString(", ") { "v${rt + it}.$type" }
            val total = nRegs * (if (q) 16 else 8)
            val t = tail(total) ?: return null
            return "ld${nRegs}r {$regs}, [${xsp(rn, 1)}]$t"
        }
        val grp = (opc ushr 1) and 3
        if (grp == 3) return null
        val elem: String
        val idx: Int
        val elemBytes: Int
        when (grp) {
            0 -> { elem = "b"; idx = (Q shl 3) or (S12 shl 2) or size; elemBytes = 1 }
            1 -> { if ((size and 1) != 0) return null; elem = "h"; idx = (Q shl 2) or (S12 shl 1) or (size ushr 1); elemBytes = 2 }
            else -> {
                if (size == 0) { elem = "s"; idx = (Q shl 1) or S12; elemBytes = 4 }
                else if (size == 1) { elem = "d"; if (S12 != 0) return null; idx = Q; elemBytes = 8 }
                else return null
            }
        }
        val nRegs = (if ((opc and 1) == 0) 1 else 3) + R
        if (elem == "d" && nRegs > 2) return null
        if (rt + nRegs > 32) return null
        val regs = (0 until nRegs).joinToString(", ") { "v${rt + it}.$elem" }
        val name = (if (L == 1) "ld" else "st") + nRegs
        val t = tail(nRegs * elemBytes) ?: return null
        return "$name {$regs}[$idx], [${xsp(rn, 1)}]$t"
    }

    private fun decodeNeonThreeSame(w: Int): String? {
        val Q = (w ushr 30) and 1
        val U = (w ushr 29) and 1
        val q = Q == 1
        val rd = w and 0x1F; val rn = (w ushr 5) and 0x1F; val rm = (w ushr 16) and 0x1F
        val size = (w ushr 22) and 3
        val opc = (w ushr 11) and 0x1F
        if (size == 3 && !q) return null
        if (opc == 0b00011) {
            val ltype = if (q) "16b" else "8b"
            val nm = when ((U shl 2) or size) {
                0 -> "and"; 1 -> "bic"; 2 -> "orr"; 3 -> "orn"
                4 -> "eor"; 5 -> "bsl"; 6 -> "bit"; 7 -> "bif"
                else -> return null
            }
            return "$nm v$rd.$ltype, v$rn.$ltype, v$rm.$ltype"
        }
        if (opc >= 24) {
            val odd = (size and 1) == 1
            if (odd && !q) return null
            val t = if (odd) "2d" else vecType(2, q)
            val hi = size >= 2
            val nm: String? = if (U == 0) {
                if (!hi) when (opc) {
                    24 -> "fmaxnm"; 25 -> "fmla"; 26 -> "fadd"; 27 -> "fmulx"; 28 -> "fcmeq"
                    30 -> "fmax"; 31 -> "frecps"; else -> null
                } else when (opc) {
                    24 -> "fminnm"; 25 -> "fmls"; 26 -> "fsub"; 30 -> "fmin"; 31 -> "frsqrts"; else -> null
                }
            } else {
                if (!hi) when (opc) {
                    24 -> "fmaxnmp"; 26 -> "faddp"; 27 -> "fmul"; 28 -> "fcmge"; 29 -> "facge"
                    30 -> "fmaxp"; 31 -> "fdiv"; else -> null
                } else when (opc) {
                    24 -> "fminnmp"; 26 -> "fabd"; 28 -> "fcmgt"; 29 -> "facgt"; 30 -> "fminp"; else -> null
                }
            }
            if (nm == null) {
                if (U == 0 && opc == 29 && q) {
                    return when (size) {
                        0 -> "fmlal v$rd.4s, v$rn.4h, v$rm.4h"
                        2 -> "fmlsl v$rd.4s, v$rn.4h, v$rm.4h"
                        else -> null
                    }
                }
                if (U == 1 && opc == 25 && q) {
                    return when (size) {
                        0 -> "fmlal2 v$rd.4s, v$rn.4h, v$rm.4h"
                        2 -> "fmlsl2 v$rd.4s, v$rn.4h, v$rm.4h"
                        else -> null
                    }
                }
                return null
            }
            return "$nm v$rd.$t, v$rn.$t, v$rm.$t"
        }
        val t = vecType(size, q)
        val nm: String? = if (U == 0) when (opc) {
            0 -> if (size < 3) "shadd" else null
            1 -> "sqadd"
            2 -> if (size < 3) "srhadd" else null
            4 -> if (size < 3) "shsub" else null
            5 -> "sqsub"
            6 -> "cmgt"
            7 -> "cmge"
            8 -> "sshl"
            9 -> "sqshl"
            10 -> "srshl"
            11 -> "sqrshl"
            12 -> if (size < 3) "smax" else null
            13 -> if (size < 3) "smin" else null
            14 -> if (size < 3) "sabd" else null
            15 -> if (size < 3) "saba" else null
            16 -> "add"
            17 -> "cmtst"
            18 -> if (size < 3) "mla" else null
            19 -> if (size < 3) "mul" else null
            20 -> if (size < 3) "smaxp" else null
            21 -> if (size < 3) "sminp" else null
            22 -> if (size in 1..2) "sqdmulh" else null
            23 -> "addp"
            else -> null
        } else when (opc) {
            0 -> if (size < 3) "uhadd" else null
            1 -> "uqadd"
            2 -> if (size < 3) "urhadd" else null
            4 -> if (size < 3) "uhsub" else null
            5 -> "uqsub"
            6 -> "cmhi"
            7 -> "cmhs"
            8 -> "ushl"
            9 -> "uqshl"
            10 -> "urshl"
            11 -> "uqrshl"
            12 -> if (size < 3) "umax" else null
            13 -> if (size < 3) "umin" else null
            14 -> if (size < 3) "uabd" else null
            15 -> if (size < 3) "uaba" else null
            16 -> "sub"
            17 -> "cmeq"
            18 -> if (size < 3) "mls" else null
            19 -> if (size == 0) "pmul" else null
            20 -> if (size in 0..2) "umaxp" else null
            21 -> if (size in 0..2) "uminp" else null
            22 -> if (size in 1..2) "sqrdmulh" else null
            else -> null
        } ?: return null
        return "$nm v$rd.$t, v$rn.$t, v$rm.$t"
    }

    private fun decodeNeonTwoRegMisc(w: Int): String? {
        val Q = (w ushr 30) and 1
        val U = (w ushr 29) and 1
        val q = Q == 1
        val rd = w and 0x1F; val rn = (w ushr 5) and 0x1F
        val size = (w ushr 22) and 3
        val op = (w ushr 12) and 0x1F
        if (size == 3 && !q) return null
        if (op < 12) {
            val t = vecType(size, q)
            val wideT = if (size < 3) vecType(size + 1, q) else null
            val s: String? = if (U == 0) when (op) {
                0 -> if (size < 3) "rev64 v$rd.$t, v$rn.$t" else null
                1 -> if (size == 0) "rev16 v$rd.$t, v$rn.$t" else null
                2 -> wideT?.let { "saddlp v$rd.$it, v$rn.$t" }
                3 -> "suqadd v$rd.$t, v$rn.$t"
                4 -> if (size < 3) "cls v$rd.$t, v$rn.$t" else null
                5 -> if (size == 0) "cnt v$rd.$t, v$rn.$t" else null
                6 -> wideT?.let { "sadalp v$rd.$it, v$rn.$t" }
                7 -> "sqabs v$rd.$t, v$rn.$t"
                8 -> "cmgt v$rd.$t, v$rn.$t, #0"
                9 -> "cmeq v$rd.$t, v$rn.$t, #0"
                10 -> "cmlt v$rd.$t, v$rn.$t, #0"
                11 -> "abs v$rd.$t, v$rn.$t"
                else -> null
            } else when (op) {
                0 -> if (size < 3) "rev32 v$rd.$t, v$rn.$t" else null
                2 -> wideT?.let { "uaddlp v$rd.$it, v$rn.$t" }
                3 -> "usqadd v$rd.$t, v$rn.$t"
                4 -> if (size < 3) "clz v$rd.$t, v$rn.$t" else null
                5 -> when (size) {
                    0 -> "mvn v$rd.$t, v$rn.$t"
                    1 -> { val bt = vecType(0, q); "rbit v$rd.$bt, v$rn.$bt" }
                    else -> null
                }
                6 -> wideT?.let { "uadalp v$rd.$it, v$rn.$t" }
                7 -> "sqneg v$rd.$t, v$rn.$t"
                8 -> "cmge v$rd.$t, v$rn.$t, #0"
                9 -> "cmle v$rd.$t, v$rn.$t, #0"
                11 -> "neg v$rd.$t, v$rn.$t"
                else -> null
            }
            return s
        }
        if (op < 16) {
            if (size < 2) return null
            val t = if (size == 2) vecType(2, q) else if (q) "2d" else return null
            val nm: String
            if (U == 0) nm = when (op) { 12 -> "fcmgt"; 13 -> "fcmeq"; 14 -> "fcmlt"; 15 -> "fabs"; else -> return null }
            else nm = when (op) { 12 -> "fcmge"; 13 -> "fcmle"; 15 -> "fneg"; else -> return null }
            return if (op == 15) "$nm v$rd.$t, v$rn.$t" else "$nm v$rd.$t, v$rn.$t, #0.0"
        }
        if (op < 24) {
            if (op == 16 || op == 17 || op == 21) return null
            val t = vecType(size, q)
            val srcT = if (size < 3) vecType(size + 1, true) else null
            val sfx = if (q) "2" else ""
            if (U == 0) {
                return when (op) {
                    18, 20 -> {
                        if (srcT == null) return null
                        val nm = if (op == 18) "xtn" else "sqxtn"
                        "$nm$sfx v$rd.$t, v$rn.$srcT"
                    }
                    22 -> when (size) {
                        0 -> { val dt = vecType(1, q); val st = vecType(2, true); "fcvtn$sfx v$rd.$dt, v$rn.$st" }
                        1 -> { val dt = vecType(2, q); val st = vecType(3, true); "fcvtn$sfx v$rd.$dt, v$rn.$st" }
                        2 -> { val dt = vecType(1, q); val st = vecType(2, true); "bfcvtn$sfx v$rd.$dt, v$rn.$st" }
                        else -> null
                    }
                    23 -> when (size) {
                        0 -> { val dt = vecType(2, true); val st = vecType(1, q); "fcvtl$sfx v$rd.$dt, v$rn.$st" }
                        1 -> { val dt = vecType(3, true); val st = vecType(2, q); "fcvtl$sfx v$rd.$dt, v$rn.$st" }
                        else -> null
                    }
                    else -> null
                }
            } else {
                return when (op) {
                    18, 20 -> {
                        if (srcT == null) return null
                        val nm = if (op == 18) "sqxtun" else "uqxtn"
                        "$nm$sfx v$rd.$t, v$rn.$srcT"
                    }
                    19 -> {
                        if (size >= 3) return null
                        val dt = vecType(size + 1, true)
                        "shll$sfx v$rd.$dt, v$rn.$t, #${numU(8 shl size)}"
                    }
                    22 -> {
                        if (size != 1) return null
                        if (!q) {
                            "fcvtxn v$rd.${vecType(2, false)}, v$rn.2d"
                        } else {
                            "fcvtxn2 v$rd.${vecType(2, true)}, v$rn.2d"
                        }
                    }
                    else -> null
                }
            }
        }
        val fam = size >= 2
        val n = size and 1
        val ft = if (n == 0) vecType(2, q) else if (q) "2d" else return null
        val nm: String? = if (U == 0) {
            if (!fam) when (op) {
                24 -> "frintn"; 25 -> "frintm"; 26 -> "fcvtns"; 27 -> "fcvtms"
                28 -> "fcvtas"; 29 -> "scvtf"; 30 -> "frint32z"; 31 -> "frint64z"; else -> null
            } else when (op) {
                24 -> "frintp"; 25 -> "frintz"; 26 -> "fcvtps"; 27 -> "fcvtzs"
                28 -> if (size == 2) "urecpe" else null
                29 -> "frecpe"; else -> null
            }
        } else {
            if (!fam) when (op) {
                24 -> "frinta"; 25 -> "frintx"; 26 -> "fcvtnu"; 27 -> "fcvtmu"
                28 -> "fcvtau"; 29 -> "ucvtf"; 30 -> "frint32x"; 31 -> "frint64x"; else -> null
            } else when (op) {
                25 -> "frinti"; 26 -> "fcvtpu"; 27 -> "fcvtzu"
                28 -> if (size == 2) "ursqrte" else null
                29 -> "frsqrte"; 31 -> "fsqrt"; else -> null
            }
        } ?: return null
        return "$nm v$rd.$ft, v$rn.$ft"
    }

    private fun decodeNeonAcross(w: Int): String? {
        val Q = (w ushr 30) and 1
        if (Q != 1) return null
        val U = (w ushr 29) and 1
        val rd = w and 0x1F; val rn = (w ushr 5) and 0x1F
        val size = (w ushr 22) and 3
        val op = (w ushr 12) and 0x1F
        if (size == 3) return null
        val srcT = vecType(size, true)
        return when (op) {
            3 -> "${if (U == 0) "saddlv" else "uaddlv"} ${eName(size + 1)}$rd, v$rn.$srcT"
            10 -> "${if (U == 0) "smaxv" else "umaxv"} ${eName(size)}$rd, v$rn.$srcT"
            26 -> "${if (U == 0) "sminv" else "uminv"} ${eName(size)}$rd, v$rn.$srcT"
            27 -> if (U == 0) "addv ${eName(size)}$rd, v$rn.$srcT" else null
            12, 15 -> {
                val isMax = op == 15
                if (U == 0) {
                    if (size != 0 && size != 2) return null
                    val nm = (if (isMax) "fmaxv" else "fmaxnmv").let { if (size == 2) it.replace("max", "min") else it }
                    "$nm h$rd, v$rn.8h"
                } else {
                    if (size != 0 && size != 2) return null
                    val nm = (if (isMax) "fmaxv" else "fmaxnmv").let { if (size == 2) it.replace("max", "min") else it }
                    "$nm s$rd, v$rn.4s"
                }
            }
            else -> null
        }
    }

    private fun decodeNeonThreeDiff(w: Int): String? {
        val Q = (w ushr 30) and 1
        val U = (w ushr 29) and 1
        val q = Q == 1
        val size = (w ushr 22) and 3
        val op = (w ushr 12) and 0xF
        val rd = w and 0x1F; val rn = (w ushr 5) and 0x1F; val rm = (w ushr 16) and 0x1F
        val sfx = if (q) "2" else ""
        val narrowT = vecType(size, q)
        val wideT = if (size < 3) vecType(size + 1, true) else null
        if (size == 3) {
            if (op == 14) {
                val dt = "1q"
                val st = vecType(3, q)
                return "pmull$sfx v$rd.$dt, v$rn.$st, v$rm.$st"
            }
            return null
        }
        val wt = wideT!!
        // 窄结果：addhn/subhn/raddhn/rsubhn
        if (op == 4 || op == 6) {
            val nm = when {
                op == 4 && U == 0 -> "addhn"; op == 4 && U == 1 -> "raddhn"
                U == 0 -> "subhn"; else -> "rsubhn"
            }
            return "$nm$sfx v$rd.$narrowT, v$rn.$wt, v$rm.$wt"
        }
        // 宽结果：同时有窄源
        if (op == 1 || op == 3) {
            val nm = when {
                op == 1 && U == 0 -> "saddw"; op == 1 && U == 1 -> "uaddw"
                U == 0 -> "ssubw"; else -> "usubw"
            }
            return "$nm$sfx v$rd.$wt, v$rn.$wt, v$rm.$narrowT"
        }
        val st = narrowT
        val nm: String = when (op) {
            0 -> if (U == 0) "saddl" else "uaddl"
            2 -> if (U == 0) "ssubl" else "usubl"
            5 -> if (U == 0) "sabal" else "uabal"
            7 -> if (U == 0) "sabdl" else "uabdl"
            8 -> if (U == 0) "smlal" else "umlal"
            9 -> if (U == 0 && size >= 1) "sqdmlal" else return null
            10 -> if (U == 0) "smlsl" else "umlsl"
            11 -> if (U == 0 && size >= 1) "sqdmlsl" else return null
            12 -> if (U == 0) "smull" else "umull"
            13 -> if (U == 0 && size >= 1) "sqdmull" else return null
            14 -> if (U == 0) "pmull" else return null
            else -> return null
        }
        val s2 = if (op == 14) "" else sfx
        return "$nm$s2 v$rd.$wt, v$rn.$st, v$rm.$st"
    }

    private fun decodeNeonByElement(w: Int): String? {
        val Q = (w ushr 30) and 1
        val U = (w ushr 29) and 1
        val q = Q == 1
        val size = (w ushr 22) and 3
        val L = (w ushr 21) and 1
        val M = (w ushr 20) and 1
        val rm4 = (w ushr 16) and 0xF
        val op = (w ushr 12) and 0xF
        val H = (w ushr 11) and 1
        val rd = w and 0x1F; val rn = (w ushr 5) and 0x1F
        if (size == 3 && !q) return null
        if (size == 2 && ((U == 0 && (op == 0 || op == 4)) || (U == 1 && (op == 8 || op == 12)))) {
            // FMLAL/FMLSL/FMLAL2/FMLSL2 按元素（h 元素，4 位 Rm）
            val nm = when {
                U == 0 && op == 0 -> "fmlal"; U == 0 -> "fmlsl"
                op == 8 -> "fmlal2"; else -> "fmlsl2"
            }
            val idx = (H shl 2) or (L shl 1) or M
            val dt = vecType(2, q)
            val st = if (q) "4h" else "2h"
            return "$nm v$rd.$dt, v$rn.$st, v$rm4.h[$idx]"
        }
        val isH = size <= 1
        val rm: Int
        val idx: Int
        val elem: String
        if (isH) {
            rm = rm4; idx = (H shl 2) or (L shl 1) or M; elem = "h"
        } else if (size == 2) {
            rm = (M shl 4) or rm4; idx = (H shl 1) or L; elem = "s"
        } else {
            rm = (M shl 4) or rm4; idx = H; elem = "d"
        }
        // size=0 在按元素 FP 编码中表示 FP16（4h/8h），不是 8b/16b
        val t = if (size == 0) vecType(1, q) else vecType(size, q)
        val longT = if (size < 3) vecType(size + 1, true) else null
        val sfx = if (q) "2" else ""
        // returns Pair(name, isLong)
        val spec: Pair<String, Boolean> = when (size) {
            0 -> when {
                U == 0 && op == 1 -> "fmla" to false
                U == 0 && op == 5 -> "fmls" to false
                U == 0 && op == 9 -> "fmul" to false
                U == 1 && op == 9 -> "fmulx" to false
                else -> return null
            }
            1 -> when {
                U == 0 && op == 8 -> "mul" to false
                U == 0 && op == 12 -> "sqdmulh" to false
                U == 0 && op == 13 -> "sqrdmulh" to false
                U == 0 && op == 2 -> "smlal" to true
                U == 0 && op == 3 -> "sqdmlal" to true
                U == 0 && op == 6 -> "smlsl" to true
                U == 0 && op == 7 -> "sqdmlsl" to true
                U == 0 && op == 10 -> "smull" to true
                U == 0 && op == 11 -> "sqdmull" to true
                U == 1 && op == 0 -> "mla" to false
                U == 1 && op == 4 -> "mls" to false
                U == 1 && op == 2 -> "umlal" to true
                U == 1 && op == 6 -> "umlsl" to true
                U == 1 && op == 10 -> "umull" to true
                else -> return null
            }
            2 -> when {
                U == 0 && op == 1 -> "fmla" to false
                U == 0 && op == 5 -> "fmls" to false
                U == 0 && op == 8 -> "mul" to false
                U == 0 && op == 9 -> "fmul" to false
                U == 0 && op == 12 -> "sqdmulh" to false
                U == 0 && op == 13 -> "sqrdmulh" to false
                U == 0 && op == 2 -> "smlal" to true
                U == 0 && op == 3 -> "sqdmlal" to true
                U == 0 && op == 6 -> "smlsl" to true
                U == 0 && op == 7 -> "sqdmlsl" to true
                U == 0 && op == 10 -> "smull" to true
                U == 0 && op == 11 -> "sqdmull" to true
                U == 1 && op == 0 -> "mla" to false
                U == 1 && op == 4 -> "mls" to false
                U == 1 && op == 9 -> "fmulx" to false
                U == 1 && op == 2 -> "umlal" to true
                U == 1 && op == 6 -> "umlsl" to true
                U == 1 && op == 10 -> "umull" to true
                else -> return null
            }
            else -> when {
                U == 0 && op == 1 -> "fmla" to false
                U == 0 && op == 5 -> "fmls" to false
                U == 0 && op == 9 -> "fmul" to false
                U == 1 && op == 9 -> "fmulx" to false
                else -> return null
            }
        }
        val nm = spec.first
        val elemOp = "v$rm.$elem[$idx]"
        return if (spec.second) {
            val lt = longT ?: return null
            "$nm$sfx v$rd.$lt, v$rn.$t, $elemOp"
        } else {
            "$nm v$rd.$t, v$rn.$t, $elemOp"
        }
    }

    private fun decodeNeonModImm(w: Int): String? {
        val q = ((w ushr 30) and 1) == 1
        val op = (w ushr 29) and 1
        val rd = w and 0x1F
        val abc = (w ushr 16) and 7
        val cmode = (w ushr 12) and 0xF
        val defgh = (w ushr 5) and 0x1F
        val imm8 = (abc shl 5) or defgh
        val iv = immU(imm8.toLong())
        // cmode=1111: FMOV 浮点立即数
        if (cmode == 0b1111) {
            if (q) {
                if (op == 0) return "fmov v$rd.4s, #%.8f".format(fpImm8(imm8, 32))
                return "fmov v$rd.2d, #%.8f".format(fpImm8(imm8, 64))
            }
            if (op == 1) return null
            return "fmov v$rd.2s, #%.8f".format(fpImm8(imm8, 32))
        }
        // cmode=1110: 8-bit / 64-bit
        if (cmode == 0b1110) {
            if (op == 0) return "movi v$rd.${if (q) "16b" else "8b"}, $iv"
            var v = 0L
            var i = 0
            while (i < 8) {
                if (((imm8 ushr i) and 1) != 0) v = v or (0xFFL shl (i * 8))
                i++
            }
            return if (q) "movi v$rd.2d, #0x" + java.lang.Long.toHexString(v)
            else "movi d$rd, #0x" + java.lang.Long.toHexString(v)
        }
        val isOrr = (cmode and 1) == 1 && cmode <= 0b1011
        val nm = when {
            isOrr -> if (op == 0) "orr" else "bic"
            op == 0 -> "movi"
            else -> "mvni"
        }
        return when {
            cmode <= 0b0111 -> { // 32-bit lsl
                val sh = (cmode ushr 1) * 8
                val t = if (q) "4s" else "2s"
                if (sh == 0) "$nm v$rd.$t, $iv" else "$nm v$rd.$t, $iv, lsl #$sh"
            }
            cmode == 0b1000 || cmode == 0b1001 -> "$nm v$rd.${if (q) "8h" else "4h"}, $iv"
            cmode == 0b1010 || cmode == 0b1011 -> "$nm v$rd.${if (q) "8h" else "4h"}, $iv, lsl #8"
            cmode == 0b1100 -> "$nm v$rd.${if (q) "4s" else "2s"}, $iv, msl #8"
            else -> "$nm v$rd.${if (q) "4s" else "2s"}, $iv, msl #16"
        }
    }

    private fun decodeNeonShiftImm(w: Int): String? {
        val q = ((w ushr 30) and 1) == 1
        val U = (w ushr 29) and 1
        val rd = w and 0x1F; val rn = (w ushr 5) and 0x1F
        val immh = (w ushr 19) and 0xF
        val immb = (w ushr 16) and 0x7
        if (immh == 0) return null
        val size = 31 - Integer.numberOfLeadingZeros(immh)
        if (size > 3) return null
        if (size == 3 && !q) return null
        val imm = (immh shl 3) or immb
        val esize = 8 shl size
        val opc = (w ushr 11) and 0x1F
        val type = vecType(size, q)
        val shiftRight = (2 * esize) - imm
        val shiftLeft = imm - esize
        fun rsh(): Int? = if (shiftRight in 1..esize) shiftRight else null
        fun lsh(): Int? = if (shiftLeft in 0 until esize) shiftLeft else null
        when (opc) {
            0 -> { val sh = rsh() ?: return null; return "${if (U == 0) "sshr" else "ushr"} v$rd.$type, v$rn.$type, #${numU(sh)}" }
            2 -> { val sh = rsh() ?: return null; return "${if (U == 0) "ssra" else "usra"} v$rd.$type, v$rn.$type, #${numU(sh)}" }
            4 -> { val sh = rsh() ?: return null; return "${if (U == 0) "srshr" else "urshr"} v$rd.$type, v$rn.$type, #${numU(sh)}" }
            6 -> { val sh = rsh() ?: return null; return "${if (U == 0) "srsra" else "ursra"} v$rd.$type, v$rn.$type, #${numU(sh)}" }
            8 -> { if (U == 0) return null; val sh = rsh() ?: return null; return "sri v$rd.$type, v$rn.$type, #${numU(sh)}" }
            10 -> { val sh = lsh() ?: return null; return "${if (U == 0) "shl" else "sli"} v$rd.$type, v$rn.$type, #${numU(sh)}" }
            12 -> { if (U == 0) return null; val sh = lsh() ?: return null; return "sqshlu v$rd.$type, v$rn.$type, #${numU(sh)}" }
            14 -> { val sh = lsh() ?: return null; return "${if (U == 0) "sqshl" else "uqshl"} v$rd.$type, v$rn.$type, #${numU(sh)}" }
            16, 17, 18, 19 -> {
                if (size >= 3) return null
                val sh = rsh() ?: return null
                val nm = when (U) {
                    0 -> when (opc) { 16 -> "shrn"; 17 -> "rshrn"; 18 -> "sqshrn"; else -> "sqrshrn" }
                    else -> when (opc) { 16 -> "sqshrun"; 17 -> "sqrshrun"; 18 -> "uqshrn"; else -> "uqrshrn" }
                }
                val srcT = vecType(size + 1, true)
                return "$nm${if (q) "2" else ""} v$rd.$type, v$rn.$srcT, #${numU(sh)}"
            }
            20 -> {
                if (size >= 3) return null
                val sh = lsh() ?: return null
                val dt = vecType(size + 1, true)
                return "${if (U == 0) "sshll" else "ushll"}${if (q) "2" else ""} v$rd.$dt, v$rn.$type, #${numU(sh)}"
            }
            28, 31 -> {
                if (size == 0) return null
                val sh = rsh() ?: return null
                val nm = when {
                    opc == 28 -> if (U == 0) "scvtf" else "ucvtf"
                    else -> if (U == 0) "fcvtzs" else "fcvtzu"
                }
                return "$nm v$rd.$type, v$rn.$type, #${numU(sh)}"
            }
            else -> return null
        }
    }

    // ==================== ARM (A32) ====================

    private val ARM_CONDS = arrayOf("eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "", "nv")

    fun decodeArm(w: Int, pc: Long): String? {
        val cond = (w ushr 28) and 0xF
        if (cond == 0xF) {
            if (((w ushr 25) and 7) == 0b101) {
                val imm = sext(w and 0xFFFFFF, 24)
                val h = (w ushr 24) and 1
                return "blx ${tgt(pc + 8 + (imm shl 2) + (h shl 1))}"
            }
            return null
        }
        val c = ARM_CONDS[cond]
        val bits27_25 = (w ushr 25) and 7

        // B / BL
        if (bits27_25 == 0b101) {
            val L = (w ushr 24) and 1
            val imm = sext(w and 0xFFFFFF, 24)
            return "${if (L == 1) "bl" else "b"}$c ${tgt(pc + 8 + (imm shl 2))}"
        }
        // 块传输 LDM / STM / PUSH / POP
        if (bits27_25 == 0b100) {
            val P = (w ushr 24) and 1
            val U = (w ushr 23) and 1
            val W = (w ushr 21) and 1
            val L = (w ushr 20) and 1
            val rnA = (w ushr 16) and 0xF
            val list = w and 0xFFFF
            if (list == 0) return null
            if (rnA == 13 && W == 1 && P == 1 && U == 0 && L == 0) return "push$c {${regList(list)}}"
            if (rnA == 13 && W == 1 && P == 0 && U == 1 && L == 1) return "pop$c {${regList(list)}}"
            val mode = when (P shl 1 or U) { 0 -> "da"; 1 -> "ia"; 2 -> "db"; else -> "ib" }
            val suffix = if (mode == "ia") "" else mode
            return "${if (L == 1) "ldm" else "stm"}$c$suffix r$rnA${if (W == 1) "!" else ""}, {${regList(list)}}"
        }
        // 单数据传送
        if (bits27_25 == 0b010) {
            val I = (w ushr 25) and 1
            val P = (w ushr 24) and 1
            val U = (w ushr 23) and 1
            val B = (w ushr 22) and 1
            val W = (w ushr 21) and 1
            val L = (w ushr 20) and 1
            val rnA = (w ushr 16) and 0xF
            val rt = (w ushr 12) and 0xF
            val nm = (if (L == 1) "ldr" else "str") + (if (B == 1) "b" else "")
            if (I == 0) {
                val off = (w and 0xFFF).toLong()
                val sign = if (U == 0) "-" else ""
                val addr = when {
                    P == 1 -> if (off == 0L) "[r$rnA]" else "[r$rnA, #$sign${numU(off.toInt())}]"
                    else -> "[r$rnA], #$sign${numU(off.toInt())}"
                }
                val wb = if (P == 1 && W == 1) "!" else ""
                val tail = if (P == 1) wb else ", #$sign${numU(off.toInt())}"
                val head = if (P == 1) addr else "[r$rnA]"
                return "$nm$c r$rt, $head" + tail
            }
            if ((w ushr 4) and 1 != 0) return null
            val rmA = w and 0xF
            val st = (w ushr 5) and 3
            val sa = (w ushr 7) and 0x1F
            val sh = when {
                st == 0 && sa == 0 -> ""
                st == 0 -> ", lsl #$sa"
                st == 1 -> ", lsr #${if (sa == 0) 32 else sa}"
                st == 2 -> ", asr #${if (sa == 0) 32 else sa}"
                else -> if (sa == 0) ", rrx" else ", ror #$sa"
            }
            val sign = if (U == 0) "-" else ""
            return if (P == 1) "$nm$c r$rt, [r$rnA, $sign${rOf('r', rmA)}$sh]" + (if (W == 1) "!" else "")
            else "$nm$c r$rt, [r$rnA], $sign${rOf('r', rmA)}$sh"
        }
        // BLX reg / CLZ / REV 系列
        if ((w and 0x0FFFFFF0) == 0x012FFF30) return "blx$c ${rOf('r', w and 0xF)}"
        if ((w and 0x0FFF0FF0) == 0x016F0F10) return "clz$c r${(w ushr 12) and 0xF}, ${rOf('r', w and 0xF)}"
        if ((w and 0x0FFF0FF0) == 0x06BF0F30) return "rev$c r${(w ushr 12) and 0xF}, ${rOf('r', w and 0xF)}"
        if ((w and 0x0FFF0FF0) == 0x06BF0FB0) return "rev16$c r${(w ushr 12) and 0xF}, ${rOf('r', w and 0xF)}"
        if ((w and 0x0FFF0FF0) == 0x06FF0F30) return "rbit$c r${(w ushr 12) and 0xF}, ${rOf('r', w and 0xF)}"
        if ((w and 0x0FFF0FF0) == 0x06FF0FB0) return "revsh$c r${(w ushr 12) and 0xF}, ${rOf('r', w and 0xF)}"
        // 数据处理
        if (bits27_25 == 0b001 || bits27_25 == 0b000) {
            // 半字 / 双字 / 有符号字节传送
            if (bits27_25 == 0b000 && ((w ushr 7) and 1) == 1 && ((w ushr 4) and 1) == 1 && ((w ushr 5) and 3) != 0) {
                val P = (w ushr 24) and 1
                val U = (w ushr 23) and 1
                val II = (w ushr 22) and 1
                val W = (w ushr 21) and 1
                val L = (w ushr 20) and 1
                val rnA = (w ushr 16) and 0xF
                val rt = (w ushr 12) and 0xF
                val op2 = (w ushr 5) and 3
                val isDouble = op2 >= 2 && L == 0
                val nm = when (op2) {
                    1 -> if (L == 1) "ldrh" else "strh"
                    2 -> if (isDouble) "ldrd" else "ldrsb"
                    3 -> if (isDouble) "strd" else "ldrsh"
                    else -> return null
                }
                if (isDouble && (rt and 1) == 1) return null
                val regPart = if (isDouble) "r$rt, r${rt + 1}" else "r$rt"
                if (II == 0) {
                    if ((w ushr 8) and 0xF != 0) return null
                    val rmA = w and 0xF
                    val sign = if (U == 0) "-" else ""
                    return if (P == 1) "$nm$c $regPart, [r$rnA, $sign${rOf('r', rmA)}]" + (if (W == 1) "!" else "")
                    else "$nm$c $regPart, [r$rnA], $sign${rOf('r', rmA)}"
                }
                val off = ((((w ushr 8) and 0xF) shl 4) or (w and 0xF)).toLong()
                val sign = if (U == 0) "-" else ""
                val addr = when {
                    P == 1 -> if (off == 0L) "[r$rnA]" else "[r$rnA, #$sign${numU(off.toInt())}]"
                    else -> "[r$rnA]"
                }
                val tail = if (P == 1) (if (W == 1) "!" else "") else ", #$sign${numU(off.toInt())}"
                return "$nm$c $regPart, $addr$tail"
            }
            val opcode = (w ushr 21) and 0xF
            val S = (w ushr 20) and 1
            val rnA = (w ushr 16) and 0xF
            val rdA = (w ushr 12) and 0xF
            val I = (w ushr 25) and 1
            // MUL / MLA
            if (bits27_25 == 0b000 && ((w ushr 4) and 0xF) == 0x9) {
                val rsA = (w ushr 8) and 0xF
                val rmA = w and 0xF
                if (opcode == 0b0000) return "mul$c${if (S == 1) "s" else ""} r$rdA, r$rmA, r$rsA"
                if (opcode == 0b0001) return "mla$c${if (S == 1) "s" else ""} r$rdA, r$rmA, r$rsA, r$rnA"
                return null
            }
            // 长乘 UMULL / UMLAL / SMULL / SMLAL
            if (bits27_25 == 0b000 && ((w ushr 23) and 0x1F) == 0b00001 && ((w ushr 4) and 0xF) == 0x9) {
                val signed = (w ushr 22) and 1
                val acc = (w ushr 21) and 1
                // 位定义：bit22=S（1 有符号），bit21=A（1 累加）
                val rdLo = (w ushr 12) and 0xF
                val rdHi = (w ushr 16) and 0xF
                val rmA = w and 0xF
                val rsA = (w ushr 8) and 0xF
                val nm = if (signed == 0) (if (acc == 0) "umull" else "umlal") else (if (acc == 0) "smull" else "smlal")
                return "$nm$c${if (S == 1) "s" else ""} r$rdLo, r$rdHi, r$rmA, r$rsA"
            }
            // 乘法类其它编码（mls 等）不覆盖
            if (bits27_25 == 0b000 && ((w ushr 4) and 0xF) == 0x9) return null
            // MOVW / MOVT
            if (bits27_25 == 0b001 && (w and 0x0FF00000) == 0x03000000) {
                val imm16 = (((w ushr 16) and 0xF) shl 12) or (w and 0xFFF)
                return "movw$c r$rdA, #${numU(imm16)}"
            }
            if (bits27_25 == 0b001 && (w and 0x0FF00000) == 0x03400000) {
                val imm16 = (((w ushr 16) and 0xF) shl 12) or (w and 0xFFF)
                return "movt$c r$rdA, #${numU(imm16)}"
            }
            val nm = when (opcode) {
                0 -> "and"; 1 -> "eor"; 2 -> "sub"; 3 -> "rsb"; 4 -> "add"; 5 -> "adc"; 6 -> "sbc"; 7 -> "rsc"
                8 -> "tst"; 9 -> "teq"; 10 -> "cmp"; 11 -> "cmn"; 12 -> "orr"; 13 -> "mov"; 14 -> "bic"; else -> "mvn"
            }
            val isTest = opcode in 8..11
            val isMove = opcode == 13 || opcode == 15
            val sSuffix = if (S == 1 && !isTest) "s" else ""
            val mnem = "$nm$sSuffix$c"
            if (I == 1) {
                val imm12 = (w and 0xFFF).toLong()
                val rot = ((w ushr 8) and 0xF) * 2
                val v = if (rot == 0) imm12 else {
                    val x = imm12 and 0xFFFFFFFFL
                    ((x ushr rot) or (x shl (32 - rot))) and 0xFFFFFFFFL
                }
                return when {
                    isTest -> "$mnem r$rnA, #${num(v)}"
                    isMove -> "$mnem r$rdA, #${num(v)}"
                    else -> "$mnem r$rdA, r$rnA, #${num(v)}"
                }
            }
            val rmA = w and 0xF
            val shiftS: String
            if (((w ushr 4) and 1) == 1) {
                if (((w ushr 7) and 1) == 1) return null
                val rsA = (w ushr 8) and 0xF
                val st = (w ushr 5) and 3
                shiftS = ", ${when (st) { 0 -> "lsl"; 1 -> "lsr"; 2 -> "asr"; else -> "ror" }} r$rsA"
            } else {
                val imm5 = (w ushr 7) and 0x1F
                val st = (w ushr 5) and 3
                shiftS = when {
                    imm5 == 0 && st == 0 -> ""
                    st == 0 -> ", lsl #$imm5"
                    st == 1 -> ", lsr #${if (imm5 == 0) 32 else imm5}"
                    st == 2 -> ", asr #${if (imm5 == 0) 32 else imm5}"
                    else -> if (imm5 == 0) ", rrx" else ", ror #$imm5"
                }
            }
            val op2 = "r$rmA$shiftS"
            return when {
                isTest -> "$mnem r$rnA, $op2"
                isMove -> "$mnem r$rdA, $op2"
                else -> "$mnem r$rdA, r$rnA, $op2"
            }
        }
        // BX / BLX 寄存器
        if ((w and 0x0FFFFFF0) == 0x012FFF10) return "bx$c ${rOf('r', w and 0xF)}"
        if ((w and 0x0FFFFFF0) == 0x012FFF30) return "blx$c ${rOf('r', w and 0xF)}"
        // SVC
        if (bits27_25 == 0b111 && ((w ushr 24) and 0xF) == 0xF) return "svc$c #${w and 0xFFFFFF}"
        // NOP 等提示
        if ((w and 0x0FFFFFFF) == 0x0320F000) return "nop$c"
        if ((w and 0x0FFFFFFF) == 0x0320F001) return "yield$c"
        if ((w and 0x0FFFFFFF) == 0x0320F002) return "wfe$c"
        if ((w and 0x0FFFFFFF) == 0x0320F003) return "wfi$c"
        if ((w and 0x0FFFFFFF) == 0x0320F004) return "sev$c"
        return null
    }

    private fun rOf(prefix: Char, n: Int): String = if (n == 13) "sp" else if (n == 14) "lr" else if (n == 15) "pc" else "$prefix$n"

    private fun regList(mask: Int): String {
        val parts = ArrayList<String>()
        var i = 0
        while (i < 16) {
            if (mask and (1 shl i) == 0) { i++; continue }
            parts.add(rOf('r', i))
            i++
        }
        return parts.joinToString(", ")
    }

    // ==================== Thumb ====================

    fun decodeThumb16(hw: Int, pc: Long): String? {
        val top = hw ushr 11
        val rd = hw and 7
        val rn = (hw ushr 3) and 7
        // 0x4400-0x47FF：高区寄存器运算 / BX / BLX
        if ((hw and 0xFF87) == 0x4700) return "bx ${rOf('r', (hw ushr 3) and 0xF)}"
        if ((hw and 0xFF87) == 0x4780) return "blx ${rOf('r', (hw ushr 3) and 0xF)}"
        if ((hw and 0xFC00) == 0x4400) {
            val op = (hw ushr 8) and 3
            val h1 = (hw ushr 7) and 1
            val h2 = (hw ushr 6) and 1
            val rm = ((hw ushr 3) and 7) or (h2 shl 3)
            val rd2 = (hw and 7) or (h1 shl 3)
            return when (op) {
                0 -> "add ${rOf('r', rd2)}, ${rOf('r', rm)}"
                1 -> "cmp ${rOf('r', rd2)}, ${rOf('r', rm)}"
                2 -> "mov ${rOf('r', rd2)}, ${rOf('r', rm)}"
                else -> return null
            }
        }
        return when (top) {
            0b00000, 0b00001, 0b00010 -> {
                val imm5 = (hw ushr 6) and 0x1F
                when (top) {
                    0b00000 -> if (imm5 == 0) "movs r$rd, r$rn" else "lsls r$rd, r$rn, #$imm5"
                    0b00001 -> "lsrs r$rd, r$rn, #${if (imm5 == 0) 32 else imm5}"
                    else -> "asrs r$rd, r$rn, #${if (imm5 == 0) 32 else imm5}"
                }
            }
            0b00011 -> {
                val sub = (hw ushr 9) and 1
                if ((hw ushr 10) and 1 == 0) {
                    val rm2 = (hw ushr 6) and 7
                    "${if (sub == 0) "adds" else "subs"} r$rd, r$rn, r$rm2"
                } else {
                    val imm3 = (hw ushr 6) and 7
                    "${if (sub == 0) "adds" else "subs"} r$rd, r$rn, #$imm3"
                }
            }
            0b00100 -> "movs r${(hw ushr 8) and 7}, #${hw and 0xFF}"
            0b00101 -> "cmp r${(hw ushr 8) and 7}, #${hw and 0xFF}"
            0b00110 -> "adds r${(hw ushr 8) and 7}, #${hw and 0xFF}"
            0b00111 -> "subs r${(hw ushr 8) and 7}, #${hw and 0xFF}"
            0b01000 -> {
                val rd2 = (hw ushr 8) and 7
                val rm2 = hw and 7
                val op = (hw ushr 6) and 0xF
                when (op) {
                    0 -> "ands r$rd2, r$rm2"
                    1 -> "eors r$rd2, r$rm2"
                    2 -> "lsls r$rd2, r$rm2"
                    3 -> "lsrs r$rd2, r$rm2"
                    4 -> "asrs r$rd2, r$rm2"
                    5 -> "adcs r$rd2, r$rm2"
                    6 -> "sbcs r$rd2, r$rm2"
                    7 -> "rors r$rd2, r$rm2"
                    8 -> "tst r$rd2, r$rm2"
                    9 -> "rsbs r$rd2, r$rm2, #0"
                    10 -> "cmp r$rd2, r$rm2"
                    11 -> "cmn r$rd2, r$rm2"
                    12 -> "orrs r$rd2, r$rm2"
                    13 -> "muls r$rd2, r$rm2"
                    14 -> "bics r$rd2, r$rm2"
                    else -> "mvns r$rd2, r$rm2"
                }
            }
            0b01001 -> "ldr r${(hw ushr 8) and 7}, [pc, #${(hw and 0xFF) * 4}]"
            0b01010, 0b01011 -> {
                val op = (hw ushr 9) and 7
                val rt = hw and 7
                val rn2 = (hw ushr 3) and 7
                val rm2 = (hw ushr 6) and 7
                val nm = when (op) {
                    0 -> "str"; 1 -> "strh"; 2 -> "strb"; 3 -> "ldrsb"
                    4 -> "ldr"; 5 -> "ldrh"; 6 -> "ldrb"; else -> "ldrsh"
                }
                "$nm r$rt, [r$rn2, r$rm2]"
            }
            0b01100 -> "str r${hw and 7}, [r$rn, #${((hw ushr 6) and 0x1F) * 4}]"
            0b01101 -> "ldr r${hw and 7}, [r$rn, #${((hw ushr 6) and 0x1F) * 4}]"
            0b01110 -> "strb r${hw and 7}, [r$rn, #${(hw ushr 6) and 0x1F}]"
            0b01111 -> "ldrb r${hw and 7}, [r$rn, #${(hw ushr 6) and 0x1F}]"
            0b10000 -> "strh r${hw and 7}, [r$rn, #${((hw ushr 6) and 0x1F) * 2}]"
            0b10001 -> "ldrh r${hw and 7}, [r$rn, #${((hw ushr 6) and 0x1F) * 2}]"
            0b10010 -> "str r${hw and 7}, [sp, #${(hw and 0xFF) * 4}]"
            0b10011 -> "ldr r${hw and 7}, [sp, #${(hw and 0xFF) * 4}]"
            0b10100 -> "add r${(hw ushr 8) and 7}, pc, #${(hw and 0xFF) * 4}"
            0b10101 -> "add r${(hw ushr 8) and 7}, sp, #${(hw and 0xFF) * 4}"
            0b10110, 0b10111 -> decodeThumb16Misc(hw, pc)
            0b11000 -> {
                val rn2 = (hw ushr 8) and 7
                val list = hw and 0xFF
                if (list == 0) return null
                "stm r$rn2!, {${regList8(list)}}"
            }
            0b11001 -> {
                val rn2 = (hw ushr 8) and 7
                val list = hw and 0xFF
                if (list == 0) return null
                if (rn2 == 13) "pop {${regList8(list)}}"
                else "ldm r$rn2${if (list and (1 shl rn2) == 0) "!" else ""}, {${regList8(list)}}"
            }
            0b11010, 0b11011 -> {
                val sub = (hw ushr 8) and 0xF
                if (sub == 0xF) return "svc #${hw and 0xFF}"
                if (sub == 0xE) return if (top == 0b11011) "udf #${hw and 0xFF}" else null
                val imm = sext(hw and 0xFF, 8)
                "b${ARM_CONDS[sub]} ${tgt(pc + 4 + (imm shl 1))}"
            }
            0b11100 -> {
                val imm = sext(hw and 0x7FF, 11)
                "b ${tgt(pc + 4 + (imm shl 1))}"
            }
            else -> null // 11101/11110/11111 属 32 位 Thumb-2
        }
    }

    private fun regList8(mask: Int): String {
        val parts = ArrayList<String>()
        for (i in 0 until 16) if (mask and (1 shl i) != 0) parts.add(rOf('r', i))
        return parts.joinToString(", ")
    }

    private fun decodeThumb16Misc(hw: Int, pc: Long): String? {
        val rd = hw and 7
        val rn = (hw ushr 3) and 7
        if ((hw and 0xFF00) == 0xB000) return "add sp, #${(hw and 0x7F) * 4}"
        if ((hw and 0xFF00) == 0xB080) return "sub sp, #${(hw and 0x7F) * 4}"
        if ((hw and 0xFE00) == 0xB400) return "push {${regList8((hw and 0xFF) or (if (hw and 0x100 != 0) 0x4000 else 0))}}"
        if ((hw and 0xFE00) == 0xBC00) return "pop {${regList8((hw and 0xFF) or (if (hw and 0x100 != 0) 0x8000 else 0))}}"
        if ((hw and 0xFF00) == 0xB200) return "sxth r$rd, r$rn"
        if ((hw and 0xFF00) == 0xB240) return "sxtb r$rd, r$rn"
        if ((hw and 0xFF00) == 0xB280) return "uxth r$rd, r$rn"
        if ((hw and 0xFF00) == 0xB2C0) return "uxtb r$rd, r$rn"
        if ((hw and 0xFF00) == 0xBA00) return "rev r$rd, r$rn"
        if ((hw and 0xFF00) == 0xBA40) return "rev16 r$rd, r$rn"
        if ((hw and 0xFF00) == 0xBAC0) return "revsh r$rd, r$rn"
        if ((hw and 0xFF00) == 0xBF00) {
            val imm8 = hw and 0xFF
            return when {
                imm8 == 0x00 -> "nop"
                imm8 == 0x10 -> "yield"
                imm8 == 0x20 -> "wfe"
                imm8 == 0x30 -> "wfi"
                imm8 == 0x40 -> "sev"
                (imm8 ushr 4) == 0xF -> null
                else -> {
                    val fc = (imm8 ushr 4) and 0xF
                    val mask = imm8 and 0xF
                    if (mask == 0) return null
                    var low = 0
                    while (low < 4 && ((mask ushr low) and 1) == 0) low++
                    val sb = StringBuilder("it")
                    val flip = (fc and 1) == 1
                    var bit = 3
                    while (bit > low) {
                        val isE = (((mask ushr bit) and 1) == 1) xor flip
                        sb.append(if (isE) 'e' else 't')
                        bit--
                    }
                    "$sb ${ARM_CONDS[fc]}"
                }
            }
        }
        if ((hw and 0xFF00) == 0xDE00) return "udf #${hw and 0xFF}"
        if ((hw and 0xFF00) == 0xBE00) return "bkpt #${hw and 0xFF}"
        // CBZ / CBNZ
        if ((hw and 0xF500) == 0xB100) {
            val op = (hw ushr 11) and 1
            val i = (hw ushr 9) and 1
            val imm5 = (hw ushr 3) and 0x1F
            val off = ((i shl 6) or (imm5 shl 1))
            val rnA = rOf('r', hw and 7)
            return "${if (op == 0) "cbz" else "cbnz"} $rnA, ${tgt(pc + 4 + off)}"
        }
        // BX / BLX 寄存器
        if ((hw and 0xFF87) == 0x4700) return "bx ${rOf('r', (hw ushr 3) and 0xF)}"
        if ((hw and 0xFF87) == 0x4780) return "blx ${rOf('r', (hw ushr 3) and 0xF)}"
        // 高区寄存器操作
        if ((hw and 0xFC00) == 0x4400) {
            val op = (hw ushr 8) and 3
            val h1 = (hw ushr 7) and 1
            val h2 = (hw ushr 6) and 1
            val rm = ((hw ushr 3) and 7) or (h2 shl 3)
            val rd2 = rd or (h1 shl 3)
            return when (op) {
                0 -> "add r$rd2, r$rm"
                1 -> "cmp r$rd2, r$rm"
                2 -> "mov r$rd2, r$rm"
                else -> null
            }
        }
        return null
    }

    /** Thumb-2 32 位编码：覆盖 B/B<cond>.W/BL/BLX 与 MOVW/MOVT（其余返回 null → .inst.w）。 */
    fun decodeThumb32(hw0: Int, hw1: Int, pc: Long): String? {
        if ((hw0 and 0xF800) == 0xF000) {
            val S = (hw0 ushr 10) and 1
            val J1 = (hw1 ushr 13) and 1
            val J2 = (hw1 ushr 11) and 1
            val I1 = 1 - (J1 xor S)
            val I2 = 1 - (J2 xor S)
            val kind = hw1 and 0xD000
            return when (kind) {
                0xD000, 0xC000 -> {
                    val imm = (S shl 24) or (I1 shl 23) or (I2 shl 22) or
                        ((hw0 and 0x3FF) shl 12) or ((hw1 and 0x7FF) shl 1)
                    val off = sext(imm, 25)
                    if (kind == 0xD000) "bl ${tgt(pc + 4 + off)}"
                    else "blx ${tgt(((pc + 4) and -4L) + off)}"
                }
                0x9000 -> {
                    val imm = (S shl 24) or (I1 shl 23) or (I2 shl 22) or
                        ((hw0 and 0x3FF) shl 12) or ((hw1 and 0x7FF) shl 1)
                    val off = sext(imm, 25)
                    "b.w ${tgt(pc + 4 + off)}"
                }
                0x8000 -> {
                    val cond = (hw0 ushr 6) and 0xF
                    val imm6 = hw0 and 0x3F
                    val imm = (S shl 20) or (I1 shl 19) or (I2 shl 18) or (imm6 shl 12) or ((hw1 and 0x7FF) shl 1)
                    val off = sext(imm, 21)
                    "b${ARM_CONDS[cond]}.w ${tgt(pc + 4 + off)}"
                }
                else -> null
            }
        }
        // MOVW / MOVT
        if ((hw0 and 0xFBF0) == 0xF240 && (hw1 and 0x8000) == 0) {
            val rd = (hw1 ushr 8) and 0xF
            val imm = movImm16(hw0, hw1)
            return "movw r$rd, #${numU(imm)}"
        }
        if ((hw0 and 0xFBF0) == 0xF2C0 && (hw1 and 0x8000) == 0) {
            val rd = (hw1 ushr 8) and 0xF
            val imm = movImm16(hw0, hw1)
            return "movt r$rd, #${numU(imm)}"
        }
        return null
    }

    private fun movImm16(hw0: Int, hw1: Int): Int {
        val i = (hw0 ushr 10) and 1
        val imm3 = (hw0 ushr 12) and 7
        val imm4 = hw0 and 0xF
        val imm8 = hw1 and 0xFF
        return (imm4 shl 12) or (i shl 11) or (imm3 shl 8) or imm8
    }
}
