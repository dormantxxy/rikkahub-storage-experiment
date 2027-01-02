package me.rerere.rikkahub.data.localtools.reverse

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/**
 * APK 重打包器：读原 APK 的 ZIP 条目 → 替换被修改的条目 → 生成 ZIP（stored/deflate 策略）→ V1 + V2 签名。
 */
object ApkPackager {

    /** 统计已写字节数，用于 STORED 条目的 4 字节对齐计算（Android 安装强制要求）。 */
    private class CountingStream(out: java.io.OutputStream) : java.io.FilterOutputStream(out) {
        var count = 0L
            private set

        override fun write(b: Int) {
            out.write(b)
            count++
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            out.write(b, off, len)
            count += len
        }
    }

    /**
     * 计算 STORED 条目的 zipalign extra 字段，使数据起点落在 [align] 字节边界。
     * 结构：id(0xD935,2B) + size(2B) + payload(size)，总长 extraLen >= 4。
     * 条件：(written + 30 + nameLen + extraLen) % align == 0。
     */
    private fun alignExtra(written: Long, name: String, align: Int): ByteArray {
        val base = written + 30 + name.toByteArray(Charsets.UTF_8).size
        val pad = (align - (base % align).toInt()) % align
        if (pad == 0) return ByteArray(0)
        var extraLen = pad
        while (extraLen < 4) extraLen += align
        val extra = ByteArray(extraLen)
        extra[0] = 0x35.toByte()   // 0xD935 = zipalign Android 扩展 id
        extra[1] = 0xD9.toByte()
        val sz = extraLen - 4
        extra[2] = (sz and 0xFF).toByte()
        extra[3] = ((sz ushr 8) and 0xFF).toByte()
        return extra
    }

    /** 该条目需要的对齐字节数：resources.arsc 4 字节，未压缩 .so 16384 字节（同时满足 4KB 与 16KB 页大小设备），其它 1。 */
    private fun alignOf(name: String, stored: Boolean): Int = when {
        name == "resources.arsc" && stored -> 4
        name.endsWith(".so", ignoreCase = true) && stored -> 16384
        else -> 1
    }

    class BuildResult(val apkBytes: ByteArray, val entryCount: Int, val signedV1: Boolean, val signedV2: Boolean, val signedV3: Boolean = false, val scheme: ApkSigner.SignatureScheme? = null, val outSize: Long = apkBytes.size.toLong())

    /** 读取 ZIP 全部条目（保序） */
    /**
     * 读 APK 条目。filter 非空时只解压命中的条目——APK 全量解压会占几十 MB 内存并触发频繁 GC，
     * 导致 UI 卡顿，所以只读需要的条目。
     */
    fun readEntries(apkPath: String, filter: (String) -> Boolean = { true }): LinkedHashMap<String, ByteArray> {
        val map = LinkedHashMap<String, ByteArray>()
        ZipFile(apkPath).use { zf ->
            val en = zf.entries()
            while (en.hasMoreElements()) {
                val e = en.nextElement()
                if (e.isDirectory) continue
                if (!filter(e.name)) continue
                map[e.name] = zf.getInputStream(e).readBytes()
            }
        }
        return map
    }

    /** 只列条目名，不解压内容（用于 apk_open 的条目统计、签名检测）。 */
    fun listEntryNames(apkPath: String): List<String> {
        val out = ArrayList<String>()
        ZipFile(apkPath).use { zf ->
            val en = zf.entries()
            while (en.hasMoreElements()) {
                val e = en.nextElement()
                if (!e.isDirectory) out.add(e.name)
            }
        }
        return out
    }

    /** 按名读单个条目，不存在返回 null。 */
    fun readEntry(apkPath: String, name: String): ByteArray? {
        ZipFile(apkPath).use { zf ->
            val e = zf.getEntry(name) ?: return null
            return zf.getInputStream(e).readBytes()
        }
    }

    /**
     * 只读条目开头的 [maxBytes] 字节（解压后），用于预览大条目。
     * 读一个 50MB 的 lib.so 整块进堆没意义，预览只需要开头那点。
     */
    fun readEntryHead(apkPath: String, name: String, maxBytes: Int): Pair<ByteArray, Long>? {
        ZipFile(apkPath).use { zf ->
            val e = zf.getEntry(name) ?: return null
            val out = java.io.ByteArrayOutputStream(minOf(maxBytes, 8192))
            val buf = ByteArray(1 shl 14)
            var total = 0L
            zf.getInputStream(e).use { ins ->
                while (true) {
                    val n = ins.read(buf)
                    if (n <= 0) break
                    total += n
                    val room = maxBytes - out.size()
                    if (room > 0) out.write(buf, 0, minOf(n, room))
                    // 已经拿够预览又知道了总量，继续读完只为统计大小会白耗 CPU，
                    // 用 entry.size（未压缩大小）更准
                    if (out.size() >= maxBytes) { total = maxOf(total, e.size); break }
                }
            }
            return out.toByteArray() to total
        }
    }

    /**
     * 重新打包并签名。
     * @param origEntries 原始条目（保序）
     * @param replacements 需要替换/新增的条目（name -> bytes）
     * @param removed 需要删除的条目名
     * @param signer 签名密钥（null 表示不签名）
     * @param storeExts 这些扩展名的条目使用 STORED（不压缩），如 resources.arsc 必须 stored 才能 V2 校验通过（Android 11+）
     */
    fun repackage(
        origEntries: Map<String, ByteArray>,
        replacements: Map<String, ByteArray> = emptyMap(),
        removed: Set<String> = emptySet(),
        signer: ApkSigner.SignerInfo? = null,
        scheme: ApkSigner.SignatureScheme = ApkSigner.SignatureScheme.V1_V2_V3,
        // 只有 resources.arsc 必须 STORED（Android 11+ V2 校验要求），dex/so 必须 DEFLATED，否则 APK 体积暴涨一倍
        storeExts: Set<String> = setOf("arsc"),
    ): BuildResult {
        // 合并条目
        val merged = LinkedHashMap<String, ByteArray>()
        for ((name, data) in origEntries) {
            if (name in removed) continue
            if (name.startsWith("META-INF/") && (name.endsWith(".SF") || name.endsWith(".RSA") || name.endsWith(".DSA") || name.endsWith(".EC") || name == "META-INF/MANIFEST.MF")) continue
            merged[name] = replacements[name] ?: data
        }
        for ((name, data) in replacements) if (name !in merged) merged[name] = data

        // 生成 V1 签名文件
        val v1 = if (signer != null && scheme.v1) ApkSigner.v1Files(merged.toList(), signer, scheme) else emptyMap()

        // 写 ZIP（保持顺序：先原条目，再 v1 签名文件）
        val zipOut = ByteArrayOutputStream()
        ZipOutputStream(zipOut).use { zos ->
            fun writeEntry(name: String, data: ByteArray) {
                val entry = ZipEntry(name)
                val ext = name.substringAfterLast('.', "").lowercase()
                if (ext in storeExts) {
                    entry.method = ZipEntry.STORED
                    entry.size = data.size.toLong()
                    entry.compressedSize = data.size.toLong()
                    entry.crc = CRC32().also { it.update(data) }.value
                } else {
                    entry.method = ZipEntry.DEFLATED
                }
                zos.putNextEntry(entry)
                zos.write(data)
                zos.closeEntry()
            }
            // resources.arsc 必须放在第一个（Android 要求：resources.arsc 不压缩且对齐）——为简单起见保持原顺序即可，但需 stored
            for ((name, data) in merged) writeEntry(name, data)
            for ((name, data) in v1) writeEntry(name, data)
        }
        val unsignedApk = zipOut.toByteArray()
        val finalApk = if (signer != null) ApkSigner.sign(unsignedApk, signer, scheme) else unsignedApk
        return BuildResult(
            apkBytes = finalApk,
            entryCount = merged.size + v1.size,
            signedV1 = signer != null && scheme.v1,
            signedV2 = signer != null && scheme.v2,
            signedV3 = signer != null && scheme.v3,
            scheme = if (signer != null) scheme else null,
        )
    }

    /** 端到端：读 APK、替换条目、签名、写文件 */
    fun buildSignedApk(
        srcApkPath: String, outApkPath: String,
        replacements: Map<String, ByteArray> = emptyMap(),
        removed: Set<String> = emptySet(),
        signer: ApkSigner.SignerInfo? = null,
        scheme: ApkSigner.SignatureScheme = ApkSigner.SignatureScheme.V1_V2_V3,
    ): BuildResult {
        val orig = readEntries(srcApkPath)
        val result = repackage(orig, replacements, removed, signer, scheme)
        File(outApkPath).writeBytes(result.apkBytes)
        return result
    }

    /**
     * 端到端流式重打包：边读原 APK 边写临时 ZIP，逐个条目算 SHA-256（不把条目内容留在内存），
     * 写完再追加 V1 三件套，最后流式签名到 outApkPath。
     *
     * 与 [buildSignedApk] 的区别：峰值内存恒定为 64KB 级缓冲 + 用户改动的条目，
     * 200MB 的 APK 也不会因为「全量条目 + 完整 ZIP + beforeCd + out」四份大数组同时驻留而 OOM。
     */
    fun buildSignedApkToFile(
        srcApkPath: String, outApkPath: String,
        replacements: Map<String, ByteArray> = emptyMap(),
        removed: Set<String> = emptySet(),
        signer: ApkSigner.SignerInfo? = null,
        scheme: ApkSigner.SignatureScheme = ApkSigner.SignatureScheme.V1_V2_V3,
        storeExts: Set<String> = setOf("arsc"),
    ): BuildResult {
        val src = File(srcApkPath)
        val out = File(outApkPath)
        out.parentFile?.mkdirs()
        // 临时 ZIP 放输出同目录，避免跨分区拷贝；签名完成即删除
        val tmpZip = File(out.parentFile ?: File("."), ".tmp-${out.name}.zip")
        val digests = LinkedHashMap<String, String>()   // name -> SHA-256 base64，V1 用
        var entryCount = 0

        // 原 APK 内每个条目的压缩方式：保留原 method（extractNativeLibs=false 的 so 是 STORED，
        // 必须继续保持 STORED + 4096 对齐，否则安装后 dlopen failed / not page aligned）。
        val origMethods = HashMap<String, Int>()
        ZipFile(srcApkPath).use { zf ->
            val en = zf.entries()
            while (en.hasMoreElements()) {
                val e = en.nextElement()
                if (!e.isDirectory) origMethods[e.name] = e.method
            }
        }
        fun shouldStore(name: String): Boolean {
            val ext = name.substringAfterLast('.', "").lowercase()
            if (ext in storeExts) return true
            val orig = origMethods[name]
            if (orig == ZipEntry.STORED) return true
            // 新增/替换的 resources.arsc 必须 STORED
            return name == "resources.arsc"
        }

        // 内存里已有完整字节的条目（用户替换的内容、arsc、V1 三件套、需 STORED 的原条目）走这里。
        // STORED 必须带 crc/size，否则 ZipOutputStream 直接抛异常。
        fun writeBytes(zos: ZipOutputStream, cs: CountingStream, name: String, data: ByteArray) {
            val entry = ZipEntry(name)
            val stored = shouldStore(name)
            if (stored) {
                entry.method = ZipEntry.STORED
                entry.size = data.size.toLong()
                entry.compressedSize = data.size.toLong()
                entry.crc = CRC32().also { it.update(data) }.value
                val align = alignOf(name, true)
                if (align > 1) {
                    val extra = alignExtra(cs.count, name, align)
                    if (extra.isNotEmpty()) entry.extra = extra
                }
            } else {
                entry.method = ZipEntry.DEFLATED
            }
            zos.putNextEntry(entry)
            zos.write(data)
            zos.closeEntry()
        }

        try {
            ZipFile(srcApkPath).use { zf ->
                // 计数流必须在缓冲层之上（zos 正下方）：被缓冲挡住的话 cs.count 会滞后，
                // 算出来的对齐偏移就是错的。顺序：zos -> cs -> Buffered -> File
                val cs = CountingStream(java.io.BufferedOutputStream(FileOutputStream(tmpZip), 1 shl 16))
                ZipOutputStream(cs).use { zos ->
                    // 原条目（保序），跳过 removed 与旧 META-INF 签名文件
                    val en = zf.entries()
                    val written = HashSet<String>()
                    while (en.hasMoreElements()) {
                        val e = en.nextElement()
                        if (e.isDirectory) continue
                        val name = e.name
                        if (name in removed) continue
                        if (name.startsWith("META-INF/") && (name.endsWith(".SF") || name.endsWith(".RSA") || name.endsWith(".DSA") || name.endsWith(".EC") || name == "META-INF/MANIFEST.MF")) continue
                        written.add(name)
                        val repl = replacements[name]
                        if (repl != null) {
                            writeBytes(zos, cs, name, repl)
                            digests[name] = b64Sha256(repl)
                        } else {
                            if (shouldStore(name)) {
                                val bytes = zf.getInputStream(e).use { it.readBytes() }
                                writeBytes(zos, cs, name, bytes)
                                digests[name] = b64Sha256(bytes)
                            } else {
                                // 流式拷贝 + 边算摘要，条目内容不进堆
                                val entry = ZipEntry(name).also { it.method = ZipEntry.DEFLATED }
                                zos.putNextEntry(entry)
                                val md = MessageDigest.getInstance("SHA-256")
                                val buf = ByteArray(1 shl 16)
                                zf.getInputStream(e).use { ins ->
                                    while (true) {
                                        val n = ins.read(buf)
                                        if (n <= 0) break
                                        md.update(buf, 0, n)
                                        zos.write(buf, 0, n)
                                    }
                                }
                                zos.closeEntry()
                                digests[name] = b64(md.digest())
                            }
                        }
                        entryCount++
                    }
                    // 新增条目
                    for ((name, data) in replacements) {
                        if (name in written) continue
                        writeBytes(zos, cs, name, data)
                        digests[name] = b64Sha256(data)
                        entryCount++
                    }
                    // V1 三件套追加在最后（ZIP 允许，Android 认可）
                    if (signer != null && scheme.v1) {
                        val v1 = ApkSigner.v1FilesFromDigests(digests, signer, scheme)
                        for ((name, data) in v1) {
                            writeBytes(zos, cs, name, data)
                            entryCount++
                        }
                    }
                }
            }
            // 流式签名
            if (signer != null) {
                ApkSigner.signFile(tmpZip, out, signer, scheme)
            } else {
                tmpZip.inputStream().use { i -> out.outputStream().use { o -> i.copyTo(o, 1 shl 16) } }
            }
        } finally {
            runCatching { tmpZip.delete() }
        }
        return BuildResult(
            apkBytes = ByteArray(0),
            entryCount = entryCount,
            signedV1 = signer != null && scheme.v1,
            signedV2 = signer != null && scheme.v2,
            signedV3 = signer != null && scheme.v3,
            scheme = if (signer != null) scheme else null,
            outSize = out.length(),
        )
    }

    private fun b64(b: ByteArray) = java.util.Base64.getEncoder().encodeToString(b)
    private fun b64Sha256(data: ByteArray) = b64(MessageDigest.getInstance("SHA-256").digest(data))
}
