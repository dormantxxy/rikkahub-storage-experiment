package me.rerere.rikkahub.data.localtools.reverse

import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/**
 * APK 重打包器：读原 APK 的 ZIP 条目 → 替换被修改的条目 → 生成 ZIP（stored/deflate 策略）→ V1 + V2 签名。
 */
object ApkPackager {

    class BuildResult(val apkBytes: ByteArray, val entryCount: Int, val signedV1: Boolean, val signedV2: Boolean, val signedV3: Boolean = false, val scheme: ApkSigner.SignatureScheme? = null)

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
}
