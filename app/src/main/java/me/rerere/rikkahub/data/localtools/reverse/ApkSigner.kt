package me.rerere.rikkahub.data.localtools.reverse

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.X509Certificate

/**
 * 纯 JDK 实现的 APK 签名器（V1 JAR 签名 + V2 APK Signature Scheme v2），零第三方依赖。
 * 只使用 java.security / java.util.zip 等 JDK 标准库。
 */
object ApkSigner {

    /** 可选签名方案组合（与 apksigner 的 v1/v2/v3 开关等价）。 */
    enum class SignatureScheme(val v1: Boolean, val v2: Boolean, val v3: Boolean, val label: String) {
        V1(true, false, false, "v1"),
        V2(false, true, false, "v2"),
        V3(false, false, true, "v3"),
        V1_V2(true, true, false, "v1+v2"),
        V1_V3(true, false, true, "v1+v3"),
        V2_V3(false, true, true, "v2+v3"),
        V1_V2_V3(true, true, true, "v1+v2+v3");

        /** CERT.SF 里的 X-Android-APK-Signed 声明值（只有 v1 且无 v2/v3 时不写）。 */
        val sfSignedHeader: String?
            get() = when {
                !v2 && !v3 -> null
                v2 && v3 -> "2, 3"
                v2 -> "2"
                else -> "3"
            }

        companion object {
            fun parse(text: String): SignatureScheme {
                val t = text.trim().lowercase().replace(" ", "").replace("_", "+")
                return entries.firstOrNull { it.label == t }
                    ?: entries.firstOrNull { it.name.equals(text.trim(), ignoreCase = true) }
                    ?: throw IllegalArgumentException("未知签名方案：$text（可选 ${entries.joinToString("/") { it.label }}）")
            }
        }
    }

    class SignerInfo(val privateKey: PrivateKey, val certChain: List<X509Certificate>, val name: String)

    /**
     * 直接加载 PKCS#8 DER 私钥 + X.509 DER 证书。
     * Android 的 PKCS12 KeyStore 由 BC 提供，取出的私钥是 BC 内部 PKCS12Key，
     * JCA 的 Signature 实现不认（InvalidKeyException: No installed provider supports this key），
     * 所以内置密钥改用裸 DER，绕开 KeyStore。
     */
    fun loadDerKey(privateKeyDer: ByteArray, certDer: ByteArray, name: String = "androiddebugkey"): SignerInfo {
        val spec = java.security.spec.PKCS8EncodedKeySpec(privateKeyDer)
        val key = try {
            java.security.KeyFactory.getInstance("RSA").generatePrivate(spec)
        } catch (e: Exception) {
            java.security.KeyFactory.getInstance("RSA", "BC").generatePrivate(spec)
        }
        val cert = java.security.cert.CertificateFactory.getInstance("X.509")
            .generateCertificate(certDer.inputStream()) as X509Certificate
        return SignerInfo(key, listOf(cert), name)
    }

    // ==================== V1（JAR）签名 ====================

    private fun b64(b: ByteArray) = java.util.Base64.getEncoder().encodeToString(b)

    /** 生成 V1 签名所需的三类文件（MANIFEST.MF / CERT.SF / CERT.RSA） */
    fun v1Files(entries: List<Pair<String, ByteArray>>, signer: SignerInfo, scheme: SignatureScheme = SignatureScheme.V1_V2_V3): Map<String, ByteArray> {
        val digests = LinkedHashMap<String, String>() // name -> SHA-256 base64
        for ((name, data) in entries) {
            if (skipV1(name)) continue
            digests[name] = b64(MessageDigest.getInstance("SHA-256").digest(data))
        }
        return v1FilesFromDigests(digests, signer, scheme)
    }

    /**
     * 用「条目名 -> SHA-256 base64」生成 V1 三件套。
     * 流式重打包时摘要是边写边算的，不用把条目内容留在内存里。
     */
    /**
     * JAR 规范的 72 字节折行：每行（含 CRLF）不超过 72 字节，超出部分换行且续行以单个空格开头。
     * 条目名 UTF-8 后超过约 70 字节时（长包路径资源很常见）不折行会让 JarVerifier 解析错乱、
     * V1 验签报 digest mismatch。
     */
    private fun appendJarLine(sb: StringBuilder, line: String) {
        val bytes = line.toByteArray(Charsets.UTF_8)
        if (bytes.size <= 70) { sb.append(line).append("\r\n"); return }
        // 按字节切，但不能把 UTF-8 多字节字符切断
        var off = 0
        var first = true
        while (off < bytes.size) {
            val maxChunk = if (first) 70 else 69
            var end = minOf(off + maxChunk, bytes.size)
            while (end < bytes.size && (bytes[end].toInt() and 0xC0) == 0x80) end--   // 回退到字符边界
            val chunk = String(bytes, off, end - off, Charsets.UTF_8)
            if (first) sb.append(chunk).append("\r\n") else sb.append(' ').append(chunk).append("\r\n")
            first = false
            off = end
        }
    }

    fun v1FilesFromDigests(digests: Map<String, String>, signer: SignerInfo, scheme: SignatureScheme = SignatureScheme.V1_V2_V3): Map<String, ByteArray> {
        // META-INF/ 下的条目与目录条目不进 MANIFEST.MF（JAR 规范要求，否则验签失败）
        val items = digests.filterKeys { !skipV1(it) }
        // 1. MANIFEST.MF
        val mf = StringBuilder()
        mf.append("Manifest-Version: 1.0\r\n")
        mf.append("Created-By: RikkaHub Reverse Engine\r\n\r\n")
        for ((name, b) in items) {
            appendJarLine(mf, "Name: $name")
            mf.append("SHA-256-Digest: ").append(b).append("\r\n\r\n")
        }
        val manifestBytes = mf.toString().toByteArray(Charsets.UTF_8)

        // 2. CERT.SF
        val sf = StringBuilder()
        sf.append("Signature-Version: 1.0\r\n")
        sf.append("Created-By: RikkaHub Reverse Engine\r\n")
        sf.append("SHA-256-Digest-Manifest: ").append(b64(MessageDigest.getInstance("SHA-256").digest(manifestBytes))).append("\r\n")
        scheme.sfSignedHeader?.let { sf.append("X-Android-APK-Signed: ").append(it).append("\r\n") }
        sf.append("\r\n")
        // 每个条目段的摘要
        for ((name, b) in items) {
            // MANIFEST.MF 里该条目的原文（必须和写进去的字节一致，含折行）
            val secSb = StringBuilder()
            appendJarLine(secSb, "Name: $name")
            secSb.append("SHA-256-Digest: ").append(b).append("\r\n\r\n")
            val sec = secSb.toString()
            appendJarLine(sf, "Name: $name")
            sf.append("SHA-256-Digest: ").append(b64(MessageDigest.getInstance("SHA-256").digest(sec.toByteArray(Charsets.UTF_8)))).append("\r\n\r\n")
        }
        val sfBytes = sf.toString().toByteArray(Charsets.UTF_8)

        // 3. CERT.RSA（PKCS#7 detached signature with authenticatedAttributes, SHA256withRSA）
        val certBytes = signer.certChain[0].encoded
        val rsaBytes = buildPkcs7Detached(sfBytes, certBytes, signer.certChain[0], signer.privateKey)

        return mapOf(
            "META-INF/MANIFEST.MF" to manifestBytes,
            "META-INF/CERT.SF" to sfBytes,
            "META-INF/CERT.RSA" to rsaBytes,
        )
    }

    /** V1 签名跳过 META-INF/ 与目录条目。 */
    private fun skipV1(name: String): Boolean =
        name.endsWith("/") || name.startsWith("META-INF/")

    /** 手写 PKCS#7 SignedData（detached，含 authenticatedAttributes，SHA256withRSA） */
    private fun buildPkcs7Detached(content: ByteArray, certDer: ByteArray, cert: X509Certificate, key: PrivateKey): ByteArray {
        fun derLen(len: Int): ByteArray {
            if (len < 0x80) return byteArrayOf(len.toByte())
            var l = len; val bytes = ArrayList<Byte>()
            while (l > 0) { bytes.add(0, (l and 0xFF).toByte()); l = l shr 8 }
            return byteArrayOf((0x80 or bytes.size).toByte()) + bytes
        }
        fun tlv(tag: Int, c: ByteArray): ByteArray = byteArrayOf(tag.toByte()) + derLen(c.size) + c
        fun seq(vararg parts: ByteArray): ByteArray { val c = ByteArrayOutputStream(); parts.forEach { c.write(it) }; return tlv(0x30, c.toByteArray()) }
        fun setOf(vararg parts: ByteArray): ByteArray { val c = ByteArrayOutputStream(); parts.forEach { c.write(it) }; return tlv(0x31, c.toByteArray()) }
        fun oid(vararg nodes: Int): ByteArray {
            val c = ByteArrayOutputStream()
            c.write(nodes[0] * 40 + nodes[1])
            for (i in 2 until nodes.size) {
                var v = nodes[i]
                if (v < 128) c.write(v)
                else {
                    val tmp = ArrayList<Int>()
                    while (v > 0) { tmp.add(0, v and 0x7F); v = v shr 7 }
                    for (j in tmp.indices) c.write(if (j < tmp.size - 1) tmp[j] or 0x80 else tmp[j])
                }
            }
            return tlv(0x06, c.toByteArray())
        }
        fun readTlvHeader(b: ByteArray, off: Int): Pair<Int, Int> {
            var p = off + 1
            var len = b[p].toInt() and 0xFF
            if (len and 0x80 != 0) {
                val n = len and 0x7F; len = 0
                for (i in 0 until n) len = (len shl 8) or (b[p + 1 + i].toInt() and 0xFF)
                p += n
            }
            return (p - off + 1) to len
        }
        // 从 tbsCertificate 取 serialNumber 与 issuer
        val tbsHeader = readTlvHeader(certDer, 0)
        var p = tbsHeader.first
        val children = ArrayList<ByteArray>()
        while (p < certDer.size) {
            val (h, l) = readTlvHeader(certDer, p)
            if (h + l <= 0) break
            children.add(certDer.copyOfRange(p, minOf(p + h + l, certDer.size)))
            p += h + l
            if (children.size >= 8) break
        }
        // children[0] 是 tbsCertificate（SEQUENCE）→ 拆它
        val tbs = children[0]
        val th = readTlvHeader(tbs, 0)
        var q = th.first
        val tbsKids = ArrayList<ByteArray>()
        while (q < tbs.size) {
            val (h, l) = readTlvHeader(tbs, q)
            if (h + l <= 0) break
            tbsKids.add(tbs.copyOfRange(q, minOf(q + h + l, tbs.size)))
            q += h + l
        }
        var idx = 0
        if (tbsKids.isNotEmpty() && (tbsKids[0][0].toInt() and 0xFF) == 0xA0) idx = 1
        val serial = tbsKids[idx]
        val issuer = tbsKids[idx + 2]

        val sha256Oid = oid(2, 16, 840, 1, 101, 3, 4, 2, 1)
        val sha256AlgNoParam = seq(sha256Oid)
        val rsaAlg = seq(oid(1, 2, 840, 113549, 1, 1, 1), tlv(0x05, ByteArray(0)))
        val dataOid = oid(1, 2, 840, 113549, 1, 7, 1)
        val signedDataOid = oid(1, 2, 840, 113549, 1, 7, 2)
        val contentTypeOid = oid(1, 2, 840, 113549, 1, 9, 3)
        val messageDigestOid = oid(1, 2, 840, 113549, 1, 9, 4)

        // authenticatedAttributes: contentType = data, messageDigest = SHA256(content)
        val contentDigest = MessageDigest.getInstance("SHA-256").digest(content)
        val attrContentType = seq(contentTypeOid, setOf(dataOid))
        val attrMessageDigest = seq(messageDigestOid, setOf(tlv(0x04, contentDigest)))
        val attrsSet = setOf(attrContentType, attrMessageDigest)
        // 签名输入：对 SET OF Attribute 的 DER（tag 0x31 完整 TLV）做 SHA256withRSA
        val sig = Signature.getInstance("SHA256withRSA")
        sig.initSign(key)
        sig.update(attrsSet)
        val signature = sig.sign()

        val certs = tlv(0xA0, certDer)
        val signerInfo = seq(
            int(1),
            seq(issuer, serial),
            sha256AlgNoParam,
            tlv(0xA0, concat(attrContentType, attrMessageDigest)),
            rsaAlg,
            tlv(0x04, signature)
        )
        val signedData = seq(
            int(1),
            setOf(sha256AlgNoParam),
            seq(dataOid),
            certs,
            setOf(signerInfo)
        )
        return seq(signedDataOid, tlv(0xA0, signedData))
    }

    private fun concat(vararg parts: ByteArray): ByteArray {
        val o = ByteArrayOutputStream(); parts.forEach { o.write(it) }; return o.toByteArray()
    }

    private fun int(v: Int) = byteArrayOf(0x02, 0x01, v.toByte())

    // ==================== V2（APK Signature Scheme v2） ====================

    /**
     * 生成 V2 + V3 签名块（APK Signing Block）并返回带签名块的完整 APK 字节。
     * apkZipBytes 必须是已包含 V1 签名文件的完整 ZIP（entry 区 + CentralDirectory + EOCD）。
     * V2 block id = 0x7109871a，V3 block id = 0xf05368c0（Android 9+ 优先验 V3）。
     */
    fun sign(apkZipBytes: ByteArray, signer: SignerInfo, scheme: SignatureScheme = SignatureScheme.V1_V2_V3): ByteArray {
        // 只签 v1：不插 APK Signing Block，原样返回（v1 三件套已在 ZIP 里）
        if (!scheme.v2 && !scheme.v3) return apkZipBytes
        val eocdOff = findEocd(apkZipBytes)
        if (eocdOff < 0) throw IllegalStateException("找不到 EOCD")
        val cdSize = i32(apkZipBytes, eocdOff + 12)
        val cdOff = i32(apkZipBytes, eocdOff + 16)
        val eocdBytes = apkZipBytes.copyOfRange(eocdOff, apkZipBytes.size)
        val beforeCd = apkZipBytes.copyOfRange(0, cdOff)
        if (beforeCd.size != cdOff) throw IllegalStateException("ZIP 布局异常：beforeCd=${beforeCd.size} cdOff=$cdOff")
        val cdBytes = apkZipBytes.copyOfRange(cdOff, cdOff + cdSize)

        val eocdForDigest = eocdBytes.copyOf().also { put32(it, 16, cdOff) } // CD offset 指向签名块起点
        val digest = computeV2Digest(beforeCd, cdBytes, eocdForDigest, cdOff)
        val block = buildSigningBlock(digest, signer, scheme)

        val out = ByteArrayOutputStream(beforeCd.size + block.size + cdBytes.size + eocdBytes.size)
        out.write(beforeCd)
        out.write(block)
        out.write(cdBytes)
        val newEocd = eocdBytes.copyOf()
        put32(newEocd, 16, cdOff + block.size)
        out.write(newEocd)
        return out.toByteArray()
    }

    /**
     * 流式签名：从文件读 ZIP、按 1MB 分块算摘要、分块写回。
     * 200MB 的 APK 也只占 1MB 缓冲，避免 sign() 里 beforeCd/CD/out 三份大数组同时驻留导致 OOM。
     */
    fun signFile(inZip: File, outApk: File, signer: SignerInfo, scheme: SignatureScheme = SignatureScheme.V1_V2_V3) {
        if (!scheme.v2 && !scheme.v3) {
            inZip.inputStream().use { i -> outApk.outputStream().use { o -> i.copyTo(o, 1 shl 16) } }
            return
        }
        RandomAccessFile(inZip, "r").use { raf ->
            val totalLen = raf.length()
            val tailLen = minOf(totalLen, (22 + 65535).toLong()).toInt()
            val tail = ByteArray(tailLen)
            raf.seek(totalLen - tailLen)
            raf.readFully(tail)
            val rel = findEocd(tail)
            if (rel < 0) throw IllegalStateException("找不到 EOCD")
            val eocdBytes = tail.copyOfRange(rel, tailLen)
            val cdSize = i32(eocdBytes, 12)
            val cdOff = i32(eocdBytes, 16)
            // 边界校验：ZIP64 / 损坏文件会让 cdOff 超出文件长度，readFully 直接抛 IOException
            if (cdOff < 0 || cdSize < 0 || cdOff.toLong() + cdSize > totalLen) {
                throw IllegalStateException("ZIP 布局异常：cdOff=$cdOff cdSize=$cdSize fileLen=$totalLen")
            }
            // 中央目录条目数与 APK 条目数同量级，几十 KB 级，整块读入安全
            val cdBytes = ByteArray(cdSize)
            raf.seek(cdOff.toLong())
            raf.readFully(cdBytes)

            val eocdForDigest = eocdBytes.copyOf().also { put32(it, 16, cdOff) }
            val digest = computeV2DigestFile(raf, cdOff.toLong(), cdBytes, eocdForDigest)
            val block = buildSigningBlock(digest, signer, scheme)

            // 分块写回：beforeCd 流式拷贝 + 签名块 + CD + 新 EOCD
            // 用 readFully：read 返回 -1 就 break 会写出一个被截断的 APK 且不报错
            FileOutputStream(outApk).use { fos ->
                raf.seek(0)
                val buf = ByteArray(1 shl 16)
                var left = cdOff.toLong()
                while (left > 0) {
                    val n = minOf(buf.size.toLong(), left).toInt()
                    raf.readFully(buf, 0, n)
                    fos.write(buf, 0, n)
                    left -= n
                }
                fos.write(block)
                fos.write(cdBytes)
                val newEocd = eocdBytes.copyOf()
                put32(newEocd, 16, cdOff + block.size)
                fos.write(newEocd)
            }
        }
    }

    /** 由内容摘要构造 APK Signing Block（v2/v3），sign 与 signFile 共用。 */
    private fun buildSigningBlock(digest: ByteArray, signer: SignerInfo, scheme: SignatureScheme): ByteArray {
        val sigAlgId = 0x0103 // RSASSA-PKCS1-v1_5 with SHA-256
        val certBytes = signer.certChain[0].encoded
        val pubKeyBytes = signer.certChain[0].publicKey.encoded

        fun w32(o: ByteArrayOutputStream, v: Int) { o.write(v and 0xFF); o.write((v ushr 8) and 0xFF); o.write((v ushr 16) and 0xFF); o.write((v ushr 24) and 0xFF) }
        fun lp(o: ByteArrayOutputStream, data: ByteArray) { w32(o, data.size); o.write(data) }

        val digestsSeq = ByteArrayOutputStream().also { seq ->
            val rec = ByteArrayOutputStream().also { r ->
                w32(r, sigAlgId)
                lp(r, digest)
            }.toByteArray()
            lp(seq, rec)
        }.toByteArray()
        val certsSeq = ByteArrayOutputStream().also { seq -> lp(seq, certBytes) }.toByteArray()

        // ---- v2 signed data ----
        val v2SignedData = ByteArrayOutputStream().also { o ->
            lp(o, digestsSeq)
            lp(o, certsSeq)
            lp(o, ByteArray(0))
        }.toByteArray()

        // ---- v3 signed data（内层含 minSDK / maxSDK）----
        val v3SignedData = ByteArrayOutputStream().also { o ->
            lp(o, digestsSeq)
            lp(o, certsSeq)
            // minSDK 必须 >= 24（SHA256-RSA 在 v3 校验算法表里的最低支持版本），官方 apksigner 用 28；
            // 写成 1 会被 apksig 判 V3_SIG_NO_SUPPORTED_SIGNATURES。Android <28 本来就不读 v3 块，走 v2/v1。
            w32(o, 28)                    // minSDK
            w32(o, Int.MAX_VALUE)         // maxSDK
            lp(o, ByteArray(0))
        }.toByteArray()

        // ---- 各自对 signed data 字节签名 ----
        fun signBytes(data: ByteArray): ByteArray = Signature.getInstance("SHA256withRSA").run {
            initSign(signer.privateKey); update(data); sign()
        }
        fun sigsSeqFor(sig: ByteArray): ByteArray = ByteArrayOutputStream().also { ss ->
            val rec = ByteArrayOutputStream().also { r ->
                w32(r, sigAlgId)
                lp(r, sig)
            }.toByteArray()
            lp(ss, rec)
        }.toByteArray()

        val sigsSeqV2 = sigsSeqFor(signBytes(v2SignedData))
        val sigsSeqV3 = sigsSeqFor(signBytes(v3SignedData))

        // signer block = lp(signedData) + [v3: minSdk(4) + maxSdk(4)] + lp(signatures) + lp(publicKey)
        fun signerBlockV2(signedData: ByteArray, sigs: ByteArray): ByteArray = ByteArrayOutputStream().also { v ->
            lp(v, signedData)
            lp(v, sigs)
            lp(v, pubKeyBytes)
        }.toByteArray()
        fun signerBlockV3(signedData: ByteArray, sigs: ByteArray): ByteArray = ByteArrayOutputStream().also { v ->
            lp(v, signedData)
            w32(v, 28)
            w32(v, Int.MAX_VALUE)
            lp(v, sigs)
            lp(v, pubKeyBytes)
        }.toByteArray()
        fun wrapSigners(signerBlock: ByteArray): ByteArray = ByteArrayOutputStream().also { v ->
            // signers = lp(signer0) 列表，无 count 字段
            val signers = ByteArrayOutputStream().also { sv ->
                lp(sv, signerBlock)        // signer #0 (length-prefixed)
            }.toByteArray()
            lp(v, signers)
        }.toByteArray()

        // ---- 组装 APK Signing Block 的 pairs ----
        val pairs = ByteArrayOutputStream()
        fun writePair(id: Int, value: ByteArray) {
            val pairLen = (4 + value.size).toLong()
            for (i in 0 until 8) pairs.write(((pairLen ushr (i * 8)) and 0xFFL).toInt())
            w32(pairs, id)
            pairs.write(value)
        }
        if (scheme.v2) writePair(0x7109871a, wrapSigners(signerBlockV2(v2SignedData, sigsSeqV2)))
        if (scheme.v3) writePair(0xf05368c0.toInt(), wrapSigners(signerBlockV3(v3SignedData, sigsSeqV3)))

        val pairsBytes = pairs.toByteArray()
        val blockSize = pairsBytes.size + 8 + 16
        val block = ByteArrayOutputStream()
        fun w64(o: ByteArrayOutputStream, v: Long) { for (i in 0 until 8) o.write(((v ushr (i * 8)) and 0xFF).toInt()) }
        w64(block, blockSize.toLong())
        block.write(pairsBytes)
        w64(block, blockSize.toLong())
        block.write("APK Sig Block 42".toByteArray(Charsets.US_ASCII))
        return block.toByteArray()
    }

    /** 兼容保留：只签 V2 */
    fun signV2(apkZipBytes: ByteArray, signer: SignerInfo): ByteArray = sign(apkZipBytes, signer, SignatureScheme.V2)

    /** 兼容保留：V1+V2+V3 */
    fun signV2V3(apkZipBytes: ByteArray, signer: SignerInfo): ByteArray = sign(apkZipBytes, signer, SignatureScheme.V1_V2_V3)

    /**
     * 计算 v2/v3 的 CHUNKED_SHA256 内容摘要。
     * 关键规则（与 apksig 一致）：三个区段（内容区、CentralDirectory、EOCD）**分别**按 1MB 分块，
     * 每块摘要输入 = 0xa5 + uint32 小端块长度 + 块数据；顶层 = 0x5a + uint32 小端块数 + 各块摘要。
     */
    private fun computeV2Digest(beforeCd: ByteArray, cdBytes: ByteArray, eocd: ByteArray, cdOff: Int): ByteArray {
        val chunks = ArrayList<ByteArray>()
        digestSection(chunks, beforeCd, 0, beforeCd.size)
        digestSection(chunks, cdBytes, 0, cdBytes.size)
        digestSection(chunks, eocd, 0, eocd.size)
        return finishChunks(chunks)
    }

    /** 流式版：内容区按 1MB 分块从文件读，只留每块 32 字节摘要，内存恒定 1MB。 */
    private fun computeV2DigestFile(raf: RandomAccessFile, beforeCdLen: Long, cdBytes: ByteArray, eocd: ByteArray): ByteArray {
        val chunks = ArrayList<ByteArray>()
        val buf = ByteArray(1 shl 20)
        raf.seek(0)
        var left = beforeCdLen
        while (left > 0) {
            val n = minOf(buf.size.toLong(), left).toInt()
            raf.readFully(buf, 0, n)
            digestSection(chunks, buf, 0, n)
            left -= n
        }
        digestSection(chunks, cdBytes, 0, cdBytes.size)
        digestSection(chunks, eocd, 0, eocd.size)
        return finishChunks(chunks)
    }

    private fun digestSection(chunks: ArrayList<ByteArray>, b: ByteArray, off: Int, len: Int) {
        val md = MessageDigest.getInstance("SHA-256")
        val chunkSize = 1 shl 20
        var o = off
        var left = len
        while (left > 0) {
            val n = minOf(chunkSize, left)
            md.reset()
            md.update(0xa5.toByte())
            md.update(byteArrayOf((n and 0xFF).toByte(), ((n ushr 8) and 0xFF).toByte(), ((n ushr 16) and 0xFF).toByte(), ((n ushr 24) and 0xFF).toByte()))
            md.update(b, o, n)
            chunks.add(md.digest())
            o += n
            left -= n
        }
    }

    private fun finishChunks(chunks: ArrayList<ByteArray>): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.reset()
        md.update(0x5a.toByte())
        val cnt = chunks.size
        md.update(byteArrayOf((cnt and 0xFF).toByte(), ((cnt ushr 8) and 0xFF).toByte(), ((cnt ushr 16) and 0xFF).toByte(), ((cnt ushr 24) and 0xFF).toByte()))
        for (d in chunks) md.update(d)
        return md.digest()
    }

    private fun findEocd(b: ByteArray): Int {
        for (i in b.size - 22 downTo maxOf(0, b.size - 22 - 65535)) {
            if (b[i] == 0x50.toByte() && b[i + 1] == 0x4B.toByte() && b[i + 2] == 0x05.toByte() && b[i + 3] == 0x06.toByte()) return i
        }
        return -1
    }

    private fun i32(b: ByteArray, o: Int) = (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8) or ((b[o + 2].toInt() and 0xFF) shl 16) or ((b[o + 3].toInt() and 0xFF) shl 24)
    private fun put32(b: ByteArray, o: Int, v: Int) { b[o] = (v and 0xFF).toByte(); b[o + 1] = ((v ushr 8) and 0xFF).toByte(); b[o + 2] = ((v ushr 16) and 0xFF).toByte(); b[o + 3] = ((v ushr 24) and 0xFF).toByte() }
}
