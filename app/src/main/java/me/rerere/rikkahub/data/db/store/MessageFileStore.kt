package me.rerere.rikkahub.data.db.store

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import me.rerere.rikkahub.utils.JsonInstant
import me.rerere.rikkahub.data.model.MessageNode
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import kotlin.uuid.Uuid

private const val TAG = "MessageFileStore"

/**
 * 单文件顺序追加块存储（mmap 读 + 偏移索引增量写）：
 * - 每个会话只有一份正文数据文件 `<convDir>/data.jsonl`（后缀 .jsonl，原生兼容备份与附件引用扫描），
 *   内部每行一条节点的紧凑 JSON（与 ConversationLogStore.encodeSingleNode 格式一致）。
 * - 旁边放 `<convDir>/index.json`：有序节点 id 列表 + 每条在 data.jsonl 中的 [offset, length]，外加 liveBytes。
 * - 读全量：一次 mmap 整个 data.jsonl，按索引偏移直接切片解析，无逐文件 open/read/close 开销。
 * - 写变更：只把内容变化的节点新字节顺序 append 到 data.jsonl 末尾（旧字节自然成为空洞），
 *   再原子替换 index.json；崩溃最多留下未被索引引用的尾部字节，旧数据原封不动。
 * - 垃圾率（空洞字节 / 文件总长 > 25% 且 > 4MB）触发后台压缩重写 data.jsonl 并原子替换索引。
 */
class MessageFileStore(
    private val rootDir: File,
) {
    private val mutex = Mutex()

    private class Index(
        val ids: MutableList<String>,
        val offsets: LongArray,
        val lengths: IntArray,
        val liveBytes: Long,
        val fileLength: Long,
    ) {
        fun toJson(): String = buildJsonObject {
            put("v", 2)
            put("liveBytes", liveBytes)
            put("fileLength", fileLength)
            put("entries", buildJsonArray {
                for (i in ids.indices) {
                    add(buildJsonArray {
                        add(kotlinx.serialization.json.JsonPrimitive(ids[i]))
                        add(kotlinx.serialization.json.JsonPrimitive(offsets[i]))
                        add(kotlinx.serialization.json.JsonPrimitive(lengths[i]))
                    })
                }
            })
        }.toString()
    }

    private val indexCache = java.util.concurrent.ConcurrentHashMap<String, Index>()

    private fun convDir(conversationId: String): File = File(rootDir, conversationId)
    private fun dataFile(conversationId: String): File = File(convDir(conversationId), "data.jsonl")
    private fun indexFile(conversationId: String): File = File(convDir(conversationId), "index.json")

    private fun parseIndexFile(conversationId: String): Index? {
        val f = indexFile(conversationId)
        if (!f.isFile) return null
        val obj = runCatching { JsonInstant.parseToJsonElement(f.readText(Charsets.UTF_8)).jsonObjectOrNull() }.getOrNull() ?: return null
        val arr = obj["entries"]?.jsonArray ?: return null
        val ids = ArrayList<String>(arr.size)
        val offs = LongArray(arr.size)
        val lens = IntArray(arr.size)
        var maxEnd = 0L
        var sumLive = 0L
        for (i in 0 until arr.size) {
            val e = arr[i].jsonArray
            ids.add(e[0].jsonPrimitive.content)
            offs[i] = e[1].jsonPrimitive.content.toLong()
            lens[i] = e[2].jsonPrimitive.content.toInt()
            if (lens[i] <= 0) return null
            sumLive += lens[i]
            if (offs[i] + lens[i] > maxEnd) maxEnd = offs[i] + lens[i]
        }
        val df = dataFile(conversationId)
        if (!df.isFile) return null
        val fl = df.length()
        if (maxEnd > fl) return null // 数据文件比索引短，视为损坏
        val fileLenField = obj["fileLength"]?.jsonPrimitive?.content?.toLongOrNull() ?: fl
        val liveField = obj["liveBytes"]?.jsonPrimitive?.content?.toLongOrNull() ?: sumLive
        return Index(ids, offs, lens, liveField, maxOf(fileLenField, fl))
    }

    private fun getIndex(conversationId: String): Index? {
        indexCache[conversationId]?.let { return it }
        val parsed = parseIndexFile(conversationId) ?: return null
        indexCache[conversationId] = parsed
        return parsed
    }

    private fun writeIndexAtomic(conversationId: String, index: Index) {
        val target = indexFile(conversationId)
        target.parentFile?.mkdirs()
        val tmp = File(target.parentFile, "index.json.tmp")
        FileOutputStream(tmp, false).use { out ->
            out.write(index.toJson().toByteArray(Charsets.UTF_8))
            out.fd.sync()
        }
        if (!tmp.renameTo(target)) {
            // 部分文件系统覆盖 rename 失败时先删再改（极端兜底）
            target.delete()
            if (!tmp.renameTo(target)) throw java.io.IOException("rename index failed")
        }
        indexCache[conversationId] = index
    }

    /** 把单个节点编码成一行 JSON（不含换行） */
    private fun encodeLine(node: MessageNode): ByteArray =
        ConversationLogStore.encodeSingleNode(node, JsonInstant).toByteArray(StandardCharsets.UTF_8)

    private fun decodeLine(bytes: ByteArray, offset: Int, length: Int): MessageNode? {
        if (length <= 0) return null
        val raw = String(bytes, offset, length, StandardCharsets.UTF_8)
        return ConversationLogStore.decodeSingleNode(listOf(raw), JsonInstant)
    }

    /** 用 mmap 一次性读索引覆盖的全部节点，顺序严格按索引 ids 顺序 */
    private fun readAllMapped(conversationId: String, index: Index): List<MessageNode> {
        if (index.ids.isEmpty()) return emptyList()
        val out = ArrayList<MessageNode>(index.ids.size)
        RandomAccessFile(dataFile(conversationId), "r").use { raf ->
            val ch = raf.channel
            val total = index.offsets.indices.maxOf { index.offsets[it] + index.lengths[it] }
            val buf = ch.map(FileChannel.MapMode.READ_ONLY, 0, total)
            for (i in index.ids.indices) {
                val off = index.offsets[i].toInt()
                val len = index.lengths[i]
                val arr = ByteArray(len)
                buf.position(off)
                buf.get(arr, 0, len)
                decodeLine(arr, 0, len)?.let { out.add(it) }
            }
        }
        return out
    }

    /** 旧格式（m/m000001_<id>.jsonl）迁移到 data.jsonl：读完旧目录写新格式并删旧目录 */
    private fun migrateLegacyMDirLocked(conversationId: String): Boolean {
        val dir = convDir(conversationId)
        val mDir = File(dir, "m")
        if (!mDir.isDirectory) return false
        val oldFiles = mDir.listFiles { f -> f.isFile && f.name.matches(Regex("m\\d{6}_[0-9a-f-]+\\.jsonl")) }
            .orEmpty().sortedBy { it.name }
        if (oldFiles.isEmpty()) {
            runCatching { mDir.delete() }
            return false
        }
        val nodes = ArrayList<MessageNode>(oldFiles.size)
        for (f in oldFiles) {
            val lines = runCatching { f.readLines(Charsets.UTF_8) }.getOrNull() ?: continue
            ConversationLogStore.decodeSingleNode(lines, JsonInstant)?.let { nodes.add(it) }
        }
        if (nodes.isEmpty()) return false
        if (!rewriteAllLocked(conversationId, nodes, durable = true)) return false
        runCatching { mDir.deleteRecursively() }
        Log.i(TAG, "migrated ${nodes.size} nodes from legacy m/ to data.jsonl for ${conversationId.take(8)}")
        return true
    }

    /** 对外读取 */

    suspend fun loadById(conversationId: String, nodeId: Uuid): MessageNode? = withContext(Dispatchers.IO) {
        mutex.withLock {
            val idx = getIndex(conversationId) ?: return@withLock null
            val pos = idx.ids.indexOf(nodeId.toString())
            if (pos < 0) return@withLock null
            RandomAccessFile(dataFile(conversationId), "r").use { raf ->
                val bytes = ByteArray(idx.lengths[pos])
                raf.seek(idx.offsets[pos])
                raf.readFully(bytes)
                decodeLine(bytes, 0, bytes.size)
            }
        }
    }

    suspend fun loadRange(conversationId: String, from: Int, to: Int): List<MessageNode> = withContext(Dispatchers.IO) {
        mutex.withLock {
            val idx = getIndex(conversationId) ?: return@withLock emptyList()
            val s = from.coerceIn(0, idx.ids.size)
            val e = to.coerceIn(s, idx.ids.size)
            if (s == e) return@withLock emptyList()
            RandomAccessFile(dataFile(conversationId), "r").use { raf ->
                val out = ArrayList<MessageNode>(e - s)
                for (i in s until e) {
                    val b = ByteArray(idx.lengths[i])
                    raf.seek(idx.offsets[i])
                    raf.readFully(b)
                    decodeLine(b, 0, b.size)?.let(out::add)
                }
                out
            }
        }
    }

    fun count(conversationId: String): Int = indexCache[conversationId]?.ids?.size ?: (getIndex(conversationId)?.ids?.size ?: 0)

    fun hasConversation(conversationId: String): Boolean {
        val df = dataFile(conversationId)
        if (df.isFile && df.length() > 0L) return true
        if (count(conversationId) > 0) return true
        // 检查是否有旧 m/ 目录（延迟到首次 loadAll 时迁移，hasConversation 按 m/ 是否存在判断以兼容 repository 迁移分支）
        val dir = convDir(conversationId)
        val mDir = File(dir, "m")
        if (mDir.isDirectory) return mDir.listFiles { f -> f.isFile && f.name.endsWith(".jsonl") }?.isNotEmpty() == true
        return false
    }

    data class TailLoaded(val nodes: List<MessageNode>, val startIndex: Int)

    suspend fun loadTail(conversationId: String, limit: Int = 10): TailLoaded = withContext(Dispatchers.IO) {
        mutex.withLock {
            val all = loadAllInternal(conversationId)
            val from = (all.size - limit).coerceAtLeast(0)
            TailLoaded(all.subList(from, all.size), from)
        }
    }

    data class LoadedOlder(val nodes: List<MessageNode>, val nextStart: Int, val reachedTop: Boolean)

    suspend fun loadOlder(conversationId: String, endExclusive: Int, limit: Int = 10): LoadedOlder = withContext(Dispatchers.IO) {
        mutex.withLock {
            val all = loadAllInternal(conversationId)
            val end = endExclusive.coerceIn(0, all.size)
            val from = (end - limit).coerceAtLeast(0)
            LoadedOlder(all.subList(from, end), from, from == 0)
        }
    }

    /** 调用方须持 mutex */
    private fun loadAllInternal(conversationId: String): List<MessageNode> {
        var idx = getIndex(conversationId)
        if (idx == null && dataFile(conversationId).isFile) {
            // index.json 不存在（例如从备份恢复只带回 data.jsonl）：直接按行扫建索引
            return scanDataFileAndRebuildIndex(conversationId)
        }
        if (idx != null) {
            val nodes = readAllMapped(conversationId, idx)
            if (nodes.size == idx.ids.size) return nodes
            Log.w(TAG, "loadAll: parsed ${nodes.size} != index ${idx.ids.size}, rebuilding from data.jsonl scan")
        }
        // 索引不存在或部分行损坏：按行顺序扫 data.jsonl（或迁移旧 m/）并重建索引
        if (migrateLegacyMDirLocked(conversationId)) {
            getIndex(conversationId)?.let { rebuilt -> return readAllMapped(conversationId, rebuilt) }
        }
        return scanDataFileAndRebuildIndex(conversationId)
    }

    private fun scanDataFileAndRebuildIndex(conversationId: String): List<MessageNode> {
        val df = dataFile(conversationId)
        if (!df.isFile) {
            indexCache.remove(conversationId)
            return emptyList()
        }
        val bytes = df.readBytes()
        val ids = ArrayList<String>()
        val offs = ArrayList<Long>()
        val lens = ArrayList<Int>()
        val nodes = ArrayList<MessageNode>()
        var pos = 0
        while (pos < bytes.size) {
            var end = pos
            while (end < bytes.size && bytes[end] != '\n'.code.toByte()) end++
            if (end > pos) {
                val raw = bytes.copyOfRange(pos, end)
                val node = runCatching {
                    ConversationLogStore.decodeSingleNode(listOf(String(raw, StandardCharsets.UTF_8)), JsonInstant)
                }.getOrNull()
                if (node != null) {
                    ids.add(node.id.toString())
                    offs.add(pos.toLong())
                    lens.add(end - pos)
                    nodes.add(node)
                }
            }
            pos = end + 1
        }
        // 顺序扫描到尾，连续区间直接合并
        val compacted = ArrayList<MessageNode>(nodes.size)
        compacted.addAll(nodes)
        val cleanBytes = buildString {
            for (n in compacted) {
                append(ConversationLogStore.encodeSingleNode(n, JsonInstant)).append('\n')
            }
        }.toByteArray(StandardCharsets.UTF_8)
        val cIds = ArrayList<String>(compacted.size)
        val cOffs = LongArray(compacted.size)
        val cLens = IntArray(compacted.size)
        var cur = 0
        for (i in compacted.indices) {
            val line = ConversationLogStore.encodeSingleNode(compacted[i], JsonInstant)
            val b = line.toByteArray(StandardCharsets.UTF_8)
            cIds.add(compacted[i].id.toString())
            cOffs[i] = cur.toLong()
            cLens[i] = b.size
            cur += b.size + 1
        }
        FileOutputStream(df, false).use { out ->
            out.write(cleanBytes)
            out.fd.sync()
        }
        val idx = Index(cIds, cOffs, cLens, cleanBytes.size.toLong(), cleanBytes.size.toLong())
        writeIndexAtomic(conversationId, idx)
        return compacted
    }

    suspend fun loadAllUncached(conversationId: String): List<MessageNode> = withContext(Dispatchers.IO) {
        mutex.withLock { loadAllInternal(conversationId) }
    }

    suspend fun loadAll(conversationId: String): List<MessageNode> = loadAllUncached(conversationId)

    suspend fun syncWindow(
        conversationId: String,
        startIndex: Int,
        nodes: List<MessageNode>,
        durable: Boolean,
        fullRewrite: Boolean = false,
    ): Boolean = withContext(Dispatchers.IO) {
        mutex.withLock {
            if (fullRewrite && startIndex == 0) {
                // fullRewrite 只表示「传入了完整目标列表」，不整份重写文件：
                // 按 id 复用内容未变的旧偏移，仅把变化的节点 append 到文件尾（增量落盘核心）
                val curIdx = getIndex(conversationId) ?: run {
                    migrateLegacyMDirLocked(conversationId)
                    getIndex(conversationId)
                }
                if (curIdx == null) return@withLock writeAllInternal(conversationId, nodes, durable)
                val newIds = nodes.map { it.id.toString() }
                val newNodes = nodes.map { it as MessageNode? }
                return@withLock appendDiffAndIndex(conversationId, curIdx, newIds, newNodes, durable, forceCompactionCheck = true)
            }
            val curIdx = getIndex(conversationId) ?: run {
                migrateLegacyMDirLocked(conversationId)
                getIndex(conversationId)
            } ?: return@withLock writeAllInternal(conversationId, nodes, durable)
            if (startIndex < 0 || startIndex > curIdx.ids.size) {
                val all = loadAllInternal(conversationId)
                return@withLock writeAllInternal(conversationId, all, durable)
            }
            // 窗口起始位置 id 与旧索引不一致说明发生了插入/删除导致的错位，直接全量重写
            if (startIndex < curIdx.ids.size && nodes.isNotEmpty() && curIdx.ids[startIndex] != nodes.first().id.toString()) {
                val byId = readAllMapped(conversationId, curIdx).associateBy { it.id.toString() }
                val merged = ArrayList<MessageNode>()
                merged.addAll(readAllMapped(conversationId, curIdx).subList(0, startIndex))
                merged.addAll(nodes)
                val tailStart = (startIndex + nodes.size).coerceAtMost(curIdx.ids.size)
                // 若长度没增加（同窗口覆盖），直接把 tail 也保留；id 由后续去重保证唯一
                if (startIndex + nodes.size < curIdx.ids.size) {
                    merged.addAll(readAllMapped(conversationId, curIdx).subList(tailStart, curIdx.ids.size))
                }
                val distinct = ArrayList<MessageNode>()
                val seen = HashSet<String>()
                for (n in merged) if (seen.add(n.id.toString())) distinct.add(n)
                return@withLock writeAllInternal(conversationId, distinct, durable)
            }
            // 常规增量：读旧索引对应的老节点，与窗口节点按 id 合并
            val existing = readAllMapped(conversationId, curIdx)
            val mergedIds = ArrayList<String>(curIdx.ids.size + nodes.size)
            mergedIds.addAll(curIdx.ids.subList(0, startIndex))
            mergedIds.addAll(nodes.map { it.id.toString() })
            val tailStart = (startIndex + nodes.size).coerceAtMost(curIdx.ids.size)
            mergedIds.addAll(curIdx.ids.subList(tailStart, curIdx.ids.size))

            val byId = HashMap<String, MessageNode>(existing.size + nodes.size)
            for (n in existing) byId[n.id.toString()] = n
            for (n in nodes) byId[n.id.toString()] = n

            // 去重并保持首次出现顺序
            val finalIds = ArrayList<String>(mergedIds.size)
            val seen = HashSet<String>()
            for (id in mergedIds) if (seen.add(id)) finalIds.add(id)
            val finalNodes = ArrayList<MessageNode?>(finalIds.size)
            for (id in finalIds) finalNodes.add(byId[id])

            appendDiffAndIndex(conversationId, curIdx, finalIds, finalNodes, durable, forceCompactionCheck = false)
        }
    }

    /** 核心：只把内容有变化的节点追加到 data.jsonl 末尾，更新偏移索引并原子写回 index.json */
    private fun appendDiffAndIndex(
        conversationId: String,
        oldIdx: Index,
        newIds: List<String>,
        newNodes: List<MessageNode?>,
        durable: Boolean,
        forceCompactionCheck: Boolean,
    ): Boolean {
        val oldIndexById = HashMap<String, Pair<Long, Int>>(oldIdx.ids.size * 2)
        var oldLive = 0L
        for (i in oldIdx.ids.indices) {
            oldIndexById.putIfAbsent(oldIdx.ids[i], Pair(oldIdx.offsets[i], oldIdx.lengths[i]))
            oldLive += oldIdx.lengths[i]
        }
        val newCount = newIds.size
        val newOffs = LongArray(newCount)
        val newLens = IntArray(newCount)

        val appendBuf = java.io.ByteArrayOutputStream()

        var fileWritePos = oldIdx.fileLength
        var newLiveBytes = 0L

        for (i in 0 until newCount) {
            val id = newIds[i]
            val node = newNodes[i] ?: continue
            val bytes = encodeLine(node)
            val oldEntry = oldIndexById[id]
            // 若字节长度相同，且旧位置内容一致则复用旧偏移；简单可靠起见读取旧字节比对一次（只读未变部分，总 IO 仍远小于全量写）
            var reuse = false
            if (oldEntry != null && oldEntry.second == bytes.size) {
                runCatching {
                    RandomAccessFile(dataFile(conversationId), "r").use { raf ->
                        val oldB = ByteArray(bytes.size)
                        raf.seek(oldEntry.first)
                        raf.readFully(oldB)
                        if (oldB.contentEquals(bytes)) reuse = true
                    }
                }
            }
            if (reuse && oldEntry != null) {
                newOffs[i] = oldEntry.first
                newLens[i] = bytes.size
                newLiveBytes += bytes.size
            } else {
                newOffs[i] = fileWritePos + appendBuf.size()
                newLens[i] = bytes.size
                newLiveBytes += bytes.size
                appendBuf.write(bytes)
                appendBuf.write('\n'.code)
            }
        }

        // 先写数据、fsync 落盘，再原子替换索引（崩溃安全顺序）
        if (appendBuf.size() > 0) {
            RandomAccessFile(dataFile(conversationId), "rw").use { raf ->
                raf.seek(fileWritePos)
                raf.write(appendBuf.toByteArray())
                if (durable) raf.fd.sync()
            }
        } else if (forceCompactionCheck) {
            runCatching {
                RandomAccessFile(dataFile(conversationId), "rw").use { raf ->
                    if (durable) raf.fd.sync()
                }
            }
        }
        fileWritePos += appendBuf.size()
        val nextIdx = Index(ArrayList(newIds), newOffs, newLens, newLiveBytes, fileWritePos)
        writeIndexAtomic(conversationId, nextIdx)

        // 垃圾率 >25% 且 >4MB 时做一次压缩重写
        if (fileWritePos > 4L * 1024 * 1024 && (fileWritePos - newLiveBytes).toDouble() / fileWritePos > 0.25) {
            compactLocked(conversationId, newIds, newNodes, durable)
        }
        return true
    }

    private fun compactLocked(conversationId: String, ids: List<String>, nodes: List<MessageNode?>, durable: Boolean) {
        val valid = ArrayList<MessageNode>(nodes.size)
        for (n in nodes) if (n != null) valid.add(n)
        rewriteAllLocked(conversationId, valid, durable)
    }

    /** 全量原子重写 data.jsonl（写 tmp -> fsync -> 原子 rename） */
    private fun rewriteAllLocked(conversationId: String, nodes: List<MessageNode>, durable: Boolean): Boolean {
        val dir = convDir(conversationId)
        dir.mkdirs()
        val target = dataFile(conversationId)
        val tmpData = File(dir, "data.jsonl.tmp")
        val offsets = LongArray(nodes.size)
        val lengths = IntArray(nodes.size)
        val ids = ArrayList<String>(nodes.size)
        var pos = 0L
        var live = 0L
        FileOutputStream(tmpData, false).use { out ->
            for (i in nodes.indices) {
                val b = encodeLine(nodes[i])
                out.write(b)
                out.write('\n'.code)
                ids.add(nodes[i].id.toString())
                offsets[i] = pos
                lengths[i] = b.size
                pos += b.size + 1
                live += b.size
            }
            out.flush()
            if (durable) out.fd.sync()
        }
        if (!tmpData.renameTo(target)) {
            target.delete()
            if (!tmpData.renameTo(target)) return false
        }
        val idx = Index(ids, offsets, lengths, live, pos)
        writeIndexAtomic(conversationId, idx)
        return true
    }

    private fun writeAllInternal(conversationId: String, nodes: List<MessageNode>, durable: Boolean): Boolean =
        rewriteAllLocked(conversationId, nodes, durable)

    suspend fun writeAll(conversationId: String, nodes: List<MessageNode>, durable: Boolean): Boolean =
        withContext(Dispatchers.IO) { mutex.withLock { writeAllInternal(conversationId, nodes, durable) } }

    suspend fun migrateWriteAllIfAbsent(conversationId: String, nodes: List<MessageNode>): Boolean =
        withContext(Dispatchers.IO) {
            mutex.withLock {
                if (hasConversation(conversationId)) return@withLock false
                val ok = writeAllInternal(conversationId, nodes, durable = true)
                if (ok) runCatching { File(convDir(conversationId), "m").deleteRecursively() }
                ok
            }
        }

    suspend fun deleteConversation(conversationId: String): Unit = withContext(Dispatchers.IO) {
        mutex.withLock {
            runCatching { convDir(conversationId).deleteRecursively() }
            indexCache.remove(conversationId)
        }
        Unit
    }

    suspend fun countNodes(): Int = withContext(Dispatchers.IO) {
        rootDir.listFiles { f -> f.isDirectory }?.sumOf { dir ->
            val idxF = File(dir, "index.json")
            val df = File(dir, "data.jsonl")
            if (idxF.isFile && df.isFile) {
                runCatching {
                    JsonInstant.parseToJsonElement(idxF.readText(Charsets.UTF_8)).jsonObjectOrNull()
                        ?.get("entries")?.jsonArray?.size ?: 0
                }.getOrDefault(0)
            } else {
                File(dir, "m").listFiles { f -> f.isFile && f.name.endsWith(".jsonl") }?.size ?: 0
            }
        } ?: 0
    }
}

private fun kotlinx.serialization.json.JsonElement.jsonObjectOrNull() =
    this as? kotlinx.serialization.json.JsonObject
