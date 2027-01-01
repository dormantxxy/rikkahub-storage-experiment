package me.rerere.rikkahub.data.db.store

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import me.rerere.rikkahub.utils.JsonInstant
import me.rerere.rikkahub.data.model.MessageNode
import java.io.File
import java.io.FileOutputStream
import kotlin.uuid.Uuid

private const val TAG = "MessageFileStore"

/** 全量对象缓存预算：估算对象内存占用的硬顶（约 128MB，存的是解析好的 MessageNode，不是原始字节） */
private const val CACHE_MAX_ESTIMATED_BYTES = 128L * 1024 * 1024
/** 单会话准入上限：估算对象内存超过约 48MB（原始文件约 15MB）的超大会话不整份缓存，防止一个会话挤爆池子 */
private const val CACHE_MAX_SINGLE_BYTES = 48L * 1024 * 1024
/** 单次全量未命中时每批并发读文件数，避免一次开几百个协程抢 IO 与内存 */
private const val LOAD_BATCH_PARALLEL = 24

/**
 * 一消息一文件存储：每个 MessageNode 一个 .jsonl 文件，文件名按单调序号排序，
 * 文件名里带 node id，便于按序号范围读 10 条、按 id 定位。
 *
 * 文件内格式与 ConversationLogStore 一致（h 头 + n/r/u/a/s/t/i/d 行），
 * 单节点文件只含一条节点记录，因此用 ConversationLogStore 的 replay 即可解析。
 */
class MessageFileStore(
    private val rootDir: File,
) {
    private val mutex = Mutex()
    /** 每个会话的排序后消息文件索引；避免每次读都列 656 个文件并正则排序 */
    private val indexCache = HashMap<String, List<File>>()

    /**
     * 跨会话共享的全量消息对象缓存（挂在文件存储层，不受 ConversationSession 5 秒回收影响）。
     * 存解析好的 List<MessageNode>，命中时 0 次读盘、0 次 JSON 解析。
     * 所有写盘方法在写盘成功后才同步这里；进程被杀自动归零；低内存时可 clearAllCache()。
     */
    private data class CacheEntry(
        val nodes: List<MessageNode>,
        val filesRef: List<File>,
        val estimatedBytes: Long,
        var lastAccess: Long,
    )

    private val cacheLock = Any()
    private val fullCache = HashMap<String, CacheEntry>()
    @Volatile
    private var cachedBytesTotal: Long = 0

    /** 按文件字节总量乘 3.2 估算解析成对象后的内存占用（偏保守，防超预算；不额外序列化） */
    private fun estimateFileBytesToMem(fileBytes: Long): Long = (fileBytes * 32 / 10) + 1024L

    private fun removeCacheLocked(conversationId: String) {
        fullCache.remove(conversationId)?.let { cachedBytesTotal -= it.estimatedBytes }
        if (cachedBytesTotal < 0) cachedBytesTotal = 0
    }

    /** 写盘成功后调用：把窗口变更同步进已缓存会话；对齐不上就直接失效该会话缓存，绝不硬拼错数据 */
    private fun updateCacheWindowLocked(conversationId: String, startIndex: Int, nodes: List<MessageNode>) {
        val entry = fullCache[conversationId] ?: return
        if (startIndex < 0 || startIndex + nodes.size > entry.nodes.size) {
            removeCacheLocked(conversationId)
            return
        }
        val updated = entry.nodes.toMutableList()
        for (offset in nodes.indices) {
            val idx = startIndex + offset
            if (entry.nodes[idx].id != nodes[offset].id) {
                removeCacheLocked(conversationId)
                return
            }
            updated[idx] = nodes[offset]
        }
        val est = entry.estimatedBytes
        // 节点内容有更新时估算可能有小幅变化；估算偏移较大就失效重读，最稳
        if (est > CACHE_MAX_SINGLE_BYTES) removeCacheLocked(conversationId)
        else fullCache[conversationId] = entry.copy(nodes = updated, lastAccess = System.nanoTime())
        cachedBytesTotal += est - entry.estimatedBytes
        fullCache[conversationId] = entry.copy(nodes = updated, estimatedBytes = est, lastAccess = System.nanoTime())
        trimCacheLocked()
    }

    private fun putCache(conversationId: String, nodes: List<MessageNode>, filesRef: List<File>, fileBytesTotal: Long) {
        if (nodes.isEmpty()) return
        val est = estimateFileBytesToMem(fileBytesTotal)
        if (est > CACHE_MAX_SINGLE_BYTES || est > CACHE_MAX_ESTIMATED_BYTES) return
        synchronized(cacheLock) {
            removeCacheLocked(conversationId)
            fullCache[conversationId] = CacheEntry(nodes = nodes, filesRef = filesRef, estimatedBytes = est, lastAccess = System.nanoTime())
            cachedBytesTotal += est
            trimCacheLocked()
        }
    }

    private fun trimCacheLocked() {
        while (cachedBytesTotal > CACHE_MAX_ESTIMATED_BYTES && fullCache.isNotEmpty()) {
            val oldestKey = fullCache.entries.minByOrNull { it.value.lastAccess }?.key ?: break
            removeCacheLocked(oldestKey)
        }
    }

    /** 系统低内存（onTrimMemory）时释放全部正文对象缓存，不影响当前已加载会话继续使用 */
    fun clearAllCache() {
        synchronized(cacheLock) {
            fullCache.clear()
            cachedBytesTotal = 0
        }
    }

    /** 统计/诊断用：当前缓存条目数和估算字节 */
    fun cacheStats(): Pair<Int, Long> = synchronized(cacheLock) { fullCache.size to cachedBytesTotal }

    private fun dirOf(conversationId: String): File = File(File(rootDir, conversationId), "m")

    /** 按序号升序排列所有消息文件（命中缓存时 0 次列目录） */
    private fun filesOf(conversationId: String): List<File> {
        indexCache[conversationId]?.let { return it }
        val files = dirOf(conversationId)
            .listFiles { f -> f.isFile && f.name.matches(Regex("m\\d{6}_[0-9a-f-]+\\.jsonl")) }
            .orEmpty()
            .sortedBy { it.name }
        indexCache[conversationId] = files
        return files
    }

    private fun invalidateIndex(conversationId: String) {
        indexCache.remove(conversationId)
    }

    /** 按消息 id 直接定位单个文件（只列一次目录，读 1 个文件） */
    suspend fun loadById(conversationId: String, nodeId: Uuid): MessageNode? =
        withContext(Dispatchers.IO) {
            val file = mutex.withLock {
                filesOf(conversationId).firstOrNull { it.name.endsWith("_$nodeId.jsonl") }
            } ?: return@withContext null
            readOne(file)
        }

    /** 读最后 [limit] 条之外的更早窗口，不缓存全量 */
    suspend fun loadRange(conversationId: String, from: Int, to: Int): List<MessageNode> =
        withContext(Dispatchers.IO) {
            val slice = mutex.withLock {
                val files = filesOf(conversationId)
                files.subList(from.coerceIn(0, files.size), to.coerceIn(0, files.size))
            }
            readFilesParallel(slice)
        }



    private suspend fun readFilesParallel(files: List<File>): List<MessageNode> = coroutineScope {
        val out = ArrayList<MessageNode>(files.size)
        files.chunked(LOAD_BATCH_PARALLEL).forEach { batch ->
            val part = batch.map { f -> async(Dispatchers.IO) { readOne(f) } }.awaitAll()
            for (n in part) if (n != null) out.add(n)
        }
        out
    }

    private fun fileOf(conversationId: String, seq: Int, nodeId: Uuid): File =
        File(dirOf(conversationId), "m%06d_%s.jsonl".format(seq, nodeId.toString()))

    fun count(conversationId: String): Int = filesOf(conversationId).size

    fun hasConversation(conversationId: String): Boolean = count(conversationId) > 0

    data class TailLoaded(val nodes: List<MessageNode>, val startIndex: Int)

    /** 读取最后 [limit] 个节点及其全局起始序号（并行读文件） */
    suspend fun loadTail(conversationId: String, limit: Int = 10): TailLoaded =
        withContext(Dispatchers.IO) {
            val files = mutex.withLock {
                val all = filesOf(conversationId)
                if (all.isEmpty()) return@withContext TailLoaded(emptyList(), 0)
                val from = (all.size - limit).coerceAtLeast(0)
                all.subList(from, all.size) to from
            }
            val (tail, from) = files
            TailLoaded(tail.map { async { readOne(it) } }.mapNotNull { it.await() }, from)
        }

    /** 读取从 [endExclusive] 往前的 [limit] 个节点；返回空表示已到头 */
    suspend fun loadOlder(conversationId: String, endExclusive: Int, limit: Int = 10): LoadedOlder =
        withContext(Dispatchers.IO) {
            val (slice, from, reachedTop) = mutex.withLock {
                val files = filesOf(conversationId)
                val end = endExclusive.coerceIn(0, files.size)
                val from = (end - limit).coerceAtLeast(0)
                if (from == end) return@withContext LoadedOlder(emptyList(), 0, true)
                Triple(files.subList(from, end), from, from == 0)
            }
            val nodes = slice.map { async { readOne(it) } }.mapNotNull { it.await() }
            LoadedOlder(nodes, from, reachedTop)
        }

    data class LoadedOlder(
        val nodes: List<MessageNode>,
        val nextStart: Int,
        val reachedTop: Boolean,
    )

    /** 后台索引重建/批量扫描专用：走分批并发读盘，不读写 128MB 前台对象缓存，避免挤掉正在聊的热点 */
    suspend fun loadAllUncached(conversationId: String): List<MessageNode> =
        withContext(Dispatchers.IO) {
            val files = mutex.withLock { filesOf(conversationId).toList() }
            readFilesParallel(files)
        }

    /** 全量读（生成上下文/压缩/导出用）：先查 128MB 对象缓存池，未命中分批并发读盘并写回缓存 */
    suspend fun loadAll(conversationId: String): List<MessageNode> =
        withContext(Dispatchers.IO) {
            val files = mutex.withLock { filesOf(conversationId) }
            synchronized(cacheLock) {
                val entry = fullCache[conversationId]
                // filesRef 引用不变说明文件增删列表没变（覆盖写同 id 文件在 syncWindow 里已同步对象）
                if (entry != null && (entry.filesRef === files || entry.filesRef == files)) {
                    entry.lastAccess = System.nanoTime()
                    return@withContext entry.nodes
                }
            }
            val loaded = readFilesParallel(files)
            putCache(conversationId, loaded, files, files.sumOf { it.length() })
            loaded
        }

    /**
     * 根据 previous/current 的差异只重写变动的节点文件。
     * 返回 true 表示已成功按一消息一文件落盘；false 表示差异无法按单节点表达，
     * 调用方退回整份快照写。
     */
    /**
     * 按文件名里的 node id 对齐当前列表：只重写内容变化的节点文件，
     * 新增节点写新文件，删除/重排时退回 false（由调用方整份重写）。
     */
    /** 写一段窗口（[startIndex] 起的节点），只改这一段的文件，不动更早/更晚的磁盘文件 */
    suspend fun syncWindow(
        conversationId: String,
        startIndex: Int,
        nodes: List<MessageNode>,
        durable: Boolean,
        fullRewrite: Boolean = false,
    ): Boolean = withContext(Dispatchers.IO) {
        mutex.withLock {
            val dir = dirOf(conversationId)
            if (!dir.exists() && !dir.mkdirs()) return@withLock false
            // id 对齐校验：窗口覆盖的每个序号上，磁盘文件必须属于同一个节点 id。
            // 不一致说明发生了窗口无法表达的结构变化（删/插导致错位），返回 false 交给调用方全量重写，
            // 否则后面的节点会整体错位重写到错误序号，造成消息重复/丢失。
            val files = filesOf(conversationId)
            for (offset in nodes.indices) {
                val i = startIndex + offset
                if (i < files.size && files[i].name != "m%06d_%s.jsonl".format(i, nodes[offset].id.toString())) {
                    return@withLock false
                }
            }
            if (nodes.isEmpty()) {
                if (fullRewrite) {
                    filesOf(conversationId).forEach { runCatching { it.delete() } }
                    invalidateIndex(conversationId)
                    synchronized(cacheLock) { removeCacheLocked(conversationId) }
                }
                return@withLock true
            }
            // 缓存只在结构变化时失效（覆盖写同 id 同序号不影响列表）
            var indexDirty = false
            for (offset in nodes.indices) {
                val i = startIndex + offset
                val node = nodes[offset]
                val encoded = ConversationLogStore.encodeSingleNode(node, JsonInstant)
                val out = fileOf(conversationId, i, node.id)
                val content = "h\n" + encoded + "\n"
                val existing = runCatching { out.readBytes() }.getOrNull()?.toString(Charsets.UTF_8)
                if (existing == content) continue
                // 同一序号若存在旧 id 文件（分支切换），先删旧文件
                val stale = dir.listFiles { f -> f.isFile && f.name.startsWith("m%06d_".format(i)) && f != out }
                if (!stale.isNullOrEmpty()) {
                    stale.forEach { runCatching { it.delete() } }
                    indexDirty = true
                }
                FileOutputStream(out, false).use { f ->
                    f.write(content.toByteArray(Charsets.UTF_8))
                    f.flush()
                    if (durable) runCatching { f.fd.sync() }
                }
                val cache = indexCache[conversationId]
                if (cache != null && i >= cache.size) indexDirty = true
            }
            // 全量重写时节点数可能变少（删除消息）：清掉尾部多余的旧序号文件
            if (fullRewrite) {
                val keep = startIndex + nodes.size
                dir.listFiles { f -> f.isFile && f.name.matches(Regex("m\\d{6}_[0-9a-f-]+\\.jsonl")) }
                    ?.filter { it.name.removePrefix("m").take(6).toIntOrNull() ?: Int.MAX_VALUE >= keep }
                    ?.takeIf { it.isNotEmpty() }
                    ?.let { removed ->
                        removed.forEach { runCatching { it.delete() } }
                        indexDirty = true
                    }
            }
            if (indexDirty) invalidateIndex(conversationId)
            // 只有全部写盘成功走到这里才同步缓存；写盘过程中抛异常不会走到这，缓存保持旧的一致状态
            synchronized(cacheLock) {
                updateCacheWindowLocked(conversationId, startIndex, nodes)
            }
            true
        }
    }

    /** 整份重写为一消息一文件（迁移/全量快照） */
    suspend fun writeAll(conversationId: String, nodes: List<MessageNode>, durable: Boolean): Boolean =
        withContext(Dispatchers.IO) {
            mutex.withLock {
                val dir = dirOf(conversationId)
                val tmp = File(rootDir, "$conversationId.messages.tmp")
                if (tmp.exists()) runCatching { tmp.deleteRecursively() }
                if (!tmp.mkdirs()) {
                    Log.e(TAG, "writeAll: cannot create $tmp")
                    return@withLock false
                }
                nodes.forEachIndexed { i, node ->
                    val encoded = ConversationLogStore.encodeSingleNode(node, JsonInstant)
                    val out = File(tmp, "m%06d_%s.jsonl".format(i, node.id.toString()))
                    FileOutputStream(out, false).use { f ->
                        f.write(("h\n" + encoded + "\n").toByteArray(Charsets.UTF_8))
                        if (durable) runCatching { f.fd.sync() }
                    }
                }
                val old = dirOf(conversationId)
                val parent = old.parentFile
                if (parent != null && !parent.exists() && !parent.mkdirs()) {
                    Log.e(TAG, "writeAll: cannot create $parent")
                    runCatching { tmp.deleteRecursively() }
                    return@withLock false
                }
                // 先把旧目录移到备份名再替换，rename 失败还能还原，绝不留空目录造成正文丢光
                val oldBak = File(rootDir, "$conversationId.messages.old")
                if (oldBak.exists()) runCatching { oldBak.deleteRecursively() }
                val backedUp = old.exists() && old.renameTo(oldBak)
                if (old.exists() && !backedUp) {
                    runCatching { tmp.deleteRecursively() }
                    Log.e(TAG, "writeAll: cannot backup old dir $old")
                    return@withLock false
                }
                if (!tmp.renameTo(old)) {
                    if (!old.exists() && !old.mkdirs()) {
                        Log.e(TAG, "writeAll: cannot create $old")
                        if (backedUp) runCatching { oldBak.renameTo(old) }
                        return@withLock false
                    }
                    var moved = true
                    for (f in tmp.listFiles().orEmpty()) {
                        if (!f.renameTo(File(old, f.name))) { Log.e(TAG, "writeAll: move failed: $f"); moved = false }
                    }
                    runCatching { tmp.deleteRecursively() }
                    if (!moved) {
                        runCatching { old.deleteRecursively() }
                        if (backedUp) runCatching { oldBak.renameTo(old) }
                        return@withLock false
                    }
                }
                if (backedUp) runCatching { oldBak.deleteRecursively() }
                invalidateIndex(conversationId)
                putCache(conversationId, nodes, filesOf(conversationId), nodes.sumOf { nodeByteSize(it) })
                true
            }
        }

    /** 仅在目标会话还没有 m/ 文件时迁移写入（防并发读旧数据时把用户新发的消息盖掉） */
    suspend fun migrateWriteAllIfAbsent(conversationId: String, nodes: List<MessageNode>): Boolean =
        withContext(Dispatchers.IO) {
            mutex.withLock {
                if (filesOf(conversationId).isNotEmpty()) return@withLock false
            }
            writeAll(conversationId, nodes, durable = true)
        }

    suspend fun deleteConversation(conversationId: String) = withContext(Dispatchers.IO) {
        mutex.withLock {
            runCatching { File(rootDir, conversationId).deleteRecursively() }
            invalidateIndex(conversationId)
            synchronized(cacheLock) { removeCacheLocked(conversationId) }
        }
    }

    /** 在 m/ 文件里字节级查找附件 URL（供附件引用清理兜底，防误删新格式引用的文件） */
    suspend fun hasFileReference(rawUrl: String): Boolean = withContext(Dispatchers.IO) {
        val needle = rawUrl.toByteArray(Charsets.UTF_8)
        if (needle.isEmpty()) return@withContext false
        val dirs = rootDir.listFiles { f -> f.isDirectory } ?: emptyArray()
        for (dir in dirs) {
            val files = File(dir, "m").listFiles { f -> f.isFile && f.name.endsWith(".jsonl") } ?: continue
            for (f in files) {
                val bytes = runCatching { f.readBytes() }.getOrNull() ?: continue
                if (containsBytes(bytes, needle)) return@withContext true
            }
        }
        false
    }

    private fun nodeByteSize(node: MessageNode): Long {
        val textLen = node.messages.sumOf { m ->
            m.parts.sumOf { p -> if (p is me.rerere.ai.ui.UIMessagePart.Text) p.text.length.toLong() else 256L } + 512L
        }
        return (textLen * 2 + 256).coerceAtLeast(512)
    }

    private fun containsBytes(source: ByteArray, target: ByteArray): Boolean {
        val n = source.size
        val m = target.size
        outer@ for (i in 0..(n - m)) {
            for (j in 0 until m) if (source[i + j] != target[j]) continue@outer
            return true
        }
        return false
    }

    /** 新格式 m/ 目录下所有会话的节点文件总数（统计页用，不解析内容） */
    suspend fun countNodes(): Int = withContext(Dispatchers.IO) {
        rootDir.listFiles { f -> f.isDirectory }?.sumOf { dir ->
            File(dir, "m").listFiles { f -> f.isFile && f.name.matches(Regex("m\\d{6}_[0-9a-f-]+\\.jsonl")) }?.size ?: 0
        } ?: 0
    }

    /** 打包备份用：列出 rootDir 下所有属于正文存储的文件（m/ 文件 + 未迁移旧 jsonl），返回相对 rootDir 的路径 */
    fun listStorageFiles(): List<Pair<File, String>> {
        val out = ArrayList<Pair<File, String>>()
        rootDir.listFiles { f -> f.isFile && f.name.endsWith(".jsonl") }?.forEach { out.add(it to it.name) }
        rootDir.listFiles { f -> f.isDirectory }?.forEach { convDir ->
            val mDir = File(convDir, "m")
            mDir.listFiles { f -> f.isFile && f.name.endsWith(".jsonl") }?.forEach { file ->
                out.add(file to "${convDir.name}/m/${file.name}")
            }
        }
        return out
    }

    private fun readOne(file: File): MessageNode? {
        val bytes = runCatching { file.readBytes() }.getOrNull() ?: return null
        val lines = bytes.toString(Charsets.UTF_8).lineSequence().filter { it.isNotBlank() }.toList()
        return ConversationLogStore.decodeSingleNode(lines, JsonInstant)
    }
}
