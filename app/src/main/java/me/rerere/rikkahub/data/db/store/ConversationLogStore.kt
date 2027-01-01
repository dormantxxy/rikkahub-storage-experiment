package me.rerere.rikkahub.data.db.store

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import me.rerere.ai.ui.UIMessage
import me.rerere.rikkahub.data.model.MessageNode
import me.rerere.rikkahub.utils.JsonInstant
import me.rerere.rikkahub.utils.replaceLoneSurrogates
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.util.concurrent.ConcurrentHashMap
import kotlin.uuid.Uuid

private const val TAG = "ConversationLogStore"

/**
 * 会话正文的存储：每个会话一个目录 `<id>/`，目录内是按 ~32KB 分片的 jsonl 页
 * `p0000.jsonl`、`p0001.jsonl`...，每页自包含一批完整节点，可直接单独重放。
 *
 * 为什么分页：真机一个大会话 10-14MB 原本是单行全量快照，切进去必须一次性读入 +
 * JSON 解析整个文件和 28MB 节点树，冷启动/切会话卡好几秒。按 32KB 分片后：
 * - 首帧只从最后一页往前读 1-2 页（~30-60KB，占全量 <1%），立刻出 UI；
 * - 剩余页后台逐页往前补齐到同一个会话列表，无需额外缓存；
 * - 单节点可能超过 32KB（真机最大约 956KB），允许该节点独占一页，故不会出现 1MB 以上文件。
 *
 * 分片行类型（每页第一行是 `h` 头，其余行都是完整节点或增量记录）：
 * - `h` 页头：`v` 格式版本，`p` 页码，`c` 是否还有更早的页
 * - `f` 页内全量节点数组：`n`（用于单页压紧或首次写入）
 * - `n`/`r` 完整节点：`id` `s` `m`
 * - `a` 节点内追加候选：`id` `mi`(消息下标) `m`(单条消息) `s`(新选中下标)
 * - `u` 替换节点内某条消息：`id` `mi` `m`
 * - `s` 切换选中分支：`id` `s`
 * - `d` 删除节点：`id`
 * - `t` 截断到某节点（含）之后：`id`
 * - `i` 在指定节点之后插入：`id` `after` `s` `m`
 *
 * 兼容旧格式：如果 `<id>.jsonl` 存在（单文件全量日志），读它、按 32KB 重切成目录分片，
 * 确认成功后再删旧单文件。旧单文件在迁移完成前始终是权威，任何失败都不删。
 */
class ConversationLogStore(
    private val rootDir: File,
) {
    private val conversationLocks = ConcurrentHashMap<String, Mutex>()

    /** 附件引用缓存：file_url -> 引用它的会话 id 集合。写入时增量维护，读取时按需补全。 */
    private val fileRefCache = ConcurrentHashMap<String, MutableSet<String>>()

    private fun lockOf(conversationId: String): Mutex =
        conversationLocks.getOrPut(conversationId) { Mutex() }

    private fun dirOf(conversationId: String): File = File(rootDir, conversationId)
    private fun legacyFileOf(conversationId: String): File = File(rootDir, "$conversationId.jsonl")
    private fun pageOf(conversationId: String, index: Int): File =
        File(dirOf(conversationId), "p%04d.jsonl".format(index))

    /** 当前会话的分片目录（或旧单文件）是否存在且非空 */
    private fun hasAnyData(conversationId: String): Boolean {
        val dir = dirOf(conversationId)
        if (dir.isDirectory && dir.listFiles { f -> f.isFile && f.name.endsWith(".jsonl") }.orEmpty().isNotEmpty()) {
            return true
        }
        val legacy = legacyFileOf(conversationId)
        return legacy.isFile && legacy.length() > 0L
    }

    /** 按页码升序排列当前会话的所有分片 */
    private fun sortedPages(conversationId: String): List<File> =
        dirOf(conversationId).listFiles { f -> f.isFile && f.name.matches(Regex("p\\d{4}\\.jsonl")) }
            .orEmpty()
            .sortedBy { it.name }

    /** 最后一页的页码；没有分片返回 -1 */
    private fun lastPageIndex(conversationId: String): Int =
        sortedPages(conversationId).lastOrNull()?.name
            ?.removePrefix("p")?.removeSuffix(".jsonl")?.toIntOrNull() ?: -1

    /** 从文件名解析页码 */
    private fun pageIndexOf(file: File): Int =
        file.name.removePrefix("p").removeSuffix(".jsonl").toIntOrNull() ?: -1

    fun exists(conversationId: String): Boolean = hasAnyData(conversationId)

    /** 是否有未迁移的旧单文件（后台迁移用，避免每次切会话白跑） */
    fun hasLegacy(conversationId: String): Boolean {
        val legacy = legacyFileOf(conversationId)
        return legacy.isFile && legacy.length() > 0L
    }

    /**
     * 首屏快速加载：只读最后一页（可能再加前一页）即时得到一段结尾节点，
     * 返回 (尾段节点, 更早页数, 已读到的最早页索引, 文件总字节估计)。
     *
     * 页内行按从头到尾重放；页与页之间是按时间正序追加的，所以尾段节点顺序天然正确。
     * 如果只有旧单文件，则回退用旧格式全量加载（迁移随后在后台做）。
     */
    suspend fun loadTail(conversationId: String, maxPages: Int = 2): TailLoaded? = withContext(Dispatchers.IO) {
        lockOf(conversationId).withLock {
            loadTailLocked(conversationId, maxPages)
        }
    }

    data class TailLoaded(
        val nodes: List<MessageNode>,
        /** 还有多少页在已读页之前；0 表示已经全部加载完 */
        val olderPages: Int,
        /** 已读到的最早页索引，后台加载从这里往前取 */
        val earliestLoadedPage: Int,
        /** 这个会话所有页加起来的字节数，仅用于统计 */
        val totalBytes: Long,
        /** true 表示读自旧单文件，需要后台迁移 */
        val fromLegacy: Boolean = false,
    )

    private fun loadTailLocked(conversationId: String, maxPages: Int): TailLoaded? {
        if (!hasAnyData(conversationId)) return null
        val legacy = legacyFileOf(conversationId)
        if (legacy.isFile && legacy.length() > 0L && sortedPages(conversationId).isEmpty()) {
            val bytes = runCatching { legacy.readBytes() }.getOrNull() ?: return null
            if (bytes.isEmpty()) return null
            val parsed = parseLines(bytes)
            truncateTailIfNeeded(legacy, parsed.truncatedAt)
            if (parsed.lines.isEmpty()) return null
            return TailLoaded(replay(parsed.lines), 0, 0, legacy.length(), fromLegacy = true)
        }
        val pages = sortedPages(conversationId)
        if (pages.isEmpty()) return null
        val totalBytes = pages.sumOf { it.length() }
        val from = (pages.size - maxPages).coerceAtLeast(0)
        val nodes = ArrayList<MessageNode>()
        for (i in from until pages.size) {
            val bytes = runCatching { pages[i].readBytes() }.getOrNull() ?: continue
            val parsed = parseLines(bytes)
            truncateTailIfNeeded(pages[i], parsed.truncatedAt)
            if (parsed.lines.isEmpty()) continue
            // 每页自带 h 头；f 行清空并重置本页状态，不会受前面页影响
            replayInto(parsed.lines, nodes)
        }
        return TailLoaded(nodes, from, from, totalBytes)
    }

    /**
     * 后台补读一页（由调用方从 earliestLoadedPage-1 递减调用，返回前置节点）。
     * 返回 null 表示已经到头或读失败；页码不存在也安全返回 null。
     */
    suspend fun loadOlderPage(conversationId: String, pageIndex: Int): List<MessageNode>? =
        withContext(Dispatchers.IO) {
            lockOf(conversationId).withLock {
                val file = pageOf(conversationId, pageIndex)
                if (!file.isFile) return@withLock null
                val bytes = runCatching { file.readBytes() }.getOrNull() ?: return@withLock null
                val parsed = parseLines(bytes)
                truncateTailIfNeeded(file, parsed.truncatedAt)
                if (parsed.lines.isEmpty()) return@withLock emptyList()
                val out = ArrayList<MessageNode>()
                replayInto(parsed.lines, out)
                out
            }
        }

    /** 把旧单文件按 ~32KB 切成目录分片；完成后才删旧文件。幂等。 */
    suspend fun migrateLegacyToPaged(conversationId: String): Boolean = withContext(Dispatchers.IO) {
        lockOf(conversationId).withLock {
            migrateLegacyLocked(conversationId)
        }
    }

    private fun migrateLegacyLocked(conversationId: String): Boolean {
        val legacy = legacyFileOf(conversationId)
        if (!legacy.isFile || legacy.length() == 0L) return false
        if (sortedPages(conversationId).isNotEmpty()) {
            // 分片已存在，旧文件只是迁移中途崩掉的残留，直接清掉
            runCatching { legacy.delete() }
            return false
        }
        val bytes = runCatching { legacy.readBytes() }.getOrNull() ?: return false
        val parsed = parseLines(bytes)
        if (parsed.lines.isEmpty()) return false
        val nodes = replay(parsed.lines)
        val ok = runCatching { writePagedSnapshotLocked(conversationId, nodes) }.isSuccess
        if (ok) runCatching { legacy.delete() }
        return ok
    }

    /** 全量加载（给统计、索引、搜索、内部一致性用；UI 不用） */
    suspend fun load(conversationId: String): List<MessageNode>? = withContext(Dispatchers.IO) {
        lockOf(conversationId).withLock {
            loadAllLocked(conversationId)
        }
    }

    private fun loadAllLocked(conversationId: String): List<MessageNode>? {
        if (!hasAnyData(conversationId)) return null
        val pages = sortedPages(conversationId)
        if (pages.isEmpty()) {
            val legacy = legacyFileOf(conversationId)
            val bytes = runCatching { legacy.readBytes() }.getOrNull() ?: return null
            val parsed = parseLines(bytes)
            if (parsed.lines.isEmpty()) return null
            truncateTailIfNeeded(legacy, parsed.truncatedAt)
            return replay(parsed.lines)
        }
        val out = ArrayList<MessageNode>()
        for (file in pages) {
            val bytes = runCatching { file.readBytes() }.getOrNull() ?: continue
            val parsed = parseLines(bytes)
            truncateTailIfNeeded(file, parsed.truncatedAt)
            if (parsed.lines.isNotEmpty()) replayInto(parsed.lines, out)
        }
        return out
    }

    private fun truncateTailIfNeeded(file: File, truncatedAt: Long?) {
        truncatedAt?.let { keep ->
            runCatching {
                RandomAccessFile(file, "rw").use { raf -> raf.setLength(keep) }
            }.onFailure { Log.w(TAG, "truncate tail failed for ${file.name}", it) }
        }
    }

    /** 覆盖写入：按 32KB 切成多个自包含分片，临时目录写好再原子换名。 */
    suspend fun writeSnapshot(conversationId: String, nodes: List<MessageNode>) =
        withContext(Dispatchers.IO) {
            lockOf(conversationId).withLock {
                writePagedSnapshotLocked(conversationId, nodes)
                runCatching { legacyFileOf(conversationId).delete() }
                updateFileRefCache(conversationId, nodes)
            }
        }

    /** 只在完全没有数据时写快照；存在则返回 false，用于迁移防覆盖 */
    suspend fun writeSnapshotIfAbsent(conversationId: String, nodes: List<MessageNode>): Boolean =
        withContext(Dispatchers.IO) {
            lockOf(conversationId).withLock {
                if (hasAnyData(conversationId)) return@withLock false
                writePagedSnapshotLocked(conversationId, nodes)
                true
            }
        }

    private fun headerLine(pageIndex: Int): String = buildJsonObject {
        put("k", "h")
        put("v", FORMAT_VERSION)
        put("p", pageIndex)
    }.toString()

    /** 把一个页面里的节点编码为 `f` 行（单页压紧格式） */
    private fun pageSnapshotLine(nodes: List<MessageNode>): String = buildJsonObject {
        put("k", "f")
        put("n", encodeNodes(nodes))
    }.toString()

    /** 当前页超出目标大小时另起一页；单个节点超 32KB 时独占一页。 */
    private fun writePagedSnapshotLocked(conversationId: String, nodes: List<MessageNode>) {
        val dir = dirOf(conversationId)
        val tmp = File(rootDir, "$conversationId.paged.tmp")
        rootDir.mkdirs()
        if (tmp.exists()) runCatching { tmp.deleteRecursively() }
        if (!tmp.mkdirs()) {
            Log.e(TAG, "writePagedSnapshotLocked: cannot create $tmp")
            return
        }
        val chunks = ArrayList<List<MessageNode>>()
        var cur = ArrayList<MessageNode>()
        var curBytes = 0
        nodes.forEach { node ->
            val line = pageNodeLine(node).replaceLoneSurrogates()
            val size = line.length + 1
            if (cur.isNotEmpty() && curBytes + size > PAGE_TARGET_BYTES) {
                chunks.add(cur)
                cur = ArrayList()
                curBytes = 0
            }
            cur.add(node)
            curBytes += size
        }
        if (cur.isNotEmpty()) chunks.add(cur)
        // 空会话也要有一个空页，让 exists 返回 true
        if (chunks.isEmpty()) chunks.add(emptyList())

        chunks.forEachIndexed { index, chunk ->
            val out = File(tmp, "p%04d.jsonl".format(index))
            FileOutputStream(out, false).use { f ->
                f.write((headerLine(index) + "\n").toByteArray(Charsets.UTF_8))
                if (chunk.isNotEmpty()) {
                    f.write((pageSnapshotLine(chunk).replaceLoneSurrogates() + "\n").toByteArray(Charsets.UTF_8))
                }
                f.flush()
                runCatching { f.fd.sync() }
            }
        }
        // 先挪走旧目录，再原子换名；失败则回滚，保证不会半路丢数据
        val old = File(rootDir, "$conversationId.old")
        if (old.exists()) runCatching { old.deleteRecursively() }
        if (dir.exists() && !dir.renameTo(old)) {
            Log.e(TAG, "writePagedSnapshotLocked: cannot rename old dir for $conversationId")
            tmp.deleteRecursively()
            return
        }
        if (!tmp.renameTo(dir)) {
            Log.e(TAG, "writePagedSnapshotLocked: cannot rename new dir for $conversationId")
            if (old.exists()) old.renameTo(dir)
            return
        }
        if (old.exists()) runCatching { old.deleteRecursively() }
    }

    /** 单节点的完整行（用于算分片大小） */
    private fun pageNodeLine(node: MessageNode): String = buildJsonObject {
        put("k", "n")
        put("id", node.id.toString())
        put("s", node.selectIndex)
        put("m", encodeMessages(node.messages))
    }.toString()

    /**
     * 增量写入：previous/current 的差异追加到最后一页，
     * 若最后一页超过 PAGE_MAX_BYTES 则把整份 current 重切成新分片。
     * previous 为 null 或无法用少量记录表达时退回全量分片重写。
     */
    suspend fun appendDiff(
        conversationId: String,
        previous: List<MessageNode>?,
        current: List<MessageNode>,
        durable: Boolean,
    ) = withContext(Dispatchers.IO) {
        lockOf(conversationId).withLock {
            migrateLegacyLocked(conversationId)
            val pages = sortedPages(conversationId)
            if (previous == null || pages.isEmpty()) {
                writePagedSnapshotLocked(conversationId, current)
                runCatching { legacyFileOf(conversationId).delete() }
                updateFileRefCache(conversationId, current)
                return@withLock
            }
            val records = buildDiffRecords(previous, current)
            if (records == null) {
                // durable=false 是流式 checkpoint（每 3 秒一次），只是崩溃保险：
                // 差异无法增量表达（通常是生成中的大回复）就跳过这次，
                // 3 秒后或轮次结束的 durable=true 才值得全量重写，绝不在 checkpoint 里重切 12MB
                if (!durable) return@withLock
                writePagedSnapshotLocked(conversationId, current)
                updateFileRefCache(conversationId, current)
                return@withLock
            }
            if (records.isEmpty()) return@withLock
            val last = pages.last()
            // 每页必须能独立重放：追加到最后一页的增量只能作用于最后一页已有的节点。
            // 检查 previous 中所有「不在最后一页」的节点，在 current 同下标处是否原样保留；
            // 若有改动/删除/重排（意味着 diff 会生成跨页的 d/u/a/s/t/i 记录），退回全量重切。
            val lastBytes = runCatching { last.readBytes() }.getOrNull()
            if (lastBytes == null) {
                writePagedSnapshotLocked(conversationId, current)
                updateFileRefCache(conversationId, current)
                return@withLock
            }
            val lastParsed = parseLines(lastBytes)
            val lastNodes = if (lastParsed.lines.isEmpty()) emptyList()
                else replay(lastParsed.lines)
            val lastIds = lastNodes.mapTo(HashSet()) { it.id.toString() }
            val crossPageChange = previous.indices.any { i ->
                val prev = previous[i]
                prev.id.toString() !in lastIds &&
                    (i >= current.size || current[i] !== prev || current[i].id != prev.id)
            }
            if (crossPageChange) {
                if (!durable) return@withLock
                writePagedSnapshotLocked(conversationId, current)
                updateFileRefCache(conversationId, current)
                return@withLock
            }
            val sb = StringBuilder()
            records.forEach { sb.append(it.replaceLoneSurrogates()).append('\n') }
            val delta = sb.toString().toByteArray(Charsets.UTF_8)
            // 单页超过 64KB 时重切，保证每片轻量；但若最后一页本来就是单个巨型节点页
            // （重切也拆不开），只要增量不大就直接追加，避免每次发消息都全量重写 14MB。
            val lastWasOversized = last.length() > PAGE_MAX_BYTES
            if (delta.size > PAGE_TARGET_BYTES || (!lastWasOversized && last.length() + delta.size > PAGE_MAX_BYTES)) {
                // 同上：checkpoint 不做全量重切，等 durable=true 再写
                if (!durable) return@withLock
                writePagedSnapshotLocked(conversationId, current)
                updateFileRefCache(conversationId, current)
                return@withLock
            }
            FileOutputStream(last, true).use { out ->
                out.write(delta)
                out.flush()
                if (durable) runCatching { out.fd.sync() }
            }
            updateFileRefCache(conversationId, current)
        }
    }

    suspend fun delete(conversationId: String) = withContext(Dispatchers.IO) {
        lockOf(conversationId).withLock {
            runCatching { dirOf(conversationId).deleteRecursively() }
            runCatching { legacyFileOf(conversationId).delete() }
            fileRefCache.values.forEach { it.remove(conversationId) }
        }
    }

    /** 最后一个分片日志行数太多时压紧成单页快照，避免尾页无限膨胀。 */
    suspend fun compactIfNeeded(conversationId: String, nodes: List<MessageNode>) {
        withContext(Dispatchers.IO) {
            lockOf(conversationId).withLock {
                val last = sortedPages(conversationId).lastOrNull() ?: return@withLock
                val lines = runCatching { last.useLines { it.count() } }.getOrDefault(0)
                // 分片后每页本来就不大，但最后一页会被增量记录不断追加（例如反复编辑同一个节点），
                // 行数或体积超过阈值就压紧重切，防止尾页膨胀
                if (lines <= 12 && last.length() <= PAGE_TARGET_BYTES) return@withLock
                writePagedSnapshotLocked(conversationId, nodes)
            }
        }
    }

    /**
     * 这个附件地址有没有被任何会话引用。
     * 索引建好后命中内存 O(1)；未建好时逐页扫（找到即返回）。
     */
    suspend fun hasFileReference(rawUrl: String): Boolean = withContext(Dispatchers.IO) {
        fileRefCache[rawUrl]?.let { if (it.isNotEmpty()) return@withContext true }
        if (fileRefIndexBuilt) return@withContext false
        val hit = runCatching {
            rootDir.listFiles { f -> f.isFile && f.name.endsWith(".jsonl") }.orEmpty()
                .any { file -> file.useLines { seq -> seq.any { it.contains(rawUrl) } } }
            rootDir.listFiles { f -> f.isDirectory }.orEmpty()
                .any { dir ->
                    val legacyHit = dir.listFiles { f -> f.isFile && f.name.endsWith(".jsonl") }.orEmpty()
                        .any { file -> file.useLines { seq -> seq.any { it.contains(rawUrl) } } }
                    val mDir = java.io.File(dir, "m")
                    legacyHit || mDir.listFiles { f -> f.isFile && f.name.endsWith(".jsonl") }.orEmpty()
                        .any { file -> file.useLines { seq -> seq.any { it.contains(rawUrl) } } }
                }
        }.getOrElse {
            Log.w(TAG, "hasFileReference: scan failed", it)
            false
        }
        hit
    }

    /** 附件引用索引是否已经从分片全量建好 */
    @Volatile private var fileRefIndexBuilt = false
    private val fileRefIndexMutex = Mutex()

    /** 全量建一次附件引用索引（后台调用，不阻塞 UI；字节级扫描，不解析 JSON）。 */
    suspend fun buildFileRefIndex() = withContext(Dispatchers.IO) {
        if (fileRefIndexBuilt) return@withContext
        fileRefIndexMutex.withLock {
            if (fileRefIndexBuilt) return@withLock
            val allFiles = ArrayList<File>()
            rootDir.listFiles { f -> f.isFile && f.name.endsWith(".jsonl") }
                ?.let { allFiles.addAll(it) }
            rootDir.listFiles { f -> f.isDirectory }?.forEach { dir ->
                dir.listFiles { f -> f.isFile && f.name.endsWith(".jsonl") }
                    ?.let { allFiles.addAll(it) }
                java.io.File(dir, "m").listFiles { f -> f.isFile && f.name.endsWith(".jsonl") }
                    ?.let { allFiles.addAll(it) }
            }
            allFiles.forEach { file ->
                val parentDir = file.parentFile
                val convId = when {
                    parentDir?.name == "m" && parentDir.parentFile != null -> parentDir.parentFile!!.name
                    parentDir?.parentFile == rootDir -> parentDir.name
                    else -> file.name.removeSuffix(".jsonl")
                }
                lockOf(convId).withLock {
                    val bytes = runCatching { file.readBytes() }.getOrNull() ?: return@withLock
                    if (bytes.isEmpty()) return@withLock
                    val urls = scanFileRefs(bytes)
                    fileRefCache.values.forEach { it.remove(convId) }
                    urls.forEach { url ->
                        fileRefCache.getOrPut(url) { ConcurrentHashMap.newKeySet() }.add(convId)
                    }
                }
            }
            fileRefIndexBuilt = true
            Log.i(TAG, "buildFileRefIndex: done (${fileRefCache.size} urls)")
        }
    }

    private fun scanFileRefs(bytes: ByteArray): Set<String> {
        val out = HashSet<String>()
        val needle = "file://".toByteArray(Charsets.UTF_8)
        var i = 0
        val n = bytes.size
        while (i <= n - needle.size) {
            var j = 0
            while (j < needle.size && bytes[i + j] == needle[j]) j++
            if (j < needle.size) { i++; continue }
            var end = i + needle.size
            while (end < n) {
                val b = bytes[end]
                if (b == DOUBLE_QUOTE || b == BACKSLASH || b == NEWLINE) break
                end++
            }
            if (end < n && end > i + needle.size) {
                val url = String(bytes, i, end - i, Charsets.UTF_8)
                if (url.length > 7) out.add(url)
            }
            i = end.coerceAtLeast(i + 1)
        }
        return out
    }

    /** 会话正文总字节数（统计用，不缓存） */
    fun fileSize(conversationId: String): Long {
        val legacy = legacyFileOf(conversationId)
        if (legacy.isFile) return legacy.length()
        return sortedPages(conversationId).sumOf { it.length() }
    }

    /** 目录里所有会话 id（兼容旧单文件与新分片目录） */
    fun listConversationIds(): List<String> {
        val out = HashSet<String>()
        rootDir.listFiles { f -> f.isFile && f.name.endsWith(".jsonl") }.orEmpty()
            .forEach { out.add(it.name.removeSuffix(".jsonl")) }
        rootDir.listFiles { f -> f.isDirectory }.orEmpty()
            .forEach { dir ->
                if (dir.listFiles { f -> f.isFile && f.name.matches(Regex("p\\d{4}\\.jsonl")) }
                    .orEmpty().isNotEmpty()) out.add(dir.name)
            }
        return out.toList()
    }

    /** 所有会话的活跃节点总数，给统计页用；不解析消息体。 */
    suspend fun countNodes(): Int = withContext(Dispatchers.IO) {
        var total = 0
        listConversationIds().forEach { convId ->
            val order = ArrayList<String>()
            val files = sortedPages(convId).ifEmpty {
                legacyFileOf(convId).takeIf { it.isFile }?.let { listOf(it) } ?: emptyList()
            }
            files.forEach { file ->
                runCatching {
                    file.useLines { lines ->
                        lines.forEach { line ->
                            if (line.isBlank()) return@forEach
                            val obj = runCatching {
                                JsonInstant.parseToJsonElement(line).jsonObject
                            }.getOrNull() ?: return@forEach
                            when (obj["k"]?.jsonPrimitive?.content) {
                                "f" -> {
                                    order.clear()
                                    obj["n"]?.jsonArray?.forEach { item ->
                                        item.jsonObject["id"]?.jsonPrimitive?.content?.let(order::add)
                                    }
                                }
                                "n", "r", "i" -> {
                                    val id = obj["id"]?.jsonPrimitive?.content ?: return@forEach
                                    if (id !in order) order.add(id)
                                }
                                "d" -> obj["id"]?.jsonPrimitive?.content?.let(order::remove)
                                "t" -> {
                                    val id = obj["id"]?.jsonPrimitive?.content.orEmpty()
                                    if (id.isEmpty()) {
                                        order.clear()
                                    } else {
                                        val pos = order.indexOf(id)
                                        if (pos >= 0) {
                                            while (order.size > pos + 1) order.removeAt(order.size - 1)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            total += order.size
        }
        total
    }

    /** 附件引用缓存增量维护：写入时按会话清掉旧条目，再写入当前内容的引用 */
    private fun updateFileRefCache(conversationId: String, nodes: List<MessageNode>) {
        fileRefCache.values.forEach { it.remove(conversationId) }
        val urls = extractFileUrls(nodes)
        urls.forEach { url ->
            fileRefCache.getOrPut(url) { ConcurrentHashMap.newKeySet() }.add(conversationId)
        }
    }

    // ---------------- 日志编码 ----------------

    private fun headerLine(): String = buildJsonObject {
        put("k", "h")
        put("v", FORMAT_VERSION)
    }.toString()

    private fun snapshotLine(nodes: List<MessageNode>): String = buildJsonObject {
        put("k", "f")
        put("n", encodeNodes(nodes))
    }.toString()

    private fun encodeNodes(nodes: List<MessageNode>): JsonArray = buildJsonArray {
        nodes.forEach { add(encodeNode(it)) }
    }

    private fun encodeNode(node: MessageNode): JsonObject = buildJsonObject {
        put("id", node.id.toString())
        put("s", node.selectIndex)
        put("m", encodeMessages(node.messages))
    }

    private fun encodeMessages(messages: List<UIMessage>): JsonArray = buildJsonArray {
        messages.forEach { add(encodeMessage(it)) }
    }

    private fun encodeMessage(message: UIMessage): JsonObject =
        JsonInstant.encodeToJsonElement(message).jsonObject

    /**
     * 计算 previous → current 的增量记录。返回 null 表示这种变化没法用少量记录表达，
     * 调用方应该退成整份快照（正确优先）。
     */
    private fun buildDiffRecords(
        previous: List<MessageNode>,
        current: List<MessageNode>,
    ): List<String>? {
        val prevIds = previous.map { it.id.toString() }
        val curIds = current.map { it.id.toString() }

        // 共同前缀（按节点 id 严格相同）
        var prefix = 0
        while (prefix < prevIds.size && prefix < curIds.size && prevIds[prefix] == curIds[prefix]) {
            prefix++
        }
        val prevRest = prevIds.subList(prefix, prevIds.size)
        val curRest = curIds.subList(prefix, curIds.size)

        val records = ArrayList<String>()

        when {
            prevRest.isEmpty() -> {
                // 纯追加
                for (i in prefix until current.size) {
                    records.add(appendNodeRecord(current[i]))
                }
            }

            curRest.isEmpty() -> {
                // 截断到 prefix 个节点
                if (prefix == 0) {
                    records.add(clearRecord())
                } else {
                    records.add(truncateRecord(prevIds[prefix - 1]))
                }
            }

            // 中间插入一个节点，其余完全一致
            curRest.size == prevRest.size + 1 ->
                if (prevRest == curRest.subList(1, curRest.size)) {
                    val inserted = current[prefix]
                    val afterId = if (prefix == 0) null else prevIds[prefix - 1]
                    records.add(insertRecord(inserted, afterId))
                } else {
                    return null
                }

            // 中间删除一个节点，其余完全一致
            curRest.size + 1 == prevRest.size ->
                if (curRest == prevRest.subList(1, prevRest.size)) {
                    records.add(deleteRecord(prevIds[prefix]))
                } else {
                    return null
                }

            prevRest.isEmpty() && curRest.isEmpty() -> Unit

            else -> return null
        }

        // 共同前缀里的节点，逐个比较消息内容和选中分支
        for (i in 0 until prefix) {
            // 未变的节点在内存里还是同一个实例，引用相等直接跳过，省掉深比较
            if (previous[i] === current[i]) continue
            val diff = diffNode(previous[i], current[i]) ?: return null
            records.addAll(diff)
        }

        // 纯追加的那些节点如果 messages 为空就不该落库（和 Conversation.messageNodes 的语义一致）
        return records
    }

    /** 同一个节点的消息差异：追加候选、替换某条、切换选中分支。 */
    private fun diffNode(previous: MessageNode, current: MessageNode): List<String>? {
        if (previous === current) return emptyList()
        val nodeId = current.id.toString()
        val records = ArrayList<String>()

        val prevIds = previous.messages.map { it.id.toString() }
        val curIds = current.messages.map { it.id.toString() }

        var p = 0
        while (p < prevIds.size && p < curIds.size && prevIds[p] == curIds[p]) {
            // 同一条消息（id 相同），看内容有没有变
            if (previous.messages[p] != current.messages[p]) {
                records.add(replaceMessageRecord(nodeId, p, current.messages[p]))
            }
            p++
        }

        // 前缀之后：
        // 1) current 更长且前面一致 → 追加候选
        // 2) current 更短 → 删除候选（用整节点重写，频率很低）
        // 3) 长度一样但中间不一致 → 用整节点重写
        if (p == prevIds.size) {
            // 末尾追加
            for (i in p until curIds.size) {
                records.add(appendCandidateRecord(nodeId, current.messages[i], current.selectIndex))
            }
        } else if (curIds.size != prevIds.size || p < curIds.size) {
            // 删了候选或者中间被改写了：整节点覆盖，保证正确
            records.add(rewriteNodeRecord(current))
        }

        if (previous.selectIndex != current.selectIndex) {
            records.add(selectRecord(nodeId, current.selectIndex))
        }
        return records
    }

    private fun appendNodeRecord(node: MessageNode): String = buildJsonObject {
        put("k", "n")
        put("id", node.id.toString())
        put("s", node.selectIndex)
        put("m", encodeMessages(node.messages))
    }.toString()

    private fun rewriteNodeRecord(node: MessageNode): String = buildJsonObject {
        put("k", "r")
        put("id", node.id.toString())
        put("s", node.selectIndex)
        put("m", encodeMessages(node.messages))
    }.toString()

    private fun appendCandidateRecord(nodeId: String, message: UIMessage, selectIndex: Int): String =
        buildJsonObject {
            put("k", "a")
            put("id", nodeId)
            put("s", selectIndex)
            put("m", encodeMessage(message))
        }.toString()

    private fun replaceMessageRecord(nodeId: String, index: Int, message: UIMessage): String =
        buildJsonObject {
            put("k", "u")
            put("id", nodeId)
            put("mi", index)
            put("m", encodeMessage(message))
        }.toString()

    private fun selectRecord(nodeId: String, selectIndex: Int): String = buildJsonObject {
        put("k", "s")
        put("id", nodeId)
        put("s", selectIndex)
    }.toString()

    private fun deleteRecord(nodeId: String): String = buildJsonObject {
        put("k", "d")
        put("id", nodeId)
    }.toString()

    private fun truncateRecord(nodeId: String): String = buildJsonObject {
        put("k", "t")
        put("id", nodeId)
    }.toString()

    private fun clearRecord(): String = buildJsonObject {
        put("k", "t")
        put("id", "")
    }.toString()

    private fun insertRecord(node: MessageNode, afterId: String?): String = buildJsonObject {
        put("k", "i")
        put("id", node.id.toString())
        put("after", afterId ?: "")
        put("s", node.selectIndex)
        put("m", encodeMessages(node.messages))
    }.toString()

    // ---------------- 日志解析与重放 ----------------

    private class ParsedLog(
        val lines: List<String>,
        /** 末尾有残行时，最后一个完整行结束的字节位置；没有残行时为 null */
        val truncatedAt: Long?,
    )

    private fun parseLines(bytes: ByteArray): ParsedLog {
        val lines = ArrayList<String>()
        var start = 0
        var lastCompleteEnd = 0L
        var i = 0
        while (i < bytes.size) {
            if (bytes[i] == NEWLINE) {
                val len = i - start
                if (len > 0) {
                    lines.add(String(bytes, start, len, Charsets.UTF_8))
                }
                start = i + 1
                lastCompleteEnd = start.toLong()
            }
            i++
        }
        // 末尾没有换行：剩下的字节不完整，下次写入前会把文件截回最后一个完整行
        val truncatedAt = if (start < bytes.size) lastCompleteEnd else null
        return ParsedLog(lines, truncatedAt)
    }

    /** 把一页的行重放到 out（每页自带 h 头；本页 f 行清空本页状态，不跨页） */
    private fun replayInto(lines: List<String>, out: MutableList<MessageNode>) {
        val pageNodes = replay(lines)
        out.addAll(pageNodes)
    }

    private fun replay(lines: List<String>): List<MessageNode> {
        val order = ArrayList<String>()
        val messages = HashMap<String, MutableList<UIMessage>>()
        val selectIndex = HashMap<String, Int>()

        for (raw in lines) {
            if (raw.isBlank()) continue
            val obj = try {
                JsonInstant.parseToJsonElement(raw).jsonObject
            } catch (e: Exception) {
                Log.w(TAG, "replay: skip broken line", e)
                continue
            }
            when (obj["k"]?.jsonPrimitive?.content) {
                "h" -> Unit

                "f" -> {
                    order.clear(); messages.clear(); selectIndex.clear()
                    obj["n"]?.jsonArray?.forEach { item ->
                        val node = decodeNode(item.jsonObject) ?: return@forEach
                        order.add(node.id)
                        messages[node.id] = node.messages.toMutableList()
                        selectIndex[node.id] = node.selectIndex
                    }
                }

                "n" -> {
                    val node = decodeNode(obj) ?: continue
                    if (!messages.containsKey(node.id)) order.add(node.id)
                    messages[node.id] = node.messages.toMutableList()
                    selectIndex[node.id] = node.selectIndex
                }

                "r" -> {
                    // 整节点覆盖：节点已存在就原地替换内容，不然追加到末尾
                    val node = decodeNode(obj) ?: continue
                    if (!messages.containsKey(node.id)) order.add(node.id)
                    messages[node.id] = node.messages.toMutableList()
                    selectIndex[node.id] = node.selectIndex
                }

                "a" -> {
                    val id = obj.str("id") ?: continue
                    val message = obj["m"]?.let { decodeMessage(it.jsonObject) } ?: continue
                    val list = messages[id] ?: continue
                    list.add(message)
                    obj["s"]?.jsonPrimitive?.intOrNull?.let { selectIndex[id] = it }
                }

                "u" -> {
                    val id = obj.str("id") ?: continue
                    val index = obj["mi"]?.jsonPrimitive?.intOrNull ?: continue
                    val message = obj["m"]?.let { decodeMessage(it.jsonObject) } ?: continue
                    val list = messages[id] ?: continue
                    if (index in list.indices) list[index] = message
                }

                "s" -> {
                    val id = obj.str("id") ?: continue
                    val index = obj["s"]?.jsonPrimitive?.intOrNull ?: continue
                    if (messages.containsKey(id)) selectIndex[id] = index
                }

                "d" -> {
                    val id = obj.str("id") ?: continue
                    order.remove(id)
                    messages.remove(id)
                    selectIndex.remove(id)
                }

                "t" -> {
                    val id = obj.str("id").orEmpty()
                    if (id.isEmpty()) {
                        order.clear(); messages.clear(); selectIndex.clear()
                    } else {
                        val pos = order.indexOf(id)
                        if (pos >= 0) {
                            for (i in order.size - 1 downTo pos + 1) {
                                messages.remove(order[i])
                                selectIndex.remove(order[i])
                                order.removeAt(i)
                            }
                        }
                    }
                }

                "i" -> {
                    val node = decodeNode(obj) ?: continue
                    val after = obj.str("after").orEmpty()
                    if (messages.containsKey(node.id)) {
                        order.remove(node.id)
                    }
                    // 锚点还没存在（文件被截坏）时宁可在末尾追加，也不要抛下标越界
                    val anchor = if (after.isEmpty()) -1 else order.indexOf(after)
                    when {
                        after.isEmpty() -> order.add(0, node.id)
                        anchor >= 0 -> order.add((anchor + 1).coerceAtMost(order.size), node.id)
                        else -> order.add(node.id)
                    }
                    messages[node.id] = node.messages.toMutableList()
                    selectIndex[node.id] = node.selectIndex
                }
            }
        }

        return order.mapNotNull { id ->
            val list = messages[id] ?: return@mapNotNull null
            if (list.isEmpty()) return@mapNotNull null
            MessageNode(
                id = Uuid.parse(id),
                messages = list.toList(),
                selectIndex = (selectIndex[id] ?: 0).coerceIn(0, list.lastIndex),
            )
        }
    }

    private fun decodeNode(obj: JsonObject): DecodedNode? {
        val id = obj.str("id") ?: return null
        val list = obj["m"]?.jsonArray?.mapNotNull { item ->
            runCatching { decodeMessage(item.jsonObject) }.getOrNull()
        } ?: return null
        if (list.isEmpty()) return null
        val select = obj["s"]?.jsonPrimitive?.intOrNull ?: 0
        return DecodedNode(id, list, select)
    }

    private class DecodedNode(
        val id: String,
        val messages: List<UIMessage>,
        val selectIndex: Int,
    )

    private fun decodeMessage(obj: JsonObject): UIMessage =
        JsonInstant.decodeFromJsonElement<UIMessage>(obj)

    private fun JsonObject.str(key: String): String? =
        this[key]?.jsonPrimitive?.content?.takeIf { it.isNotEmpty() }

    private fun extractFileUrls(nodes: List<MessageNode>): Set<String> = buildSet {
        nodes.forEach { node ->
            node.messages.forEach { message ->
                message.parts.forEach { part ->
                    // 只取本地文件引用，和 FilesManager 的清理范围一致
                    val url = fileUrlOf(part)
                    if (url != null && url.startsWith("file://")) add(url)
                    toolUrlsOf(part).forEach { nested ->
                        if (nested.startsWith("file://")) add(nested)
                    }
                }
            }
        }
    }

    private fun fileUrlOf(part: me.rerere.ai.ui.UIMessagePart): String? = when (part) {
        is me.rerere.ai.ui.UIMessagePart.Image -> part.url
        is me.rerere.ai.ui.UIMessagePart.Document -> part.url
        is me.rerere.ai.ui.UIMessagePart.Video -> part.url
        is me.rerere.ai.ui.UIMessagePart.Audio -> part.url
        else -> null
    }

    private fun toolUrlsOf(part: me.rerere.ai.ui.UIMessagePart): List<String> {
        if (part !is me.rerere.ai.ui.UIMessagePart.Tool) return emptyList()
        val out = ArrayList<String>()
        part.output.forEach { nested ->
            fileUrlOf(nested)?.let { out.add(it) }
            if (nested is me.rerere.ai.ui.UIMessagePart.Tool) out.addAll(toolUrlsOf(nested))
        }
        return out
    }

    companion object {
        private const val FORMAT_VERSION = 1
        private const val NEWLINE: Byte = 0x0A
        private const val DOUBLE_QUOTE: Byte = 0x22
        private const val BACKSLASH: Byte = 0x5C
        private const val PAGE_TARGET_BYTES = 32 * 1024
        private const val PAGE_MAX_BYTES = 64 * 1024

        /** 单节点编码（一消息一文件用） */
        fun encodeSingleNode(node: MessageNode, json: kotlinx.serialization.json.Json): String = buildJsonObject {
            put("k", "n")
            put("id", node.id.toString())
            put("s", node.selectIndex)
            put("m", buildJsonArray {
                node.messages.forEach { add(json.encodeToJsonElement(UIMessage.serializer(), it)) }
            })
        }.toString()

        /** 从单节点文件解出唯一 MessageNode */
        fun decodeSingleNode(lines: List<String>, json: kotlinx.serialization.json.Json): MessageNode? {
            for (raw in lines) {
                val obj = runCatching { json.parseToJsonElement(raw).jsonObject }.getOrNull() ?: continue
                if (obj["k"]?.jsonPrimitive?.content != "n") continue
                val id = obj["id"]?.jsonPrimitive?.content ?: return null
                val select = obj["s"]?.jsonPrimitive?.intOrNull ?: 0
                val messages = obj["m"]?.jsonArray?.mapNotNull { item ->
                    runCatching { json.decodeFromJsonElement(UIMessage.serializer(), item) }.getOrNull()
                } ?: return null
                if (messages.isEmpty()) return null
                return MessageNode(Uuid.parse(id), messages, select)
            }
            return null
        }

        /** 目录位置：<filesDir>/db/conversations */
        fun defaultDir(filesDir: File): File = File(File(filesDir, "db"), "conversations")
    }
}
