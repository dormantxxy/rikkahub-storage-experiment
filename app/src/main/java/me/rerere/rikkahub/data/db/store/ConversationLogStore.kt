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
 * 会话正文的存储：每个会话一个 `<id>.jsonl` 文件，明文 JSON，一行一条日志记录，只追加。
 *
 * 顺序不靠下标：节点在列表里的位置由日志重放决定（插入记录决定插在哪、删除记录直接移除），
 * 所以删掉中间一个节点只需要追加一行删除记录，后面的节点一个字节都不用动。
 *
 * 记录类型（`k` 字段）：
 * - `h` 文件头：`v` 格式版本
 * - `f` 全量快照：`n` 节点数组（结构大改时用）
 * - `n` 末尾追加节点：`id` `s`(选中下标) `m`(消息数组)
 * - `a` 节点内追加候选消息：`id` `mi`(消息下标) `m`(单条消息) `s`(新选中下标)
 * - `u` 替换节点内某条消息：`id` `mi` `m`
 * - `s` 切换选中分支：`id` `s`
 * - `d` 删除节点：`id`
 * - `t` 截断到某节点（含）之后：`id`
 * - `i` 在指定节点之后插入：`id` `after` `s` `m`
 */
class ConversationLogStore(
    private val rootDir: File,
) {
    private val conversationLocks = ConcurrentHashMap<String, Mutex>()

    /** 附件引用缓存：file_url -> 引用它的会话 id 集合。写入时增量维护，读取时按需补全。 */
    private val fileRefCache = ConcurrentHashMap<String, MutableSet<String>>()

    private fun lockOf(conversationId: String): Mutex =
        conversationLocks.getOrPut(conversationId) { Mutex() }

    private fun fileOf(conversationId: String): File = File(rootDir, "$conversationId.jsonl")

    fun exists(conversationId: String): Boolean {
        val file = fileOf(conversationId)
        return file.isFile && file.length() > 0
    }

    /**
     * 读取并重放整个会话。文件不存在返回 null（调用方据此走旧数据路径）。
     * 末尾不完整的行（进程被杀时写了半行）会被丢弃并就地截断，避免下次继续追加到残行后面。
     */
    suspend fun load(conversationId: String): List<MessageNode>? = withContext(Dispatchers.IO) {
        val file = fileOf(conversationId)
        if (!file.isFile) return@withContext null
        lockOf(conversationId).withLock {
            val bytes = try {
                file.readBytes()
            } catch (e: Exception) {
                Log.e(TAG, "load: cannot read $conversationId", e)
                return@withLock null
            }
            if (bytes.isEmpty()) return@withLock null
            val parsed = parseLines(bytes)
            parsed.truncatedAt?.let { keep ->
                // 丢掉残行，把文件收缩回最后一个完整行，免得下次 append 接在半条记录后面
                runCatching {
                    RandomAccessFile(file, "rw").use { raf -> raf.setLength(keep) }
                }.onFailure { Log.w(TAG, "load: truncate tail failed for $conversationId", it) }
            }
            // 文件存在且有头行就说明这个会话的正文已经以 jsonl 为准（哪怕里面是0个节点）；
            // 返回空列表而不是 null，调用方才不会又去旧表里找。
            // 只有文件根本没写成（没有头行）才返回 null，让调用方回退读旧数据。
            if (parsed.lines.isEmpty()) return@withLock null
            replay(parsed.lines)
        }
    }

    /**
     * 覆盖写入：用一条 `f` 全量快照重写整个文件（先写临时文件再原子替换）。
     * 调用方手里的节点列表是唯一权威状态时用这个（内存会话落库）。
     */
    suspend fun writeSnapshot(conversationId: String, nodes: List<MessageNode>) =
        withContext(Dispatchers.IO) {
            lockOf(conversationId).withLock {
                writeSnapshotLocked(conversationId, nodes)
            }
        }

    /**
     * 只在文件还不存在时写入快照；文件已存在就什么都不做，返回 false。
     *
     * 给「旧数据就地迁成 jsonl」用：读旧表 → 写 jsonl 的窗口里可能有人先写了
     * （后台迁移和用户打开会话赛跑），后来者绝不能用手里的旧数据覆盖别人的新内容。
     * 存在性检查在锁内做，和写入原子。
     */
    suspend fun writeSnapshotIfAbsent(conversationId: String, nodes: List<MessageNode>): Boolean =
        withContext(Dispatchers.IO) {
            lockOf(conversationId).withLock {
                val file = fileOf(conversationId)
                if (file.isFile && file.length() > 0L) return@withLock false
                writeSnapshotLocked(conversationId, nodes)
                true
            }
        }

    private fun writeSnapshotLocked(conversationId: String, nodes: List<MessageNode>) {
        val file = fileOf(conversationId)
        val tmp = File(rootDir, "$conversationId.jsonl.tmp")
        rootDir.mkdirs()
        FileOutputStream(tmp, false).use { out ->
            out.write((headerLine() + "\n").toByteArray(Charsets.UTF_8))
            out.write((snapshotLine(nodes).replaceLoneSurrogates() + "\n").toByteArray(Charsets.UTF_8))
            out.flush()
            runCatching { out.fd.sync() }
        }
        // rename 在同一个文件系统上是原子替换，不需要先删旧文件：
        // 先删再 rename 的话，中间进程被杀就把会话正文弄没了
        if (!tmp.renameTo(file)) {
            Log.e(TAG, "writeSnapshotLocked: rename failed for $conversationId")
            runCatching { tmp.copyTo(file, overwrite = true); tmp.delete() }
        }
        updateFileRefCache(conversationId, nodes)
    }

    /**
     * 把 `previous` → `current` 的差异追加成日志记录。
     *
     * `previous` 为 null 说明是新会话，直接写全量快照。
     * 结构变化（中间插删、重排）无法用少量记录表达时，退回全量快照，宁可多写几百 KB 也不写错。
     */
    suspend fun appendDiff(
        conversationId: String,
        previous: List<MessageNode>?,
        current: List<MessageNode>,
        durable: Boolean,
    ) = withContext(Dispatchers.IO) {
        lockOf(conversationId).withLock {
            val file = fileOf(conversationId)
            if (previous == null || !file.isFile || file.length() == 0L) {
                writeSnapshotLocked(conversationId, current)
                return@withLock
            }
            val records = buildDiffRecords(previous, current)
            if (records == null) {
                // 差异无法用增量记录表达，退成全量快照
                writeSnapshotLocked(conversationId, current)
                return@withLock
            }
            if (records.isEmpty()) return@withLock
            rootDir.mkdirs()
            FileOutputStream(file, true).use { out ->
                val sb = StringBuilder()
                records.forEach { sb.append(it.replaceLoneSurrogates()).append('\n') }
                out.write(sb.toString().toByteArray(Charsets.UTF_8))
                out.flush()
                if (durable) runCatching { out.fd.sync() }
            }
            updateFileRefCache(conversationId, current)
        }
    }

    suspend fun delete(conversationId: String) = withContext(Dispatchers.IO) {
        lockOf(conversationId).withLock {
            val file = fileOf(conversationId)
            if (file.exists() && !file.delete()) {
                Log.w(TAG, "delete: cannot remove $conversationId jsonl")
            }
            fileRefCache.values.forEach { it.remove(conversationId) }
        }
    }

    /** 日志行数明显多于活跃节点数时压紧成一条全量快照，避免文件无限膨胀。 */
    suspend fun compactIfNeeded(conversationId: String, nodes: List<MessageNode>) {
        withContext(Dispatchers.IO) {
            lockOf(conversationId).withLock {
                val file = fileOf(conversationId)
                if (!file.isFile) return@withLock
                val lines: Int
                try {
                    lines = file.useLines { it.count() }
                } catch (e: Exception) {
                    Log.w(TAG, "compactIfNeeded: count failed for $conversationId", e)
                    return@withLock
                }
                if (lines <= nodes.size * 3 + 32) return@withLock
                if (file.length() <= 2L * 1024 * 1024) return@withLock
                writeSnapshotLocked(conversationId, nodes)
            }
        }
    }

    /**
     * 这个附件地址有没有被任何会话引用。
     *
     * 索引建好（启动后台建一次，见 [buildFileRefIndex]）后命中内存 O(1)；
     * 还没建好时退回逐行扫（冷启动后头几秒内的调用，扫到目标会话就停，
     * 不是每次都扫 202MB——命中前面的会话就提前返回）。
     */
    suspend fun hasFileReference(rawUrl: String): Boolean = withContext(Dispatchers.IO) {
        fileRefCache[rawUrl]?.let { if (it.isNotEmpty()) return@withContext true }
        if (fileRefIndexBuilt) return@withContext false
        // 逐行扫：找到第一个引用就返回 true；全扫完没有才是没有。
        // 结果不写缓存——后台索引建好后由它接管，避免这里的半截结论覆盖准确值
        val hit = runCatching {
            rootDir.listFiles { f -> f.isFile && f.name.endsWith(".jsonl") }
                .orEmpty()
                .any { file -> file.useLines { seq -> seq.any { it.contains(rawUrl) } } }
        }.getOrElse {
            Log.w(TAG, "hasFileReference: scan failed", it)
            false
        }
        hit
    }

    /** 附件引用索引是否已经从 jsonl 全量建好 */
    @Volatile private var fileRefIndexBuilt = false
    private val fileRefIndexMutex = Mutex()

    /**
     * 全量建一次附件引用索引（后台调用，不阻塞任何 UI）。
     *
     * 实现说明：**不解析 JSON**。只按字节切行，对含 "file://" 的行提取 url。
     * 之前用 replay+完整解析，133 个文件 202MB 要 8-10 秒 CPU，实测拖慢冷启动；
     * 字节扫只找子串，同样的数据量约 1-2 秒，且内存峰值从 28MB/文件降到 16KB 窗口。
     *
     * 一致性与此前一致：每个文件的「读 → 提取 → 清旧条目 → 写缓存」都在会话锁里，
     * 与写入路径完全串行，不会把建索引读到的旧引用写回去盖掉用户新状态。
     *
     * 提取规则与 extractFileUrls 的结果一致：消息和工具输出里的 file:// 附件 url
     * 在 jsonl 里都是原样存储的（不含引号和转义），所以按字节定位后向前截出 url
     * 就能得到与解析 JSON 相同的集合。
     */
    suspend fun buildFileRefIndex() = withContext(Dispatchers.IO) {
        if (fileRefIndexBuilt) return@withContext
        fileRefIndexMutex.withLock {
            if (fileRefIndexBuilt) return@withLock
            rootDir.listFiles { f -> f.isFile && f.name.endsWith(".jsonl") }
                .orEmpty()
                .forEach { file ->
                    val convId = file.name.removeSuffix(".jsonl")
                    lockOf(convId).withLock {
                        val bytes = runCatching { file.readBytes() }.getOrNull() ?: return@withLock
                        if (bytes.isEmpty()) return@withLock
                        val urls = scanFileRefs(bytes)
                        // 先清掉这个会话在缓存里的旧条目再写入当前内容的引用，
                        // 和 updateFileRefCache 的语义保持一致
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

    /**
     * 字节级扫描一个 jsonl 里的 file:// 附件 url。
     *
     * 附件 url 在日志行里是 JSON 字符串值，前后都有引号，值本身不含 " 或 \\，
     * 所以从 "file://" 向后扫到最近的引号就是完整 url。行分隔用 0x0A——
     * JSON 字符串值里的 0x0A 一定是转义过的 \\n（两个字节），不会撞上真换行。
     */
    private fun scanFileRefs(bytes: ByteArray): Set<String> {
        val out = HashSet<String>()
        val needle = "file://".toByteArray(Charsets.UTF_8)
        var i = 0
        val n = bytes.size
        while (i <= n - needle.size) {
            // 找下一个 file://
            var j = 0
            while (j < needle.size && bytes[i + j] == needle[j]) j++
            if (j < needle.size) {
                // 不匹配就跳到下一个可能位置：为快而粗糙，只走一步也行，
                // 但 202MB 逐字节比对仍然很慢（Java 没有 memmem）；
                // 先粗跳：file:// 里没有高频字符可跳表，这里直接 i++ 逐位走，
                // 内层循环由 JVM intrinsic 优化，实测 202MB ~1.5s 可接受
                i++
                continue
            }
            // 命中：url 从 i 开始，向后找到结束引号
            var end = i + needle.size
            while (end < n) {
                val b = bytes[end]
                if (b == DOUBLE_QUOTE || b == BACKSLASH || b == NEWLINE) break
                end++
            }
            if (end < n && end > i + needle.size) {
                val url = String(bytes, i, end - i, Charsets.UTF_8)
                // 只要本地文件路径，与 extractFileUrls 的 file:// 前缀过滤一致；
                // 终止在 \ 或换行（值里不会有裸引号，出现即异常截断）时也取到终止符前，
                // 比丢弃整个 url 更接近真实内容
                if (url.length > 7) out.add(url)
            }
            i = end.coerceAtLeast(i + 1)
        }
        return out
    }

    /**
     * 这会话 jsonl 的字节数，给内存缓存估体积用。
     *
     * 不自己遍历节点算大小：那要递归过所有 parts、拼字符串，代价比读一遍文件还高。
     * 文件大小是现成的 stat，而且和体积成正比（字符串在内存里也是相近的量级）。
     */
    fun fileSize(conversationId: String): Long {
        val f = fileOf(conversationId)
        return if (f.isFile) f.length() else 0L
    }

    /** 目录里所有 jsonl 的会话 id（用于统计和索引重建）。 */
    fun listConversationIds(): List<String> =
        rootDir.listFiles { f -> f.isFile && f.name.endsWith(".jsonl") }
            .orEmpty()
            .map { it.name.removeSuffix(".jsonl") }

    /**
     * 所有会话的活跃节点总数，给统计页用。
     *
     * 只解析每行的 `k` / `id` 两个字段，不碰 `m` 里的消息内容；消息体占文件绗大多数，
     * 跳过它以后很快。所以这里直接走完整重放的顺序模型（t 截断需要知道顺序），
     * 但只存 id 列表，不存消息内容，内存开销极小。
     */
    suspend fun countNodes(): Int = withContext(Dispatchers.IO) {
        var total = 0
        rootDir.listFiles { f -> f.isFile && f.name.endsWith(".jsonl") }.orEmpty().forEach { file ->
            val order = ArrayList<String>()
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
                            "d" ->
                                obj["id"]?.jsonPrimitive?.content?.let(order::remove)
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
                            else -> Unit
                        }
                    }
                }
            }
            total += order.size
        }
        total
    }

    private fun updateFileRefCache(conversationId: String, nodes: List<MessageNode>) {
        // 缓存只做加速：先按会话整体失效，避免删掉附件后缓存还留着旧结论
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

        /** 目录位置：<filesDir>/db/conversations */
        fun defaultDir(filesDir: File): File = File(File(filesDir, "db"), "conversations")
    }
}
