package me.rerere.rikkahub.data.repository

import android.database.sqlite.SQLiteBlobTooBigException
import android.database.sqlite.SQLiteDatabaseCorruptException
import android.util.Log
import androidx.paging.Pager
import androidx.paging.PagingConfig
import androidx.paging.PagingData
import androidx.paging.PagingSource
import androidx.paging.map
import androidx.room.withTransaction
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerializationException
import me.rerere.ai.ui.UIMessage
import me.rerere.rikkahub.AppScope
import me.rerere.rikkahub.data.datastore.ConversationSortOrder
import me.rerere.rikkahub.data.db.AppDatabase
import me.rerere.rikkahub.data.db.dao.ConversationDAO
import me.rerere.rikkahub.data.db.dao.FavoriteDAO
import me.rerere.rikkahub.data.db.dao.MessageNodeDAO
import me.rerere.rikkahub.data.db.entity.ConversationEntity
import me.rerere.rikkahub.data.db.entity.MessageNodeEntity
import me.rerere.rikkahub.data.db.fts.MessageFtsManager
import me.rerere.rikkahub.data.db.fts.MessageSearchSort
import me.rerere.rikkahub.data.db.store.ConversationLogStore
import me.rerere.rikkahub.data.files.FilesManager
import me.rerere.rikkahub.data.model.Conversation
import me.rerere.rikkahub.data.model.MessageNode
import me.rerere.rikkahub.data.model.computePreview
import me.rerere.rikkahub.utils.JsonInstant
import me.rerere.rikkahub.utils.replaceLoneSurrogates
import me.rerere.rikkahub.utils.splitSqliteMergedSurrogates
import java.time.Instant
import kotlin.uuid.Uuid

private const val TAG = "ConversationRepository"

class ConversationRepository(
    private val conversationDAO: ConversationDAO,
    private val messageNodeDAO: MessageNodeDAO,
    private val favoriteDAO: FavoriteDAO,
    private val database: AppDatabase,
    private val filesManager: FilesManager,
    private val messageFtsManager: MessageFtsManager,
    private val appScope: AppScope,
    private val logStore: ConversationLogStore,
) {
    companion object {
        private const val PAGE_SIZE = 20
        private const val INITIAL_LOAD_SIZE = 40

        /**
         * 正文内存缓存（同时是算增量日志的基准）的体积上限，按 JSON 字符数估算。
         *
         * 为什么不能按节点数限制（之前就是这么写的，已经是 bug）：真机上 12MB 的会话
         * 只有 265 个节点，而 14.4MB 的反而有 796 个——大小和节点数完全不成比例，
         * 因为体积 90% 是工具输出文本。按节点数卡 400 的结果是最大的那几个会话
         * 永远被挤出缓存，每次切回去都要重解析 13MB JSON（实测 63ms + 28MB 瞬时分配）。
         *
         * jsonl 是 append-only 日志，重放只能从头读，没法只读尾部；所以“切回秒进”只能靠这里。
         * 上限定 24MB：够装下 1 个超大 cop会话（14.4MB）加一串小会话，低端机也吃得住。
         */
        private const val MAX_CACHED_CHARS = 24L * 1024 * 1024
    }

    private val rebuildIndexMutex = Mutex()

    /**
     * 已加载会话的内存缓存（LRU，按体积限量）。
     *
     * 会话正文是 append-only 日志，重放只能从头读，所以“切回来秒进”靠的就是这个：
     * 实测 13MB / 656 节点的会话冷读 63ms，命中后是 0。
     * 任何写入/删除都会使它失效，不会拿到过期内容。
     */
    private val nodeCache = object : LinkedHashMap<String, List<MessageNode>>(8, 0.75f, true) {}
    private val nodeCacheLock = Any()

    /** 每个缓存条目估算的字符数（按 jsonl 记下的体积），用于限量淘汰 */
    private val nodeCacheSizes = HashMap<String, Long>()
    private var cachedChars = 0L

    /** 每个缓存条目的收藏节点 id 集合；与库里的对得上就不必重新构造节点对象 */
    private val nodeCacheFavorites = HashMap<String, Set<Uuid>>()

    private fun cacheGet(id: String): List<MessageNode>? = synchronized(nodeCacheLock) {
        nodeCache[id]
    }

    private fun cachePut(id: String, nodes: List<MessageNode>, sizeChars: Long) = synchronized(nodeCacheLock) {
        nodeCache.remove(id)?.let { cachedChars -= nodeCacheSizes.remove(id) ?: 0L }
        nodeCache[id] = nodes
        nodeCacheSizes[id] = sizeChars
        // 收藏标记跟上次不一定一致（写入路径不查 favorites 表），强制下次重算
        nodeCacheFavorites.remove(id)
        cachedChars += sizeChars
        // 超过上限就淘汰最久没用过的，直到降下来。
        // 至少留一个：不然一份超大会话刚放进去就被自己挤出去，永远命不中
        while (cachedChars > MAX_CACHED_CHARS && nodeCache.size > 1) {
            val eldest = nodeCache.keys.firstOrNull() ?: break
            nodeCache.remove(eldest)
            nodeCacheFavorites.remove(eldest)
            cachedChars -= nodeCacheSizes.remove(eldest) ?: 0L
        }
    }

    private fun cacheDrop(id: String) = synchronized(nodeCacheLock) {
        nodeCache.remove(id)
        nodeCacheFavorites.remove(id)
        cachedChars -= nodeCacheSizes.remove(id) ?: 0L
    }

    suspend fun hasFileReference(fileUrl: String): Boolean {
        // jsonl 的附件索引/逐行扫都用原始 url 做 key（提取逻辑 extractFileUrls 收集的就是原始 url）
        if (logStore.hasFileReference(fileUrl)) return true
        // 还没迁的旧会话仍只在 message_node 表里。不能只看 jsonl 就判“没引用”，
        // 否则待发附件的清理会把旧会话还在用的图片当垃圾删掉。
        // 旧表一旦清空就不必再查它（空表很快，但没必要反复跑 SQL）
        if (!legacyNodesCleared) {
            if (messageNodeDAO.hasFileReference(JsonInstant.encodeToString(fileUrl))) return true
        }
        return false
    }

    /** 旧表是否已经清空；为空时跳过每次的旧表查询 */
    @Volatile private var legacyNodesCleared = false

    suspend fun getRecentConversations(assistantId: Uuid, limit: Int = 10): List<Conversation> {
        return conversationDAO.getRecentConversationsOfAssistant(
            assistantId = assistantId.toString(),
            limit = limit
        ).map { entity ->
            // 只要 id/title/updateAt 三个字段，不读正文（一个会话可能 14MB，读 30 个就是 400MB IO）
            conversationEntityToConversation(entity, emptyList())
        }
    }

    fun getConversationsOfAssistant(assistantId: Uuid): Flow<List<Conversation>> {
        return conversationDAO
            .getConversationsOfAssistant(assistantId.toString())
            .map { flow ->
                flow.map { entity ->
                    // 列表视图不需要完整的 nodes，使用空列表
                    conversationEntityToConversation(entity, emptyList())
                }
            }
    }

    suspend fun getTitlesOfAssistant(assistantId: Uuid): Set<String> =
        conversationDAO.getTitlesOfAssistant(assistantId.toString()).toSet()

    fun getConversationsOfAssistantPaging(assistantId: Uuid): Flow<PagingData<Conversation>> = Pager(
        config = PagingConfig(
            pageSize = PAGE_SIZE,
            initialLoadSize = INITIAL_LOAD_SIZE,
            enablePlaceholders = false
        ),
        pagingSourceFactory = { conversationDAO.getConversationsOfAssistantPaging(assistantId.toString()) }
    ).flow.map { pagingData ->
        pagingData.map { entity ->
            conversationSummaryToConversation(entity)
        }
    }

    /** 不分助手、不分文件夹的全部会话，IM 模式的会话列表用 */
    fun getAllConversationsPaging(
        sortOrder: ConversationSortOrder = ConversationSortOrder.UPDATE_TIME,
    ): Flow<PagingData<Conversation>> = Pager(
        config = PagingConfig(
            pageSize = PAGE_SIZE,
            initialLoadSize = INITIAL_LOAD_SIZE,
            enablePlaceholders = false
        ),
        pagingSourceFactory = {
            conversationDAO.getAllPaging(sortByCreateTime = sortOrder == ConversationSortOrder.CREATE_TIME)
        }
    ).flow.map { pagingData ->
        pagingData.map { entity ->
            conversationSummaryToConversation(entity)
        }
    }

    fun getUnfiledConversationsOfAssistantPaging(
        assistantId: Uuid,
        sortOrder: ConversationSortOrder = ConversationSortOrder.UPDATE_TIME,
    ): Flow<PagingData<Conversation>> = Pager(
        config = PagingConfig(
            pageSize = PAGE_SIZE,
            initialLoadSize = INITIAL_LOAD_SIZE,
            enablePlaceholders = false
        ),
        pagingSourceFactory = {
            conversationDAO.getUnfiledConversationsOfAssistantPaging(
                assistantId = assistantId.toString(),
                sortByCreateTime = sortOrder == ConversationSortOrder.CREATE_TIME,
            )
        }
    ).flow.map { pagingData ->
        pagingData.map { entity ->
            conversationSummaryToConversation(entity)
        }
    }

    fun getConversationsOfFolderPaging(
        folderId: Uuid,
        sortOrder: ConversationSortOrder = ConversationSortOrder.UPDATE_TIME,
    ): Flow<PagingData<Conversation>> = Pager(
        config = PagingConfig(
            pageSize = PAGE_SIZE,
            initialLoadSize = INITIAL_LOAD_SIZE,
            enablePlaceholders = false
        ),
        pagingSourceFactory = {
            conversationDAO.getConversationsOfFolderPaging(
                folderId = folderId.toString(),
                sortByCreateTime = sortOrder == ConversationSortOrder.CREATE_TIME,
            )
        }
    ).flow.map { pagingData ->
        pagingData.map { entity ->
            conversationSummaryToConversation(entity)
        }
    }

    suspend fun getConversationsOfAssistantPage(
        assistantId: Uuid,
        offset: Int,
        limit: Int,
    ): ConversationPageResult {
        val pagingSource = conversationDAO.getConversationsOfAssistantPaging(assistantId.toString())
        return try {
            when (
                val result = pagingSource.load(
                    PagingSource.LoadParams.Refresh(
                        key = if (offset == 0) null else offset,
                        loadSize = limit,
                        placeholdersEnabled = false
                    )
                )
            ) {
                is PagingSource.LoadResult.Page -> ConversationPageResult(
                    items = result.data.map { entity ->
                        conversationSummaryToConversation(entity)
                    },
                    nextOffset = result.nextKey
                )

                is PagingSource.LoadResult.Error -> throw result.throwable
                is PagingSource.LoadResult.Invalid -> ConversationPageResult(emptyList(), null)
            }
        } finally {
            pagingSource.invalidate()
        }
    }

    suspend fun searchConversationsOfAssistantPage(
        assistantId: Uuid,
        titleKeyword: String,
        offset: Int,
        limit: Int,
    ): ConversationPageResult {
        val pagingSource = conversationDAO.searchConversationsOfAssistantPaging(
            assistantId = assistantId.toString(),
            searchText = titleKeyword
        )
        return try {
            when (
                val result = pagingSource.load(
                    PagingSource.LoadParams.Refresh(
                        key = if (offset == 0) null else offset,
                        loadSize = limit,
                        placeholdersEnabled = false
                    )
                )
            ) {
                is PagingSource.LoadResult.Page -> ConversationPageResult(
                    items = result.data.map { entity ->
                        conversationSummaryToConversation(entity)
                    },
                    nextOffset = result.nextKey
                )

                is PagingSource.LoadResult.Error -> throw result.throwable
                is PagingSource.LoadResult.Invalid -> ConversationPageResult(emptyList(), null)
            }
        } finally {
            pagingSource.invalidate()
        }
    }

    suspend fun getUnfiledConversationsOfAssistantPage(
        assistantId: Uuid,
        offset: Int,
        limit: Int,
    ): ConversationPageResult = loadConversationPage(
        conversationDAO.getUnfiledConversationsOfAssistantPaging(assistantId.toString(), sortByCreateTime = false),
        offset,
        limit,
    )

    suspend fun getConversationsOfFolderPage(
        folderId: Uuid,
        offset: Int,
        limit: Int,
    ): ConversationPageResult = loadConversationPage(
        conversationDAO.getConversationsOfFolderPaging(folderId.toString(), sortByCreateTime = false),
        offset,
        limit,
    )

    private suspend fun loadConversationPage(
        pagingSource: PagingSource<Int, LightConversationEntity>,
        offset: Int,
        limit: Int,
    ): ConversationPageResult {
        return try {
            when (
                val result = pagingSource.load(
                    PagingSource.LoadParams.Refresh(
                        key = if (offset == 0) null else offset,
                        loadSize = limit,
                        placeholdersEnabled = false
                    )
                )
            ) {
                is PagingSource.LoadResult.Page -> ConversationPageResult(
                    items = result.data.map { entity ->
                        conversationSummaryToConversation(entity)
                    },
                    nextOffset = result.nextKey
                )

                is PagingSource.LoadResult.Error -> throw result.throwable
                is PagingSource.LoadResult.Invalid -> ConversationPageResult(emptyList(), null)
            }
        } finally {
            pagingSource.invalidate()
        }
    }

    fun searchConversations(titleKeyword: String): Flow<List<Conversation>> {
        return conversationDAO
            .searchConversations(titleKeyword)
            .map { flow ->
                flow.map { entity ->
                    conversationEntityToConversation(entity, emptyList())
                }
            }
    }

    fun searchConversationsPaging(titleKeyword: String): Flow<PagingData<Conversation>> = Pager(
        config = PagingConfig(
            pageSize = PAGE_SIZE,
            initialLoadSize = INITIAL_LOAD_SIZE,
            enablePlaceholders = false
        ),
        pagingSourceFactory = { conversationDAO.searchConversationsPaging(titleKeyword) }
    ).flow.map { pagingData ->
        pagingData.map { entity ->
            conversationSummaryToConversation(entity)
        }
    }

    fun searchConversationsOfAssistant(assistantId: Uuid, titleKeyword: String): Flow<List<Conversation>> {
        return conversationDAO
            .searchConversationsOfAssistant(assistantId.toString(), titleKeyword)
            .map { flow ->
                flow.map { entity ->
                    conversationEntityToConversation(entity, emptyList())
                }
            }
    }

    fun searchConversationsOfAssistantPaging(assistantId: Uuid, titleKeyword: String): Flow<PagingData<Conversation>> =
        Pager(
            config = PagingConfig(
                pageSize = PAGE_SIZE,
                initialLoadSize = INITIAL_LOAD_SIZE,
                enablePlaceholders = false
            ),
            pagingSourceFactory = {
                conversationDAO.searchConversationsOfAssistantPaging(
                    assistantId.toString(),
                    titleKeyword
                )
            }
        ).flow.map { pagingData ->
            pagingData.map { entity ->
                conversationSummaryToConversation(entity)
            }
        }

    suspend fun getConversationById(uuid: Uuid): Conversation? {
        val entity = conversationDAO.getConversationById(uuid.toString())
        return if (entity != null) {
            val nodes = loadMessageNodes(entity.id)
            conversationEntityToConversation(entity, nodes)
        } else {
            null
        }
    }

    /**
     * 把旧表（message_node）里的会话正文迁成 jsonl，迁完一个删一个。
     *
     * 只在确认 jsonl 写完并且重放出来的节点数与原数据一致时才删旧行；
     * 任何一步出错都保留原数据，下次启动重试（全程幂等）。
     * 返回值：true 表示旧表已没剩下需要迁的东西。
     */
    suspend fun migrateLegacyConversationNodes(): Boolean {
        val legacyCount = try {
            messageNodeDAO.countAll()
        } catch (e: Exception) {
            Log.w(TAG, "migrateLegacyConversationNodes: cannot count legacy rows", e)
            return false
        }
        if (legacyCount == 0) {
            legacyNodesCleared = true
            return true
        }
        Log.i(TAG, "migrateLegacyConversationNodes: start, legacy rows=$legacyCount")

        var failed = 0
        conversationDAO.getAllIds().forEach { id ->
            // 已经有了就不重复写，直接清旧行（上次已迁成功但没来得及删）
            if (logStore.exists(id)) {
                runCatching { messageNodeDAO.deleteByConversation(id) }
                return@forEach
            }
            try {
                val nodes = loadMessageNodesFromDatabase(id)
                if (nodes.isEmpty()) {
                    // 读出来是空的：可能是本来就没节点，也可能是所有页都解码失败。
                    // 只有能确认表里多少行与读到的节点数对得上才删
                    val remaining = messageNodeDAO.countOfConversation(id)
                    if (remaining == 0) messageNodeDAO.deleteByConversation(id)
                    return@forEach
                }
                // IfAbsent：读旧表的一秒里用户可能已打开会话并发了消息（文件已存在且更新），
                // 绝不能把旧表快照盖上去。写失败（文件已存在）就跳过这个会话，旧行留给下次处理
                val wrote = runCatching { logStore.writeSnapshotIfAbsent(id, nodes) }.getOrDefault(false)
                if (!wrote) return@forEach
                // 回读校验：重放出来的节点数对得上才删旧行
                val written = logStore.load(id)
                if (written != null && written.size == nodes.size) {
                    messageNodeDAO.deleteByConversation(id)
                } else {
                    failed++
                    Log.w(TAG, "migrateLegacyConversationNodes: verify failed for $id")
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                failed++
                Log.w(TAG, "migrateLegacyConversationNodes: failed for $id", e)
            }
        }
        Log.i(TAG, "migrateLegacyConversationNodes: done, failed=$failed")
        if (failed == 0) legacyNodesCleared = true
        return failed == 0
    }

    suspend fun existsConversationById(uuid: Uuid): Boolean {
        return conversationDAO.existsById(uuid.toString())
    }

    suspend fun countConversations(): Int {
        return conversationDAO.countAll()
    }

    suspend fun countConversationsByAssistant(): Map<Uuid, Int> {
        return conversationDAO.countByAssistant().mapNotNull { row ->
            runCatching { Uuid.parse(row.assistantId) }.getOrNull()?.let { it to row.count }
        }.toMap()
    }

    suspend fun insertConversation(conversation: Conversation) {
        val id = conversation.id.toString()
        database.withTransaction {
            conversationDAO.insert(
                conversationToConversationEntity(conversation)
            )
        }
        // 正文写 jsonl：新会话直接写全量快照，不再往 message_node 表里塞几十 KB
        logStore.writeSnapshot(id, conversation.messageNodes)
        // 写出去的就是最新的，直接把它放进缓存（下次读不用再重放）
        cachePut(id, conversation.messageNodes, logStore.fileSize(id))
        withIndexRecovery(Unit) { messageFtsManager.indexConversation(conversation) }
    }

    suspend fun updateConversation(conversation: Conversation, durable: Boolean = true) {
        val id = conversation.id.toString()
        // 只更新会话元数据行；正文的变动由下面的增量日志表达，不再删了重建
        database.withTransaction {
            conversationDAO.update(
                conversationToConversationEntity(conversation)
            )
        }
        val previous = cacheGet(id)
        // 首次写这个会话（或者进程重启后的第一次）不知道之前是什么样，直接写一份快照对齐
        logStore.appendDiff(
            conversationId = id,
            previous = previous,
            current = conversation.messageNodes,
            durable = durable,
        )
        // 写出去的这份就是最新状态（既是算增量的基准，也是读缓存），
        // 直接放回去，接下去读同一个会话不用再重放一遍 jsonl
        cachePut(id, conversation.messageNodes, logStore.fileSize(id))
        runCatching { logStore.compactIfNeeded(id, conversation.messageNodes) }
            .onFailure { Log.w(TAG, "updateConversation: compact failed for $id", it) }
        // durable=false 是生成中途的 checkpoint，此时不改搜索索引（代价太大，而且半成品没人搜）。
        // 生成结束时 finishGeneration 会以 durable=true 再写一次，那时自然补上索引
        if (durable) {
            withIndexRecovery(Unit) { messageFtsManager.indexConversation(conversation) }
        }
    }

    suspend fun deleteConversation(conversation: Conversation) {
        // 获取完整的 Conversation（包含 messageNodes）以正确清理文件
        val fullConversation = if (conversation.messageNodes.isEmpty()) {
            getConversationById(conversation.id) ?: conversation
        } else {
            conversation
        }
        val conversationId = conversation.id.toString()
        withIndexRecovery(Unit) { messageFtsManager.deleteConversation(conversationId) }
        runCatching { logStore.delete(conversationId) }
            .onFailure { Log.w(TAG, "deleteConversation: remove jsonl failed for $conversationId", it) }
        cacheDrop(conversationId)
        database.withTransaction {
            // 收藏表和会话没有外键，要单独删
            favoriteDAO.deleteNodeFavoritesOfConversation(conversationId)
            // message_node 会通过 CASCADE 自动删除
            conversationDAO.delete(
                conversationToConversationEntity(conversation)
            )
        }
        filesManager.deleteChatFiles(fullConversation.files)
    }

    /** 删除这些节点的收藏，节点从会话里移除后调用 */
    suspend fun deleteNodeFavorites(conversationId: Uuid, nodeIds: Collection<Uuid>) {
        nodeIds
            .map { NodeFavoriteAdapter.buildRefKey(conversationId.toString(), it.toString()) }
            .chunked(500)
            .forEach { favoriteDAO.deleteByRefKeys(it) }
    }

    suspend fun searchMessages(
        keyword: String,
        sort: MessageSearchSort = MessageSearchSort.RELEVANCE,
        assistantId: Uuid? = null,
    ) = withIndexRecovery(emptyList()) {
        messageFtsManager.search(keyword, sort, assistantId?.let { listOf(it.toString()) })
    }

    /** 只在 [assistantIds] 这些助手的对话里搜索 */
    suspend fun searchMessagesOfAssistants(keyword: String, assistantIds: Set<Uuid>) =
        withIndexRecovery(emptyList()) {
            messageFtsManager.search(keyword, MessageSearchSort.RELEVANCE, assistantIds.map { it.toString() })
        }

    /**
     * 消息索引只是搜索用的派生数据，出错不能连累会话的保存和删除。
     * 索引报 SQLITE_CORRUPT 且主库完好时，重置索引表、在后台重建全部索引，本次操作返回 [fallback]；
     * 主库本身损坏则原样抛出。
     */
    private suspend fun <T> withIndexRecovery(fallback: T, block: suspend () -> T): T = try {
        block()
    } catch (e: SQLiteDatabaseCorruptException) {
        Log.e(TAG, "withIndexRecovery: message index operation hit corruption", e)
        // 删表和安排重建要一起做完：调用方（比如被 collectLatest 取消的搜索）若在两者之间被取消，
        // 索引表已经清空又不会再报错，搜索就一直是空的
        val recovered = withContext(NonCancellable) {
            messageFtsManager.resetIfOnlyIndexCorrupt().also { reset ->
                if (reset) {
                    appScope.launch {
                        runCatching { rebuildAllIndexes() }.onFailure {
                            if (it is CancellationException) throw it
                            Log.e(TAG, "withIndexRecovery: rebuilding message index failed", it)
                        }
                    }
                }
            }
        }
        if (!recovered) throw e
        fallback
    }

    suspend fun rebuildAllIndexes(onProgress: (current: Int, total: Int) -> Unit = { _, _ -> }) =
        rebuildIndexMutex.withLock {
            messageFtsManager.deleteAll()
            val allIds = conversationDAO.getAllIds()
            val total = allIds.size
            allIds.forEachIndexed { index, id ->
                // 正文现在在 jsonl 里，不在事务里读；索引重建本来就是可重建的派生数据，
                // 读到旧一点的内容最多就是下次保存时再修正一行
                val entity = conversationDAO.getConversationById(id) ?: return@forEachIndexed
                val nodes = loadMessageNodes(entity.id)
                messageFtsManager.indexConversation(conversationEntityToConversation(entity, nodes))
                onProgress(index + 1, total)
            }
        }

    fun conversationToConversationEntity(conversation: Conversation): ConversationEntity {
        require(conversation.messageNodes.none { it.messages.any { message -> message.hasBase64Part() } })
        return ConversationEntity(
            id = conversation.id.toString(),
            title = conversation.title,
            nodes = "[]", // nodes 现在存储在单独的表中
            createAt = conversation.createAt.toEpochMilli(),
            updateAt = conversation.updateAt.toEpochMilli(),
            assistantId = conversation.assistantId.toString(),
            chatSuggestions = JsonInstant.encodeToString(conversation.chatSuggestions).replaceLoneSurrogates(),
            isPinned = conversation.isPinned,
            customSystemPrompt = conversation.customSystemPrompt ?: "",
            modeInjectionIds = JsonInstant.encodeToString(conversation.modeInjectionIds),
            lorebookIds = JsonInstant.encodeToString(conversation.lorebookIds),
            workspaceCwd = conversation.workspaceCwd ?: "",
            folderId = conversation.folderId?.toString() ?: "",
            config = conversation.config?.let { JsonInstant.encodeToString(it).replaceLoneSurrogates() } ?: "",
            preview = conversation.computePreview().replaceLoneSurrogates(),
        )
    }

    fun conversationEntityToConversation(
        conversationEntity: ConversationEntity,
        messageNodes: List<MessageNode>
    ): Conversation {
        return Conversation(
            id = Uuid.parse(conversationEntity.id),
            title = conversationEntity.title,
            messageNodes = messageNodes.filter { it.messages.isNotEmpty() },
            createAt = Instant.ofEpochMilli(conversationEntity.createAt),
            updateAt = Instant.ofEpochMilli(conversationEntity.updateAt),
            assistantId = Uuid.parse(conversationEntity.assistantId),
            chatSuggestions = JsonInstant.decodeFromString(conversationEntity.chatSuggestions),
            isPinned = conversationEntity.isPinned,
            customSystemPrompt = conversationEntity.customSystemPrompt.ifEmpty { null },
            modeInjectionIds = JsonInstant.decodeFromString(conversationEntity.modeInjectionIds),
            lorebookIds = JsonInstant.decodeFromString(conversationEntity.lorebookIds),
            workspaceCwd = conversationEntity.workspaceCwd.ifEmpty { null },
            folderId = conversationEntity.folderId.ifEmpty { null }?.let { Uuid.parse(it) },
            config = conversationEntity.config.ifEmpty { null }?.let { JsonInstant.decodeFromString(it) },
            preview = conversationEntity.preview,
        )
    }

    fun getPinnedConversations(): Flow<List<Conversation>> {
        return conversationDAO
            .getPinnedConversations()
            .map { flow ->
                flow.map { entity ->
                    conversationEntityToConversation(entity, emptyList())
                }
            }
    }

    suspend fun updatePinStatus(conversationId: Uuid, isPinned: Boolean) {
        conversationDAO.updatePinStatus(
            id = conversationId.toString(),
            isPinned = isPinned,
        )
    }

    suspend fun updateConversationAssistant(conversationId: Uuid, assistantId: Uuid) {
        conversationDAO.updateAssistantId(conversationId.toString(), assistantId.toString())
    }

    /**
     * 只更新会话持有的配置（含注入绑定和工作目录），不重写消息节点。
     */
    suspend fun updateConversationConfig(conversation: Conversation) {
        conversationDAO.updateConfig(
            id = conversation.id.toString(),
            config = conversation.config?.let { JsonInstant.encodeToString(it).replaceLoneSurrogates() } ?: "",
            modeInjectionIds = JsonInstant.encodeToString(conversation.modeInjectionIds),
            lorebookIds = JsonInstant.encodeToString(conversation.lorebookIds),
            workspaceCwd = conversation.workspaceCwd ?: "",
        )
    }

    suspend fun updateTitle(conversationId: Uuid, title: String) {
        conversationDAO.updateTitle(conversationId.toString(), title)
    }

    suspend fun updateCustomSystemPrompt(conversationId: Uuid, customSystemPrompt: String?) {
        conversationDAO.updateCustomSystemPrompt(conversationId.toString(), customSystemPrompt ?: "")
    }

    suspend fun updateChatSuggestions(conversationId: Uuid, chatSuggestions: List<String>) {
        conversationDAO.updateChatSuggestions(
            id = conversationId.toString(),
            chatSuggestions = JsonInstant.encodeToString(chatSuggestions).replaceLoneSurrogates(),
        )
    }

    /**
     * 单列更新会话的文件夹归属，folderId 为 null 表示移出文件夹（未归类）。
     */
    suspend fun updateConversationFolderId(conversationId: Uuid, folderId: Uuid?) {
        conversationDAO.updateFolderId(
            id = conversationId.toString(),
            folderId = folderId?.toString() ?: ""
        )
    }

    private fun conversationSummaryToConversation(entity: LightConversationEntity): Conversation {
        return Conversation(
            id = Uuid.parse(entity.id),
            assistantId = Uuid.parse(entity.assistantId),
            title = entity.title,
            isPinned = entity.isPinned,
            createAt = Instant.ofEpochMilli(entity.createAt),
            updateAt = Instant.ofEpochMilli(entity.updateAt),
            messageNodes = emptyList(),
            folderId = entity.folderId.ifEmpty { null }?.let { Uuid.parse(it) },
            preview = entity.preview,
        )
    }

    private suspend fun loadMessageNodes(conversationId: String): List<MessageNode> {
        // 命中内存缓存就直接返回（会话正文是 append-only 日志，重放只能从头读，
        // 切回去“秒进”靠的就是这个）
        cacheGet(conversationId)?.let { cached ->
            return applyFavorites(conversationId, cached)
        }
        // 正文优先从 jsonl 读（一个文件一次顺序读，不走 SQLite 事务）
        val fromLog = runCatching { logStore.load(conversationId) }
            .onFailure { Log.w(TAG, "loadMessageNodes: jsonl load failed for $conversationId", it) }
            .getOrNull()
        if (fromLog != null) {
            cachePut(conversationId, fromLog, logStore.fileSize(conversationId))
            return applyFavorites(conversationId, fromLog)
        }

        // 旧数据（本次改造前落盘的）还在 message_node 表里，读出来后就地迁成 jsonl。
        // 用 IfAbsent：后台迁移可能已经写了这份文件（或者写入的同时用户已经发了新消息），
        // 手里这份从旧表读出的快照绝不能覆盖文件里更新的内容
        val legacy = loadMessageNodesFromDatabase(conversationId)
        if (legacy.isNotEmpty()) {
            cachePut(conversationId, legacy, logStore.fileSize(conversationId))
            runCatching { logStore.writeSnapshotIfAbsent(conversationId, legacy) }
                .onFailure { Log.w(TAG, "loadMessageNodes: migrate to jsonl failed for $conversationId", it) }
        }
        return legacy
    }

    /** 把节点列表里的收藏标记对齐到 favorites 表（收藏不进 jsonl，单独存） */
    private suspend fun applyFavorites(
        conversationId: String,
        nodes: List<MessageNode>,
    ): List<MessageNode> {
        val favoriteNodeIds = favoriteDAO
            .getFavoriteNodeIdsOfConversation(conversationId)
            .mapNotNull { runCatching { Uuid.parse(it) }.getOrNull() }
            .toSet()

        // 常用的会话里大多节点都没收藏，没必要每次读都重新构造 656 个节点对象。
        // 先把缓存里标记的收藏 id 集合与库里对一下，一样就直接返回原列表。
        val cachedFavorites = synchronized(nodeCacheLock) { nodeCacheFavorites[conversationId] }
        if (cachedFavorites != null && cachedFavorites == favoriteNodeIds) return nodes

        val result = nodes.map { node ->
            val fav = node.id in favoriteNodeIds
            if (node.isFavorite == fav) node else node.copy(isFavorite = fav)
        }
        // 收藏标记变了，把缓存里的那份也换成新的，直接把新的收藏集合一起写进去
        // （不用 cachePut：它会把收藏集合清掉，下次又得重算）
        synchronized(nodeCacheLock) {
            val size = nodeCacheSizes[conversationId]
            if (size != null) {
                nodeCache[conversationId] = result
                nodeCacheFavorites[conversationId] = favoriteNodeIds
            }
        }
        return result
    }

    private suspend fun loadMessageNodesFromDatabase(conversationId: String): List<MessageNode> {
        val favoriteNodeIds = favoriteDAO
            .getFavoriteNodeIdsOfConversation(conversationId)
            .mapNotNull { runCatching { Uuid.parse(it) }.getOrNull() }
            .toSet()

        return database.withTransaction {
            val nodes = mutableListOf<MessageNode>()
            var offset = 0
            val pageSize = 64
            while (true) {
                val page = try {
                    messageNodeDAO.getNodesOfConversationPaged(conversationId, pageSize, offset)
                } catch (e: SQLiteBlobTooBigException) {
                    e.printStackTrace()
                    offset += pageSize
                    continue
                } catch (e: CancellationException) {
                    // CancellationException 是 IllegalStateException 的子类，必须先重新抛出，否则取消后会在事务内无限循环
                    throw e
                } catch (e: IllegalStateException) {
                    e.printStackTrace()
                    offset += pageSize
                    continue
                }
                if (page.isEmpty()) break
                page.forEach { entity ->
                    val messages = decodeNodeMessages(entity) ?: return@forEach
                    val nodeId = Uuid.parse(entity.id)
                    nodes.add(
                        MessageNode(
                            id = nodeId,
                            messages = messages,
                            selectIndex = entity.selectIndex,
                            isFavorite = favoriteNodeIds.contains(nodeId)
                        )
                    )
                }
                offset += page.size
            }
            nodes
        }
    }

    private fun decodeNodeMessages(entity: MessageNodeEntity): List<UIMessage>? {
        try {
            return JsonInstant.decodeFromString<List<UIMessage>>(entity.messages)
        } catch (e: SerializationException) {
            // 旧版本写入的落单代理字符可能吞掉了 JSON 里的引号或反斜杠，先尝试还原
            val repaired = entity.messages.splitSqliteMergedSurrogates()
            if (repaired != entity.messages) {
                try {
                    return JsonInstant.decodeFromString<List<UIMessage>>(repaired).also {
                        Log.w(TAG, "decodeNodeMessages: repaired node ${entity.id}", e)
                    }
                } catch (_: SerializationException) {
                }
            }
            Log.e(TAG, "decodeNodeMessages: skip broken node ${entity.id}", e)
            return null
        }
    }
}

/**
 * 轻量级的会话查询结果，不包含 nodes 和 suggestions 字段
 */
data class LightConversationEntity(
    val id: String,
    val assistantId: String,
    val title: String,
    val isPinned: Boolean,
    val createAt: Long,
    val updateAt: Long,
    val folderId: String = "",
    val preview: String = "",
)

data class ConversationPageResult(
    val items: List<Conversation>,
    val nextOffset: Int?,
)
