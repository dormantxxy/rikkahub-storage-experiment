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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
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
import me.rerere.rikkahub.data.db.store.MessageFileStore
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
    private val messageFileStore: MessageFileStore,
) {
    companion object {
        private const val PAGE_SIZE = 20
        private const val INITIAL_LOAD_SIZE = 40
        const val WINDOW_SIZE = 10

    }

    private val rebuildIndexMutex = Mutex()

    suspend fun hasFileReference(fileUrl: String): Boolean {
        // jsonl 的附件索引/逐行扫都用原始 url 做 key（提取逻辑 extractFileUrls 收集的就是原始 url）
        if (logStore.hasFileReference(fileUrl)) return true
        // 新格式 <id>/m/ 目录里的正文也要查，避免误删还在引用的附件
        if (messageFileStore.hasFileReference(fileUrl)) return true
        // 还没迁的旧会话仍只在 message_node 表里。不能只看 jsonl 就判“没引用”，
        // 否则待发附件的清理会把旧会话还在用的图片当垃圾删掉。
        // 旧表一旦清空就不必再查它（空表很快，但没必要反复跑 SQL）
        if (!legacyNodesCleared) {
            if (messageNodeDAO.hasFileReference(JsonInstant.encodeToString(fileUrl))) return true
        }
        return false
    }

    /** 首屏读会话元数据 + 尾 10 条节点（DAO / favorites / 文件读并发） */
    suspend fun getConversationWithWindow(conversationId: Uuid): Pair<Conversation, Int>? {
        val id = conversationId.toString()
        return kotlinx.coroutines.coroutineScope {
            val entityDeferred = async(Dispatchers.IO) { conversationDAO.getConversationById(id) }
            val favDeferred = async(Dispatchers.IO) { favoriteDAO.getFavoriteNodeIdsOfConversation(id) }
            val tailDeferred = async(Dispatchers.IO) { messageFileStore.loadTail(id, WINDOW_SIZE) }
            val entity = entityDeferred.await() ?: return@coroutineScope null
            var (nodes, start) = tailDeferred.await().let { it.nodes to it.startIndex }
            if (nodes.isEmpty()) {
                // 旧分片会话：首次读时迁移成一消息一文件，再取尾 10 条
                val legacy = loadAllMessageNodes(id)
                if (legacy.isNotEmpty()) {
                    messageFileStore.writeAll(id, legacy, durable = true)
                    val from = (legacy.size - WINDOW_SIZE).coerceAtLeast(0)
                    nodes = legacy.subList(from, legacy.size)
                    start = from
                }
            }
            val favIds = favDeferred.await().mapNotNull { runCatching { Uuid.parse(it) }.getOrNull() }.toSet()
            val marked = if (favIds.isEmpty() && nodes.none { it.isFavorite }) nodes
            else nodes.map { node ->
                val fav = node.id in favIds
                if (node.isFavorite == fav) node else node.copy(isFavorite = fav)
            }
            conversationEntityToConversation(entity, marked) to start
        }
    }

    /** 向上翻页：读更早的 10 条（文件读与 favorites 并发） */
    suspend fun loadOlderNodes(conversationId: Uuid, endExclusive: Int): MessageFileStore.LoadedOlder {
        val id = conversationId.toString()
        return coroutineScope {
            val loadedDeferred = async(Dispatchers.IO) { messageFileStore.loadOlder(id, endExclusive, WINDOW_SIZE) }
            val favDeferred = async(Dispatchers.IO) { favoriteDAO.getFavoriteNodeIdsOfConversation(id) }
            val loaded = loadedDeferred.await()
            val favIds = favDeferred.await().mapNotNull { runCatching { Uuid.parse(it) }.getOrNull() }.toSet()
            val marked = if (favIds.isEmpty() && loaded.nodes.none { it.isFavorite }) loaded.nodes
            else loaded.nodes.map { node ->
                val fav = node.id in favIds
                if (node.isFavorite == fav) node else node.copy(isFavorite = fav)
            }
            loaded.copy(nodes = marked)
        }
    }

    /** 读尾 [limit] 条及其全局起始序号 */
    suspend fun loadTailWindow(conversationId: Uuid, limit: Int): Pair<List<MessageNode>, Int> {
        val id = conversationId.toString()
        val tail = messageFileStore.loadTail(id, limit)
        return applyFavorites(id, tail.nodes) to tail.startIndex
    }



    /** 按序号范围补齐全量（service 层需要完整列表时调用） */
    suspend fun loadAllNodesFromFiles(conversationId: Uuid): List<MessageNode> {
        val id = conversationId.toString()
        val nodes = if (messageFileStore.hasConversation(id)) {
            messageFileStore.loadAll(id)
        } else loadAllMessageNodes(id)
        return applyFavorites(id, nodes)
    }

    /** 是否还有未迁移的旧单文件 jsonl（避免每次切会话白跑迁移） */
    fun hasLegacyLog(conversationId: String): Boolean = logStore.hasLegacy(conversationId)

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
            // 走新 m/ 目录（带对象缓存），不再只读旧 logStore；收藏标记也由 loadAllNodesFromFiles 统一对齐
            val nodes = loadAllNodesFromFiles(uuid)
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
            // 已经有 m/ 目录数据就不重复写，直接清旧表行（上次已迁成功但没来得及删）
            if (messageFileStore.hasConversation(id)) {
                runCatching { messageNodeDAO.deleteByConversation(id) }
                return@forEach
            }
            try {
                val nodes = loadMessageNodesFromDatabase(id)
                if (nodes.isEmpty()) {
                    val remaining = messageNodeDAO.countOfConversation(id)
                    if (remaining == 0) messageNodeDAO.deleteByConversation(id)
                    return@forEach
                }
                // 直接迁成新的 m/ 一消息一文件，不再写旧的 p0000.jsonl 分页格式；已存在的 m/ 不覆盖
                val ok = messageFileStore.migrateWriteAllIfAbsent(id, nodes)
                if (!ok) return@forEach
                messageNodeDAO.deleteByConversation(id)
                runCatching { logStore.delete(id) }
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
        messageFileStore.writeAll(id, conversation.messageNodes, durable = true)
        withIndexRecovery(Unit) { messageFtsManager.indexConversation(conversation) }
    }

    /** 只更新窗口覆盖的磁盘消息文件，不动未加载的更早/更晚节点 */
    suspend fun updateConversationWindow(
        conversation: Conversation,
        startIndex: Int,
        durable: Boolean = true,
        fullRewrite: Boolean = false,
    ) {
        val id = conversation.id.toString()
        database.withTransaction {
            conversationDAO.update(conversationToConversationEntity(conversation))
        }
        var persisted = messageFileStore.syncWindow(id, startIndex, conversation.messageNodes, durable, fullRewrite)
        if (!persisted) {
            // 结构变化退回整份重写；仅在 fullRewrite（内存持有全量节点）时才允许：
            // 窗口态的 messageNodes 只是切片，writeAll 会把切片当全量覆盖磁盘造成丢数据
            if (fullRewrite) {
                persisted = messageFileStore.writeAll(id, conversation.messageNodes, durable = durable)
            } else {
                Log.w(TAG, "updateConversationWindow: structure changed in window mode, skip until full flush")
            }
        }
        // 只有正文真正落盘成功才更新搜索索引；写失败却更新索引会导致搜到正文里不存在的内容
        if (durable && persisted) {
            if (fullRewrite) {
                withIndexRecovery(Unit) { messageFtsManager.indexConversation(conversation) }
            } else {
                withIndexRecovery(Unit) { messageFtsManager.indexWindow(id, conversation.messageNodes) }
            }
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
        messageFileStore.deleteConversation(conversationId)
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
                val convId = Uuid.parse(entity.id)
                val nodes = if (messageFileStore.hasConversation(id)) {
                    messageFileStore.loadAllUncached(id)
                } else loadAllNodesFromFiles(convId)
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

    /**
     * 首屏快速加载：只读尾页（~32KB），不缓存、不常驻，立刻把结尾消息交给 UI。
     * 剩余页由 [loadTailNodes] 的调用方在后台逐页无感补齐到同一个会话状态。
     */
    suspend fun loadMessageNodesTail(conversationId: String): List<MessageNode>? {
        val tail = runCatching { logStore.loadTail(conversationId, maxPages = 1) }
            .onFailure { Log.w(TAG, "loadMessageNodesTail: failed for $conversationId", it) }
            .getOrNull() ?: return null
        if (tail.fromLegacy) {
            // 旧单文件还没迁成分片：先按尾段返回（此时是整份），后台会迁移
            return applyFavorites(conversationId, tail.nodes)
        }
        return applyFavorites(conversationId, tail.nodes)
    }

    /** 旧单文件迁移成分片（后台） */
    suspend fun migrateLegacyLog(conversationId: String): Boolean =
        runCatching { logStore.migrateLegacyToPaged(conversationId) }
            .onFailure { Log.w(TAG, "migrateLegacyLog: failed for $conversationId", it) }
            .getOrDefault(false)

    /** 全量加载：优先新 m/ 目录；为空时兼容尚未迁到 m/ 的旧分片日志或旧表，并顺手迁入 m/ */
    private suspend fun loadAllMessageNodes(conversationId: String): List<MessageNode> {
        if (messageFileStore.hasConversation(conversationId)) {
            return messageFileStore.loadAll(conversationId)
        }
        val fromLegacyLog = runCatching { logStore.load(conversationId) }.getOrNull()
        if (!fromLegacyLog.isNullOrEmpty()) {
            runCatching { messageFileStore.migrateWriteAllIfAbsent(conversationId, fromLegacyLog) }
                .onFailure { Log.w(TAG, "loadAllMessageNodes: migrate legacy log to m/ failed", it) }
            return fromLegacyLog
        }
        val legacy = loadMessageNodesFromDatabase(conversationId)
        if (legacy.isNotEmpty()) {
            runCatching { messageFileStore.migrateWriteAllIfAbsent(conversationId, legacy) }
                .onFailure { Log.w(TAG, "loadAllMessageNodes: migrate table nodes to m/ failed", it) }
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
        if (favoriteNodeIds.isEmpty() && nodes.none { it.isFavorite }) return nodes
        return nodes.map { node ->
            val fav = node.id in favoriteNodeIds
            if (node.isFavorite == fav) node else node.copy(isFavorite = fav)
        }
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
