<div align="center">
  <img src="docs/icon.png" alt="App 图标" width="100" />
  <h1>RikkaHub 本地工具增强版</h1>

基于上游 [RikkaHub](https://github.com/re-ovo/rikkahub) 的 Android 定制版。

本仓库：`dormantxxy/rikkahub-storage-experiment`

</div>

## 📌 项目定位

保留上游的聊天、供应商、模型、MCP、Skills、记忆、翻译等能力，重点做了三块改造：**本地工具增强**、**GitHub 内置工具与 APK 逆向**、**存储层重构**。

- 上游项目：[re-ovo/rikkahub](https://github.com/re-ovo/rikkahub)
- 包名保持一致：`me.rerere.rikkahub`

## ✨ 本地工具

设备级工具需要 root 或 Shizuku，未授权时不会暴露给模型。

- 文件：`manage_files` / `search_code` / `list_file_tree`
- 命令：`run_shell`（系统命令）/ `run_cli`（工具链命令）
- 工具链：`env_info` / `pkg_search` / `pkg_install` / `pkg_uninstall`
- 设备：`screenshot` / `logcat` / `manage_apps` / `tap` / `swipe` / `input_text` / `ui_dump`
- 其他：`web_fetch` / `eval_javascript` / `get_time_info` / `clipboard_tool` / `text_to_speech` / 日历 / 屏幕使用时间 / `chart_display` / `plot_spatial`

### 工具链与扩展商店

- 统一 Termux-like prefix 环境（PATH / LD_LIBRARY_PATH / HOME / TMP）
- 扩展商店拉取 Termux 官方仓库索引（约 3000+ 包），在线安装、依赖自动处理、卸载级联清理
- 下载走国内镜像，卡片图标走 Simple Icons 并本地缓存

### 输出截断与快照

- 工具输出统一上限 32KB，超长自动落盘 `.tool_outputs/`，只回 4KB 预览
- `ui_dump` / `logcat` 走快照机制，支持按行区间续读

## 🐙 GitHub 内置工具

纯网络调用，无需 root / Shizuku / cli。在设置里填 Token 后启用，共 15 个工具：

| 工具 | 能力 |
|---|---|
| `gh_whoami` / `gh_rate_limit` | 账号信息、API 限流余量 |
| `gh_repos` / `gh_repo` | 列仓库、建仓/查仓/改仓/删仓/fork/转移 |
| `gh_branch` | 分支与 tag 的列表、新建、删除、打 tag |
| `gh_commits` | 提交历史、单次改动、版本对比 |
| `gh_file` | 读文件/列目录（支持行段与大文件）、写、删、跨仓复制 |
| `gh_tree` | 递归列目录树，支持路径过滤 |
| `gh_issues` / `gh_pulls` | Issue 与 PR 全流程（含评审、评论、文件列表） |
| `gh_actions` | workflow 列表、运行状态、错误摘要、完整日志、触发、重跑、产物下载 |
| `gh_releases` | Release 管理与资产上传/替换/下载到指定目录 |
| `gh_search` / `gh_push` / `gh_cache` | 搜索、一次提交多文件（含二进制与删除）、按行段读落盘缓存 |

## 🔧 APK 逆向

纯 Kotlin 实现，不依赖 apktool / cli / root。开关：助手 → 本地工具 → APK 逆向。

- `apk_open`：包名、版本、签名方案、条目数、DEX / 资源概况
- `apk_inspect`：类名列表（支持 prefix 过滤与分页）、类/方法搜索、DEX 字符串、资源、可读 Manifest、单条目读取
- `apk_smali`：指定类反汇编为 Smali，支持按 prefix 批量
- `apk_build`：按 edits 替换/删除条目后重新签名（v1 / v2 / v3 及其组合）

性能上做了按需解压条目、DEX 索引懒缓存、流式分页、后台低优先级线程，避免解析大 APK 时卡 UI。

## 💾 存储层重构

- **正文存储**：每个会话一份 `data.jsonl`，内部每行一条节点的紧凑 JSON，配套 `index.json` 存节点顺序与 `[offset, length]` 偏移
- **读**：一次 mmap 整个文件，按偏移直接切片解析，无逐文件 open/read/close 开销
- **写**：只 append 内容变化的节点字节，再原子替换 `index.json`，崩溃只留未索引尾部字节
- **压缩**：空洞率 > 25% 且 > 4MB 时后台重写文件并原子替换索引
- **消息搜索**：FTS5 虚表 + `message_fts_rowid` 映射表，按会话增量更新索引
- **数据库**：Room v35，启用 Requery SQLite 与 `libsimple` 扩展；遇到 `SQLITE_CORRUPT` 保留库文件不自动删库，避免对话丢失
- **会话预览**：`ConversationEntity.preview` 列存最后一条消息摘要，升级时按会话回填

## 🚀 下载

Releases 页面只保留最新构建：

- `app-github-arm64-v8a-release.apk`（绝大多数手机）
- `app-github-universal-release.apk`
- `app-github-x86_64-release.apk`（模拟器 / x86 设备）
- `source-*.zip`（对应构建的完整源码）

## 📖 使用提示

- 开启本地工具：设置 → 助手 → 选择助手 → 本地工具
- 安装扩展：左侧抽屉 → 扩展商店
- GitHub 工具：助手 → 本地工具 → GitHub，填 Token 后启用
- 未绑定工作区时的默认目录：有高级权限为 `/storage/emulated/0/RikkaHub/workspaces/default/files`，无权限回退到应用私有目录

## 🔨 构建

- GitHub Actions：推送到 `main` 自动构建并发布 Release
- 本地构建需要 Android Studio / Android SDK，并在 `app/` 下提供 `google-services.json`
- Release 使用仓库内固定签名（`app/keystore/release.keystore`），可覆盖安装旧版本

技术栈：Kotlin、Jetpack Compose、Material 3 Expressive、Koin、Room、DataStore、OkHttp、kotlinx.serialization、Navigation 3。

## 📄 许可证

本项目基于 [GNU Affero General Public License v3.0](LICENSE)（AGPL-3.0）开源，保留上游版权与许可声明。
