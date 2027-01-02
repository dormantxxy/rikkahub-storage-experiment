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

## 🔧 APK / SO 逆向

纯 Kotlin 实现，不依赖 apktool / cli / root。开关：助手 → 本地工具 → APK 逆向。

- `apk_open`：包名、版本、签名方案、条目数、DEX / 资源概况
- `apk_inspect`：类名列表（支持 prefix 过滤与分页）、类/方法搜索、DEX 字符串、资源、可读 Manifest、单条目读取
- `apk_smali`：指定类反汇编为 Smali，支持按 prefix 批量
- `apk_build`：按 edits 替换/删除条目、smali_edits 改 DEX、so_patches 改 APK 内 .so 字节，然后重新签名（v1 / v2 / v3 及其组合）

### SO（ELF）逆向

路线：ELF 解析定位 → 汇编确认验证点 → 字节 patch → APK 重打包重签 → 安装验证。

- `so_open`：解析 .so（或列出 APK 内的 .so）：ELF 位数/类型、机器/ABI、buildId、SONAME/NEEDED、导出/导入统计、JNI_OnLoad、init_array、androidApi；节头被抹掉的加固库走 PT_DYNAMIC 回退解析
- `so_inspect`：exports / imports / symbols / sections / segments / strings，支持 query 过滤与 offset/limit 分页
- `so_disasm`：按 symbol / vaddr / offset 反汇编，AArch64（ARMv8.0 基线 + NEON：三同/三异/按元素/移位/取模立即数/结构访存/复制等）、ARM32 整数指令与 Thumb；A32 的 VFP/NEON 与 x86/x86_64 不反汇编（保留原字节 `.inst`），绝不误译
- `so_patch`：按 offset / vaddr / symbol(+delta) 打字节补丁，`bytes`（十六进制）或 `asm`（常用指令汇编：A64 `mov w/xN,#imm`（负数自动 MOVN）/`ret`/`nop`/`b`/`bl`/`cbz`/`cbnz`，A32 `mov rN,#imm`/`bx lr.a32`/`nop.a32`，Thumb16 `movs`/`bx lr`/`nop.t16`，自动校验与目标 ELF 架构一致，同段不得混用架构），可带 expect 原字节校验；任一补丁失败整批不生效，输出到新文件
- `apk_build` 的 `so_patches`：对 APK 内 `lib/**/*.so` 应用补丁后与其它修改一起重打包、重签名；支持 `allAbi: true` 按同名匹配全部 ABI（跨架构时强制要求 symbol 定位且禁止 asm），重打包保留原条目压缩方式，`resources.arsc` 4 字节、未压缩 `.so` 16KB 对齐（兼容 4KB/16KB 页），重签后可直接安装
- `arsc_edit`：按 resId 修改 `resources.arsc` 中 bool/int/color/dimen/已有字符串，未指定 config 时优先改 default 条目，解析非法值会直接报错；支持 dimension/fraction 复杂值编码（`mantissa<<8 | radix<<4 | unit`），可指定签名方案输出

性能上做了按需解压条目、DEX 索引懒缓存、流式分页、后台低优先级线程，避免解析大 APK 时卡 UI。

## 💾 存储层重构

### 做了什么

- **正文存储**：每个会话一份 `data.jsonl`，每行一条节点的紧凑 JSON；旁边 `index.json` 存节点顺序与每条的 `[offset, length]` 偏移。数据库只留会话元数据
- **读**：一次 mmap 整个 `data.jsonl`，按偏移直接切片解析，不再逐行 SQL 查询
- **写**：只把内容变化的节点字节 append 到文件末尾，旧字节自然成为空洞，再原子替换 `index.json`
- **压缩**：空洞率 > 25% 且文件 > 4MB 时后台重写文件并原子替换索引
- **消息搜索**：FTS5 虚表 `message_fts` + `message_fts_rowid` 映射表，按会话增量更新索引
- **会话预览**：`ConversationEntity.preview` 列存最后一条消息摘要，升级时按会话回填
- **数据库**：Room v35，启用 Requery SQLite 与 `libsimple` 扩展；遇到 `SQLITE_CORRUPT` 只记日志、保留库文件，不再自动删库

### 对比官方：好处

- 正文不进数据库。官方把整段 `messages` JSON 存在 `message_node` 表里，会话越长单行越大，改一个节点要重写整行，数据库体积和写入量都高
- 读全量只要一次 mmap + 偏移切片，省掉逐行游标解析，长会话（几百节点）进会话更快
- 写只 append 变更节点，不重写整段会话，流式输出时的写放大明显降低
- 崩溃安全：最多留下未被索引引用的尾部字节，已索引的数据原封不动
- 数据库损坏风险与对话正文解耦，DB 出问题不再连带丢对话

### 对比官方：代价

- 正文与索引分成两个文件，一致性要自己维护；`index.json` 丢失或对不上会按行重扫 `data.jsonl` 重建（有兜底，但要花时间）
- 空洞会累积，需要后台压缩重写，压缩期间有额外 IO 与 CPU 开销
- 备份/恢复要多一层兼容：只带回 `data.jsonl` 时按行重建索引
- 搜索索引与正文分离，FTS 一致性要自己维护（靠 `message_fts_rowid` 定位行）
- 数据不在单个 SQLite 文件里，排查问题比官方直接查库麻烦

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
