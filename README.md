# RikkaHub 本地工具增强版

基于上游 [RikkaHub](https://github.com/re-ovo/rikkahub) 的 Android 定制版。

本仓库：`dormantxxy/rikkahub-storage-experiment`

## 📌 项目定位

保留上游的聊天、供应商、模型、MCP、Skills、记忆、翻译等能力，在此基础上重点改造：**本地工具增强**、**GitHub 内置工具**、**APK / SO 逆向工具**、**后台托管网页自动化**，以及 **存储层重构**；同时按本仓库需求清理了原版更新检测、赞助提醒与社群入口。

- 上游项目：[re-ovo/rikkahub](https://github.com/re-ovo/rikkahub)
- 仓库地址：[https://github.com/dormantxxy/rikkahub-storage-experiment](https://github.com/dormantxxy/rikkahub-storage-experiment)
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

## 🌐 网页自动化（后台托管 WebView）

与「网页浏览 lite」（`web_fetch`）相互独立，在「助手 → 本地工具 → 网页自动化」开启。

- **工具组**：
  - `web_snapshot`：读取当前页面的结构化 DOM（带 index 的可交互元素 / 表单 / 文本），附带最近请求与 console 摘要
  - `web_act`：DOM 级操作 `navigate` / `click` / `input` / `select` / `submit` / `scroll` / `wait`，支持按 `index` 或 CSS `selector` 定位
  - `web_eval`：在页面上下文执行任意 JavaScript（结果自动解包并截断）
  - `web_network`：查看 / 等待 / 搜索 / 清空 / 重放捕获的请求（自动携带当前登录 Cookie）
- **人机共用同一个 WebView**：
  - 后台托管实例不要求界面置顶，模型可以直接在后台操作
  - 用户打开侧栏「Browser」（在聊天历史行尾的地球图标）即可 attach 同一个 WebView 查看页面或手动登录，Cookie / localStorage 互通
  - 退出浏览器页面只 detach 不销毁，模型继续在后台操作；空闲 5 分钟且无页面引用时自动回收内存，登录态保留
- **顶栏地址栏与必应搜索**：侧栏 Browser 打开即在顶栏显示输入框（不新增多余图标，保留刷新 / 前进 / 更多）。输入合法网址直接访问，输入非网址关键字自动跳转 `https://www.bing.com/search?q=...`。
- **UA 切换**：浏览器页「更多 → User Agent」支持手机 UA / 电脑 UA / 自定义 UA，切换后自动重载当前页。
- **网络与 Console 日志**：自动 hook `fetch` / `XMLHttpRequest` / `sendBeacon` 记录请求与响应，并在浏览器页提供 Console Logs 查看。
- **隔离性**：公共 `ui/webview/WebView.kt` 未改动。聊天消息里的代码块 / Markdown / Mermaid 预览（`contentId` 非空）仍走原独立 WebView 渲染路径，不受托管浏览器和 UA 切换影响。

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
- `so_disasm`：按 symbol / vaddr / offset 反汇编，AArch64（ARMv8.0 基线 + NEON）、ARM32 整数指令与 Thumb；不支持的指令保留原字节 `.inst`，绝不误译
- `so_patch`：按 offset / vaddr / symbol(+delta) 打字节补丁，`bytes`（十六进制）或 `asm` 汇编，可带 expect 原字节校验；任一补丁失败整批不生效，输出到新文件
- `apk_build` 的 `so_patches`：对 APK 内 `lib/**/*.so` 应用补丁后与其它修改一起重打包、重签名；支持 `allAbi: true` 匹配全部 ABI；保留原压缩方式，`resources.arsc` 4 字节、未压缩 `.so` 16KB 对齐
- `arsc_edit`：按 resId 修改 `resources.arsc` 中 bool/int/color/dimen/已有字符串，支持 dimension/fraction 编码；通用 AXML 条目在 `apk_build` 中支持自动解码/重编码

性能上做了按需解压条目、DEX 索引懒缓存、流式分页、后台低优先级线程，避免解析大 APK 时卡 UI。

## 💾 存储层重构

- **正文存储**：每个会话一份 `data.jsonl`（紧凑 JSON 行）+ `index.json`（节点顺序与 `[offset, length]` 偏移），数据库只留会话元数据
- **读写与压缩**：mmap 偏移切片读；写只 append 变更节点字节并原子替换 `index.json`；空洞率 > 25% 且 > 4MB 时后台压缩重写
- **搜索与预览**：FTS5 虚表 `message_fts` 增量索引；`ConversationEntity.preview` 列存摘要
- **数据库**：Room v35，启用 Requery SQLite 与 `libsimple`；遇到 `SQLITE_CORRUPT` 只记日志并保留库文件，不自动删库

## 🎨 本仓库的界面与体验调整

- **侧栏布局**：聊天历史行尾提供「搜索」与「Browser」两个纯图标入口；AI 翻译保持独立整行入口。
- **会话分组折叠**：侧栏「置顶聊天」与每个「日期分组」标题行可点击折叠 / 展开（带方向指示箭头），折叠状态持久化到 SharedPreferences，重启后保留。
- **会话长按菜单**：「重新生成标题」下方新增「重命名标题」（位于「移至助手」上方），复用输入弹窗修改标题。长按菜单中的「删除」直接执行不弹确认；列表滑动删除仍保留原确认弹窗。
- **头像缓存与 GIF 保留**：
  - 助手头像和用户头像使用「输入链接」时，会自动下载一次并保存为应用本地文件（`filesDir/avatar_cache/`），之后不再重复请求网络；GIF 链接保留原始动图字节。
  - 从相册选择 GIF 作为头像时跳过裁剪直接原样保存（非 GIF 静态图仍走 1:1 裁剪），保证动图正常播放。
- **已移除的内容**：
  - 官方更新检测与提醒（`updates.rikka-ai.com`）：包括 IM 模式个人页更新卡片、通知设置里的更新暂停选项、`UpdateChecker` 与 `UpdateCard` 全部移除。
  - 赞助与赞助提醒（`sponsors.rikka-ai.com`）：设置页赞助入口、赞助页、Ko-fi / 爱发电入口、启动次数累计触发的赞助弹窗全部移除。
  - 社群入口：设置页「关于」右侧的 QQ 群与 Discord 图标及对应弹窗/跳转全部移除。
  - 「关于 App」中的 GitHub 仓库与许可证链接已改为本仓库 `dormantxxy/rikkahub-storage-experiment`。
- **思考计时修复**：修复进程被杀后检查点残留 `Reasoning.finishedAt = null` 导致「思考了 N 秒」无限叠加的问题（会话加载时补收尾时间，UI 层结合真实生成状态判定）。

## 📖 使用提示

- 开启本地工具：设置 → 助手 → 选择助手 → 本地工具
- 开启网页自动化：助手 → 本地工具 → 网页自动化
- 打开浏览器接管：聊天页侧栏 → 聊天历史行尾的地球图标
- 安装扩展：左侧抽屉 → 扩展商店
- GitHub 工具：助手 → 本地工具 → GitHub，填 Token 后启用

## 🔨 构建

- GitHub Actions：推送到 `main` 自动构建并发布 Release（仅修改文档时可在 commit message 中带 `[skip ci]` 跳过构建）
- 本地构建需要 Android Studio / Android SDK，并在 `app/` 下提供 `google-services.json`
- Release 使用仓库内固定签名（`app/keystore/release.keystore`），可覆盖安装旧版本

技术栈：Kotlin、Jetpack Compose、Material 3 Expressive、Koin、Room、DataStore、OkHttp、kotlinx.serialization、Navigation 3、Coil 3。

## 📄 许可证

本项目基于 [GNU Affero General Public License v3.0](LICENSE)（AGPL-3.0）开源，保留上游版权与许可声明。
