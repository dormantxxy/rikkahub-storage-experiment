# RikkaHub 本地工具增强版（简体中文）

基于上游 [RikkaHub](https://github.com/re-ovo/rikkahub) 的 Android 定制版。

本仓库：[dormantxxy/rikkahub-storage-experiment](https://github.com/dormantxxy/rikkahub-storage-experiment)

包名与上游一致（`me.rerere.rikkahub`），使用仓库内固定签名，可覆盖安装同签名的旧版本。

详细功能说明见 [README.md](README.md)，发布产物在 [Releases](https://github.com/dormantxxy/rikkahub-storage-experiment/releases)。

## ✨ 主要增强

- **本地工具**：文件读写/搜索、Shell 与工具链命令、Termux 扩展商店（约 3000+ 包）、屏幕与日志快照、Phone Use、TTS/ASR 等（部分工具需 root 或 Shizuku）。
- **GitHub 内置工具（15 个）**：填 Token 即可用自然语言管理仓库、分支、Issue、PR、Actions 与 Release。
- **APK / SO 逆向**：`apk_open`、`apk_inspect`、`apk_smali`、`apk_build`、`arsc_edit`、`so_open`、`so_inspect`、`so_disasm`、`so_patch`，支持 AArch64/ARM32 反汇编、字节与汇编 patch、APK 重打包与 v1/v2/v3 签名。
- **网页自动化**：`web_snapshot` / `web_act` / `web_eval` / `web_network` 四个工具操作后台托管 WebView；人与模型共用同一个浏览器实例，模型在后台跑任务，用户随时从侧栏「Browser」接管登录。支持顶栏直接输入网址或必应搜索、手机/电脑/自定义 UA 切换、请求抓包与重放、空闲 5 分钟自动回收内存。
- **存储层重构**：会话正文存 `data.jsonl` + `index.json` 偏移索引，mmap 读取、追加写与后台压缩，FTS5 全文搜索，数据库损坏不自动删库。

## 🎨 界面与体验定制

- 侧栏「聊天历史」右侧提供「搜索」和「Browser」纯图标按钮；AI 翻译回归整行入口。
- 侧栏「置顶聊天」和「日期分组」标题支持点击折叠/展开并持久化记忆。
- 会话长按菜单新增「重命名标题」，长按菜单删除直接执行（滑动删除仍保留确认弹窗）。
- 助手与用户头像：链接头像自动缓存到本地不再重复联网，GIF 头像跳过裁剪原样保存保留动画。
- 已彻底移除官方更新检测、赞助页、启动累计赞助弹窗、QQ/Discord 社群图标；关于页仓库指向本仓库。
- 修复杀进程重开后思考计时无限叠加、侧栏分组折叠分页越界闪退等问题。

## 🔨 构建

推送至 `main` 会由 GitHub Actions 自动构建并发布 Release（文档提交带 `[skip ci]` 可跳过）。本地构建使用 Android Studio / Android SDK，并在 `app/` 下放置 `google-services.json`。

技术栈：Kotlin、Jetpack Compose、Material 3 Expressive、Koin、Room、DataStore、OkHttp、kotlinx.serialization、Navigation 3、Coil 3。

## 📄 许可证

本项目基于 [GNU Affero General Public License v3.0](LICENSE)（AGPL-3.0）开源，保留上游版权与许可声明。
