# Repository Guidelines

## Project Overview

本仓库 `dormantxxy/rikkahub-storage-experiment` 是基于上游 RikkaHub 的 Android 定制版（包名 `me.rerere.rikkahub`），在 Jetpack Compose + Material 3 Expressive 基础上扩展了本地工具、GitHub 工具、APK/SO 逆向、网页自动化并重构了会话存储层。只维护 `main` 分支。

## Design Language

UI 遵循 Material 3 Expressive：
- 主题 `MaterialExpressiveTheme`（`app/src/main/java/me/rerere/rikkahub/ui/theme/Theme.kt`）。
- 设置/表单页使用 `CardGroup` 分段卡片。
- 侧栏 Browser 与聊天页内公共 `WebView` 隔离：公共 `ui/src/main/java/me/rerere/ui/webview/WebView.kt` 保持通用，浏览器托管页改动只在 `WebViewPage` 的 `managed`（`contentId.isBlank()`）分支内进行。

## Build, Test, and Development Commands

```bash
./gradlew assembleGithubDebug    # 构建 GitHub 渠道 Debug APK
./gradlew assembleGithubRelease  # 构建 GitHub Release APK
./gradlew test                   # 运行 JVM 单元测试
./gradlew lint                   # 运行 Android Lint
./gradlew spotlessApply          # 格式化改动的 Kotlin 文件
./gradlew spotlessCheck          # 检查格式
```

- App 有 `github`（默认）与 `play` 两个 flavor。
- 本仓库已移除官方更新检测与赞助功能，不要再引入 `updates.rikka-ai.com` 或 `sponsors.rikka-ai.com` 相关代码。

## Module Structure

- **app**：主模块（UI、ViewModel、本地工具、逆向与网页自动化实现）
- **ai**：模型供应商抽象与流式消息处理
- **common** / **material3** / **ui**：公共组件与通用工具
- **document** / **search** / **speech** / **mediagen** / **oauth**：对应功能模块
- **web** / **web-ui**：内嵌 Web 服务与前端
- **workspace** / **terminal**：工作区文件系统与终端执行环境

## Key Custom Modules

- 本地工具：`app/src/main/java/me/rerere/rikkahub/data/ai/tools/local/`
- GitHub 内置工具：`app/src/main/java/me/rerere/rikkahub/data/localtools/github/`
- APK / SO 逆向：`app/src/main/java/me/rerere/rikkahub/data/localtools/reverse/`
- 网页自动化：`data/ai/tools/local/WebAutomationStore.kt`、`WebAutomationTools.kt`、`WebInjection.kt`；UI 入口 `ui/pages/webview/WebViewPage.kt`（仅 `managed` 分支）。
- 存储层：`app/src/main/java/me/rerere/rikkahub/data/db/store/`（`ConversationLogStore` / `MessageFileStore` 等），正文存 `data.jsonl` + `index.json`。

## License

GNU Affero General Public License v3.0（保留上游版权与许可声明）。
