package me.rerere.rikkahub.data.ai.tools.local

import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import me.rerere.ai.core.InputSchema
import me.rerere.ai.core.Tool
import me.rerere.ai.ui.UIMessagePart
import me.rerere.rikkahub.data.localtools.ShellExecutor
import me.rerere.rikkahub.data.localtools.shellQuote

/**
 * 应用管理工具（需 root 或 Shizuku）。
 * - list_apps: 列出已安装应用（pm list packages）
 * - app_info: 查看应用信息（dumpsys package）
 * - launch_app: 启动应用（am start 主入口 Activity）
 * - force_stop: 强制停止（am force-stop）
 * - extract_apk: 提取 APK 路径（pm path）
 * - install: 原位覆盖安装 APK（不复制到 /data/local/tmp，优先直接路径，失败降级管道流；绝不卸载丢数据）
 */
internal fun buildAppManagerTool(executor: ShellExecutor): Tool = Tool(
    name = "manage_apps",
    description = "Manage installed apps on the Android device (requires root or Shizuku). Actions: list_apps, app_info, launch_app, force_stop, extract_apk, install. Params: action(required), package(required for info/launch/stop/extract), apk_path(required for install), allow_downgrade(optional default true).",
    parameters = {
        InputSchema.Obj(
            properties = buildJsonObject {
                put("action", buildJsonObject { put("type", "string"); put("description", "list_apps|app_info|launch_app|force_stop|extract_apk|install") })
                put("package", buildJsonObject { put("type", "string"); put("description", "Package name (for info/launch/stop/extract)") })
                put("apk_path", buildJsonObject { put("type", "string"); put("description", "APK absolute path on device (required for install)") })
                put("allow_downgrade", buildJsonObject { put("type", "boolean"); put("description", "Allow version downgrade on install (default true)") })
            },
            required = listOf("action"),
        )
    },
    execute = installBlock@ {
        val p = it.jsonObject
        val action = p["action"]?.jsonPrimitive?.contentOrNull ?: error("action is required")
        val pkg = p["package"]?.jsonPrimitive?.contentOrNull?.takeIf { s -> s.isNotBlank() }
        val mode = executor.preferredMode()

        if (action == "install") {
            val rawPath = p["apk_path"]?.jsonPrimitive?.contentOrNull?.takeIf { s -> s.isNotBlank() }
                ?: error("apk_path required for install")
            val f = java.io.File(rawPath)
            require(f.isFile && f.canRead() && rawPath.endsWith(".apk", ignoreCase = true)) {
                "APK file not found or unreadable: $rawPath"
            }
            val absPath = f.absolutePath
            val size = f.length()
            val flags = "-r -d -t".let { base -> if (p["allow_downgrade"]?.jsonPrimitive?.contentOrNull?.toBooleanStrictOrNull() == false) "-r -t" else base }
            // 提取 APK 真实包名（aapt 不可用时回退 aapt2 / apkanalyzer，或让用户传 package）
            val aaptOut = executor.execute(
                "aapt dump badging ${absPath.shellQuote()} 2>/dev/null | grep 'package: name=' | head -n 1",
                timeoutMillis = 20_000,
                mode = mode,
            ).output
            val pkgName = pkg ?: Regex("""name='([^']+)'""").find(aaptOut)?.groupValues?.get(1)
            // 已装版本指纹信息（仅在提供/解析出包名时查询）
            val installedInfo = if (pkgName != null) {
                executor.execute("dumpsys package ${pkgName.shellQuote()} 2>/dev/null | grep -m1 -E 'versionCode=|versionName=' ; dumpsys package ${pkgName.shellQuote()} 2>/dev/null | grep -m1 'signatures='", timeoutMillis = 20_000, mode = mode).output.trim()
            } else ""

            // 原位覆盖前先把目标 App 停掉（防运行中文件占用）
            if (pkgName != null) {
                executor.execute("am force-stop ${pkgName.shellQuote()}", timeoutMillis = 10_000, mode = mode)
            }
            // 优先直接路径安装（0 拷贝 0 管道）；installd 读不到 FUSE 路径时降级 cat | pm install -S 流式安装
            val directCmd = "pm install $flags ${absPath.shellQuote()} 2>&1"
            var r = executor.execute(directCmd, timeoutMillis = 180_000, mode = mode)
            val needFallback = r.exitCode != 0 || r.output.contains("Unable to open", true) ||
                r.output.contains("Permission denied", true) || r.output.contains("Failed to copy", true) ||
                r.output.contains("Error:", true) && !r.output.contains("Success")
            if (needFallback && !r.output.contains("INSTALL_FAILED_UPDATE_INCOMPATIBLE") && !r.output.contains("INSTALL_FAILED_CONFLICTING_PROVIDER")) {
                val pipeCmd = "cat ${absPath.shellQuote()} | pm install $flags -S $size 2>&1"
                r = executor.execute(pipeCmd, timeoutMillis = 180_000, mode = mode)
            }
            val output = r.output.trim()
            val success = output.contains("Success") && r.exitCode == 0
            val hint = when {
                output.contains("INSTALL_FAILED_UPDATE_INCOMPATIBLE") ->
                    "签名不一致（UPDATE_INCOMPATIBLE）：为不丢数据，工具绝不自动卸载。请换用与已装应用相同签名的 APK（如仓库 release.keystore 的 CI 原版包）。$installedInfo"
                output.contains("INSTALL_FAILED_CONFLICTING_PROVIDER") ->
                    "Provider authority 冲突：通常是改了包名但没同步改 authorities，或已有同名冲突包。$installedInfo"
                output.contains("INSTALL_FAILED_VERSION_DOWNGRADE") ->
                    "版本号低于已装版本：allow_downgrade=true 可带 -d 降级覆盖（数据保留）。"
                !success -> "安装失败。APK 路径: $absPath"
                else -> "原位安装成功。$installedInfo"
            }
            return@installBlock listOf(UIMessagePart.Text(buildJsonObject {
                put("action", action)
                put("package", pkgName ?: "unknown")
                put("path", absPath)
                put("mode", mode.name.lowercase())
                put("success", success)
                put("exit_code", r.exitCode)
                put("message", hint)
                put("output", output)
            }.toString()))
        }

        val cmd = when (action) {
            "list_apps" -> "pm list packages 2>/dev/null | sed 's/^package://' | sort | head -n 500"
            "app_info" -> "dumpsys package " + (pkg ?: error("package required for app_info")).shellQuote() + " 2>&1 | head -n 120"
            "launch_app" -> {
                // 用 am start 拉主入口 Activity，避免 monkey 改写系统 accelerometer_rotation 方向设置
                val pName = (pkg ?: error("package required for launch_app")).shellQuote()
                "CMP=\$(cmd package resolve-activity --brief $pName 2>/dev/null | tail -n 1); " +
                    "if [ -n \"\$CMP\" ] && [ \"\$CMP\" != \"No activity found\" ]; then am start -n \"\$CMP\" 2>&1; " +
                    "else monkey -p $pName -c android.intent.category.LAUNCHER 1 2>&1 | tail -n 3; fi"
            }
            "force_stop" -> "am force-stop " + (pkg ?: error("package required for force_stop")).shellQuote() + " 2>&1 && echo STOPPED"
            "extract_apk" -> "pm path " + (pkg ?: error("package required for extract_apk")).shellQuote() + " 2>&1"
            else -> error("unknown action: $action")
        }
        val r = executor.execute(cmd, timeoutMillis = 60_000, mode = mode)
        listOf(UIMessagePart.Text(buildJsonObject {
            put("action", action); put("mode", mode.name.lowercase()); put("exit_code", r.exitCode)
            put("output", r.output)
        }.toString()))
    }
)
