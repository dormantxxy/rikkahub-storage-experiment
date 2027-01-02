package me.rerere.rikkahub.data.ai.tools.local

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
sealed class LocalToolOption {
    @Serializable
    @SerialName("javascript_engine")
    data object JavascriptEngine : LocalToolOption()

    @Serializable
    @SerialName("time_info")
    data object TimeInfo : LocalToolOption()

    @Serializable
    @SerialName("clipboard")
    data object Clipboard : LocalToolOption()

    @Serializable
    @SerialName("tts")
    data object Tts : LocalToolOption()

    @Serializable
    @SerialName("ask_user")
    data object AskUser : LocalToolOption()

    @Serializable
    @SerialName("screen_time")
    data object ScreenTime : LocalToolOption()

    @Serializable
    @SerialName("calendar")
    data object Calendar : LocalToolOption()

    @Serializable
    @SerialName("chart_display")
    data object ChartDisplay : LocalToolOption()

    @Serializable
    @SerialName("phone_use")
    data object PhoneUse : LocalToolOption()

    @Serializable
    @SerialName("shell")
    data object Shell : LocalToolOption()

    @Serializable
    @SerialName("files")
    data object Files : LocalToolOption()

    @Serializable
    @SerialName("web_fetch")
    data object WebFetch : LocalToolOption()

    @Serializable
    @SerialName("search_code")
    data object SearchCode : LocalToolOption()

    @Serializable
    @SerialName("file_tree")
    data object FileTree : LocalToolOption()

    /** 原生工具链 CLI（run_cli）：在聚合后的多扩展环境里执行命令。 */
    @Serializable
    @SerialName("cli")
    data object Cli : LocalToolOption()

    /** 工具链增强：env_info / pkg_search / pkg_install。 */
    @Serializable
    @SerialName("toolchain")
    data object Toolchain : LocalToolOption()

    /** UI 自动化：tap / swipe / input_text / ui_dump（需 root 或 Shizuku）。 */
    @Serializable
    @SerialName("ui_automation")
    data object UiAutomation : LocalToolOption()

    /** 截屏（需 root 或 Shizuku）。 */
    @Serializable
    @SerialName("screenshot")
    data object Screenshot : LocalToolOption()

    /** 日志读取（logcat，需 root 或 Shizuku）。 */
    @Serializable
    @SerialName("logcat")
    data object Logcat : LocalToolOption()

    /** 应用管理：列出/启动/停止/提取 APK（需 root 或 Shizuku）。 */
    @Serializable
    @SerialName("app_manager")
    data object AppManager : LocalToolOption()

    /** GitHub 内置工具：仓库/提交/Issue/PR/Actions/Release 读写（纯网络，无需 root/Shizuku）。 */
    @Serializable
    @SerialName("github")
    data object Github : LocalToolOption()

    /** APK 逆向：打开/检查/反汇编/重建签名（纯 Kotlin，无需 root/Shizuku/cli）。 */
    @Serializable
    @SerialName("apk_reverse")
    data object ApkReverse : LocalToolOption()

    /** 网页自动化：后台托管 WebView，DOM 级操作 / JS 执行 / 请求抓包与重放。 */
    @Serializable
    @SerialName("web_automation")
    data object WebAutomation : LocalToolOption()
}
