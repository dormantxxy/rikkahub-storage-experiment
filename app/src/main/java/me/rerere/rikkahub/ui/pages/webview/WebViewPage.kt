package me.rerere.rikkahub.ui.pages.webview

import me.rerere.hugeicons.HugeIcons
import me.rerere.hugeicons.stroke.ArrowRight01
import me.rerere.hugeicons.stroke.Bug01
import me.rerere.hugeicons.stroke.Earth
import me.rerere.hugeicons.stroke.Refresh01
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import me.rerere.rikkahub.ui.components.ui.SafeSelectionContainer
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.SheetValue
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import me.rerere.hugeicons.stroke.MoreVertical
import me.rerere.rikkahub.R
import me.rerere.rikkahub.data.ai.tools.local.WebAutomationStore
import me.rerere.rikkahub.ui.components.nav.BackButton
import me.rerere.rikkahub.ui.theme.JetbrainsMono
import me.rerere.ui.webview.WEB_VIEW_BASE_URL
import me.rerere.ui.webview.WebView
import me.rerere.ui.webview.WebViewContentCache
import me.rerere.ui.webview.rememberWebViewState

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WebViewPage(url: String, contentId: String) {
    val context = LocalContext.current
    // contentId 为空 = 侧栏「浏览器」入口：attach 后台托管的同一个 WebView（模型与人共用）
    val managed = contentId.isBlank()

    val state = if (managed) {
        rememberWebViewState(url = if (url.isNotBlank()) url else "about:blank")
    } else if (url.isNotEmpty()) {
        rememberWebViewState(
            url = url,
            settings = {
                builtInZoomControls = true
                displayZoomControls = false
                useWideViewPort = true
                loadWithOverviewMode = true
            })
    } else {
        val content = remember(contentId) {
            WebViewContentCache.load(context.cacheDir, contentId).orEmpty()
        }
        rememberWebViewState(
            data = content,
            baseUrl = WEB_VIEW_BASE_URL,
            mimeType = "text/html",
            settings = {
                builtInZoomControls = true
                displayZoomControls = false
                useWideViewPort = true
                loadWithOverviewMode = true
            }
        )
    }

    var showDropdown by remember { mutableStateOf(false) }
    var showUaDialog by remember { mutableStateOf(false) }
    var showConsoleSheet by remember { mutableStateOf(false) }
    var address by remember(managed) { mutableStateOf(url.ifBlank { WebAutomationStore.currentUrlState.orEmpty() }) }
    LaunchedEffect(managed, WebAutomationStore.currentUrlState) {
        if (managed && address.isBlank()) address = WebAutomationStore.currentUrlState.orEmpty()
    }
    val sheetState = rememberBottomSheetState(initialValue = SheetValue.Hidden)

    fun loadAddress() {
        val u = resolveAddressInput(address)
        if (u.isBlank()) return
        address = u
        if (managed) WebAutomationStore.attach(context).loadUrl(u)
    }

    BackHandler(if (managed) WebAutomationStore.canGoBackState else state.canGoBack) {
        if (managed) WebAutomationStore.attach(context).goBack() else state.goBack()
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    if (managed) {
                        BasicTextField(
                            value = address,
                            onValueChange = { address = it },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            textStyle = MaterialTheme.typography.titleSmall.copy(
                                color = MaterialTheme.colorScheme.onSurface
                            ),
                            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Go),
                            keyboardActions = KeyboardActions(onGo = { loadAddress() }),
                            decorationBox = { inner ->
                                Box {
                                    if (address.isEmpty()) {
                                        Text(
                                            text = "输入网址或搜索",
                                            style = MaterialTheme.typography.titleSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                        )
                                    }
                                    inner()
                                }
                            },
                        )
                    } else {
                        Text(
                            text = state.pageTitle ?: state.currentUrl ?: "",
                            maxLines = 1,
                            style = MaterialTheme.typography.titleSmall
                        )
                    }
                },
                navigationIcon = {
                    BackButton()
                },
                actions = {
                    IconButton(onClick = { if (managed) WebAutomationStore.attach(context).reload() else state.reload() }) {
                        Icon(HugeIcons.Refresh01, contentDescription = stringResource(R.string.refresh))
                    }

                    IconButton(
                        onClick = { if (managed) WebAutomationStore.attach(context).goForward() else state.goForward() },
                        enabled = if (managed) WebAutomationStore.canGoForwardState else state.canGoForward
                    ) {
                        Icon(HugeIcons.ArrowRight01, contentDescription = stringResource(R.string.webview_page_forward))
                    }

                    val urlHandler = LocalUriHandler.current
                    IconButton(
                        onClick = { showDropdown = true }
                    ) {
                        Icon(HugeIcons.MoreVertical, contentDescription = stringResource(R.string.more_options))

                        DropdownMenu(
                            expanded = showDropdown,
                            onDismissRequest = { showDropdown = false }
                        ) {
                            DropdownMenuItem(
                                text = { Text("User Agent") },
                                leadingIcon = { Icon(HugeIcons.Earth, contentDescription = null) },
                                onClick = {
                                    showDropdown = false
                                    showUaDialog = true
                                }
                            )
                            DropdownMenuItem(
                                text = { Text("Open in Browser") },
                                leadingIcon = { Icon(HugeIcons.Earth, contentDescription = null) },
                                onClick = {
                                    showDropdown = false
                                    (if (managed) WebAutomationStore.currentUrlState else state.currentUrl)?.let { url ->
                                        if (url.isNotBlank()) {
                                            urlHandler.openUri(url)
                                        }
                                    }
                                }
                            )
                            DropdownMenuItem(
                                text = { Text("Console Logs") },
                                leadingIcon = { Icon(HugeIcons.Bug01, contentDescription = null) },
                                onClick = {
                                    showDropdown = false
                                    showConsoleSheet = true
                                }
                            )
                        }
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            if (managed) {
                // attach 后台托管的同一个 WebView；退出只 detach 不 destroy
                AndroidView(
                    factory = { ctx ->
                        val wv = WebAutomationStore.attach(ctx)
                        if (url.isNotBlank() && wv.url.isNullOrBlank()) wv.loadUrl(url)
                        wv
                    },
                    modifier = Modifier.fillMaxWidth().weight(1f),
                    onRelease = { wv -> WebAutomationStore.detach(wv) },
                )
            } else {
                WebView(
                    state = state,
                    modifier = Modifier.fillMaxSize(),
                )
            }
        }
    }

    if (showUaDialog) {
        UaDialog(
            onDismiss = { showUaDialog = false },
            onApply = { mode, custom ->
                WebAutomationStore.setUa(mode, custom)
                showUaDialog = false
            }
        )
    }

    if (showConsoleSheet) {
        ModalBottomSheet(
            onDismissRequest = { showConsoleSheet = false },
            sheetState = sheetState
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp)
            ) {
                Text(
                    text = "Console Logs",
                    style = MaterialTheme.typography.headlineSmall,
                    modifier = Modifier.padding(bottom = 16.dp)
                )

                SafeSelectionContainer {
                    LazyColumn {
                        items(if (managed) WebAutomationStore.consoleLines else state.consoleMessages.map { "${it.messageLevel().name}: ${it.message()} (${it.sourceId()}:${it.lineNumber()})" }) { line ->
                            Text(
                                text = line,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = JetbrainsMono,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 4.dp),
                                color = if (line.contains("ERROR")) MaterialTheme.colorScheme.error
                                    else MaterialTheme.colorScheme.onSurface
                            )
                        }
                    }
                }

                if ((if (managed) WebAutomationStore.consoleLines.isEmpty() else state.consoleMessages.isEmpty())) {
                    Text(
                        text = "No console messages",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(16.dp)
                    )
                }
            }
        }
    }
}

/**
 * 输入是网址就直达，否则按必应搜索。
 * 判定依据：带 scheme、localhost、或形如 domain.tld 的合法主机名（含可选端口/路径）。
 */
private fun resolveAddressInput(raw: String): String {
    val input = raw.trim()
    if (input.isEmpty()) return ""
    if (input.startsWith("http://", true) || input.startsWith("https://", true)) return input
    val hostPart = input.substringBefore('/').substringBefore('?').substringBefore('#')
    val host = hostPart.substringBefore(':')
    val portOk = hostPart.contains(':').not() ||
        hostPart.substringAfter(':').toIntOrNull()?.let { it in 1..65535 } == true
    val isUrl = portOk && (
        host.equals("localhost", true) ||
            Regex("^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$").matches(host)
    )
    return if (isUrl) "https://$input" else "https://www.bing.com/search?q=" +
        java.net.URLEncoder.encode(input, "UTF-8")
}

@Composable
private fun UaDialog(
    onDismiss: () -> Unit,
    onApply: (mode: String, custom: String?) -> Unit,
) {
    var selected by remember { mutableStateOf(WebAutomationStore.uaMode) }
    var custom by remember { mutableStateOf(WebAutomationStore.customUa) }
    androidx.compose.material3.AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.webview_page_ua)) },
        text = {
            Column {
                listOf("mobile" to "手机 UA", "desktop" to "电脑 UA", "custom" to "自定义 UA").forEach { (mode, label) ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        androidx.compose.material3.RadioButton(
                            selected = selected == mode,
                            onClick = { selected = mode },
                        )
                        Text(label)
                    }
                }
                if (selected == "custom") {
                    OutlinedTextField(
                        value = custom,
                        onValueChange = { custom = it },
                        label = { Text("User-Agent 字符串") },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        },
        confirmButton = { TextButton(onClick = { onApply(selected, custom) }) { Text("应用") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消") } },
    )
}
