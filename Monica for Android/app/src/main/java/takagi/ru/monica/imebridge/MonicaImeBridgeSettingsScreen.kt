package takagi.ru.monica.imebridge

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.os.Bundle
import android.view.inputmethod.InputMethodManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import java.io.File
import java.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import takagi.ru.monica.R
import takagi.ru.monica.ui.screens.Setting
import takagi.ru.monica.ui.screens.settingsSearchAnchor

/**
 * 已安装输入法条目（设置页展示/添加用）。
 *
 * @property packageName 输入法包名。
 * @property label 应用标签（读取失败时回退包名）。
 * @property certSha256Hex 当前唯一签名证书 SHA-256 十六进制；无唯一签名时为 null。
 */
private data class InstalledIme(
    val packageName: String,
    val label: String,
    val certSha256Hex: String?,
)

/**
 * 待确认的白名单候选（包名 + 证书 SHA-256）。
 */
private data class AllowlistCandidate(
    val packageName: String,
    val certSha256Hex: String,
)

private fun pairingStorage(context: Context): BridgePairingFileStorage =
    BridgePairingFileStorage(File(context.filesDir, "imebridge/pairing.properties"))

private fun pairingCallerKey(packageName: String, certSha256Hex: String): String =
    packageName + "|" + certSha256Hex

private fun decodePairingCallerKey(callerKey: String): Pair<String, String>? {
    val separator = callerKey.lastIndexOf('|')
    if (separator <= 0 || separator >= callerKey.length - 1) return null
    return callerKey.substring(0, separator) to callerKey.substring(separator + 1)
}

private fun pairingPublicKeyFingerprint(publicKeyBase64: String): String =
    runCatching {
        BridgeCryptoUtils.hex(BridgeCryptoUtils.sha256(Base64.getDecoder().decode(publicKeyBase64)))
    }.getOrDefault("")

/**
 * 设置页入口卡片（由既有设置页安全分区调用）。
 *
 * @param onClick 点击进入密码桥设置页。
 * @param shape 由设置分区计算的圆角形状。
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ImeBridgeSettingsEntry(setting: Setting, onClick: () -> Unit, shape: Shape) {
    val title = stringResource(setting.titleRes)
    Card(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth().settingsSearchAnchor(title),
        shape = shape,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                imageVector = Icons.Default.Lock,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.padding(end = 16.dp),
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.bodyLarge,
                )
                if (setting.summaryRes != 0) {
                    Text(
                        text = stringResource(setting.summaryRes),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

/**
 * 密码桥设置页：开关、白名单（已安装输入法/手动包名）、证书指纹展示与设备认证门禁。
 *
 * 安全边界：启用 bridge 或添加白名单前必须通过系统设备凭据确认；bridge 配置写入仓库外
 * 的磁盘文件（原子替换），`:bridge` 进程每次调用重新读取。页面不显示密码，不修改系统
 * Autofill 服务，不启动任何网络请求。
 *
 * @param onBack 返回上一页。
 */
@Composable
fun MonicaImeBridgeSettingsScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val authErrorUnavailableText = stringResource(R.string.ime_bridge_auth_error_unavailable)
    val authUnavailableNoLockText = stringResource(R.string.ime_bridge_auth_unavailable_no_lock)
    val verifyDeviceTitleText = stringResource(R.string.ime_bridge_verify_device_title)
    val verifyDeviceMessageText = stringResource(R.string.ime_bridge_verify_device_message)
    val authUnavailableNoAuthText = stringResource(R.string.ime_bridge_auth_unavailable_no_auth)
    val removedMessageText = stringResource(R.string.ime_bridge_removed_message)
    val pairingRevokedMessageText = stringResource(R.string.ime_bridge_pairing_revoked_message)
    val manualPackageInvalidText = stringResource(R.string.ime_bridge_manual_package_invalid)
    val manualPackageNoSignerText = stringResource(R.string.ime_bridge_manual_package_no_signer)
    val addedMessageText = stringResource(R.string.ime_bridge_added_message)
    val allowlist = remember {
        BridgeAllowlist(
            BridgeConfigStore(File(context.filesDir, "imebridge/config.properties")),
            AndroidBridgeCallerResolver(context),
        )
    }
    val storage = remember { pairingStorage(context) }
    val scope = rememberCoroutineScope()
    var enabled by remember { mutableStateOf(allowlist.isEnabled()) }
    var entries by remember { mutableStateOf(allowlist.entries()) }
    var pairedEntries by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var serverFingerprint by remember { mutableStateOf<String?>(null) }
    var pairingRefresh by remember { mutableIntStateOf(0) }
    var installedImes by remember { mutableStateOf<List<InstalledIme>>(emptyList()) }
    var manualPackage by remember { mutableStateOf("") }
    var errorText by remember { mutableStateOf<String?>(null) }
    var confirmCandidate by remember { mutableStateOf<AllowlistCandidate?>(null) }
    var pendingAction by remember { mutableStateOf<(() -> Unit)?>(null) }

    LaunchedEffect(pairingRefresh) {
        val loaded = withContext(Dispatchers.IO) {
            storage.listPaired() to storage.readServerIdentityFingerprint()
        }
        pairedEntries = loaded.first
        serverFingerprint = loaded.second
    }

    LaunchedEffect(Unit) {
        installedImes = withContext(Dispatchers.IO) { loadInstalledImes(context) }
    }

    val refresh: () -> Unit = {
        enabled = allowlist.isEnabled()
        entries = allowlist.entries()
        pairingRefresh++
    }

    val deviceAuthLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val action = pendingAction
        pendingAction = null
        if (result.resultCode == Activity.RESULT_OK && action != null) {
            action()
        } else if (action != null) {
            errorText = authErrorUnavailableText
        }
    }

    val requireDeviceAuth: (() -> Unit) -> Unit = { action ->
        val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        if (keyguard == null || !keyguard.isDeviceSecure) {
            errorText = authUnavailableNoLockText
        } else {
            @Suppress("DEPRECATION")
            val intent = keyguard.createConfirmDeviceCredentialIntent(
                verifyDeviceTitleText,
                verifyDeviceMessageText,
            )
            if (intent == null) {
                errorText = authUnavailableNoAuthText
            } else {
                errorText = null
                pendingAction = action
                deviceAuthLauncher.launch(intent)
            }
        }
    }

    val colors = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()
    MaterialTheme(colorScheme = colors) {
        Surface(modifier = Modifier.fillMaxSize()) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    TextButton(onClick = onBack) {
                        Text(stringResource(R.string.ime_bridge_back))
                    }
                    Text(
                        text = stringResource(R.string.ime_bridge_settings_title),
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                }

                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = stringResource(R.string.ime_bridge_enabled_title),
                                    style = MaterialTheme.typography.bodyLarge,
                                )
                                Text(
                                    text = stringResource(
                                        if (enabled) R.string.ime_bridge_status_enabled
                                        else R.string.ime_bridge_status_disabled
                                    ),
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.primary,
                                )
                            }
                            Switch(
                                checked = enabled,
                                onCheckedChange = { checked ->
                                    if (checked) {
                                        requireDeviceAuth {
                                            scope.launch {
                                                withContext(Dispatchers.IO) { allowlist.setEnabled(true) }
                                                refresh()
                                            }
                                        }
                                    } else {
                                        scope.launch {
                                            withContext(Dispatchers.IO) {
                                                allowlist.setEnabled(false)
                                                // bridge 关闭时撤销全部配对，重新启用需重新配对。
                                                storage.clear()
                                            }
                                            refresh()
                                        }
                                    }
                                },
                            )
                        }
                        Text(
                            text = stringResource(R.string.ime_bridge_enabled_description),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }

                Text(
                    text = stringResource(R.string.ime_bridge_allowlist_title),
                    style = MaterialTheme.typography.titleMedium,
                )
                if (entries.isEmpty()) {
                    Text(
                        text = stringResource(R.string.ime_bridge_allowlist_empty),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    entries.forEach { entry ->
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(16.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(text = entry.packageName, style = MaterialTheme.typography.bodyLarge)
                                    Text(
                                        text = stringResource(R.string.ime_bridge_certificate_label, entry.certSha256Hex),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                OutlinedButton(
                                    onClick = {
                                        scope.launch {
                                            withContext(Dispatchers.IO) {
                                                allowlist.removeEntry(entry.packageName)
                                                // allowlist 移除联动撤销该调用方配对与 provisional 记录。
                                                storage.removeCaller(
                                                    pairingCallerKey(entry.packageName, entry.certSha256Hex),
                                                )
                                            }
                                            refresh()
                                            Toast.makeText(
                                                context,
                                                removedMessageText,
                                                Toast.LENGTH_SHORT,
                                            ).show()
                                        }
                                    },
                                ) {
                                    Text(stringResource(R.string.ime_bridge_allowlist_remove_button))
                                }
                            }
                        }
                    }
                }

                Text(
                    text = stringResource(R.string.ime_bridge_pairing_title),
                    style = MaterialTheme.typography.titleMedium,
                )
                serverFingerprint?.takeIf { it.isNotBlank() }?.let { fingerprint ->
                    Text(
                        text = stringResource(R.string.ime_bridge_pairing_server_label, fingerprint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (pairedEntries.isEmpty()) {
                    Text(
                        text = stringResource(R.string.ime_bridge_pairing_empty),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    pairedEntries.forEach { (callerKey, publicKeyBase64) ->
                        val decoded = decodePairingCallerKey(callerKey)
                        val fingerprint = pairingPublicKeyFingerprint(publicKeyBase64)
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(16.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = decoded?.first ?: callerKey,
                                        style = MaterialTheme.typography.bodyLarge,
                                    )
                                    decoded?.second?.let { cert ->
                                        Text(
                                            text = stringResource(R.string.ime_bridge_certificate_label, cert),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    if (fingerprint.isNotEmpty()) {
                                        Text(
                                            text = stringResource(R.string.ime_bridge_pairing_key_label, fingerprint),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                }
                                OutlinedButton(
                                    onClick = {
                                        scope.launch {
                                            withContext(Dispatchers.IO) { storage.removeCaller(callerKey) }
                                            pairingRefresh++
                                            Toast.makeText(
                                                context,
                                                pairingRevokedMessageText,
                                                Toast.LENGTH_SHORT,
                                            ).show()
                                        }
                                    },
                                ) {
                                    Text(stringResource(R.string.ime_bridge_pairing_revoke_button))
                                }
                            }
                        }
                    }
                }

                Text(
                    text = stringResource(R.string.ime_bridge_allowlist_installed_title),
                    style = MaterialTheme.typography.titleMedium,
                )
                val installedCandidates = installedImes.filter { ime ->
                    entries.none { it.packageName == ime.packageName } && ime.certSha256Hex != null
                }
                if (installedCandidates.isEmpty()) {
                    Text(
                        text = stringResource(R.string.ime_bridge_allowlist_installed_empty),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    installedCandidates.forEach { ime ->
                        val cert = ime.certSha256Hex ?: return@forEach
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(16.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = stringResource(
                                            R.string.ime_bridge_installed_ime_label,
                                            ime.label,
                                            ime.packageName,
                                        ),
                                        style = MaterialTheme.typography.bodyLarge,
                                    )
                                    Text(
                                        text = stringResource(R.string.ime_bridge_certificate_label, cert),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                OutlinedButton(
                                    onClick = {
                                        errorText = null
                                        confirmCandidate = AllowlistCandidate(ime.packageName, cert)
                                    },
                                ) {
                                    Text(stringResource(R.string.ime_bridge_allowlist_add_button))
                                }
                            }
                        }
                    }
                }

                Text(
                    text = stringResource(R.string.ime_bridge_allowlist_manual_title),
                    style = MaterialTheme.typography.titleMedium,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedTextField(
                        value = manualPackage,
                        onValueChange = { manualPackage = it },
                        singleLine = true,
                        label = { Text(stringResource(R.string.ime_bridge_allowlist_manual_hint)) },
                        modifier = Modifier.weight(1f),
                    )
                    Button(
                        onClick = {
                            errorText = null
                            val pkg = manualPackage.trim()
                            val resolver = AndroidBridgeCallerResolver(context)
                            if (!resolver.isInstalled(pkg)) {
                                errorText = manualPackageInvalidText
                            } else {
                                when (val signing = resolver.resolveCurrentSigner(pkg)) {
                                    is BridgeSignerResolution.Exact -> {
                                        val cert = BridgeCryptoUtils.hex(signing.certificateSha256)
                                        confirmCandidate = AllowlistCandidate(pkg, cert)
                                    }
                                    else -> {
                                        errorText = manualPackageNoSignerText
                                    }
                                }
                            }
                        },
                    ) {
                        Text(stringResource(R.string.ime_bridge_allowlist_add_button))
                    }
                }

                errorText?.let { message ->
                    Text(
                        text = message,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        }
    }

    confirmCandidate?.let { candidate ->
        AlertDialog(
            onDismissRequest = { confirmCandidate = null },
            title = { Text(stringResource(R.string.ime_bridge_allowlist_confirm_title)) },
            text = {
                Text(
                    stringResource(
                        R.string.ime_bridge_allowlist_confirm_message,
                        candidate.packageName,
                        candidate.certSha256Hex,
                    )
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmCandidate = null
                        requireDeviceAuth {
                            scope.launch {
                                val added = withContext(Dispatchers.IO) {
                                    allowlist.addEntry(candidate.packageName, candidate.certSha256Hex)
                                }
                                refresh()
                                manualPackage = ""
                                installedImes = withContext(Dispatchers.IO) { loadInstalledImes(context) }
                                if (added) {
                                    Toast.makeText(
                                        context,
                                        addedMessageText,
                                        Toast.LENGTH_SHORT,
                                    ).show()
                                } else {
                                    errorText = manualPackageNoSignerText
                                }
                            }
                        }
                    },
                ) {
                    Text(stringResource(R.string.ime_bridge_confirm))
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmCandidate = null }) {
                    Text(stringResource(R.string.ime_bridge_cancel))
                }
            },
        )
    }
}

/** 读取已安装输入法包名、标签与当前唯一签名证书 SHA-256（用于设置页展示）。 */
private fun loadInstalledImes(context: Context): List<InstalledIme> {
    val resolver = AndroidBridgeCallerResolver(context)
    val packageManager = context.packageManager
    val manager = context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
    return runCatching { manager?.inputMethodList.orEmpty() }
        .getOrDefault(emptyList())
        .map { it.packageName }
        .distinct()
        .sorted()
        .map { pkg ->
            val label = runCatching {
                packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
            }.getOrDefault(pkg)
            val cert = when (val signing = resolver.resolveCurrentSigner(pkg)) {
                is BridgeSignerResolution.Exact -> BridgeCryptoUtils.hex(signing.certificateSha256)
                else -> null
            }
            InstalledIme(pkg, label, cert)
        }
}

/**
 * 密码桥设置页宿主 Activity（主进程，`exported=false`），从既有设置页安全分区进入。
 */
class MonicaImeBridgeSettingsActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MonicaImeBridgeSettingsScreen(onBack = { finish() })
        }
    }
}
