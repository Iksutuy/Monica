package takagi.ru.monica.imebridge

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import dev.monicabridge.api.BridgeCallerIdentity
import dev.monicabridge.api.MonicaBridgeContract
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import takagi.ru.monica.R

/**
 * bridge 授权页（`takagi.ru.monica.imebridge.MonicaBridgeAuthActivity`，`:bridge` 进程）。
 *
 * 安全边界（计划 Task 8 / 安全评审 I-11）：
 * - 只接受 action=`ACTION_AUTHORIZE`、由白名单调用方通过 `startActivityForResult` 启动、
 *   且携带有效 authToken 的请求；无效/过期/已消费/非白名单/错误启动方/公钥不匹配时在
 *   渲染 UI 前立即 finish（`RESULT_CANCELED`）；
 * - 展示调用方包名、证书 SHA-256、客户端身份公钥指纹与请求 scope；不显示任何密码；
 * - 独立执行平台用户认证：API 30+ 强生物/设备凭据；API 26–29 强生物或主密码；绝不检查
 *   Monica 主应用/IME 是否已解锁，也不使用广播/自动通过路径；
 * - 认证成功后仅标记 authToken 为 AUTHORIZED 并登记配对公钥；不签发/消费 sessionToken，
 *   不返回 secret；sessionToken 只由 Fcitx 调用已签名 `getAuthorizationState` 兑换；
 * - `FLAG_SECURE`、overlay/点击劫持防护、不设置 `showWhenLocked`、`excludeFromRecents`；
 *   密码输入仅保存于 Compose 非保存状态并在提交/离开时清空。
 */
class MonicaBridgeAuthActivity : AppCompatActivity() {
    private var resultPublished = false
    private var runtime: BridgeRuntime.Runtime? = null
    private var tokenInfo: BridgeAuthTokenInfo? = null
    private var decision: BridgeAuthDecision? = null
    private var pairingState: BridgePairingState = BridgePairingState.UNPAIRED

    private var busy by mutableStateOf(false)
    private var passwordVisible by mutableStateOf(false)
    private var passwordInput by mutableStateOf("")
    private var errorRes by mutableStateOf<Int?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.decorView.setFilterTouchesWhenObscured(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            runCatching { window.setHideOverlayWindows(true) }
        }
        runCatching { window.setBackgroundDrawableResource(android.R.color.transparent) }
        val action = intent?.action
        val token = intent?.getStringExtra(MonicaBridgeContract.EXTRA_AUTH_TOKEN)
        val callerPackage = callingPackageOrNull()
        if (action != MonicaBridgeContract.ACTION_AUTHORIZE || token == null || callerPackage == null) {
            rejectLaunch()
            return
        }
        // SecurePreferencesStore/Keystore 不能在主线程打开：全部校验与策略计算移到 IO 线程，
        // 通过后再在主线程渲染确认界面；无效 token 不渲染任何 UI。
        lifecycleScope.launch {
            val prepared = withContext(Dispatchers.IO) { prepareLaunch(token, callerPackage) }
            if (isDestroyed || isFinishing) return@launch
            if (prepared == null) {
                rejectLaunch()
                return@launch
            }
            runtime = prepared.first
            tokenInfo = prepared.second
            decision = prepared.third
            pairingState = prepared.fourth
            setContent { BridgeAuthScreen() }
        }
    }

    /** 记录固定拒绝事件并返回 RESULT_CANCELED；不渲染 UI。 */
    private fun rejectLaunch() {
        BridgeLogger.warn(BridgeLogEvent.AUTH_REJECTED)
        publishResult(false)
    }

    override fun onStop() {
        super.onStop()
        // 敏感输入不跨后台保留；vault 解锁/会话由服务端 TTL 与 close/锁屏机制管理。
        passwordInput = ""
    }

    override fun onDestroy() {
        passwordInput = ""
        if (!resultPublished && !isChangingConfigurations) {
            setResult(RESULT_CANCELED)
        }
        super.onDestroy()
    }

    /**
     * 在后台线程校验启动方包名/签名、白名单、token 绑定与独立认证策略。
     *
     * @return (runtime, tokenInfo, authDecision, pairingState)；任一校验失败返回 null。
     */
    private fun prepareLaunch(
        token: String,
        callerPackage: String,
    ): Quadruple<BridgeRuntime.Runtime, BridgeAuthTokenInfo, BridgeAuthDecision, BridgePairingState>? {
        val rt = BridgeRuntime.getOrNull(applicationContext) ?: return null
        if (!runCatching { rt.allowlist.isEnabled() }.getOrDefault(false)) return null
        val callerUid = runCatching {
            packageManager.getPackageUid(callerPackage, 0)
        }.getOrNull() ?: return null
        val allowed = rt.allowlist.verifyCaller(callerUid)
        if (allowed !is BridgeAllowlistDecision.Allowed) return null
        if (allowed.caller.packageName != callerPackage) return null
        // 锁屏状态下拒绝授权页（不设置 showWhenLocked，也不在后台解锁）。
        val keyguard = applicationContext.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        if (keyguard == null || runCatching { keyguard.isKeyguardLocked }.getOrDefault(true)) return null
        val certHex = BridgeCryptoUtils.hex(allowed.caller.certificateSha256)
        val lookup = rt.sessionStore.validateForLaunch(token, callerPackage, certHex)
        if (lookup !is BridgeAuthTokenLookup.Valid) return null
        if (lookup.info.caller != allowed.caller) return null
        val policy = buildAuthPolicy(rt)
        if (!policy.allowed) return null
        val pairing = rt.pairingStore.state(lookup.info.caller, lookup.info.clientPublicKeyDer)
        return Quadruple(rt, lookup.info, policy, pairing)
    }

    /** 轻量四元组容器（避免为一次性返回引入额外公开模型）。 */
    private data class Quadruple<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)

    /** 读取启动本 Activity 的调用方包名；优先 API 34+ 的 launchedFromPackage，否则回退 callingPackage。 */
    @Suppress("DEPRECATION")
    private fun callingPackageOrNull(): String? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val launched = runCatching { launchedFromPackage }.getOrNull()
            if (!launched.isNullOrBlank()) return launched
        }
        return runCatching { callingPackage }.getOrNull()?.takeIf { it.isNotBlank() }
    }

    /** 基于设备安全状态与 vault 保护状态计算独立认证策略（可在后台线程调用）。 */
    private fun buildAuthPolicy(rt: BridgeRuntime.Runtime): BridgeAuthDecision {
        val appContext = applicationContext
        val keyguard = appContext.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val hasSecureLockScreen = runCatching { keyguard?.isDeviceSecure == true }.getOrDefault(false)
        val biometricManager = BiometricManager.from(appContext)
        val hasStrongBiometric =
            biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
                BiometricManager.BIOMETRIC_SUCCESS
        val protected = rt.vaultSession.isVaultProtected()
        return BridgeAuthPolicy.decide(
            apiLevel = Build.VERSION.SDK_INT,
            hasSecureLockScreen = hasSecureLockScreen,
            hasStrongBiometric = hasStrongBiometric,
            hasMasterPassword = protected,
            hasVaultKey = protected,
        )
    }

    /** 点击“验证并批准”：按策略启动平台认证或直接显示主密码输入。 */
    private fun onConfirmClicked() {
        if (busy) return
        val d = decision ?: return
        errorRes = null
        if (!d.platformAuthRequired) {
            passwordVisible = true
            return
        }
        launchPlatformAuth(d)
    }

    /** 启动 AndroidX BiometricPrompt；API 30+ 可按策略允许强生物/设备凭据，26–29 仅强生物。 */
    private fun launchPlatformAuth(d: BridgeAuthDecision) {
        val allowed = d.allowedAuthenticators
        if (allowed.isEmpty()) {
            errorRes = R.string.ime_bridge_auth_error_unavailable
            if (d.masterPasswordAllowed) passwordVisible = true
            return
        }
        var authenticators = 0
        if (BridgeAuthenticator.BIOMETRIC_STRONG in allowed) {
            authenticators = authenticators or BiometricManager.Authenticators.BIOMETRIC_STRONG
        }
        if (BridgeAuthenticator.DEVICE_CREDENTIAL in allowed) {
            authenticators = authenticators or BiometricManager.Authenticators.DEVICE_CREDENTIAL
        }
        val builder = BiometricPrompt.PromptInfo.Builder()
            .setTitle(getString(R.string.ime_bridge_auth_title))
            .setSubtitle(getString(R.string.ime_bridge_verify_device_title))
            .setDescription(getString(R.string.ime_bridge_verify_device_message))
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setAllowedAuthenticators(authenticators)
        } else {
            // API 26–29：平台提示仅支持 BIOMETRIC_STRONG，提供负按钮回退主密码。
            builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            builder.setNegativeButtonText(getString(R.string.ime_bridge_auth_cancel))
        }
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (isDestroyed || isFinishing) return
                    errorRes = R.string.ime_bridge_auth_error_biometric
                    val allowPassword = decision?.masterPasswordAllowed == true
                    val userAborted = errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
                        errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
                        errorCode == BiometricPrompt.ERROR_CANCELED
                    if (allowPassword && userAborted) passwordVisible = true
                }

                override fun onAuthenticationFailed() {
                    // 单次失败由系统提示继续重试；不更新状态、不改变结果。
                }

                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (isDestroyed || isFinishing) return
                    unlockWithBiometricKey()
                }
            },
        )
        runCatching { prompt.authenticate(builder.build()) }.onFailure {
            errorRes = R.string.ime_bridge_auth_error_unavailable
            if (decision?.masterPasswordAllowed == true) passwordVisible = true
        }
    }

    /** 平台认证成功后尝试读取生物/Keystore 包装的 MDK；失败则回退主密码输入。 */
    private fun unlockWithBiometricKey() {
        val rt = runtime ?: return
        busy = true
        errorRes = null
        lifecycleScope.launch {
            val result = withContext(Dispatchers.Default) { rt.vaultSession.unlockWithBiometric() }
            busy = false
            if (isDestroyed || isFinishing) return@launch
            when (result) {
                BridgeVaultUnlockResult.SUCCESS -> finalizeApproval()
                BridgeVaultUnlockResult.VAULT_NOT_PROTECTED ->
                    errorRes = R.string.ime_bridge_auth_unavailable_vault
                else -> {
                    if (decision?.masterPasswordAllowed == true) {
                        passwordVisible = true
                    } else {
                        errorRes = R.string.ime_bridge_auth_error_unavailable
                    }
                }
            }
        }
    }

    /** 提交主密码：在后台校验并解锁 bridge 自有 MDK；成功后完成授权。 */
    private fun submitPassword() {
        if (busy) return
        val rt = runtime ?: return
        val password = passwordInput
        passwordInput = ""
        if (password.isEmpty()) {
            errorRes = R.string.ime_bridge_auth_error_password
            return
        }
        busy = true
        errorRes = null
        lifecycleScope.launch {
            val result = withContext(Dispatchers.Default) { rt.vaultSession.unlockWithPassword(password) }
            busy = false
            if (isDestroyed || isFinishing) return@launch
            when (result) {
                BridgeVaultUnlockResult.SUCCESS -> finalizeApproval()
                BridgeVaultUnlockResult.INVALID_CREDENTIAL ->
                    errorRes = R.string.ime_bridge_auth_error_password
                BridgeVaultUnlockResult.VAULT_NOT_PROTECTED ->
                    errorRes = R.string.ime_bridge_auth_unavailable_vault
                else -> errorRes = R.string.ime_bridge_auth_error_unavailable
            }
        }
    }

    /** 认证与解锁成功后：先标记 authToken 已授权，再登记配对公钥，最后返回 RESULT_OK。 */
    private fun finalizeApproval() {
        val rt = runtime ?: return
        val info = tokenInfo ?: return
        val failure: BridgeSessionFailure? = try {
            val markFailure = rt.sessionStore.markAuthorized(
                authToken = info.authToken,
                caller = info.caller,
                clientPublicKeyDer = info.clientPublicKeyDer,
                handshakeId = info.handshakeId,
                scopeMask = info.scopeMask,
            )
            if (markFailure != null) {
                markFailure
            } else {
                // authToken 仍有效且已完成独立认证后，才登记（或替换）已配对公钥；失败则
                // 保持未配对（敏感方法仍被拒绝），不把异常当作成功。
                rt.pairingStore.confirmPairing(info.caller, info.clientPublicKeyDer)
                null
            }
        } catch (_: Exception) {
            BridgeSessionFailure.AUTH_REQUIRED
        }
        if (failure != null) {
            BridgeLogger.warn(BridgeLogEvent.AUTH_REJECTED)
            errorRes = R.string.ime_bridge_auth_rejected
            return
        }
        BridgeLogger.info(BridgeLogEvent.AUTH_APPROVED)
        publishResult(true)
    }

    /** 只发布一次结果并结束；成功 RESULT_OK，其余 RESULT_CANCELED。 */
    private fun publishResult(success: Boolean) {
        if (resultPublished) return
        resultPublished = true
        setResult(if (success) RESULT_OK else RESULT_CANCELED)
        finish()
    }

    /** 授权确认界面：展示调用方/证书/公钥指纹/scope，要求用户显式确认与独立认证。 */
    @Composable
    private fun BridgeAuthScreen() {
        val info = tokenInfo
        if (info == null) return
        val colors = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()
        MaterialTheme(colorScheme = colors) {
            Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background.copy(alpha = 0.72f)) {
                Box(
                    modifier = Modifier.fillMaxSize().padding(24.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Card(
                        modifier = Modifier.widthIn(max = 520.dp).fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .verticalScroll(rememberScrollState())
                                .padding(24.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.ime_bridge_auth_title),
                                style = MaterialTheme.typography.headlineSmall,
                                fontWeight = FontWeight.SemiBold,
                            )
                            InfoRow(
                                label = stringResource(R.string.ime_bridge_auth_caller_label),
                                value = info.caller.packageName,
                            )
                            InfoRow(
                                label = stringResource(R.string.ime_bridge_auth_cert_label),
                                value = BridgeCryptoUtils.hex(info.caller.certificateSha256),
                            )
                            InfoRow(
                                label = stringResource(R.string.ime_bridge_auth_key_label),
                                value = info.clientPublicKeyFingerprint,
                            )
                            Text(
                                text = stringResource(R.string.ime_bridge_auth_scope_label),
                                style = MaterialTheme.typography.labelLarge,
                            )
                            if (MonicaBridgeContract.scopeAllows(info.scopeMask, MonicaBridgeContract.SCOPE_SEARCH)) {
                                Text(
                                    text = "• " + stringResource(R.string.ime_bridge_auth_scope_search),
                                    style = MaterialTheme.typography.bodyMedium,
                                )
                            }
                            if (MonicaBridgeContract.scopeAllows(info.scopeMask, MonicaBridgeContract.SCOPE_REVEAL_SECRET)) {
                                Text(
                                    text = "• " + stringResource(R.string.ime_bridge_auth_scope_reveal),
                                    style = MaterialTheme.typography.bodyMedium,
                                )
                            }
                            if (pairingState != BridgePairingState.PAIRED) {
                                Text(
                                    text = stringResource(R.string.ime_bridge_auth_pairing_new),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.primary,
                                )
                            }
                            Text(
                                text = stringResource(R.string.ime_bridge_auth_fingerprint_note),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            if (passwordVisible) {
                                OutlinedTextField(
                                    value = passwordInput,
                                    onValueChange = { passwordInput = it },
                                    label = { Text(stringResource(R.string.ime_bridge_auth_password_label)) },
                                    singleLine = true,
                                    enabled = !busy,
                                    visualTransformation = PasswordVisualTransformation(),
                                    keyboardOptions = KeyboardOptions(
                                        keyboardType = KeyboardType.Password,
                                        imeAction = ImeAction.Done,
                                    ),
                                    modifier = Modifier.fillMaxWidth(),
                                )
                            }
                            errorRes?.let { messageRes ->
                                Text(
                                    text = stringResource(messageRes),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            }
                            Spacer(modifier = Modifier.height(4.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(12.dp, Alignment.End),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                if (busy) {
                                    CircularProgressIndicator(modifier = Modifier.height(24.dp).widthIn(min = 24.dp))
                                }
                                OutlinedButton(
                                    onClick = {
                                        if (busy) return@OutlinedButton
                                        BridgeLogger.warn(BridgeLogEvent.AUTH_REJECTED)
                                        publishResult(false)
                                    },
                                    enabled = !busy,
                                ) {
                                    Text(stringResource(R.string.ime_bridge_auth_cancel))
                                }
                                Button(
                                    onClick = {
                                        if (passwordVisible) submitPassword() else onConfirmClicked()
                                    },
                                    enabled = !busy,
                                ) {
                                    Text(
                                        stringResource(
                                            if (passwordVisible) R.string.ime_bridge_auth_password_confirm
                                            else R.string.ime_bridge_auth_confirm
                                        )
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /** 展示一组“标签 + 值”信息行。 */
    @Composable
    private fun InfoRow(label: String, value: String) {
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                text = value,
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    }
}
