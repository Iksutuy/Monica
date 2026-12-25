package takagi.ru.monica.imebridge

/**
 * 授权页认证状态机动作（纯逻辑，可由 JVM 单元测试直接覆盖）。
 */
enum class BridgeAuthAction {
    /** 启动独立平台认证（BiometricPrompt 强生物/设备凭据）。 */
    LAUNCH_PLATFORM_AUTH,

    /** 显示主密码输入（仅 API 26–29 允许）。 */
    SHOW_PASSWORD,

    /** 显示错误并拒绝本次授权。 */
    SHOW_ERROR,

    /** 平台认证已成功，尝试读取生物/Keystore 包装的 MDK。 */
    TRY_BIOMETRIC_KEY,

    /** 策略不允许，直接拒绝。 */
    DENIED,
}

/**
 * AuthActivity 的纯认证状态机（安全评审 C-1 / I-6）。
 *
 * 安全不变量：
 * - API 30+ 只允许平台认证（强生物或设备凭据）；取消、错误、异常、生物 MDK 不可读时
 *   绝不进入主密码输入，也绝不 finalize；
 * - API 26–29 保留主密码：无强生物时主密码为主认证；强生物取消/错误/异常或平台认证
 *   成功后生物 MDK 不可读时可回退主密码；
 * - [canFinalize] 要求前台且未 finishing/destroyed；API 30+ 还必须已观察到
 *   `onAuthenticationSucceeded`（[platformAuthSucceeded]）；
 * - 进入后台时调用 [onBackground] 清除授权成功/主密码回退状态，返回后必须重新认证。
 *
 * @param apiLevel 设备 API level。
 * @param decision [BridgeAuthPolicy.decide] 的结果。
 */
class BridgeAuthController(
    val apiLevel: Int,
    val decision: BridgeAuthDecision,
) {
    /** 是否观察到平台认证成功（只有 onAuthenticationSucceeded 可置 true）。 */
    var platformAuthSucceeded: Boolean = false
        private set

    /** 是否已允许主密码输入（仅 API 26–29 可能为 true）。 */
    var passwordFallbackGranted: Boolean = false
        private set

    /** 本设备是否允许主密码认证/回退；API 30+ 永远为 false。 */
    val masterPasswordFallbackAvailable: Boolean
        get() = apiLevel < 30 && decision.masterPasswordAllowed

    /** 点击“验证并批准”时调用：决定下一步动作。 */
    fun begin(): BridgeAuthAction {
        resetAuthState()
        if (!decision.allowed) return BridgeAuthAction.DENIED
        if (!decision.platformAuthRequired) {
            return if (masterPasswordFallbackAvailable) {
                passwordFallbackGranted = true
                BridgeAuthAction.SHOW_PASSWORD
            } else {
                BridgeAuthAction.SHOW_ERROR
            }
        }
        return BridgeAuthAction.LAUNCH_PLATFORM_AUTH
    }

    /** 仅由平台认证成功回调调用。 */
    fun onPlatformAuthSucceeded(): BridgeAuthAction {
        platformAuthSucceeded = true
        return BridgeAuthAction.TRY_BIOMETRIC_KEY
    }

    /** 平台认证成功但生物/Keystore 包装的 MDK 不可读时调用。 */
    fun onBiometricKeyUnavailable(): BridgeAuthAction {
        return if (masterPasswordFallbackAvailable &&
            (platformAuthSucceeded || passwordFallbackGranted)
        ) {
            passwordFallbackGranted = true
            BridgeAuthAction.SHOW_PASSWORD
        } else {
            BridgeAuthAction.SHOW_ERROR
        }
    }

    /**
     * 平台认证取消/错误回调；`userAborted` 保留用于调用方日志/UI 区分。
     *
     * API 30+ 绝不回退主密码；API 26–29 保留主密码回退。
     */
    fun onPlatformAuthError(userAborted: Boolean): BridgeAuthAction {
        platformAuthSucceeded = false
        // 参数仅用于语义说明；API 26–29 的错误/取消都保留主密码回退。
        if (userAborted) {
            // no-op: 行为与其它错误一致，见下方返回值
        }
        return if (masterPasswordFallbackAvailable) {
            passwordFallbackGranted = true
            BridgeAuthAction.SHOW_PASSWORD
        } else {
            BridgeAuthAction.SHOW_ERROR
        }
    }

    /** 平台认证启动异常/不可用时调用；API 30+ 不回退主密码。 */
    fun onPlatformAuthException(): BridgeAuthAction {
        platformAuthSucceeded = false
        return if (masterPasswordFallbackAvailable) {
            passwordFallbackGranted = true
            BridgeAuthAction.SHOW_PASSWORD
        } else {
            BridgeAuthAction.SHOW_ERROR
        }
    }

    /** 只有已获准进入主密码流程时才能提交主密码。 */
    fun canSubmitPassword(): Boolean =
        decision.allowed && masterPasswordFallbackAvailable && passwordFallbackGranted

    /** 提交前校验：必须前台且未 finishing/destroyed；API 30+ 还需平台认证成功。 */
    fun canFinalize(foreground: Boolean, finishing: Boolean, destroyed: Boolean): Boolean {
        if (!foreground || finishing || destroyed || !decision.allowed) return false
        if (apiLevel >= 30) return platformAuthSucceeded
        return platformAuthSucceeded || passwordFallbackGranted
    }

    /** 进入后台/锁屏时调用：清除授权成功与主密码回退状态，返回后必须重新认证。 */
    fun onBackground() {
        resetAuthState()
    }

    private fun resetAuthState() {
        platformAuthSucceeded = false
        passwordFallbackGranted = false
    }
}
