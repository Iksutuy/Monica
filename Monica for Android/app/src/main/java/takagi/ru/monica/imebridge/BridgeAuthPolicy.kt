package takagi.ru.monica.imebridge

import dev.monicabridge.api.MonicaBridgeContract

/**
 * bridge 认证不可用时的阻断原因。
 */
enum class BridgeAuthBlockReason {
    /** 设备未设置安全锁屏（PIN/图案/密码）；bridge 必须不可用。 */
    NO_SECURE_LOCK_SCREEN,

    /** 设备没有可用的独立平台认证方式。 */
    NO_AVAILABLE_AUTHENTICATION,

    /** Monica 未设置主密码或 vault key 材料不完整；bridge 无法解锁本地加密库。 */
    VAULT_NOT_PROTECTED,
}

/**
 * 认证页允许使用的平台认证器集合项。
 */
enum class BridgeAuthenticator {
    /** 强生物识别（AndroidX `BIOMETRIC_STRONG`）。 */
    BIOMETRIC_STRONG,

    /** 设备锁屏凭据（PIN/图案/密码，AndroidX `DEVICE_CREDENTIAL`，仅 API 30+ 平台提示支持）。 */
    DEVICE_CREDENTIAL,
}

/**
 * bridge 认证策略判定结果。
 *
 * @property allowed 是否允许继续独立认证；false 时 [blockReason] 非空。
 * @property platformAuthRequired AuthActivity 是否必须先完成平台认证（生物/设备凭据）。
 * @property allowedAuthenticators 平台认证可接受的认证器集合（仅 [platformAuthRequired] 为 true 时非空）。
 * @property masterPasswordAllowed 主密码是否可用于解锁 vault key；仅 API 26–29 允许，
 *   API 30+ 强制平台认证（强生物/设备凭据）且不提供主密码回退。
 * @property blockReason 阻断原因；允许时为 null。
 */
data class BridgeAuthDecision(
    val allowed: Boolean,
    val platformAuthRequired: Boolean,
    val allowedAuthenticators: Set<BridgeAuthenticator>,
    val masterPasswordAllowed: Boolean,
    val blockReason: BridgeAuthBlockReason?,
)

/**
 * bridge 独立认证矩阵（安全评审 I-11 / 计划 Task 8）。
 *
 * 安全边界：
 * - AuthActivity 绝不检查 Monica 主应用/IME 的解锁状态来放行，也不使用
 *   `canAccessVaultNowStrict`/广播自动通过；必须执行本策略判定的独立认证。
 * - 无安全锁屏、无可用认证或 vault 未受主密码保护时，bridge 不可用（fail-closed）。
 * - API 30+：必须完成平台认证（强生物或设备凭据）；取消/错误/异常后不得显示主密码输入，
 *   平台认证成功后只读取生物/Keystore 包装的 MDK，不提供主密码回退。
 * - API 26–29：强生物或 Monica 主密码；无强生物时主密码是唯一可用认证，强生物失败可回退主密码。
 *
 * 纯函数、无状态、线程安全。
 */
object BridgeAuthPolicy {
    /** 最低支持 API；与 app minSdk 一致。 */
    const val MIN_API_LEVEL = 26

    /**
     * 计算当前设备可用的 bridge 认证方式。
     *
     * @param apiLevel 设备 API 级别。
     * @param hasSecureLockScreen `KeyguardManager.isDeviceSecure` 结果。
     * @param hasStrongBiometric `BiometricManager.canAuthenticate(BIOMETRIC_STRONG)` 是否成功。
     * @param hasMasterPassword Monica 是否已设置主密码。
     * @param hasVaultKey 主密码保护的 vault key 材料是否完整可读（`mdk_ready`）。
     * @return 认证决策；不可用时 `allowed=false` 并给出阻断原因。
     */
    fun decide(
        apiLevel: Int,
        hasSecureLockScreen: Boolean,
        hasStrongBiometric: Boolean,
        hasMasterPassword: Boolean,
        hasVaultKey: Boolean,
    ): BridgeAuthDecision {
        if (!hasSecureLockScreen) {
            return BridgeAuthDecision(
                allowed = false,
                platformAuthRequired = false,
                allowedAuthenticators = emptySet(),
                masterPasswordAllowed = false,
                blockReason = BridgeAuthBlockReason.NO_SECURE_LOCK_SCREEN,
            )
        }
        if (!hasMasterPassword || !hasVaultKey) {
            return BridgeAuthDecision(
                allowed = false,
                platformAuthRequired = false,
                allowedAuthenticators = emptySet(),
                masterPasswordAllowed = false,
                blockReason = BridgeAuthBlockReason.VAULT_NOT_PROTECTED,
            )
        }
        if (apiLevel < MIN_API_LEVEL) {
            return BridgeAuthDecision(
                allowed = false,
                platformAuthRequired = false,
                allowedAuthenticators = emptySet(),
                masterPasswordAllowed = false,
                blockReason = BridgeAuthBlockReason.NO_AVAILABLE_AUTHENTICATION,
            )
        }
        if (apiLevel >= 30) {
            val authenticators = if (hasStrongBiometric) {
                setOf(BridgeAuthenticator.BIOMETRIC_STRONG, BridgeAuthenticator.DEVICE_CREDENTIAL)
            } else {
                setOf(BridgeAuthenticator.DEVICE_CREDENTIAL)
            }
            return BridgeAuthDecision(
                allowed = true,
                platformAuthRequired = true,
                allowedAuthenticators = authenticators,
                masterPasswordAllowed = false,
                blockReason = null,
            )
        }
        // API 26–29：平台提示不支持 DEVICE_CREDENTIAL；强生物或主密码二选一。
        return if (hasStrongBiometric) {
            BridgeAuthDecision(
                allowed = true,
                platformAuthRequired = true,
                allowedAuthenticators = setOf(BridgeAuthenticator.BIOMETRIC_STRONG),
                masterPasswordAllowed = true,
                blockReason = null,
            )
        } else {
            BridgeAuthDecision(
                allowed = true,
                platformAuthRequired = false,
                allowedAuthenticators = emptySet(),
                masterPasswordAllowed = true,
                blockReason = null,
            )
        }
    }

    /**
     * 判断协议状态码是否允许返回给未配对/待配对调用方。
     *
     * @param method AIDL 方法名。
     * @param state 调用方当前配对状态。
     * @return 允许时为 null；否则返回应回传的协议错误状态码。
     */
    fun requiredPairingStatus(method: String, state: BridgePairingState): Int? {
        return when (method) {
            // 首次/公钥变化：白名单内调用方可在 provisional（PENDING_PAIRING）状态请求授权；
            // 用户确认 + 独立认证后才会升级为 PAIRED，之后才能兑换会话。
            MonicaBridgeContract.METHOD_REQUEST_AUTHORIZATION -> when (state) {
                BridgePairingState.PAIRED, BridgePairingState.PENDING_PAIRING -> null
                BridgePairingState.UNPAIRED -> MonicaBridgeContract.STATUS_PAIRING_REQUIRED
            }
            MonicaBridgeContract.METHOD_GET_AUTHORIZATION_STATE,
            MonicaBridgeContract.METHOD_SEARCH,
            MonicaBridgeContract.METHOD_GET_ENTRY_SECRET,
            MonicaBridgeContract.METHOD_CLOSE_AUTHORIZATION -> when (state) {
                BridgePairingState.PAIRED -> null
                else -> MonicaBridgeContract.STATUS_PAIRING_REQUIRED
            }
            else -> null
        }
    }
}
