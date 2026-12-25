package takagi.ru.monica.imebridge

import android.content.Context
import takagi.ru.monica.security.SecurityManager

/**
 * 基于 Monica 底层 MDK 能力的 bridge vault key 来源。
 *
 * 安全边界（Task 0.4 审计方案 A）：通过 [SecurityManager.readBridgeMdkWithPassword] /
 * [SecurityManager.readBridgeMdkWithBiometric] 读取独立 MDK 副本；这两个接口不填充
 * `processCachedMdk`、不修改主应用/IME 会话或运行时密钥代数。`canAccessVaultNow*`、
 * `SessionManager`、`SecondarySessionManager` 与本类完全无关。
 *
 * 线程安全：`SecurityManager` 底层调用自身线程安全；本类无可变状态。
 *
 * @param context 应用上下文（`:bridge` 进程）。
 */
internal class AndroidBridgeVaultKeySource(context: Context) : BridgeVaultKeySource {
    private val appContext = context.applicationContext
    private val securityManager: SecurityManager by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        SecurityManager.createForBridge(appContext)
    }

    /** 校验主密码并返回独立 MDK 副本；失败映射为协议内部结果。 */
    override fun acquireWithPassword(password: String): BridgeVaultKeyAcquisition {
        return try {
            if (!securityManager.hasBridgeVaultKeyMaterial()) {
                return BridgeVaultKeyAcquisition.NotProtected
            }
            val mdk = securityManager.readBridgeMdkWithPassword(password)
                ?: return BridgeVaultKeyAcquisition.InvalidCredential
            if (mdk.size != MDK_BYTES) {
                mdk.fill(0)
                return BridgeVaultKeyAcquisition.Unavailable
            }
            BridgeVaultKeyAcquisition.Acquired(mdk)
        } catch (_: Exception) {
            BridgeVaultKeyAcquisition.Unavailable
        }
    }

    /** 平台认证成功后读取生物/Keystore 包装的独立 MDK 副本。 */
    override fun acquireWithBiometric(): BridgeVaultKeyAcquisition {
        return try {
            if (!securityManager.hasBridgeVaultKeyMaterial()) {
                return BridgeVaultKeyAcquisition.NotProtected
            }
            val mdk = securityManager.readBridgeMdkWithBiometric()
                ?: return BridgeVaultKeyAcquisition.Unavailable
            if (mdk.size != MDK_BYTES) {
                mdk.fill(0)
                return BridgeVaultKeyAcquisition.Unavailable
            }
            BridgeVaultKeyAcquisition.Acquired(mdk)
        } catch (_: Exception) {
            BridgeVaultKeyAcquisition.Unavailable
        }
    }

    /** vault 是否已设置主密码且 MDK 材料完整。 */
    override fun isVaultProtected(): Boolean = runCatching {
        securityManager.hasBridgeVaultKeyMaterial()
    }.getOrDefault(false)

    private companion object {
        const val MDK_BYTES = 32
    }
}
