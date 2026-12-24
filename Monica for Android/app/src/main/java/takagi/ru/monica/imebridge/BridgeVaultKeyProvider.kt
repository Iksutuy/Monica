package takagi.ru.monica.imebridge

import takagi.ru.monica.security.LocalCipherEnvelope
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * 从平台/安全存储获取 vault key（MDK）的结果。
 */
sealed interface BridgeVaultKeyAcquisition {
    /** 成功取得 32 字节 MDK；调用方独占并负责清零。 */
    class Acquired(val mdk: ByteArray) : BridgeVaultKeyAcquisition

    /** 主密码错误或生物认证未授权。 */
    data object InvalidCredential : BridgeVaultKeyAcquisition

    /** Keystore/安全存储不可用或密钥读取失败。 */
    data object Unavailable : BridgeVaultKeyAcquisition

    /** vault 未受主密码保护或 key 材料不完整。 */
    data object NotProtected : BridgeVaultKeyAcquisition
}

/**
 * vault key 获取接口；生产实现复用 Monica 底层 MDK 校验/读取能力，但绝不触碰
 * `processCachedMdk`、`SessionManager`、`SecondarySessionManager` 或 IME 会话。
 */
interface BridgeVaultKeySource {
    /** 校验主密码并返回独立 MDK 副本；不修改任何进程级缓存。 */
    fun acquireWithPassword(password: String): BridgeVaultKeyAcquisition

    /** 在 AuthActivity 已完成独立平台认证后读取生物/Keystore 包装的 MDK；不修改进程级缓存。 */
    fun acquireWithBiometric(): BridgeVaultKeyAcquisition

    /** 判断 vault 是否已受主密码保护且 key 材料完整可读。 */
    fun isVaultProtected(): Boolean
}

/**
 * bridge 自有 vault key（MDK）持有者。
 *
 * 安全边界（Task 0.4 审计方案 A）：
 * - 只保存本对象自己的 32 字节 MDK 副本，不使用 `SecurityManager.processCachedMdk`；
 * - [lock] 将 MDK 字节清零并丢弃引用；不调用/影响主应用或 IME 的会话与密钥；
 * - 字段解密只处理 `MDK|` 信封（AES-256-GCM）；设备绑定格式 `V2|`/`C2|` 无法用 MDK
 *   解密时必须 fail-closed 返回 null，绝不降级为其他密钥或明文猜测；
 * - 非显式密文（普通文本）按现有存储语义视为明文返回。
 *
 * 线程安全：解锁/锁定/解密可并发调用，内部锁保护 key 的发布与清零。
 *
 * @param keySource 平台 key 获取实现。
 */
class BridgeVaultKeyProvider(
    private val keySource: BridgeVaultKeySource,
) {
    private val lock = Any()
    private var mdk: ByteArray? = null

    /**
     * 使用主密码解锁 vault key。
     *
     * @param password 用户输入的主密码；调用方负责不在日志/Intent 中保留。
     * @return 获取结果；成功时本对象持有独立 MDK 副本。
     */
    fun unlockWithPassword(password: String): BridgeVaultKeyAcquisition {
        val acquisition = runCatching { keySource.acquireWithPassword(password) }
            .getOrDefault(BridgeVaultKeyAcquisition.Unavailable)
        return install(acquisition)
    }

    /**
     * 在独立平台认证成功后通过生物/Keystore 包装解锁 vault key。
     */
    fun unlockWithBiometric(): BridgeVaultKeyAcquisition {
        val acquisition = runCatching { keySource.acquireWithBiometric() }
            .getOrDefault(BridgeVaultKeyAcquisition.Unavailable)
        return install(acquisition)
    }

    /** 当前是否持有可用 MDK。 */
    fun isUnlocked(): Boolean = synchronized(lock) { mdk?.size == MDK_BYTES }

    /** 判断底层 vault 是否受主密码保护。 */
    fun isVaultProtected(): Boolean = runCatching { keySource.isVaultProtected() }.getOrDefault(false)

    /**
     * 用 bridge 自有 MDK 解密单个存储字段。
     *
     * @param storedValue 数据库中的原始字段值。
     * @return 明文；未解锁、`MDK|` 解密失败或设备绑定格式无法解密时返回 null（fail-closed）。
     */
    fun decryptField(storedValue: String): String? {
        val key = synchronized(lock) { mdk?.copyOf() } ?: return null
        try {
            return when (val format = LocalCipherEnvelope.format(storedValue)) {
                LocalCipherEnvelope.Format.MDK -> decryptMdkCiphertext(key, storedValue)
                null -> storedValue
                else -> null
            }
        } finally {
            key.fill(0)
        }
    }

    /** 清零并丢弃 MDK；不触碰其他会话或进程级缓存。 */
    fun lock() {
        synchronized(lock) {
            mdk?.fill(0)
            mdk = null
        }
    }

    /** 安装新获取的 MDK；先清零旧 key；任何非 32 字节材料都视为不可用。 */
    private fun install(acquisition: BridgeVaultKeyAcquisition): BridgeVaultKeyAcquisition {
        if (acquisition !is BridgeVaultKeyAcquisition.Acquired) return acquisition
        if (acquisition.mdk.size != MDK_BYTES) {
            acquisition.mdk.fill(0)
            return BridgeVaultKeyAcquisition.Unavailable
        }
        synchronized(lock) {
            mdk?.fill(0)
            mdk = acquisition.mdk
        }
        return acquisition
    }

    /** 解密 `MDK|` + base64(12 字节 IV + GCM 密文/tag)；任何异常返回 null。 */
    private fun decryptMdkCiphertext(key: ByteArray, storedValue: String): String? {
        return runCatching {
            val payload = storedValue.trim().removePrefix(MDK_PREFIX)
            val combined = java.util.Base64.getDecoder().decode(payload)
            if (combined.size < IV_BYTES + GCM_TAG_BYTES) return null
            val iv = combined.copyOfRange(0, IV_BYTES)
            val ciphertext = combined.copyOfRange(IV_BYTES, combined.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
            String(cipher.doFinal(ciphertext), Charsets.UTF_8)
        }.getOrNull()
    }

    private companion object {
        const val MDK_BYTES = 32
        const val IV_BYTES = 12
        const val GCM_TAG_BITS = 128
        const val GCM_TAG_BYTES = 16
        const val MDK_PREFIX = "MDK|"
    }
}
