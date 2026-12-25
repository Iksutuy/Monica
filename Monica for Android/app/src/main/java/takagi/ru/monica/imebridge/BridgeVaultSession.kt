package takagi.ru.monica.imebridge

import dev.monicabridge.api.MonicaBridgeContract

/**
 * bridge vault 解锁结果。
 */
enum class BridgeVaultUnlockResult {
    /** 解锁成功并构建元数据索引。 */
    SUCCESS,

    /** 主密码错误或生物认证未满足。 */
    INVALID_CREDENTIAL,

    /** Keystore/平台认证或密钥读取不可用。 */
    AUTHENTICATION_UNAVAILABLE,

    /** vault 未受主密码保护或 key 材料不完整。 */
    VAULT_NOT_PROTECTED,

    /** 其他内部失败（fail-closed）。 */
    UNAVAILABLE,
}

/** 单条密码读取快照：包含读取时的 vault generation，用于返回前复核是否被并发锁定/重解锁。 */
data class BridgeSecretSnapshot(
    val lookup: BridgeSecretLookup,
    val generation: Long,
    val unlocked: Boolean,
)

/**
 * bridge 独立解锁会话。
 *
 * 安全边界（Task 0.4 / 计划 Task 8）：
 * - 只由 [BridgeVaultKeyProvider] 持有 bridge 自有 MDK，只由 [BridgeCredentialRepository]
 *   读取本地库并构建独立 [BridgePasswordIndex]；不读取/复用 IME 已解锁索引、不调用
 *   `canAccessVaultNow*`、不触碰主应用/IME 的 SessionManager/SecondarySessionManager；
 * - 解锁后 60 秒绝对过期（不续期）；[lock] 或过期时丢弃索引引用并清零 MDK；只清自身，
 *   不锁定主应用或 IME 会话；
 * - 未解锁时 [search] 返回空列表、[getSecret] 返回不可用；服务层据此返回
 *   `STATUS_UNLOCKED_NEEDED`，绝不返回假数据。
 *
 * 线程安全：解锁/锁定/查询由内部锁串行化；Binder 线程池可并发调用。
 *
 * @param keyProvider bridge 自有 key provider。
 * @param repository 独立本地库仓库。
 * @param nowMs 当前时间（epoch 毫秒）提供者。
 * @param ttlMs 解锁有效期；默认协议 session TTL 60 秒。
 */
class BridgeVaultSession(
    private val keyProvider: BridgeVaultKeyProvider,
    private val repository: BridgeCredentialRepository,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    private val ttlMs: Long = MonicaBridgeContract.SESSION_TTL_MS,
) {
    private val lock = Any()
    private var index: BridgePasswordIndex? = null
    private var expiresAtMs: Long = 0L
    private var generationCounter: Long = 0L

    /** 使用主密码解锁并加载独立元数据索引。 */
    fun unlockWithPassword(password: String): BridgeVaultUnlockResult {
        val acquisition = keyProvider.unlockWithPassword(password)
        return completeUnlock(acquisition)
    }

    /** 在独立平台认证成功后使用生物/Keystore 包装解锁并加载独立元数据索引。 */
    fun unlockWithBiometric(): BridgeVaultUnlockResult {
        val acquisition = keyProvider.unlockWithBiometric()
        return completeUnlock(acquisition)
    }

    /** 判断 vault 是否受主密码保护且 key 材料完整可读（只读预检，不触碰会话）。 */
    fun isVaultProtected(): Boolean = keyProvider.isVaultProtected()

    /** 返回当前是否处于解锁且未过期状态；过期时立即清空。 */
    fun isUnlocked(): Boolean = synchronized(lock) {
        if (index == null || !keyProvider.isUnlocked()) {
            clearLocked()
            return false
        }
        if (nowMs() >= expiresAtMs) {
            clearLocked()
            return false
        }
        return true
    }

    /**
     * 搜索元数据。
     *
     * @return 解锁时返回元数据列表；未解锁/已过期返回空列表。
     */
    fun search(query: String, limit: Int): List<BridgePasswordMetadata> = synchronized(lock) {
        if (!isUnlockedLocked()) return emptyList()
        val current = index ?: return emptyList()
        return current.query(query, limit)
    }

    /**
     * 读取单条密码。
     *
     * @return 成功返回单条密码；未解锁返回 [BridgeSecretLookup.Unavailable]；条目不存在返回
     *   [BridgeSecretLookup.NotFound]。
     */
    fun getSecret(entryId: String): BridgeSecretLookup = getSecretSnapshot(entryId).lookup

    /**
     * 读取单条密码并返回读取时的 vault generation；服务层在签名/返回前复核 generation
     * 与 session/配对/白名单，若期间发生 lock/解锁/撤销则丢弃结果。
     */
    fun getSecretSnapshot(entryId: String): BridgeSecretSnapshot = synchronized(lock) {
        if (!isUnlockedLocked()) {
            return BridgeSecretSnapshot(BridgeSecretLookup.Unavailable, generationCounter, false)
        }
        val lookup = repository.getSecret(keyProvider, entryId)
        BridgeSecretSnapshot(lookup, generationCounter, true)
    }

    /** 当前 vault generation；解锁/锁定/过期清理都会递增。 */
    fun generation(): Long = synchronized(lock) { generationCounter }

    /** 锁定 bridge 会话：丢弃索引并清零 MDK；不影响主应用/IME。 */
    fun lock() {
        synchronized(lock) {
            clearLocked()
        }
    }

    /** 距离自动锁定剩余毫秒；未解锁/已过期返回 0。 */
    fun remainingMs(): Long = synchronized(lock) {
        if (!isUnlockedLocked()) return 0
        return (expiresAtMs - nowMs()).coerceAtLeast(0L)
    }

    /** 当前索引条目数（仅测试/状态展示）；未解锁返回 0。 */
    fun indexedEntryCount(): Int = synchronized(lock) {
        if (!isUnlockedLocked()) return 0
        return index?.size() ?: 0
    }

    /** 将 key 获取结果转为解锁结果并加载索引；失败时保持锁定并清零。 */
    private fun completeUnlock(acquisition: BridgeVaultKeyAcquisition): BridgeVaultUnlockResult {
        return when (acquisition) {
            is BridgeVaultKeyAcquisition.Acquired -> {
                synchronized(lock) {
                    try {
                        val entries = repository.loadIndex(keyProvider)
                        index = BridgePasswordIndex(entries)
                        expiresAtMs = nowMs() + ttlMs
                        generationCounter++
                        BridgeVaultUnlockResult.SUCCESS
                    } catch (_: Exception) {
                        clearLocked()
                        BridgeVaultUnlockResult.UNAVAILABLE
                    }
                }
            }
            BridgeVaultKeyAcquisition.InvalidCredential -> {
                synchronized(lock) { clearLocked() }
                BridgeVaultUnlockResult.INVALID_CREDENTIAL
            }
            BridgeVaultKeyAcquisition.Unavailable -> {
                synchronized(lock) { clearLocked() }
                BridgeVaultUnlockResult.AUTHENTICATION_UNAVAILABLE
            }
            BridgeVaultKeyAcquisition.NotProtected -> {
                synchronized(lock) { clearLocked() }
                BridgeVaultUnlockResult.VAULT_NOT_PROTECTED
            }
        }
    }

    /** 加锁状态下判断有效性并清理过期状态。 */
    private fun isUnlockedLocked(): Boolean {
        if (index == null || !keyProvider.isUnlocked()) {
            clearLocked()
            return false
        }
        if (nowMs() >= expiresAtMs) {
            clearLocked()
            return false
        }
        return true
    }

    /** 丢弃索引、清零 MDK 与过期时间。 */
    private fun clearLocked() {
        index = null
        expiresAtMs = 0L
        generationCounter++
        keyProvider.lock()
    }
}
