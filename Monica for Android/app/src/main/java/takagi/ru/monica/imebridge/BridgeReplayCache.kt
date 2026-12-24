package takagi.ru.monica.imebridge

import dev.monicabridge.api.MonicaBridgeContract

/**
 * 函数级签名请求的重放判定结果。
 */
enum class BridgeReplayDecision {
    /** 首次见到该 (clientIdentity, requestId/clientNonce)，且时间窗口合法。 */
    ACCEPTED,

    /** requestId 或 clientNonce 在当前去重窗口内已出现。 */
    REPLAY,

    /** issuedAt 超出服务端时钟 ±60s 容差。 */
    TIME_INVALID,

    /** 该调用方去重缓存达到 2048 条上限且窗口未过期；fail-closed 拒绝而非提前驱逐。 */
    CAPACITY_EXCEEDED,
}

/**
 * 每个调用方身份独立的有界重放缓存。
 *
 * 安全边界（架构 §4.5.1 / 协议 README）：去重键为 `(clientIdentityFingerprint, requestId)`，
 * 同时检查同一调用方的 `clientNonce` 重复；窗口 120 秒、容量 2048 条/调用方。窗口内
 * 绝不提前驱逐活跃条目：缓存满时拒绝新请求（fail-closed），窗口过期后才清理。缓存不随
 * 会话关闭清空，只能由 [clear]（服务解绑/进程销毁/配置撤销）整体清空。
 *
 * 线程安全：所有公开方法在内部锁上串行执行，可被 Binder 线程池并发调用。
 *
 * @param nowMs 当前时间（epoch 毫秒）提供者；测试可注入假时钟。
 * @param ttlMs 去重窗口；默认 120 秒。
 * @param maxEntriesPerClient 每个调用方容量；默认 2048。
 * @param maxClockSkewMs 请求 issuedAt 允许偏差；默认 ±60 秒。
 */
class BridgeReplayCache(
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    private val ttlMs: Long = MonicaBridgeContract.REPLAY_CACHE_TTL_MS,
    private val maxEntriesPerClient: Int = MonicaBridgeContract.REPLAY_CACHE_CAPACITY,
    private val maxClockSkewMs: Long = MonicaBridgeContract.CLOCK_SKEW_TOLERANCE_MS,
) {
    private data class Entry(
        val requestId: String,
        val clientNonceHex: String,
        val expiresAtMs: Long,
    )

    private class ClientCache {
        /** 插入顺序即过期/容量顺序；仅存放活跃条目。 */
        val entries = LinkedHashMap<String, Entry>()
        val requestIds = HashSet<String>()
        val nonceHexes = HashSet<String>()
    }

    private val lock = Any()
    private val clients = HashMap<String, ClientCache>()

    /**
     * 校验时间窗并原子登记一次请求。
     *
     * @param clientIdentityKey 调用方身份键（包名+证书摘要+客户端公钥指纹，避免跨身份冲突）。
     * @param requestId 32 位小写十六进制请求 id。
     * @param clientNonce 16 字节请求 nonce。
     * @param issuedAtMs 客户端签名时间（epoch 毫秒）。
     * @return 判定结果；只有 [BridgeReplayDecision.ACCEPTED] 表示可继续处理。
     */
    fun checkAndRemember(
        clientIdentityKey: String,
        requestId: String,
        clientNonce: ByteArray,
        issuedAtMs: Long,
    ): BridgeReplayDecision {
        val now = nowMs()
        if (kotlin.math.abs(now - issuedAtMs) > maxClockSkewMs) {
            return BridgeReplayDecision.TIME_INVALID
        }
        val nonceHex = BridgeCryptoUtils.hex(clientNonce)
        synchronized(lock) {
            val cache = clients.getOrPut(clientIdentityKey) { ClientCache() }
            pruneExpired(cache, now)
            if (requestId in cache.requestIds || nonceHex in cache.nonceHexes) {
                return BridgeReplayDecision.REPLAY
            }
            if (cache.entries.size >= maxEntriesPerClient) {
                // 不驱逐窗口内条目；窗口外条目已在上方清理。
                return BridgeReplayDecision.CAPACITY_EXCEEDED
            }
            val entry = Entry(requestId, nonceHex, now + ttlMs)
            cache.entries[requestId] = entry
            cache.requestIds.add(requestId)
            cache.nonceHexes.add(nonceHex)
            return BridgeReplayDecision.ACCEPTED
        }
    }

    /** 清空全部调用方缓存；用于服务解绑、bridge 关闭或运行态销毁。 */
    fun clear() {
        synchronized(lock) {
            clients.clear()
        }
    }

    /** 返回指定调用方当前活跃条目数；用于测试与有界性断言。 */
    fun size(clientIdentityKey: String): Int = synchronized(lock) {
        val cache = clients[clientIdentityKey] ?: return 0
        pruneExpired(cache, nowMs())
        cache.entries.size
    }

    /** 仅清理窗口外的条目；过期条目同时从 requestId/nonce 索引移除。 */
    private fun pruneExpired(cache: ClientCache, now: Long) {
        val iterator = cache.entries.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next().value
            if (entry.expiresAtMs <= now) {
                iterator.remove()
                cache.requestIds.remove(entry.requestId)
                cache.nonceHexes.remove(entry.clientNonceHex)
            } else {
                // 插入顺序按时间递增；后面的条目都不会更早过期。
                break
            }
        }
    }
}
