package takagi.ru.monica.imebridge

import dev.monicabridge.api.MonicaBridgeContract

/**
 * 敏感调用的速率类型。
 */
enum class BridgeRateLimitKind {
    /** 所有已签名敏感调用（授权请求、换会话、搜索、取密码、关闭会话）。 */
    SENSITIVE,

    /** 仅取单条密码；同时计入 [SENSITIVE] 与每会话上限。 */
    SECRET,
}

/**
 * 协议 v1 的滑动窗口速率限制器。
 *
 * 安全边界：每个调用方身份每秒最多 [MonicaBridgeContract.MAX_SENSITIVE_CALLS_PER_WINDOW]
 * 次敏感调用；其中 [BridgeRateLimitKind.SECRET] 每秒最多
 * [MonicaBridgeContract.MAX_SECRET_CALLS_PER_WINDOW] 次，且每个会话累计最多
 * [MonicaBridgeContract.MAX_SECRET_CALLS_PER_SESSION] 条。所有判定与计数在同一把锁内
 * 原子完成；拒绝的请求不计数。
 *
 * 线程安全：内部锁串行化所有状态访问。
 *
 * @param nowMs 当前时间（epoch 毫秒）提供者。
 * @param windowMs 滑动窗口长度，默认 1000 毫秒。
 */
class BridgeRateLimiter(
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    private val windowMs: Long = MonicaBridgeContract.RATE_LIMIT_WINDOW_MS,
) {
    private val lock = Any()
    private val sensitiveTimes = HashMap<String, ArrayDeque<Long>>()
    private val secretTimes = HashMap<String, ArrayDeque<Long>>()
    private val sessionSecretCounts = HashMap<String, Int>()

    /**
     * 尝试获取一次调用配额；成功时计入对应计数。
     *
     * @param callerKey 调用方身份键（包名+证书摘要+客户端公钥指纹）。
     * @param sessionKey 会话 id；[BridgeRateLimitKind.SECRET] 必须非空。
     * @param kind 调用类型。
     * @return 允许执行时 true；超限时 false（调用方应返回 STATUS_RATE_LIMITED）。
     */
    fun tryAcquire(callerKey: String, sessionKey: String?, kind: BridgeRateLimitKind): Boolean {
        val now = nowMs()
        synchronized(lock) {
            val sensitive = sensitiveTimes.getOrPut(callerKey) { ArrayDeque() }
            prune(sensitive, now)
            if (sensitive.size >= MonicaBridgeContract.MAX_SENSITIVE_CALLS_PER_WINDOW) {
                return false
            }
            if (kind == BridgeRateLimitKind.SECRET) {
                if (sessionKey == null) return false
                if ((sessionSecretCounts[sessionKey] ?: 0) >= MonicaBridgeContract.MAX_SECRET_CALLS_PER_SESSION) {
                    return false
                }
                val secrets = secretTimes.getOrPut(callerKey) { ArrayDeque() }
                prune(secrets, now)
                if (secrets.size >= MonicaBridgeContract.MAX_SECRET_CALLS_PER_WINDOW) {
                    return false
                }
                secrets.addLast(now)
                sessionSecretCounts[sessionKey] = (sessionSecretCounts[sessionKey] ?: 0) + 1
            }
            sensitive.addLast(now)
            return true
        }
    }

    /** 会话关闭时清除该会话的取密码计数，避免长期累积占用内存。 */
    fun forgetSession(sessionKey: String) {
        synchronized(lock) {
            sessionSecretCounts.remove(sessionKey)
        }
    }

    /** 清空全部速率状态；用于服务解绑/bridge 关闭。 */
    fun clear() {
        synchronized(lock) {
            sensitiveTimes.clear()
            secretTimes.clear()
            sessionSecretCounts.clear()
        }
    }

    /** 移除窗口外的旧时间戳。 */
    private fun prune(queue: ArrayDeque<Long>, now: Long) {
        val cutoff = now - windowMs
        while (queue.isNotEmpty() && queue.first() <= cutoff) {
            queue.removeFirst()
        }
    }
}
