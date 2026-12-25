package takagi.ru.monica.imebridge

import dev.monicabridge.api.BridgeCallerIdentity
import dev.monicabridge.api.MonicaBridgeContract
import java.util.Base64

/**
 * 一次性授权 token 的生命周期状态。
 */
enum class BridgeAuthTokenState {
    /** 已签发，等待 AuthActivity 完成独立认证。 */
    PENDING,

    /** AuthActivity 认证成功并标记授权；尚未兑换会话。 */
    AUTHORIZED,

    /** 已被 getAuthorizationState 成功兑换；不可再次使用。 */
    CONSUMED,
}

/**
 * 会话/授权 token 校验失败原因（只用于内部判定与测试；不写入日志）。
 */
enum class BridgeSessionFailure {
    /** token 不存在、类型错误或尚未完成授权。 */
    AUTH_REQUIRED,

    /** token/会话已过期。 */
    EXPIRED,

    /** 调用方身份、客户端公钥、handshakeId 或 scope 与 token 绑定不符。 */
    INVALID_BINDING,

    /** 请求的 handshake 或会话不存在。 */
    NOT_FOUND,
}

/**
 * 一次性授权 token 签发结果。
 *
 * @property authToken 53 字符、`mib1.auth.` 前缀 token。
 * @property expiresAtMs 签发时间 + 120 秒。
 * @property scopeMask 实际授予的 scope（请求 scope 的非零子集）。
 */
data class BridgeAuthTokenIssue(
    val authToken: String,
    val expiresAtMs: Long,
    val scopeMask: Int,
)

/**
 * AuthActivity 启动前校验所需的授权 token 绑定信息（不含任何密码）。
 */
data class BridgeAuthTokenInfo(
    val authToken: String,
    val handshakeId: String,
    val caller: BridgeCallerIdentity,
    val clientPublicKeyDer: ByteArray,
    val clientPublicKeyFingerprint: String,
    val scopeMask: Int,
    val expiresAtMs: Long,
    val state: BridgeAuthTokenState,
)

/**
 * AuthActivity 对 authToken 的校验结果。
 */
sealed interface BridgeAuthTokenLookup {
    /** token 有效且与启动方绑定一致。 */
    data class Valid(val info: BridgeAuthTokenInfo) : BridgeAuthTokenLookup

    /** 无效/过期/已消费/绑定不符。 */
    data class Invalid(val reason: BridgeSessionFailure) : BridgeAuthTokenLookup
}

/**
 * 一次性 authToken 兑换会话的结果。
 */
sealed interface BridgeExchangeOutcome {
    /** 兑换成功并签发短期会话。 */
    data class Success(
        val sessionId: String,
        val sessionToken: String,
        val expiresAtMs: Long,
        val scopeMask: Int,
        val handshakeId: String,
    ) : BridgeExchangeOutcome

    /** 兑换失败。 */
    data class Failure(val reason: BridgeSessionFailure) : BridgeExchangeOutcome
}

/**
 * 已签发会话的只读视图。
 */
data class BridgeSessionTicket(
    val sessionId: String,
    val sessionToken: String,
    val handshakeId: String,
    val caller: BridgeCallerIdentity,
    val clientPublicKeyDer: ByteArray,
    val clientPublicKeyFingerprint: String,
    val scopeMask: Int,
    val expiresAtMs: Long,
)

/**
 * 会话校验结果。
 */
sealed interface BridgeSessionValidation {
    /** 会话有效。 */
    data class Active(val session: BridgeSessionTicket) : BridgeSessionValidation

    /** 会话无效。 */
    data class Invalid(val reason: BridgeSessionFailure) : BridgeSessionValidation
}

/**
 * bridge 进程内的一次性授权 token 与短期会话状态机。
 *
 * 安全边界（计划 Task 8 / 协议 README）：
 * - `authToken`：SecureRandom 生成、120 秒、绑定调用方 UID/包名/证书、客户端身份公钥、
 *   handshakeId 与实际授予 scope；AuthActivity 成功后只置为 AUTHORIZED，不消费；
 *   `getAuthorizationState` 是唯一兑换点，且原子消费（并发兑换仅一个成功）；认证取消/
 *   失败时保持 PENDING，可在 120 秒内用同一 token 重试；只能成功兑换一次；
 * - `sessionToken`：认证后首次兑换签发、60 秒、绑定上述身份 + sessionId + scope；有效期
 *   内可多次签名调用；关闭/过期/撤销立即失效；每个 client identity 最多一个活跃 session，
 *   markAuthorized/exchange/closeSession/revokeCaller 原子撤销旧 session 与 authToken；
 * - 本类不持有或访问密码、vault key、主应用/IME 会话；只存在当前 bridge 进程内存中，
 *   服务解绑或进程销毁即消失。
 *
 * 线程安全：所有状态读写由内部锁串行化；兑换在单次锁内完成“校验 + 消费 + 签发”。
 *
 * @param nowMs 当前时间（epoch 毫秒）提供者。
 * @param randomBytes 密码学随机字节生成器（测试可注入确定性实现）。
 */
class BridgeSessionStore(
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    private val randomBytes: (Int) -> ByteArray = { BridgeCryptoUtils.randomBytes(it) },
) {
    private data class AuthRecord(
        val authToken: String,
        val handshakeId: String,
        val caller: BridgeCallerIdentity,
        val clientPublicKeyDer: ByteArray,
        val clientPublicKeyFingerprint: String,
        val scopeMask: Int,
        val issuedAtMs: Long,
        val expiresAtMs: Long,
        var state: BridgeAuthTokenState,
    )

    private data class SessionRecord(
        val sessionId: String,
        val sessionToken: String,
        val handshakeId: String,
        val caller: BridgeCallerIdentity,
        val clientPublicKeyDer: ByteArray,
        val clientPublicKeyFingerprint: String,
        val scopeMask: Int,
        val expiresAtMs: Long,
    )

    private data class ClientIdentityKey(
        val uid: Int,
        val packageName: String,
        val certSha256Hex: String,
        val clientPublicKeyFingerprint: String,
    )

    private val lock = Any()
    private val authTokens = HashMap<String, AuthRecord>()
    private val sessionsById = HashMap<String, SessionRecord>()
    // 每个 client identity（调用方 UID/包/证书 + 客户端身份公钥）最多一个活跃 session。
    private val sessionIdByClient = HashMap<ClientIdentityKey, String>()

    /**
     * 签发一次性授权 token。
     *
     * @param handshakeId 握手 id（32 位小写十六进制）。
     * @param caller 调用方静态身份。
     * @param clientPublicKeyDer 已确认握手的客户端身份公钥 SPKI DER。
     * @param requestedScope 请求 scope（必须为非零合法位图）。
     * @return 签发结果；scope 非法时返回 null。
     */
    fun issueAuthToken(
        handshakeId: String,
        caller: BridgeCallerIdentity,
        clientPublicKeyDer: ByteArray,
        requestedScope: Int,
    ): BridgeAuthTokenIssue? {
        if (!MonicaBridgeContract.isValidScopeMask(requestedScope)) return null
        val granted = requestedScope and MonicaBridgeContract.SCOPE_ALL
        if (granted == 0) return null
        val now = nowMs()
        val fingerprint = fingerprintOf(clientPublicKeyDer)
        synchronized(lock) {
            pruneExpiredLocked(now)
            val token = newToken(MonicaBridgeContract.AUTH_TOKEN_PREFIX, MonicaBridgeContract.AUTH_TOKEN_LENGTH)
            val record = AuthRecord(
                authToken = token,
                handshakeId = handshakeId,
                caller = caller,
                clientPublicKeyDer = clientPublicKeyDer.copyOf(),
                clientPublicKeyFingerprint = fingerprint,
                scopeMask = granted,
                issuedAtMs = now,
                expiresAtMs = now + MonicaBridgeContract.AUTH_TOKEN_TTL_MS,
                state = BridgeAuthTokenState.PENDING,
            )
            authTokens[token] = record
            return BridgeAuthTokenIssue(token, record.expiresAtMs, granted)
        }
    }

    /**
     * 校验 AuthActivity 启动时携带的 authToken。
     *
     * @param authToken Intent extra 中的 token。
     * @param callerPackage 启动 Activity 的调用方包名（PackageManager 校验）。
     * @param callerCertHex 调用方当前签名证书 SHA-256 十六进制（PackageManager 校验）。
     * @return 有效时返回绑定信息；否则返回无效原因。
     */
    fun validateForLaunch(
        authToken: String?,
        callerPackage: String,
        callerCertHex: String,
    ): BridgeAuthTokenLookup {
        if (!isValidAuthToken(authToken)) {
            return BridgeAuthTokenLookup.Invalid(BridgeSessionFailure.INVALID_BINDING)
        }
        val now = nowMs()
        synchronized(lock) {
            val record = authTokens[authToken] ?: return BridgeAuthTokenLookup.Invalid(BridgeSessionFailure.AUTH_REQUIRED)
            if (record.expiresAtMs <= now) {
                authTokens.remove(authToken)
                return BridgeAuthTokenLookup.Invalid(BridgeSessionFailure.EXPIRED)
            }
            if (record.state == BridgeAuthTokenState.CONSUMED) {
                return BridgeAuthTokenLookup.Invalid(BridgeSessionFailure.AUTH_REQUIRED)
            }
            if (record.caller.packageName != callerPackage) {
                return BridgeAuthTokenLookup.Invalid(BridgeSessionFailure.INVALID_BINDING)
            }
            if (BridgeCryptoUtils.hex(record.caller.certificateSha256) != callerCertHex) {
                return BridgeAuthTokenLookup.Invalid(BridgeSessionFailure.INVALID_BINDING)
            }
            return BridgeAuthTokenLookup.Valid(record.toInfo())
        }
    }

    /**
     * AuthActivity 完成独立认证后标记授权（不消费 token、不签发 session）。
     *
     * @return 成功时 null；否则返回失败原因（token 无效/过期/已消费/绑定不符）。
     */
    fun markAuthorized(
        authToken: String,
        caller: BridgeCallerIdentity,
        clientPublicKeyDer: ByteArray,
        handshakeId: String,
        scopeMask: Int,
    ): BridgeSessionFailure? {
        val now = nowMs()
        synchronized(lock) {
            val record = authTokens[authToken] ?: return BridgeSessionFailure.AUTH_REQUIRED
            if (record.expiresAtMs <= now) {
                authTokens.remove(authToken)
                return BridgeSessionFailure.EXPIRED
            }
            if (record.state == BridgeAuthTokenState.CONSUMED) return BridgeSessionFailure.AUTH_REQUIRED
            if (!bindingMatches(record, caller, clientPublicKeyDer, handshakeId, scopeMask)) {
                return BridgeSessionFailure.INVALID_BINDING
            }
            // 重新授权同一 client identity 时原子撤销旧 session 与其它 authToken（保留当前 token）。
            revokeClientLocked(
                clientKey(record.caller, record.clientPublicKeyFingerprint),
                keepAuthToken = authToken,
            )
            record.state = BridgeAuthTokenState.AUTHORIZED
            return null
        }
    }

    /**
     * 原子兑换一次性授权 token：校验 AUTHORIZED 状态并签发 sessionToken。
     *
     * 同一 token 并发兑换只有一个成功；成功后状态置为 CONSUMED；失败（PENDING/过期/
     * 绑定不符）不改变状态，可重试（PENDING 需先完成 AuthActivity）。
     */
    fun exchange(
        authToken: String,
        caller: BridgeCallerIdentity,
        clientPublicKeyDer: ByteArray,
        handshakeId: String,
        scopeMask: Int,
    ): BridgeExchangeOutcome {
        val now = nowMs()
        synchronized(lock) {
            val record = authTokens[authToken]
                ?: return BridgeExchangeOutcome.Failure(BridgeSessionFailure.AUTH_REQUIRED)
            if (record.expiresAtMs <= now) {
                authTokens.remove(authToken)
                return BridgeExchangeOutcome.Failure(BridgeSessionFailure.EXPIRED)
            }
            if (record.state == BridgeAuthTokenState.CONSUMED) {
                return BridgeExchangeOutcome.Failure(BridgeSessionFailure.AUTH_REQUIRED)
            }
            if (!bindingMatches(record, caller, clientPublicKeyDer, handshakeId, scopeMask)) {
                return BridgeExchangeOutcome.Failure(BridgeSessionFailure.INVALID_BINDING)
            }
            if (record.state != BridgeAuthTokenState.AUTHORIZED) {
                return BridgeExchangeOutcome.Failure(BridgeSessionFailure.AUTH_REQUIRED)
            }
            val sessionId = newHexId()
            val sessionToken = newToken(
                MonicaBridgeContract.SESSION_TOKEN_PREFIX,
                MonicaBridgeContract.SESSION_TOKEN_LENGTH,
            )
            val session = SessionRecord(
                sessionId = sessionId,
                sessionToken = sessionToken,
                handshakeId = record.handshakeId,
                caller = record.caller,
                clientPublicKeyDer = record.clientPublicKeyDer.copyOf(),
                clientPublicKeyFingerprint = record.clientPublicKeyFingerprint,
                scopeMask = record.scopeMask,
                expiresAtMs = now + MonicaBridgeContract.SESSION_TTL_MS,
            )
            // 兑换时原子撤销同 client identity 的旧 session 与其它 authToken，仅保留新 session。
            val key = clientKey(record.caller, record.clientPublicKeyFingerprint)
            revokeClientLocked(key, keepAuthToken = authToken)
            record.state = BridgeAuthTokenState.CONSUMED
            sessionsById[sessionId] = session
            sessionIdByClient[key] = sessionId
            return BridgeExchangeOutcome.Success(
                sessionId = sessionId,
                sessionToken = sessionToken,
                expiresAtMs = session.expiresAtMs,
                scopeMask = session.scopeMask,
                handshakeId = record.handshakeId,
            )
        }
    }

    /**
     * 按 sessionId、sessionToken 与调用方身份查找有效会话（不校验客户端公钥）。
     *
     * 用途：服务层需要先拿到会话记录的客户端公钥，才能校验函数级签名；随后仍必须
     * 用该公钥验签（[BridgeSignedRequestVerifier]），从而证明调用方持有客户端私钥。
     *
     * @return 有效时返回包含客户端公钥 DER 的会话票据；否则返回无效原因。
     */
    fun lookupSession(
        sessionToken: String?,
        sessionId: String?,
        caller: BridgeCallerIdentity,
    ): BridgeSessionValidation {
        if (sessionToken == null || sessionId == null || !isValidSessionToken(sessionToken)) {
            return BridgeSessionValidation.Invalid(BridgeSessionFailure.INVALID_BINDING)
        }
        val now = nowMs()
        synchronized(lock) {
            val session = sessionsById[sessionId]
                ?: return BridgeSessionValidation.Invalid(BridgeSessionFailure.NOT_FOUND)
            if (session.expiresAtMs <= now) {
                removeSessionLocked(sessionId)
                return BridgeSessionValidation.Invalid(BridgeSessionFailure.EXPIRED)
            }
            if (!BridgeCryptoUtils.constantTimeEquals(
                    session.sessionToken.toByteArray(),
                    sessionToken.toByteArray(),
                )
            ) {
                return BridgeSessionValidation.Invalid(BridgeSessionFailure.INVALID_BINDING)
            }
            if (session.caller != caller) {
                return BridgeSessionValidation.Invalid(BridgeSessionFailure.INVALID_BINDING)
            }
            val key = clientKey(session.caller, session.clientPublicKeyFingerprint)
            if (sessionIdByClient[key] != sessionId) {
                removeSessionLocked(sessionId)
                return BridgeSessionValidation.Invalid(BridgeSessionFailure.NOT_FOUND)
            }
            return BridgeSessionValidation.Active(session.toTicket())
        }
    }

    /**
     * 校验会话 token 与 sessionId、调用方身份、客户端公钥是否绑定同一有效会话。
     */
    fun validateSession(
        sessionToken: String?,
        sessionId: String?,
        caller: BridgeCallerIdentity,
        clientPublicKeyDer: ByteArray,
    ): BridgeSessionValidation {
        val validation = lookupSession(sessionToken, sessionId, caller)
        if (validation is BridgeSessionValidation.Invalid) return validation
        val session = (validation as BridgeSessionValidation.Active).session
        if (session.clientPublicKeyFingerprint != fingerprintOf(clientPublicKeyDer)) {
            return BridgeSessionValidation.Invalid(BridgeSessionFailure.INVALID_BINDING)
        }
        return validation
    }

    /**
     * 关闭指定会话。
     *
     * @return 成功关闭时 null；否则返回失败原因。
     */
    fun closeSession(
        sessionToken: String?,
        sessionId: String?,
        caller: BridgeCallerIdentity,
        clientPublicKeyDer: ByteArray,
    ): BridgeSessionFailure? {
        val validation = validateSession(sessionToken, sessionId, caller, clientPublicKeyDer)
        if (validation is BridgeSessionValidation.Invalid) return validation.reason
        synchronized(lock) {
            // 关闭会话同时失效该 client identity 的旧 session/authToken（原子撤销）。
            revokeClientLocked(clientKey(caller, fingerprintOf(clientPublicKeyDer)), keepAuthToken = null)
        }
        return null
    }

    /** 撤销指定 client identity 的全部 session/authToken（配对/白名单撤销时调用）。 */
    fun revokeClient(caller: BridgeCallerIdentity, clientPublicKeyDer: ByteArray) {
        synchronized(lock) {
            revokeClientLocked(clientKey(caller, fingerprintOf(clientPublicKeyDer)), keepAuthToken = null)
        }
    }

    /**
     * 撤销指定调用方的全部 session/authToken（跨客户端公钥；配对变更时调用）。
     *
     * @param keepAuthToken 需要保留的 authToken（AuthActivity 确认配对后保留当前待兑换 token）。
     */
    fun revokeCaller(caller: BridgeCallerIdentity, keepAuthToken: String? = null) {
        synchronized(lock) {
            revokeCallerLocked(caller, keepAuthToken)
        }
    }

    /** 撤销全部授权 token 与会话（bridge 关闭、白名单变更、服务解绑、配置撤销）。 */
    fun revokeAll() {
        synchronized(lock) {
            authTokens.clear()
            sessionsById.clear()
            sessionIdByClient.clear()
        }
    }

    /** 当前活跃会话数量（仅测试/状态展示）。 */
    fun activeSessionCount(): Int = synchronized(lock) {
        pruneExpiredLocked(nowMs())
        sessionsById.size
    }

    /** 当前等待/已授权的 authToken 数量（仅测试）。 */
    fun pendingAuthTokenCount(): Int = synchronized(lock) {
        pruneExpiredLocked(nowMs())
        authTokens.size
    }

    /** 校验绑定字段：调用方、客户端公钥、handshakeId、请求 scope 必须与记录一致。 */
    private fun bindingMatches(
        record: AuthRecord,
        caller: BridgeCallerIdentity,
        clientPublicKeyDer: ByteArray,
        handshakeId: String,
        scopeMask: Int,
    ): Boolean {
        if (record.caller != caller) return false
        if (record.handshakeId != handshakeId) return false
        if (record.scopeMask != scopeMask) return false
        return record.clientPublicKeyFingerprint == fingerprintOf(clientPublicKeyDer)
    }

    /** 清理所有过期 token 与会话，避免内存增长。 */
    private fun pruneExpiredLocked(now: Long) {
        val tokenIterator = authTokens.entries.iterator()
        while (tokenIterator.hasNext()) {
            if (tokenIterator.next().value.expiresAtMs <= now) tokenIterator.remove()
        }
        val sessionIterator = sessionsById.entries.iterator()
        while (sessionIterator.hasNext()) {
            val entry = sessionIterator.next()
            if (entry.value.expiresAtMs <= now) {
                val key = clientKey(entry.value.caller, entry.value.clientPublicKeyFingerprint)
                if (sessionIdByClient[key] == entry.key) sessionIdByClient.remove(key)
                sessionIterator.remove()
            }
        }
    }

    /** 返回 client identity 键（调用方 UID/包/证书 + 客户端公钥指纹）。 */
    private fun clientKey(caller: BridgeCallerIdentity, clientPublicKeyFingerprint: String): ClientIdentityKey =
        ClientIdentityKey(
            uid = caller.uid,
            packageName = caller.packageName,
            certSha256Hex = BridgeCryptoUtils.hex(caller.certificateSha256),
            clientPublicKeyFingerprint = clientPublicKeyFingerprint,
        )

    /** 加锁状态下移除单个 session 及其 client 索引。 */
    private fun removeSessionLocked(sessionId: String) {
        val session = sessionsById.remove(sessionId) ?: return
        val key = clientKey(session.caller, session.clientPublicKeyFingerprint)
        if (sessionIdByClient[key] == sessionId) sessionIdByClient.remove(key)
    }

    /** 加锁状态下按 client identity 原子撤销旧 session 与其它 authToken。 */
    private fun revokeClientLocked(key: ClientIdentityKey, keepAuthToken: String?) {
        val sessionIterator = sessionsById.entries.iterator()
        while (sessionIterator.hasNext()) {
            val entry = sessionIterator.next()
            if (clientKey(entry.value.caller, entry.value.clientPublicKeyFingerprint) == key) {
                if (sessionIdByClient[key] == entry.key) sessionIdByClient.remove(key)
                sessionIterator.remove()
            }
        }
        val authIterator = authTokens.entries.iterator()
        while (authIterator.hasNext()) {
            val entry = authIterator.next()
            if (entry.key != keepAuthToken &&
                clientKey(entry.value.caller, entry.value.clientPublicKeyFingerprint) == key
            ) {
                authIterator.remove()
            }
        }
    }

    /** 加锁状态下按调用方（任意客户端公钥）撤销全部 session 与除 keepAuthToken 外的 token。 */
    private fun revokeCallerLocked(caller: BridgeCallerIdentity, keepAuthToken: String?) {
        val sessionIterator = sessionsById.entries.iterator()
        while (sessionIterator.hasNext()) {
            val entry = sessionIterator.next()
            if (entry.value.caller == caller) {
                val key = clientKey(entry.value.caller, entry.value.clientPublicKeyFingerprint)
                if (sessionIdByClient[key] == entry.key) sessionIdByClient.remove(key)
                sessionIterator.remove()
            }
        }
        val authIterator = authTokens.entries.iterator()
        while (authIterator.hasNext()) {
            val entry = authIterator.next()
            if (entry.value.caller == caller && entry.key != keepAuthToken) {
                authIterator.remove()
            }
        }
    }

    /** 生成带类型前缀且长度固定的随机 token；碰撞时重试。 */
    private fun newToken(prefix: String, length: Int): String {
        repeat(8) {
            val body = BridgeCryptoUtils.base64UrlNoPadding(
                randomBytes(MonicaBridgeContract.TOKEN_RANDOM_BYTES)
            )
            val token = prefix + body
            if (token.length == length && isValidTokenBody(body) && !authTokens.containsKey(token)) {
                return token
            }
        }
        throw IllegalStateException("无法生成唯一 bridge token")
    }

    /** 生成 32 位小写十六进制 id；碰撞时重试。 */
    private fun newHexId(): String {
        repeat(8) {
            val id = BridgeCryptoUtils.hex(randomBytes(MonicaBridgeContract.REQUEST_ID_BYTES))
            if (sessionsById[id] == null) return id
        }
        throw IllegalStateException("无法生成唯一 bridge 会话 id")
    }

    /** 计算客户端公钥指纹十六进制。 */
    private fun fingerprintOf(publicKeyDer: ByteArray): String =
        BridgeCryptoUtils.hex(BridgeCryptoUtils.sha256(publicKeyDer))

    /** 记录转只读视图。 */
    private fun AuthRecord.toInfo() = BridgeAuthTokenInfo(
        authToken = authToken,
        handshakeId = handshakeId,
        caller = caller,
        clientPublicKeyDer = clientPublicKeyDer.copyOf(),
        clientPublicKeyFingerprint = clientPublicKeyFingerprint,
        scopeMask = scopeMask,
        expiresAtMs = expiresAtMs,
        state = state,
    )

    /** 会话记录转只读视图。 */
    private fun SessionRecord.toTicket() = BridgeSessionTicket(
        sessionId = sessionId,
        sessionToken = sessionToken,
        handshakeId = handshakeId,
        caller = caller,
        clientPublicKeyDer = clientPublicKeyDer.copyOf(),
        clientPublicKeyFingerprint = clientPublicKeyFingerprint,
        scopeMask = scopeMask,
        expiresAtMs = expiresAtMs,
    )

    companion object {
        /** 校验 authToken 形状：固定长度、类型前缀、base64url 随机体。 */
        fun isValidAuthToken(token: String?): Boolean {
            if (token == null || token.length != MonicaBridgeContract.AUTH_TOKEN_LENGTH) return false
            if (!token.startsWith(MonicaBridgeContract.AUTH_TOKEN_PREFIX)) return false
            return isValidTokenBody(token.removePrefix(MonicaBridgeContract.AUTH_TOKEN_PREFIX))
        }

        /** 校验 sessionToken 形状：固定长度、类型前缀、base64url 随机体。 */
        fun isValidSessionToken(token: String?): Boolean {
            if (token == null || token.length != MonicaBridgeContract.SESSION_TOKEN_LENGTH) return false
            if (!token.startsWith(MonicaBridgeContract.SESSION_TOKEN_PREFIX)) return false
            return isValidTokenBody(token.removePrefix(MonicaBridgeContract.SESSION_TOKEN_PREFIX))
        }

        /** base64url 随机体只允许无填充字母表且长度固定。 */
        private fun isValidTokenBody(body: String): Boolean {
            if (body.length != MonicaBridgeContract.TOKEN_BODY_LENGTH) return false
            return body.all { it.isLetterOrDigit() || it == '_' || it == '-' } &&
                Base64.getUrlDecoder().decode(body).size == MonicaBridgeContract.TOKEN_RANDOM_BYTES
        }
    }
}
