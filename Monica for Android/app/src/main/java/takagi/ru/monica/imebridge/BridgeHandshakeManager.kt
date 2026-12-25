package takagi.ru.monica.imebridge

import dev.monicabridge.api.BridgeCallerIdentity
import dev.monicabridge.api.BridgeCanonicalizer
import dev.monicabridge.api.BridgeResponseEcho
import dev.monicabridge.api.BridgeResponsePayload
import dev.monicabridge.api.BridgeServerIdentity
import dev.monicabridge.api.ClientHandshake
import dev.monicabridge.api.ConfirmResult
import dev.monicabridge.api.HandshakeRequest
import dev.monicabridge.api.HandshakeResponse
import dev.monicabridge.api.HandshakeResult
import dev.monicabridge.api.MonicaBridgeContract
import kotlin.math.abs

/**
 * 已完成双向握手并等待授权请求的握手上下文（不包含任何密码）。
 */
data class BridgeConfirmedHandshake(
    val handshakeId: String,
    val caller: BridgeCallerIdentity,
    val clientPublicKeyDer: ByteArray,
    val request: HandshakeRequest,
    val response: HandshakeResponse,
    val expiresAtMs: Long,
)

/**
 * 协议 v1 双向握手管理器。
 *
 * 安全边界（协议 README / 架构 §4.5.1）：
 * - `beginHandshake` 校验协议版本、时间窗、nonce/公钥形状，生成一次性 handshakeId 与
 *   serverNonce，使用 server 运行时身份私钥签名完整握手 transcript；握手 120 秒有效；
 * - `confirmHandshake` 校验握手未过期、一次性使用、调用方身份一致，并用客户端公钥验证
 *   `canonicalHandshakeClient` 签名；成功后将客户端公钥以 provisional 状态登记到
 *   [BridgePairingStore]（首次/公钥变化为 PENDING_PAIRING，不自动信任）；
 * - 握手确认结果也由 server 身份签名（成功与错误都签名）；错误遵循两种冻结 canonical
 *   形式；
 * - 只有已确认且未过期的握手可继续 `requestAuthorization`；服务层在会话签发后调用
 *   [invalidate] 使该握手失效。
 *
 * 线程安全：待确认/已确认握手表由内部锁保护。
 *
 * @param identityManager server 运行时身份密钥管理器。
 * @param serverIdentity server 静态身份（包名 + 签名证书 SHA-256）。
 * @param pairingStore 客户端公钥配对存储。
 * @param nowMs 当前时间（epoch 毫秒）提供者。
 * @param randomBytes 随机 id/nonce 生成器。
 * @param maxPending 待确认握手上限（防止内存滥用）。
 */
private const val MAX_SEEN_CLIENT_NONCES = 2048

class BridgeHandshakeManager(
    private val identityManager: BridgeIdentityManager,
    private val serverIdentity: BridgeServerIdentity,
    private val pairingStore: BridgePairingStore,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    private val randomBytes: (Int) -> ByteArray = { BridgeCryptoUtils.randomBytes(it) },
    private val maxPending: Int = 64,
    private val maxConfirmed: Int = 128,
    private val rateLimiter: BridgeRateLimiter = BridgeRateLimiter(nowMs = nowMs),
) {
    private data class PendingHandshake(
        val caller: BridgeCallerIdentity,
        val request: HandshakeRequest,
        val response: HandshakeResponse,
        val expiresAtMs: Long,
    )

    private data class ConfirmedHandshake(
        val caller: BridgeCallerIdentity,
        val request: HandshakeRequest,
        val response: HandshakeResponse,
        val clientPublicKeyDer: ByteArray,
        val expiresAtMs: Long,
    )

    private val lock = Any()
    private val pending = HashMap<String, PendingHandshake>()
    private val confirmed = HashMap<String, ConfirmedHandshake>()
    // 已使用的 clientNonce（callerKey|nonceHex -> 过期时间），防止握手请求重放/重复使用。
    private val seenClientNonces = HashMap<String, Long>()

    /**
     * 处理 `beginHandshake`。
     *
     * @param caller 已通过白名单校验的调用方静态身份。
     * @param request 客户端握手请求（可为 null，来自不可信 Binder 调用）。
     * @return 状态与签名后的握手响应；失败时 response=null。
     */
    fun beginHandshake(caller: BridgeCallerIdentity, request: HandshakeRequest?): HandshakeResult {
        if (request == null) return handshakeError(MonicaBridgeContract.STATUS_DENIED)
        if (!rateLimiter.tryAcquire(
                handshakeCallerKey(caller),
                null,
                BridgeRateLimitKind.SENSITIVE,
            )
        ) {
            return handshakeError(MonicaBridgeContract.STATUS_RATE_LIMITED)
        }
        if (!MonicaBridgeContract.isSupportedProtocolVersion(request.protocolVersion)) {
            return handshakeError(MonicaBridgeContract.STATUS_UNSUPPORTED_VERSION)
        }
        val clientNonce = request.clientNonce ?: return handshakeError(MonicaBridgeContract.STATUS_DENIED)
        val clientPublicKey = request.clientIdentityPublicKey
            ?: return handshakeError(MonicaBridgeContract.STATUS_DENIED)
        if (clientNonce.size != MonicaBridgeContract.NONCE_BYTES) {
            return handshakeError(MonicaBridgeContract.STATUS_DENIED)
        }
        if (!BridgeIdentityManager.isValidP256PublicKey(clientPublicKey)) {
            return handshakeError(MonicaBridgeContract.STATUS_DENIED)
        }
        val now = nowMs()
        if (request.issuedAt <= 0L ||
            abs(now - request.issuedAt) > MonicaBridgeContract.CLOCK_SKEW_TOLERANCE_MS
        ) {
            return handshakeError(MonicaBridgeContract.STATUS_EXPIRED)
        }
        val identity = runCatching { identityManager.identity() }.getOrNull()
            ?: return handshakeError(MonicaBridgeContract.STATUS_DENIED)
        val serverNonce = randomBytes(MonicaBridgeContract.NONCE_BYTES)
        synchronized(lock) {
            pruneLocked(now)
            val nonceKey = handshakeCallerKey(caller) + "|" + BridgeCryptoUtils.hex(clientNonce)
            if (seenClientNonces.containsKey(nonceKey)) {
                return handshakeError(MonicaBridgeContract.STATUS_REPLAY)
            }
            if (pending.size >= maxPending) {
                return handshakeError(MonicaBridgeContract.STATUS_RATE_LIMITED)
            }
            // 只有通过全部校验且进入 pending 的请求才消耗 clientNonce（一次性）。
            seenClientNonces[nonceKey] = now + MonicaBridgeContract.HANDSHAKE_TTL_MS
            if (seenClientNonces.size > MAX_SEEN_CLIENT_NONCES) {
                val oldest = seenClientNonces.entries.iterator()
                if (oldest.hasNext()) {
                    oldest.next()
                    oldest.remove()
                }
            }
            val handshakeId = generateUniqueIdLocked()
            val issuedAt = now
            val expiresAt = now + MonicaBridgeContract.HANDSHAKE_TTL_MS
            val response = HandshakeResponse().apply {
                this.handshakeId = handshakeId
                this.serverNonce = serverNonce
                this.serverIdentityPublicKey = identity.publicKeyCopy()
                this.serverSignature = ByteArray(0)
                this.issuedAt = issuedAt
                this.expiresAt = expiresAt
            }
            val canonical = runCatching {
                BridgeCanonicalizer.canonicalHandshakeServer(request, response, caller, serverIdentity)
            }.getOrNull() ?: return handshakeError(MonicaBridgeContract.STATUS_DENIED)
            val signature = identityManager.sign(canonical)
                ?: return handshakeError(MonicaBridgeContract.STATUS_DENIED)
            response.serverSignature = signature
            pending[handshakeId] = PendingHandshake(caller, request, response, expiresAt)
            return HandshakeResult().apply {
                this.status = MonicaBridgeContract.STATUS_OK
                this.response = response
            }
        }
    }

    /**
     * 处理 `confirmHandshake`。
     *
     * @param caller 当前 Binder 调用方静态身份（必须与 beginHandshake 的调用方一致）。
     * @param confirmation 客户端对握手 transcript 的签名确认（可为 null）。
     * @return 带 server 签名的确认结果信封。
     */
    fun confirmHandshake(caller: BridgeCallerIdentity, confirmation: ClientHandshake?): ConfirmResult {
        // confirmHandshake 同样限速：未知/伪造 handshakeId 也不能无限触发服务端签名。
        if (!rateLimiter.tryAcquire(
                handshakeCallerKey(caller) + "|confirm",
                null,
                BridgeRateLimitKind.SENSITIVE,
            )
        ) {
            // confirm 签名预算耗尽：返回未签名 RATE_LIMITED 信封，避免为限速拒绝继续签名
            // 形成签名 DoS/签名 oracle。ConfirmResult 协议正常错误需签名；限速拒绝属于
            // 服务级背压，客户端按不可验证通用失败退避（见 docs 残余风险说明）。
            return confirmResult(unsignedConfirmRateLimited())
        }
        if (confirmation == null) {
            return confirmResult(
                signConfirmError(MonicaBridgeContract.STATUS_DENIED, caller, null)
            )
        }
        val handshakeId = confirmation.handshakeId
            ?: return confirmResult(signConfirmError(MonicaBridgeContract.STATUS_DENIED, caller, null))
        val now = nowMs()
        synchronized(lock) {
            // 保留过期握手上下文用于签名错误响应（客户端可据此校验错误归属）；这里只清理
            // 已确认握手，待确认握手在显式过期分支中移除。
            val stalePending = pending[handshakeId]
            pruneLocked(now, prunePending = false)
            val alreadyConfirmed = confirmed[handshakeId]
            if (alreadyConfirmed != null) {
                return confirmResult(
                    signConfirmError(
                        MonicaBridgeContract.STATUS_REPLAY,
                        caller,
                        alreadyConfirmed.toPendingShape(),
                    )
                )
            }
            val pendingHandshake = pending[handshakeId]
                ?: return confirmResult(
                    signConfirmError(MonicaBridgeContract.STATUS_EXPIRED, caller, stalePending)
                )
            if (pendingHandshake.caller != caller) {
                return confirmResult(
                    signConfirmError(MonicaBridgeContract.STATUS_DENIED, caller, pendingHandshake)
                )
            }
            if (pendingHandshake.expiresAtMs <= now) {
                pending.remove(handshakeId)
                return confirmResult(
                    signConfirmError(MonicaBridgeContract.STATUS_EXPIRED, caller, pendingHandshake)
                )
            }
            val confirmIssuedAt = confirmation.issuedAt
            if (confirmIssuedAt <= 0L ||
                abs(now - confirmIssuedAt) > MonicaBridgeContract.CLOCK_SKEW_TOLERANCE_MS
            ) {
                return confirmResult(
                    signConfirmError(MonicaBridgeContract.STATUS_EXPIRED, caller, pendingHandshake)
                )
            }
            val canonical = runCatching {
                BridgeCanonicalizer.canonicalHandshakeClient(
                    pendingHandshake.request,
                    pendingHandshake.response,
                    confirmation,
                    caller,
                    serverIdentity,
                )
            }.getOrNull() ?: return confirmResult(
                signConfirmError(MonicaBridgeContract.STATUS_INVALID_SIGNATURE, caller, pendingHandshake)
            )
            val clientPublicKey = pendingHandshake.request.clientIdentityPublicKey
            val signatureValid = BridgeIdentityManager.verifySignature(
                canonical,
                confirmation.clientSignature,
                clientPublicKey,
            )
            if (!signatureValid) {
                return confirmResult(
                    signConfirmError(MonicaBridgeContract.STATUS_INVALID_SIGNATURE, caller, pendingHandshake)
                )
            }
            // 先签名并确认服务端签名非空；签名失败不改动 pending/confirmed/配对，fail-closed。
            val envelope = BridgeSignedResponses.sign(
                status = MonicaBridgeContract.STATUS_OK,
                method = MonicaBridgeContract.METHOD_CONFIRM_HANDSHAKE,
                context = responseContext(pendingHandshake),
                payload = BridgeResponsePayload.Confirm,
                echo = BridgeResponseEcho.None,
                caller = caller,
                server = serverIdentity,
                identityManager = identityManager,
                nowMs = nowMs,
                randomBytes = randomBytes,
            )
            val serverSignature = envelope.serverSignature
            if (serverSignature == null || serverSignature.isEmpty()) {
                return confirmResult(signConfirmError(MonicaBridgeContract.STATUS_DENIED, caller, pendingHandshake))
            }
            // 首次/公钥变化只登记 provisional；PAIRED 只有授权页用户确认后才写入。
            val observed = runCatching { pairingStore.observe(caller, clientPublicKey) }
            if (observed.isFailure) {
                return confirmResult(signConfirmError(MonicaBridgeContract.STATUS_DENIED, caller, pendingHandshake))
            }
            // 握手一次性：从待确认表移除并登记为已确认（请求授权时仍需校验未过期）。
            pending.remove(handshakeId)
            while (confirmed.size >= maxConfirmed) {
                val oldest = confirmed.entries.minByOrNull { it.value.expiresAtMs } ?: break
                confirmed.remove(oldest.key)
            }
            confirmed[handshakeId] = ConfirmedHandshake(
                caller = caller,
                request = pendingHandshake.request,
                response = pendingHandshake.response,
                clientPublicKeyDer = clientPublicKey.copyOf(),
                expiresAtMs = pendingHandshake.expiresAtMs,
            )
            return confirmResult(envelope)
        }
    }

    /**
     * 查询已确认且未过期的握手，用于 `requestAuthorization` / `getAuthorizationState`。
     *
     * @param caller 当前调用方静态身份。
     * @param handshakeId 请求签名中的 sessionId（必须等于握手 id）。
     * @return 已确认握手上下文；不存在/已过期/调用方不符返回 null。
     */
    fun confirmedForAuthorization(caller: BridgeCallerIdentity, handshakeId: String): BridgeConfirmedHandshake? {
        val now = nowMs()
        synchronized(lock) {
            pruneLocked(now)
            val handshake = confirmed[handshakeId] ?: return null
            if (handshake.caller != caller) return null
            if (handshake.expiresAtMs <= now) return null
            return BridgeConfirmedHandshake(
                handshakeId = handshakeId,
                caller = handshake.caller,
                clientPublicKeyDer = handshake.clientPublicKeyDer.copyOf(),
                request = handshake.request,
                response = handshake.response,
                expiresAtMs = handshake.expiresAtMs,
            )
        }
    }

    /** 使指定握手失效（会话签发后或授权流程结束）。 */
    fun invalidate(handshakeId: String) {
        synchronized(lock) {
            pending.remove(handshakeId)
            confirmed.remove(handshakeId)
        }
    }

    /** 清空全部待确认/已确认握手（服务解绑、bridge 关闭）。 */
    fun clear() {
        synchronized(lock) {
            pending.clear()
            confirmed.clear()
        }
    }

    /** 当前待确认握手数（仅测试/状态展示）。 */
    fun pendingCount(): Int = synchronized(lock) {
        pruneLocked(nowMs())
        pending.size
    }

    /** 当前已确认握手数（仅测试）。 */
    fun confirmedCount(): Int = synchronized(lock) {
        pruneLocked(nowMs())
        confirmed.size
    }

    /** 清理过期握手，避免状态表增长；[prunePending] 为 false 时保留待确认上下文供签名错误使用。 */
    private fun pruneLocked(now: Long, prunePending: Boolean = true) {
        if (prunePending) {
            pending.entries.removeIf { it.value.expiresAtMs <= now }
        }
        confirmed.entries.removeIf { it.value.expiresAtMs <= now }
        seenClientNonces.entries.removeIf { it.value <= now }
    }

    /** 握手限速/去重使用的调用方键（UID + 包名 + 证书摘要）。 */
    private fun handshakeCallerKey(caller: BridgeCallerIdentity): String =
        caller.uid.toString() + "|" + caller.packageName + "|" + BridgeCryptoUtils.hex(caller.certificateSha256)

    /** 生成未占用的 32 位小写十六进制 handshakeId。 */
    private fun generateUniqueIdLocked(): String {
        repeat(8) {
            val id = BridgeCryptoUtils.hex(randomBytes(MonicaBridgeContract.REQUEST_ID_BYTES))
            if (!pending.containsKey(id) && !confirmed.containsKey(id)) return id
        }
        throw IllegalStateException("无法生成唯一 bridge 握手 id")
    }

    /** 已确认握手转错误上下文形状。 */
    private fun ConfirmedHandshake.toPendingShape() = PendingHandshake(caller, request, response, expiresAtMs)

    /** 构造 confirmHandshake 响应上下文。 */
    private fun responseContext(pendingHandshake: PendingHandshake): BridgeResponseContext =
        BridgeResponseContext(
            requestId = pendingHandshake.response.handshakeId,
            sessionId = pendingHandshake.response.handshakeId,
            scopeMask = 0,
            clientNonce = pendingHandshake.request.clientNonce.copyOf(),
        )

    /**
     * 签名 confirmHandshake 错误响应；已知握手使用完整上下文 + None 回显，未知握手使用
     * 空上下文 + None 回显。
     */
    private fun signConfirmError(
        status: Int,
        caller: BridgeCallerIdentity,
        pendingHandshake: PendingHandshake?,
    ): dev.monicabridge.api.SignedEnvelope {
        val errorPayload = BridgeResponsePayload.Error(status)
        return if (pendingHandshake != null) {
            BridgeSignedResponses.sign(
                status = status,
                method = MonicaBridgeContract.METHOD_CONFIRM_HANDSHAKE,
                context = responseContext(pendingHandshake),
                payload = errorPayload,
                echo = BridgeResponseEcho.None,
                caller = caller,
                server = serverIdentity,
                identityManager = identityManager,
                nowMs = nowMs,
                randomBytes = randomBytes,
            )
        } else {
            BridgeSignedResponses.sign(
                status = status,
                method = MonicaBridgeContract.METHOD_CONFIRM_HANDSHAKE,
                context = null,
                payload = errorPayload,
                echo = BridgeResponseEcho.None,
                caller = caller,
                server = serverIdentity,
                identityManager = identityManager,
                nowMs = nowMs,
                randomBytes = randomBytes,
            )
        }
    }

    /** 构造失败握手结果（无响应、不泄露内部状态）。 */
    private fun handshakeError(status: Int): HandshakeResult = HandshakeResult().apply {
        this.status = status
        this.response = null
    }

    /** 无签名 RATE_LIMITED 信封：仅用于 confirm 签名预算耗尽，不触达 identityManager.sign。 */
    private fun unsignedConfirmRateLimited(): dev.monicabridge.api.SignedEnvelope =
        dev.monicabridge.api.SignedEnvelope().apply {
            this.status = MonicaBridgeContract.STATUS_RATE_LIMITED
            this.requestId = ""
            this.method = MonicaBridgeContract.METHOD_CONFIRM_HANDSHAKE
            this.sessionId = ""
            this.scopeMask = 0
            this.clientNonce = ByteArray(0)
            this.responseNonce = ByteArray(0)
            this.issuedAt = 0L
            this.serverSignature = ByteArray(0)
        }

    /** 将信封包装为 ConfirmResult。 */
    private fun confirmResult(envelope: dev.monicabridge.api.SignedEnvelope): ConfirmResult =
        ConfirmResult().apply { this.envelope = envelope }
}
