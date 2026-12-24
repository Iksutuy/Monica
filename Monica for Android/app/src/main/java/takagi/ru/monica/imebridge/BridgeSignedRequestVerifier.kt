package takagi.ru.monica.imebridge

import dev.monicabridge.api.BridgeCallerIdentity
import dev.monicabridge.api.BridgeCanonicalizer
import dev.monicabridge.api.BridgeRequestParams
import dev.monicabridge.api.BridgeResponseEcho
import dev.monicabridge.api.BridgeResponsePayload
import dev.monicabridge.api.BridgeServerIdentity
import dev.monicabridge.api.MonicaBridgeContract
import dev.monicabridge.api.SignedEnvelope
import dev.monicabridge.api.SignedRequest
import kotlin.math.abs

/**
 * 响应 canonical 所需的请求上下文；字段均为协议校验后的合法值。
 */
data class BridgeResponseContext(
    val requestId: String,
    val sessionId: String,
    val scopeMask: Int,
    val clientNonce: ByteArray,
)

/**
 * 已签名请求校验结果。
 */
sealed interface BridgeRequestCheck {
    /** 校验通过，可进入会话/权限/数据读取逻辑。 */
    data class Valid(
        val request: SignedRequest,
        val params: BridgeRequestParams,
        val echo: BridgeResponseEcho,
    ) : BridgeRequestCheck

    /**
     * 校验失败。
     *
     * @property status 应返回的协议错误码。
     * @property context 请求字段可解析时的上下文；完全不可解析时为 null（使用空上下文错误形式）。
     * @property params 实际方法参数（用于生成方法专属回显）；不可用时为 null。
     */
    data class Invalid(
        val status: Int,
        val context: BridgeResponseContext?,
        val params: BridgeRequestParams?,
    ) : BridgeRequestCheck
}

/**
 * 已签名响应信封构造器。
 *
 * 安全边界：成功与错误响应都由 server 运行时身份私钥签名；签名失败时返回空签名信封，
 * 客户端验签必然失败（fail-closed），绝不返回“看起来成功但未签名”的成功结果。
 */
internal object BridgeSignedResponses {
    /**
     * 构造并签名一个响应信封。
     *
     * @param status 协议状态码。
     * @param method 实际 AIDL 方法名。
     * @param context 请求上下文；null 表示完全不可解析错误（空上下文 + None 回显）。
     * @param payload 成功 payload 或 [BridgeResponsePayload.Error]。
     * @param echo 方法回显；null 时按不可解析错误处理（仅当 payload 为 Error）。
     */
    fun sign(
        status: Int,
        method: String,
        context: BridgeResponseContext?,
        payload: BridgeResponsePayload,
        echo: BridgeResponseEcho?,
        caller: BridgeCallerIdentity,
        server: BridgeServerIdentity,
        identityManager: BridgeIdentityManager,
        nowMs: () -> Long,
        randomBytes: (Int) -> ByteArray,
    ): SignedEnvelope {
        val envelope = SignedEnvelope().apply {
            this.status = status
            this.requestId = context?.requestId ?: ""
            this.method = method
            this.sessionId = context?.sessionId ?: ""
            this.scopeMask = context?.scopeMask ?: 0
            this.clientNonce = context?.clientNonce?.copyOf() ?: ByteArray(0)
            this.responseNonce = randomBytes(MonicaBridgeContract.NONCE_BYTES)
            this.issuedAt = nowMs()
            this.serverSignature = ByteArray(0)
        }
        val effectiveEcho = echo ?: BridgeResponseEcho.None
        val canonical = runCatching {
            BridgeCanonicalizer.canonicalResponse(envelope, payload, effectiveEcho, caller, server)
        }.getOrNull()
        if (canonical != null) {
            identityManager.sign(canonical)?.let { envelope.serverSignature = it }
        }
        return envelope
    }
}

/**
 * 函数级签名请求校验与响应签名器。
 *
 * 安全边界（架构 §4.5.1 / 协议 README）：
 * - 服务端按实际 AIDL 方法名与实际参数重建 canonical 并验证客户端身份私钥签名；方法名
 *   不一致、跨方法重放、参数替换、sessionId 不符、scope 越权、时间窗超限、requestId/
 *   clientNonce 重放一律拒绝；
 * - 先完成请求结构性/时间/签名/重放校验，再允许任何数据库或解密操作；
 * - 所有成功/错误响应都用 server 身份私钥签名，错误响应遵循协议的两种冻结 canonical
 *   形式（完整上下文 + 方法回显 / 完全不可解析空上下文 + None）；
 * - 本类不记录任何请求/响应内容。
 *
 * 线程安全：无可变状态；重放缓存与身份管理器自身线程安全。
 *
 * @param identityManager server 运行时身份密钥管理器。
 * @param serverIdentity server 静态身份（包名 + 签名证书 SHA-256）。
 * @param replayCache 每调用方有界重放缓存。
 * @param nowMs 当前时间（epoch 毫秒）提供者。
 * @param randomBytes 响应 nonce 生成器。
 */
class BridgeSignedRequestVerifier(
    private val identityManager: BridgeIdentityManager,
    private val serverIdentity: BridgeServerIdentity,
    private val replayCache: BridgeReplayCache,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    private val randomBytes: (Int) -> ByteArray = { BridgeCryptoUtils.randomBytes(it) },
) {
    /**
     * 校验已签名请求。
     *
     * @param request 客户端传入的 [SignedRequest]（可为 null）。
     * @param actualMethod 实际 AIDL 方法名（allowlist 内、已签名方法）。
     * @param params 由实际 AIDL 实参构造的参数对象。
     * @param caller 已通过白名单校验的调用方静态身份。
     * @param clientPublicKeyDer 握手确认的客户端身份公钥 SPKI DER。
     * @param expectedSessionId 可选的期望 sessionId（授权/换会话为 handshakeId；搜索/取密码/
     *   关闭会话为 sessionId）；不匹配即拒绝。
     * @return 校验结果；[BridgeRequestCheck.Invalid] 携带可用于签名错误响应的上下文。
     */
    fun verify(
        request: SignedRequest?,
        actualMethod: String,
        params: BridgeRequestParams?,
        caller: BridgeCallerIdentity,
        clientPublicKeyDer: ByteArray,
        expectedSessionId: String? = null,
    ): BridgeRequestCheck {
        if (request == null || params == null) {
            return BridgeRequestCheck.Invalid(MonicaBridgeContract.STATUS_DENIED, null, null)
        }
        if (!MonicaBridgeContract.isSignedMethod(actualMethod) || params.method != actualMethod) {
            return BridgeRequestCheck.Invalid(MonicaBridgeContract.STATUS_DENIED, null, null)
        }
        val context = parseContext(request, actualMethod)
        if (request.method != actualMethod) {
            return BridgeRequestCheck.Invalid(MonicaBridgeContract.STATUS_DENIED, null, params)
        }
        if (!MonicaBridgeContract.isValidScopeMask(request.scopeMask)) {
            return BridgeRequestCheck.Invalid(MonicaBridgeContract.STATUS_DENIED, null, params)
        }
        val requiredScope = MonicaBridgeContract.requiredScopeForMethod(actualMethod)
        if (!MonicaBridgeContract.scopeAllows(request.scopeMask, requiredScope)) {
            return BridgeRequestCheck.Invalid(MonicaBridgeContract.STATUS_DENIED, context, params)
        }
        if (expectedSessionId != null && request.sessionId != expectedSessionId) {
            return BridgeRequestCheck.Invalid(MonicaBridgeContract.STATUS_DENIED, context, params)
        }
        val now = nowMs()
        if (request.issuedAt <= 0L || abs(now - request.issuedAt) > MonicaBridgeContract.CLOCK_SKEW_TOLERANCE_MS) {
            return BridgeRequestCheck.Invalid(MonicaBridgeContract.STATUS_EXPIRED, context, params)
        }
        val signedPayload = runCatching {
            BridgeCanonicalizer.canonicalRequest(request, params, caller, serverIdentity)
        }.getOrNull()
            ?: return BridgeRequestCheck.Invalid(MonicaBridgeContract.STATUS_INVALID_SIGNATURE, context, params)
        if (!BridgeIdentityManager.verifySignature(signedPayload, request.signature, clientPublicKeyDer)) {
            return BridgeRequestCheck.Invalid(MonicaBridgeContract.STATUS_INVALID_SIGNATURE, context, params)
        }
        val echo = runCatching { BridgeCanonicalizer.responseEchoFor(request, params) }.getOrNull()
        if (echo == null) {
            return BridgeRequestCheck.Invalid(MonicaBridgeContract.STATUS_DENIED, context, params)
        }
        val replay = replayCache.checkAndRemember(
            clientIdentityKey = clientIdentityKey(caller, clientPublicKeyDer),
            requestId = request.requestId,
            clientNonce = request.clientNonce,
            issuedAtMs = request.issuedAt,
        )
        return when (replay) {
            BridgeReplayDecision.ACCEPTED -> BridgeRequestCheck.Valid(request, params, echo)
            BridgeReplayDecision.REPLAY -> BridgeRequestCheck.Invalid(MonicaBridgeContract.STATUS_REPLAY, context, params)
            BridgeReplayDecision.TIME_INVALID -> BridgeRequestCheck.Invalid(MonicaBridgeContract.STATUS_EXPIRED, context, params)
            BridgeReplayDecision.CAPACITY_EXCEEDED -> BridgeRequestCheck.Invalid(MonicaBridgeContract.STATUS_RATE_LIMITED, context, params)
        }
    }

    /**
     * 为已通过校验的请求构造成功响应信封。
     */
    fun signSuccess(
        method: String,
        request: SignedRequest,
        params: BridgeRequestParams,
        payload: BridgeResponsePayload,
        caller: BridgeCallerIdentity,
    ): SignedEnvelope {
        val context = parseContext(request, method)
        val echo = runCatching { BridgeCanonicalizer.responseEchoFor(request, params) }.getOrNull()
        if (context == null || echo == null) {
            return signError(MonicaBridgeContract.STATUS_INVALID_SIGNATURE, method, request, params, caller)
        }
        return BridgeSignedResponses.sign(
            status = MonicaBridgeContract.STATUS_OK,
            method = method,
            context = context,
            payload = payload,
            echo = echo,
            caller = caller,
            server = serverIdentity,
            identityManager = identityManager,
            nowMs = nowMs,
            randomBytes = randomBytes,
        )
    }

    /**
     * 构造错误响应信封：请求可解析时使用完整上下文 + 方法专属回显；否则使用空上下文 +
     * None 回显。
     */
    fun signError(
        status: Int,
        method: String,
        request: SignedRequest?,
        params: BridgeRequestParams?,
        caller: BridgeCallerIdentity,
    ): SignedEnvelope {
        val errorStatus = status.takeIf {
            it != MonicaBridgeContract.STATUS_OK && MonicaBridgeContract.isKnownStatus(it)
        } ?: MonicaBridgeContract.STATUS_DENIED
        val errorPayload = BridgeResponsePayload.Error(errorStatus)
        if (request != null && params != null && request.method == method && MonicaBridgeContract.isSignedMethod(method)) {
            val context = parseContext(request, method)
            val echo = runCatching { BridgeCanonicalizer.responseEchoFor(request, params) }.getOrNull()
            if (context != null && echo != null) {
                return BridgeSignedResponses.sign(
                    status = errorStatus,
                    method = method,
                    context = context,
                    payload = errorPayload,
                    echo = echo,
                    caller = caller,
                    server = serverIdentity,
                    identityManager = identityManager,
                    nowMs = nowMs,
                    randomBytes = randomBytes,
                )
            }
        }
        // 完全不可解析错误：空上下文 + None 回显。
        return BridgeSignedResponses.sign(
            status = errorStatus,
            method = method,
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

    /** 解析并校验请求上下文；字段形状非法返回 null。 */
    private fun parseContext(request: SignedRequest, method: String): BridgeResponseContext? {
        val requestId = request.requestId ?: return null
        val sessionId = request.sessionId ?: return null
        val nonce = request.clientNonce ?: return null
        if (!isHexId(requestId) || !isHexId(sessionId)) return null
        if (nonce.size != MonicaBridgeContract.NONCE_BYTES) return null
        if (!MonicaBridgeContract.isValidScopeMask(request.scopeMask)) return null
        if (method == MonicaBridgeContract.METHOD_CONFIRM_HANDSHAKE && request.scopeMask != 0) return null
        return BridgeResponseContext(requestId, sessionId, request.scopeMask, nonce.copyOf())
    }

    /** 32 位小写十六进制 id 检查。 */
    private fun isHexId(value: String): Boolean =
        value.length == MonicaBridgeContract.HEX_ID_LENGTH && value.all { it in '0'..'9' || it in 'a'..'f' }

    /** 重放缓存键：调用方身份 + 客户端身份公钥指纹。 */
    private fun clientIdentityKey(caller: BridgeCallerIdentity, clientPublicKeyDer: ByteArray): String =
        caller.packageName + "|" + BridgeCryptoUtils.hex(caller.certificateSha256) + "|" +
            BridgeCryptoUtils.hex(BridgeCryptoUtils.sha256(clientPublicKeyDer))
}
