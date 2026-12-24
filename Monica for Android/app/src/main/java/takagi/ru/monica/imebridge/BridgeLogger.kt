package takagi.ru.monica.imebridge

import android.util.Log

/**
 * bridge 模块的固定事件码日志。
 *
 * 安全边界：日志只接受本枚举，不接受查询词、标题、用户名、URL、entryId、密码、token、
 * 会话 id、证书/公钥内容或任何异常消息；因此 bridge 路径不可能把敏感数据写入日志。
 * 线程安全：android.util.Log 本身线程安全。
 */
enum class BridgeLogEvent {
    /** 服务绑定成功。 */
    SERVICE_BOUND,

    /** 服务解绑并清空 bridge 运行态。 */
    SERVICE_UNBOUND,

    /** 调用方未通过白名单或启动方校验。 */
    CALLER_DENIED,

    /** 桥开关关闭。 */
    BRIDGE_DISABLED,

    /** 握手开始并签发服务端响应。 */
    HANDSHAKE_BEGIN,

    /** 握手确认成功。 */
    HANDSHAKE_CONFIRMED,

    /** 握手确认或握手请求被拒绝。 */
    HANDSHAKE_REJECTED,

    /** 已签发一次性授权 token。 */
    AUTH_TOKEN_ISSUED,

    /** 授权页完成独立认证并标记授权。 */
    AUTH_APPROVED,

    /** 授权页拒绝无效 token/启动方/认证失败。 */
    AUTH_REJECTED,

    /** 一次性授权 token 兑换为会话。 */
    SESSION_ISSUED,

    /** 会话或签名请求被拒绝。 */
    SESSION_REJECTED,

    /** 搜索成功（不记录查询词与结果）。 */
    SEARCH_COMPLETED,

    /** 取单条密码成功（不记录 entryId 与 secret）。 */
    SECRET_COMPLETED,

    /** 取密码或其他敏感方法被拒绝。 */
    SENSITIVE_DENIED,

    /** 会话主动关闭。 */
    SESSION_CLOSED,

    /** bridge 保险库锁定并清空内存。 */
    VAULT_LOCKED,

    /** 设备屏幕关闭或锁屏触发 bridge 保险库锁定。 */
    VAULT_LOCKED_BY_DEVICE,

    /** 内部失败（不记录异常细节）。 */
    INTERNAL_ERROR,
}

/**
 * bridge 路径的日志出口。
 *
 * 只写入固定事件码与固定 tag，不提供带任意字符串参数的重载，防止调用方误传敏感数据。
 */
object BridgeLogger {
    /** 日志 tag；固定且不含任何用户数据。 */
    const val TAG = "MonicaBridge"

    /** 记录普通级别事件码；[event] 为固定枚举值。 */
    fun info(event: BridgeLogEvent) {
        Log.i(TAG, event.name)
    }

    /** 记录警告级别事件码；[event] 为固定枚举值。 */
    fun warn(event: BridgeLogEvent) {
        Log.w(TAG, event.name)
    }
}
