package takagi.ru.monica.imebridge

/**
 * 取密码返回前的最终放行门禁（I-3）。
 *
 * 任何一项在读取密码后发生变化（白名单移除、会话关闭/撤销/过期、配对撤销、vault 锁定或
 * 生成代变化）都必须丢弃明文并返回错误，绝不签名/返回 secret。
 */
object BridgeSecretReleaseGuard {
    fun canRelease(
        allowlistStillAllowed: Boolean,
        sessionStillActive: Boolean,
        pairingStillPaired: Boolean,
        vaultStillUnlocked: Boolean,
        generationMatches: Boolean,
    ): Boolean = allowlistStillAllowed &&
        sessionStillActive &&
        pairingStillPaired &&
        vaultStillUnlocked &&
        generationMatches
}
