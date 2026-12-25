package takagi.ru.monica.imebridge

/**
 * 授权成功后的 bridge vault 租约策略（C-2）。
 *
 * AuthActivity 成功发布 `RESULT_OK` 后会 finish，随后系统会调用 onStop/onDestroy；此时
 * 刚解锁的 bridge vault 必须保留到 60s TTL、closeAuthorization、屏幕关闭、allowlist/配对
 * 撤销或服务解绑/销毁，不能因 Activity 生命周期回调被提前锁定，否则 Task 9 的
 * “授权 → 兑换 → 搜索 → 取密码”会立即失败。
 *
 * 失败/取消/后台未成功路径仍必须在后台时锁定 vault。
 */
class BridgeAuthLease {
    /** 是否已成功发布 RESULT_OK（仅成功路径置 true）。 */
    var approvalSucceeded: Boolean = false
        private set

    /** 发布授权结果时调用；仅 success=true 表示授权成功。 */
    fun onApprovalPublished(success: Boolean) {
        approvalSucceeded = success
    }

    /** Activity 进入后台/销毁时是否应锁定 vault（成功授权后为 false）。 */
    fun shouldLockVaultOnBackground(): Boolean = !approvalSucceeded

    /** 按租约策略在后台/销毁时锁定 vault；成功授权后保留解锁至会话 TTL/显式撤销。 */
    fun lockVaultOnBackgroundIfNeeded(vaultSession: BridgeVaultSession) {
        if (shouldLockVaultOnBackground()) {
            vaultSession.lock()
        }
    }
}
