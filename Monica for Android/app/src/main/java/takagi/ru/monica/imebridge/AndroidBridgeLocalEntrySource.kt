package takagi.ru.monica.imebridge

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import takagi.ru.monica.data.PasswordDatabase

/**
 * 基于 Room DAO 的 bridge 本地库读取源（仅本地库、仅有效密码条目）。
 *
 * 安全边界：查询语句只选择元数据列或单条密码列，限定 `keepassDatabaseId IS NULL`、
 * `bitwarden_vault_id IS NULL`、`mdbx_database_id IS NULL`、未删除/未归档，并排除
 * `gpg_key`/`api_key` 非密码登录类型；不读取 IME 缓存或主应用会话。Room 查询在
 * IO 调度器执行，Binder 线程会阻塞等待结果（协议为同步调用）。
 *
 * 线程安全：每次调用获取数据库单例与 DAO，无共享可变状态。
 *
 * @param context 应用上下文（`:bridge` 进程）。
 */
internal class AndroidBridgeLocalEntrySource(context: Context) : BridgeLocalEntrySource {
    private val appContext = context.applicationContext

    /** 加载本地库元数据投影（SQL 不含 password/authenticatorKey）。 */
    override fun loadLocalMetadataRows(): List<BridgeLocalMetadataRow> = runBlocking(Dispatchers.IO) {
        PasswordDatabase.getDatabase(appContext).passwordEntryDao().getBridgeLocalMetadataRows()
    }

    /** 按 id 读取仍在本地库的有效密码原始值。 */
    override fun loadLocalSecretRowById(id: Long): BridgeLocalSecretRow? = runBlocking(Dispatchers.IO) {
        PasswordDatabase.getDatabase(appContext).passwordEntryDao().getBridgeLocalSecretRowById(id)
    }
}
