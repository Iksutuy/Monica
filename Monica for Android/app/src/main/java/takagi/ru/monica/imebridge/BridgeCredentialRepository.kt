package takagi.ru.monica.imebridge

/**
 * bridge 本地库元数据投影（SQL 不选择 password/authenticatorKey/备注）。
 *
 * @property id 条目 id。
 * @property title 标题（可能为空的展示字段）。
 * @property username 数据库中的用户名原始值（可能为密文或明文）。
 * @property website 网站。
 * @property appName 应用名。
 * @property appPackageName 应用包名。
 */
data class BridgeLocalMetadataRow(
    val id: Long,
    val title: String,
    val username: String,
    val website: String,
    val appName: String,
    val appPackageName: String,
)

/**
 * bridge 本地库单条密码投影；SQL 只查询仍在本地库、未删除/未归档的密码条目。
 *
 * @property id 条目 id。
 * @property password 数据库中的密码原始值（`MDK|` 密文或明文）。
 */
data class BridgeLocalSecretRow(
    val id: Long,
    val password: String,
)

/**
 * bridge 本地库读取源；生产实现基于 Room DAO，测试可注入假实现。
 */
interface BridgeLocalEntrySource {
    /** 加载全部可访问本地条目的元数据投影（不含密码列）。 */
    fun loadLocalMetadataRows(): List<BridgeLocalMetadataRow>

    /** 按 id 读取仍在本地库且未删除/未归档的密码原始值；不存在/不可访问返回 null。 */
    fun loadLocalSecretRowById(id: Long): BridgeLocalSecretRow?
}

/**
 * 单条密码读取结果。
 */
sealed interface BridgeSecretLookup {
    /** 成功取到单条密码（允许空字符串）。 */
    data class Success(val secret: String) : BridgeSecretLookup

    /** 条目不存在、已删除/归档或不属于本地库。 */
    data object NotFound : BridgeSecretLookup

    /** 会话未解锁或密码字段无法用 bridge MDK 解密（fail-closed）。 */
    data object Unavailable : BridgeSecretLookup
}

/**
 * bridge 独立凭据仓库。
 *
 * 安全边界（Task 0.4 审计 §2.6）：
 * - v1 只支持 Monica 本地库条目；不读取 KeePass/MDBX/Bitwarden 投影；
 * - [loadIndex] 只读取元数据投影，不查询 password/authenticatorKey；用户名在 bridge 会话
 *   内用 bridge 自有 MDK 解密，索引只保留元数据；
 * - [getSecret] 每次按 entryId 现查现解密，绝不缓存全量明文；找不到/未解锁/解密失败均
 *   fail-closed；
 * - 不调用 `ImePasswordIndex`/`ImeVaultSourceCache`/`AutofillPasswordSource`/SessionManager。
 *
 * 线程安全：无可变状态；线程安全性由底层 source 与 keyProvider 保证。
 *
 * @param source 本地条目读取源。
 * @param localSourceLabel 本地库来源标签（展示字段）。
 */
class BridgeCredentialRepository(
    private val source: BridgeLocalEntrySource,
    private val localSourceLabel: String,
) {
    /**
     * 构建 bridge 会话的元数据索引。
     *
     * @param keyProvider 已解锁的 bridge vault key provider；未解锁时返回空列表。
     * @return 不含密码字段的元数据列表。
     */
    fun loadIndex(keyProvider: BridgeVaultKeyProvider): List<BridgePasswordMetadata> {
        if (!keyProvider.isUnlocked()) return emptyList()
        return source.loadLocalMetadataRows().map { row ->
            val username = row.username.takeIf { it.isNotEmpty() }?.let { raw ->
                keyProvider.decryptField(raw)
            }
            BridgePasswordMetadata(
                entryId = row.id.toString(),
                title = row.title,
                username = username?.takeIf { it.isNotEmpty() },
                website = row.website.takeIf { it.isNotEmpty() },
                appName = row.appName.takeIf { it.isNotEmpty() },
                packageName = row.appPackageName,
                sourceLabel = localSourceLabel,
            )
        }
    }

    /**
     * 按 entryId 读取单条密码明文。
     *
     * @param keyProvider 已解锁的 bridge vault key provider。
     * @param entryId 协议条目 id（十进制字符串；非数字或非正数视为不存在）。
     * @return 成功返回单条密码；条目不存在返回 [BridgeSecretLookup.NotFound]；未解锁或
     *   解密失败返回 [BridgeSecretLookup.Unavailable]。
     */
    fun getSecret(keyProvider: BridgeVaultKeyProvider, entryId: String): BridgeSecretLookup {
        if (!keyProvider.isUnlocked()) return BridgeSecretLookup.Unavailable
        val id = entryId.toLongOrNull()?.takeIf { it > 0L } ?: return BridgeSecretLookup.NotFound
        val row = source.loadLocalSecretRowById(id) ?: return BridgeSecretLookup.NotFound
        val secret = keyProvider.decryptField(row.password) ?: return BridgeSecretLookup.Unavailable
        return BridgeSecretLookup.Success(secret)
    }
}
