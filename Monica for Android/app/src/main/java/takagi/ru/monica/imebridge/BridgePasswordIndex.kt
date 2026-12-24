package takagi.ru.monica.imebridge

import dev.monicabridge.api.MonicaBridgeContract
import java.util.Locale

/**
 * bridge 密码索引中的单条元数据（不含 password/authenticatorKey/备注/自定义字段）。
 *
 * @property entryId 本地条目稳定 id（十进制字符串，非空）。
 * @property title 条目标题（非空展示字段）。
 * @property username 解密后的用户名；不可解密或为空时为 null。
 * @property website 网站（可为 null/空）。
 * @property appName 关联应用名（可为 null/空）。
 * @property packageName 关联应用包名（仅用于搜索，不出现在协议响应中）。
 * @property sourceLabel 来源标签（v1 为本地库）。
 */
data class BridgePasswordMetadata(
    val entryId: String,
    val title: String,
    val username: String?,
    val website: String?,
    val appName: String?,
    val packageName: String,
    val sourceLabel: String?,
)

/**
 * bridge 独立密码元数据索引（不复用 IME 的 `ImePasswordIndex`）。
 *
 * 安全边界：只持有非密码元数据；不包含 password、TOTP、备注或自定义字段。索引在
 * `BridgeVaultSession` 授权后构建，锁定/超时/撤销后由会话丢弃引用。
 *
 * 搜索规则：空白查询返回全部；查询按空白分词，每个词必须命中 title/username/website/
 * appName/packageName 之一（不区分大小写，AND 语义）。结果按 title 小写、entryId 排序，
 * 并受 `limit`（1..50）限制。
 *
 * 线程安全：构造后只读，可并发查询。
 *
 * @param entries 已解密用户名的元数据快照。
 */
class BridgePasswordIndex(entries: List<BridgePasswordMetadata>) {
    private data class IndexedEntry(
        val metadata: BridgePasswordMetadata,
        val titleKey: String,
        val searchFields: Array<String>,
    )

    private val indexed: List<IndexedEntry> = entries.map { entry ->
        val fields = arrayOf(
            entry.title,
            entry.username.orEmpty(),
            entry.website.orEmpty(),
            entry.appName.orEmpty(),
            entry.packageName,
        ).map { it.lowercase(Locale.ROOT) }
        IndexedEntry(entry, entry.title.lowercase(Locale.ROOT), fields.toTypedArray())
    }.sortedWith(
        compareBy<IndexedEntry> { it.titleKey }.thenBy { it.metadata.entryId }
    )

    /**
     * 执行搜索。
     *
     * @param rawQuery 查询词（UTF-8 字节数由服务层按协议上限校验）。
     * @param limit 返回条数上限，必须在 `MIN_SEARCH_LIMIT..MAX_SEARCH_LIMIT`。
     * @return 匹配的元数据列表，数量不超过 [limit]；不含任何密码字段。
     */
    fun query(rawQuery: String, limit: Int): List<BridgePasswordMetadata> {
        require(limit in MonicaBridgeContract.MIN_SEARCH_LIMIT..MonicaBridgeContract.MAX_SEARCH_LIMIT) {
            "搜索 limit 超出协议范围"
        }
        val terms = rawQuery.trim().lowercase(Locale.ROOT)
            .split(WHITESPACE)
            .filter { it.isNotEmpty() }
        if (terms.isEmpty()) {
            return indexed.take(limit).map { it.metadata }
        }
        val result = ArrayList<BridgePasswordMetadata>(limit)
        for (entry in indexed) {
            if (terms.all { term -> entry.searchFields.any { it.contains(term) } }) {
                result.add(entry.metadata)
                if (result.size >= limit) break
            }
        }
        return result
    }

    /** 索引条目数（仅测试/状态展示，不进入协议响应）。 */
    fun size(): Int = indexed.size

    private companion object {
        val WHITESPACE = Regex("\\s+")
    }
}
