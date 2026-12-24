package takagi.ru.monica.imebridge

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.Locale

/**
 * 桥接模块内部使用的无状态编码与摘要工具。
 *
 * 线程安全：所有函数不持有可变状态；[randomBytes] 每次调用使用线程安全的 [SecureRandom]。
 * 安全前提：本对象只做十六进制/base64url 编码、SHA-256 摘要与随机数生成，不做任何身份
 * 判定；调用方仍需验证输入长度与来源。异常（如非法编码）不包含调用方传入的敏感数据。
 */
internal object BridgeCryptoUtils {
    private val secureRandom = SecureRandom()

    /** 将字节数组编码为小写十六进制字符串；返回长度为 `bytes.size * 2`。 */
    fun hex(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        val digits = "0123456789abcdef"
        for (index in bytes.indices) {
            val value = bytes[index].toInt() and 0xFF
            out[index * 2] = digits[value ushr 4]
            out[index * 2 + 1] = digits[value and 0x0F]
        }
        return String(out)
    }

    /** 将小写/大写十六进制字符串解码为字节；长度非法或含非法字符时返回 null。 */
    fun unhexOrNull(value: String?): ByteArray? {
        if (value == null || value.isEmpty() || value.length % 2 != 0) return null
        return try {
            ByteArray(value.length / 2) { index ->
                value.substring(index * 2, index * 2 + 2).toInt(16).toByte()
            }
        } catch (_: NumberFormatException) {
            null
        }
    }

    /** 计算输入字节的 SHA-256 摘要；返回新数组。 */
    fun sha256(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

    /** 生成指定长度的密码学安全随机字节；返回新数组。 */
    fun randomBytes(size: Int): ByteArray {
        require(size > 0) { "随机字节长度必须为正数" }
        return ByteArray(size).also(secureRandom::nextBytes)
    }

    /** 使用无填充 base64url 编码；用于协议 token 随机体（32 字节 → 43 字符）。 */
    fun base64UrlNoPadding(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    /** 规范化证书/公钥 SHA-256 十六进制文本（小写、去空白），非法格式返回 null。 */
    fun normalizeHexSha256(value: String?): String? {
        val normalized = value?.trim()?.lowercase(Locale.ROOT) ?: return null
        if (normalized.length != 64) return null
        if (!normalized.all { it in "0123456789abcdef" }) return null
        return normalized
    }

    /** 常量时间比较两个字节数组，避免签名/摘要比较侧信道。 */
    fun constantTimeEquals(left: ByteArray, right: ByteArray): Boolean =
        MessageDigest.isEqual(left, right)
}
