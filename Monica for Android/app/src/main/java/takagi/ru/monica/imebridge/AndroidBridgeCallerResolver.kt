package takagi.ru.monica.imebridge

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import androidx.annotation.RequiresApi

/**
 * 基于 Android PackageManager 的调用方身份解析器。
 *
 * 签名规则（计划 Task 8）：
 * - API 28+ 使用 `GET_SIGNING_CERTIFICATES`，只取 `SigningInfo.apkContentsSigners`（当前
 *   安装签名集合），绝不使用 `signingCertificateHistory` 历史证书；
 * - API 26–27 回退 `GET_SIGNATURES`；
 * - 签名者数量不等于 1（空或多签名者）一律返回 [BridgeSignerResolution.Missing] /
 *   [BridgeSignerResolution.Multiple]（fail-closed）。
 *
 * 线程安全：只读 PackageManager，可任意线程调用。
 *
 * @param context 应用上下文。
 */
internal class AndroidBridgeCallerResolver(context: Context) : BridgeCallerResolver {
    private val packageManager: PackageManager = context.applicationContext.packageManager

    /** 返回 UID 关联的全部包名；系统未返回时返回空列表。 */
    override fun packagesForUid(uid: Int): List<String> {
        if (uid < 0) return emptyList()
        return runCatching { packageManager.getPackagesForUid(uid)?.toList().orEmpty() }
            .getOrDefault(emptyList())
    }

    /** 解析包当前唯一签名证书的 SHA-256；多签名者/缺失均拒绝。 */
    override fun resolveCurrentSigner(packageName: String): BridgeSignerResolution {
        if (packageName.isBlank()) return BridgeSignerResolution.Missing
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val info = packageManager.getPackageInfo(
                    packageName,
                    PackageManager.GET_SIGNING_CERTIFICATES,
                )
                resolveModern(info)
            } else {
                @Suppress("DEPRECATION")
                val info = packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNATURES)
                resolveLegacy(info)
            }
        } catch (_: PackageManager.NameNotFoundException) {
            BridgeSignerResolution.Missing
        } catch (_: RuntimeException) {
            BridgeSignerResolution.Missing
        }
    }

    /** 判断包是否已安装；仅用于设置页展示与手动输入校验。 */
    override fun isInstalled(packageName: String): Boolean {
        if (packageName.isBlank()) return false
        return runCatching {
            packageManager.getPackageInfo(packageName, 0)
            true
        }.getOrDefault(false)
    }

    /** API 28+：只检查当前签名者集合，忽略历史证书。 */
    @RequiresApi(Build.VERSION_CODES.P)
    private fun resolveModern(info: PackageInfo): BridgeSignerResolution {
        val signingInfo = info.signingInfo ?: return BridgeSignerResolution.Missing
        if (signingInfo.hasMultipleSigners()) return BridgeSignerResolution.Multiple
        return BridgeSignerSetPolicy.resolve(signingInfo.apkContentsSigners?.map { it.toByteArray() }.orEmpty())
    }

    /** API 26–27：回退旧签名数组；同样只接受唯一签名者。 */
    @Suppress("DEPRECATION")
    private fun resolveLegacy(info: PackageInfo): BridgeSignerResolution {
        return BridgeSignerSetPolicy.resolve(info.signatures?.map { it?.toByteArray() }.orEmpty())
    }
}

/**
 * 当前签名者集合判定策略（API 28+ 当前签名者与 API 26–27 旧签名数组共用）。
 *
 * 规则：空/包含空证书返回 Missing；数量不等于 1 返回 Multiple；唯一非空证书返回其
 * SHA-256。绝不使用历史证书集合。
 */
internal object BridgeSignerSetPolicy {
    /** 按唯一当前签名者规则解析证书 DER 列表。 */
    fun resolve(signerDers: List<ByteArray?>): BridgeSignerResolution {
        if (signerDers.isEmpty()) return BridgeSignerResolution.Missing
        if (signerDers.size != 1) return BridgeSignerResolution.Multiple
        val der = signerDers[0]
        if (der == null || der.isEmpty()) return BridgeSignerResolution.Missing
        return BridgeSignerResolution.Exact(BridgeCryptoUtils.sha256(der))
    }
}
