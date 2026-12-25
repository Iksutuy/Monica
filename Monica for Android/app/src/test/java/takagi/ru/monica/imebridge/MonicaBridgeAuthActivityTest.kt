package takagi.ru.monica.imebridge

import android.content.Intent
import android.view.ViewGroup
import dev.monicabridge.api.MonicaBridgeContract
import android.view.WindowManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import takagi.ru.monica.R

/** I-6：无效 token/缺失启动方的 AuthActivity 不渲染任何 UI，并启用防截屏/防遮挡点击。 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [32], application = android.app.Application::class)
class MonicaBridgeAuthActivityTest {
    @Test
    fun invalidTokenFinishesWithoutRenderingContentAndSetsHardeningFlags() {
        val intent = Intent(RuntimeEnvironment.getApplication(), MonicaBridgeAuthActivity::class.java)
            .setAction(MonicaBridgeContract.ACTION_AUTHORIZE)
            .putExtra(MonicaBridgeContract.EXTRA_AUTH_TOKEN, "mib1.auth.invalid-token")
        val controller = Robolectric.buildActivity(MonicaBridgeAuthActivity::class.java, intent).setup()
        val activity = controller.get()

        assertTrue("无效 token 必须立即 finish", activity.isFinishing)
        assertEquals(
            "无效 token 不得渲染任何 Compose 内容",
            0,
            activity.findViewById<ViewGroup>(android.R.id.content).childCount,
        )
        assertTrue(
            "FLAG_SECURE 必须设置",
            activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0,
        )
        assertTrue(
            "decorView 必须开启防遮挡触摸过滤",
            activity.window.decorView.filterTouchesWhenObscured,
        )
        controller.destroy()
    }

    @Test
    fun missingCallingPackageFinishesWithoutRenderingContent() {
        val intent = Intent(RuntimeEnvironment.getApplication(), MonicaBridgeAuthActivity::class.java)
            .setAction(MonicaBridgeContract.ACTION_AUTHORIZE)
        val controller = Robolectric.buildActivity(MonicaBridgeAuthActivity::class.java, intent).setup()
        val activity = controller.get()

        assertTrue(activity.isFinishing)
        assertEquals(
            0,
            activity.findViewById<ViewGroup>(android.R.id.content).childCount,
        )
        controller.destroy()
    }
    @Test
    fun api30PlusCancelMapsToErrorUiStateWithoutPasswordFallback() {
        val intent = Intent(RuntimeEnvironment.getApplication(), MonicaBridgeAuthActivity::class.java)
            .setAction(MonicaBridgeContract.ACTION_AUTHORIZE)
            .putExtra(MonicaBridgeContract.EXTRA_AUTH_TOKEN, "mib1.auth.invalid-token")
        val controller = Robolectric.buildActivity(MonicaBridgeAuthActivity::class.java, intent).setup()
        val activity = controller.get()
        val decision = BridgeAuthPolicy.decide(
            apiLevel = 30,
            hasSecureLockScreen = true,
            hasStrongBiometric = true,
            hasMasterPassword = true,
            hasVaultKey = true,
        )
        val authController = BridgeAuthController(30, decision)
        assertEquals(BridgeAuthAction.LAUNCH_PLATFORM_AUTH, authController.begin())
        val action = authController.onPlatformAuthError(userAborted = true)
        assertEquals(BridgeAuthAction.SHOW_ERROR, action)

        // 通过 Activity 的真实 applyAuthAction 映射验证 API30+ 取消 -> 错误 UI 状态（不进入密码回退）。
        activity.applyAuthActionForTest(action, decision)
        assertEquals(R.string.ime_bridge_auth_error_unavailable, activity.errorResForTest())
        assertEquals(false, activity.passwordVisibleForTest())
        controller.destroy()
    }

}
