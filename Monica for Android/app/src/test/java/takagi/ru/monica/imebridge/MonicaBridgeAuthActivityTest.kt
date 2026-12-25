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
}
