# IME 密码桥（Monica fork `feat/ime-bridge`）

本目录记录 Monica Android fork 的独立 IME 密码桥实现、构建签名、数据迁移、许可证与未验证范围。独立预发布（非官方）说明见 [RELEASE_NOTES.md](RELEASE_NOTES.md)。

## 状态与边界

- 基线：`V1.0.335-26121712-02`（`284bb68`），分支 `feat/ime-bridge`。
- 协议契约：`libs/monica-bridge-api` git submodule 固定在 `8caa6f4382d389f0bd783581818b72c404085087`（MIT）。未复制或修改协议仓库；AIDL 与 `BridgeCanonicalizer` 以固定源码依赖编译。
- v1 仅支持 Monica 本地密码库（Room 本地投影）；KeePass/MDBX/Bitwarden 等外部来源延期，不返回假数据。
- 进程隔离：`MonicaImeBridgeService`、`MonicaBridgeAuthActivity` 运行在独立 `android:process=":bridge"`；拥有独立 `BridgeVaultSession`、`BridgePasswordIndex`、`BridgeCredentialRepository` 与 bridge 自有 MDK 副本。不调用 `ImePasswordIndex`/`ImeVaultSourceCache`/`SessionManager`/`SecondarySessionManager`/`processCachedMdk`/`canAccessVaultNowStrict`。SecurityManager 的 bridge 只读构造/读取路径为 `SecurityManager.createForBridge` → `PreparedSecureStore.openForBridge`（`openRaw` + `validateForBridge`）与 `unwrapForBridge`；在存储失效时只抛异常，不触发 `SessionManager.markLocked`/`SecondarySessionManager.markLocked` 或清理主应用运行时缓存。普通主进程 `SecurityManager(context)` 的存储失效路径仍会调用会话 markLocked（主应用预期行为），bridge 代码不得使用该构造。
- 验证声明：实现与 JVM 单元测试由 GitHub Actions 云端执行；本仓库不接受未经设备验证的“真机通过”声明。详见下文“未验证范围”。

## 认证矩阵

| 设备条件 | 平台认证 | 主密码 |
| --- | --- | --- |
| 无安全锁屏 | 不可用 | 不可用 |
| vault 未设置主密码 / MDK 材料不完整 | 不可用 | 不可用 |
| API 30+，强生物可用 | 必须完成（强生物或设备凭据） | **不提供**（取消/错误/异常/生物 MDK 不可用均拒绝） |
| API 30+，仅有设备凭据 | 必须完成设备凭据 | **不提供** |
| API 26–29，强生物可用 | 必须先完成强生物 | 保留回退（取消/错误/异常或生物 MDK 不可读） |
| API 26–29，无强生物 | 不要求 | 主密码是唯一认证方式 |

`MonicaBridgeAuthActivity` 只有完成独立认证（且 API 30+ 必须观察到 `onAuthenticationSucceeded`、处于前台）才可能返回 `RESULT_OK`；不检查主应用/IME 解锁状态。`BridgeAuthController` 是上述状态机的纯逻辑实现，由 JVM 测试覆盖。

## 安全不变式与评审项

- **C-1**：API 30+ 永不回退主密码；平台认证成功状态、前台/生命周期门禁与取消/异常矩阵见 `BridgeAuthController` 与 `BridgeAuthControllerTest`。
- **I-1**：`BridgeSessionStore` 按 client identity（UID/包名/证书 + 客户端公钥指纹）索引，`markAuthorized`/`exchange`/`closeSession`/`revokeCaller` 原子撤销旧 session/authToken；每个 client identity 最多一个活跃 session。
- **I-2 / C-2**：AuthActivity `onStop`/`onDestroy` 取消异步工作；`BridgeAuthLease` 在 `publishResult(true)` 时记录授权成功，成功 finish 后后台/销毁不再锁定 vault（保留至 60s TTL、closeAuthorization、屏幕关闭、allowlist/配对撤销/服务解绑），失败/取消/未授权后台才锁定；后台禁止 `finalizeApproval`/`publishResult`；`onAuthenticationSucceeded` 后必须处于前台。`BridgeAuthLeaseTest` 用真实 `BridgeVaultSession` 验证成功后台仍可搜索/取密码、取消即锁、显式关闭/屏幕关闭可锁。
- **I-3**：`getEntrySecret` 读取后、签名返回前复核 allowlist、session、配对与 `BridgeVaultSession` generation；任一项并发失效则丢弃明文并返回拒绝。
- **I-4**：设置页展示 server 身份指纹、已配对客户端（包名/证书/密钥指纹）并支持撤销；allowlist 移除联动撤销对应配对；关闭 bridge 清除全部配对；bridge 进程在 pairing 失效时撤销该调用方会话。配对文件由 `:bridge` 与主进程设置页共享，采用原子替换（最后写入者胜出，无跨进程互斥锁）；服务端每次敏感调用重新读取配对状态，allowlist/配置变更撤销全部会话，AuthActivity 仅在 token/白名单校验后确认配对。
- **I-5**：握手 begin/confirm 均按调用方速率限制；clientNonce 一次性去重、confirmed 上限；`closeAuthorization` 速率限制；AuthActivity token 启动限速；confirm 签名失败不改动状态/配对；屏幕关闭 receiver 注册失败 fail-closed。**confirm 限速与签名成本**：`ConfirmResult` 冻结协议要求 confirm 错误（含限速）必须带签名，因此超限后仍返回 **带签名** 的 `RATE_LIMITED` 错误信封，同时限速保证不产生状态变更/确认；未知 handshakeId 的无限签名攻击被每调用方窗口限速（每窗口最多 10 次敏感调用，超限每次仍有 1 次签名成本）。该签名成本是当前冻结协议下的**残余风险**，不私自定义未签名例外；若 API/Task 9 客户端后续明确支持未签名背压，可再消除。`BridgeHandshakeTest` 用计数 identity 断言超限后仍只增加一次签名且信封带签名。
- **I-6**：`BridgeAuthControllerTest` 覆盖 API30+ 取消/错误/异常 → `SHOW_ERROR`、永不回退主密码、后台重置；`BridgeAuthLeaseTest` 用真实 `BridgeVaultSession` 覆盖成功 finish 后台仍可搜索/取 secret、取消即锁、TTL/显式锁；`BridgeControlledRuntimeTest`（受控 runtime，无设备）覆盖过期/已消费 token、错误调用方/未配对拒绝、成功 finish→onStop/onDestroy 后 vault 搜索/取 secret、token 启动限速；Robolectric `MonicaBridgeAuthActivityTest` 以受控 runtime 驱动真实 Activity 启动与真实 BiometricPrompt 回调（`ShadowBiometricPrompt`，无 test hook）：无效/过期/已消费 token、错误调用方、token 启动限速不渲染 UI；API30+ 取消显示错误 UI 且不显示密码回退；成功 `publishResult(true)` → finish → onStop/onDestroy 后 controlled runtime 仍可搜索/取 secret 并登记 PAIRED。**仍未运行**：真机/仪器 `MonicaImeBridgeServiceTest`、真机 BiometricPrompt/Keystore 认证成功路径；不宣称已通过真机验收。
- **I-7**：CI 增加 `assembleDebug`、`compileImeBridgeKotlin`、lint、IME 回归与 `libs/**` 路径触发（见 `.github/workflows/imebridge-ci.yml`）。
- **I-8**：本文件覆盖迁移、签名、GPL/MIT/fork 说明与未验证声明。
- **I-9**：设置入口使用共享 `Setting` 定义并自动进入设置搜索；全部语言字符串补齐（见 `values*/strings.xml`）。
- **I-10**：`BridgeSecurityIsolationTest` 校验 `SecurityManager` bridge 只读接口不触碰共享会话/process MDK、`unwrapForBridge`/`validateForBridge`/`openForBridge`/`createForBridge` 不调用 `SessionManager.markLocked`/`SecondarySessionManager.markLocked`/`clearRuntimeUnlockCache`/`refreshPreferenceCache`，`AndroidBridgeVaultKeySource` 只使用 `createForBridge`，本地 DAO 元数据投影不 SELECT password，bridge MDK API 仅 bridge 包引用。

## 构建与专用签名

- 变体：`imeBridge` buildType（`initWith release`、压缩/混淆、与 debug/release 相同的 `applicationId=takagi.ru.monica`），不影响既有 `assembleDebug`/`assembleRelease` CI 任务名。
- 签名材料只保存在仓库外：
  - keystore：`/root/Projects/monica-signing/monica-imebridge-release.jks`（本地环境，不提交）
  - 密码文件：同目录 `.pass`（不提交）
  - 外部 properties：`/root/Projects/monica-signing/monica-imebridge-signing.properties`（600；不提交），字段 `storeFile` / `storePassword` / `keyAlias` / `keyPassword`。
- 签名别名：`monica-imebridge`；证书 SHA-256：`D2:92:C7:1C:EA:0C:5C:72:8E:7C:F3:FC:21:80:2E:2D:68:52:E9:7F:FA:69:9F:07:74:9D:41:37:A9:5F:98:30`。
- 构建命令（需要上述签名配置；CI 中通过 secrets 注入）：

```bash
cd "Monica for Android"
./gradlew :app:assembleImeBridge -PmonicaImeBridgeSigningProperties=/path/to/monica-imebridge-signing.properties
```

- 环境变量替代：`MONICA_IMEBRIDGE_KEYSTORE`、`MONICA_IMEBRIDGE_KEYSTORE_PASSWORD`、`MONICA_IMEBRIDGE_KEY_ALIAS`、`MONICA_IMEBRIDGE_KEY_PASSWORD`。
- 未配置专用签名时，`assembleImeBridge`/`packageImeBridge*` 会失败快检；`assembleDebug`/`assembleRelease` 不受影响。
- 禁止将 keystore、密码、`local.properties` 或构建日志提交到仓库。

## 数据迁移（本地库）

1. 在官方 Monica（`takagi.ru.monica`）中为本地库设置主密码，导出**加密备份**并确认备份可用于恢复；保留原安装直到验证完成。
2. 由于 fork 使用不同签名，Android 不允许同签名覆盖安装。验证迁移时先卸载官方应用，再安装同包名的 fork；官方卸载会清空系统 Autofill 服务选择，需重新选择。
3. 在 fork 中设置相同主密码并导入加密备份；确认旧记录、搜索、单条密码读取和新建记录正常。
4. v1 仅导入/读取本地库；KeePass/MDBX/Bitwarden 数据不在本次范围，不得声称已迁移。

> 以上迁移步骤尚未在真机执行验收；仅作为操作说明，不代表已通过。

## 许可证与 fork 说明

- Monica 主工程：GPL-3.0（见仓库根 `LICENSE`）。本 fork 保留原始版权与许可证；对外分发修改版本时需遵守 GPL-3.0 源码提供义务。
- `libs/monica-bridge-api`：MIT（见子模块 `LICENSE`/`README.md`）；子模块固定 commit `8caa6f4`，不在本 fork 中修改。
- 本 fork 的 IME bridge 实现仅存在于 Monica Android 仓库；Fcitx 客户端不吸收 Monica 源码，仅按 MIT 协议实现同一 AIDL/canonical 契约。
- 发布前需人工完成许可证与安全评审；本文件不替代法律意见。

## 未验证范围（不得声称通过）

- 真机/模拟器认证矩阵：API 26/28/30+、强生物、仅设备凭据、无安全锁屏、生物 MDK 窗口、Keystore 密钥丢失/重建、设备凭据回退；`MonicaImeBridgeServiceTest` 仪器测试未落地。
- 真实本地库迁移：导出 → 卸载官方 → 安装 fork → 导入；未验证真实备份、旧数据保留与 Autofill 重选。
- Fcitx 客户端集成与最终 APK 证书 pin；Monica 侧 `assembleImeBridge` 云端签名构建已完成，两 ABI APK 的签名证书 SHA-256 已在预发布前独立核对（见 [RELEASE_NOTES.md](RELEASE_NOTES.md)），但 CI 的证书校验步骤失败，且未做真机安装验收。
- 设置页在真机上的已安装 IME 可见性/证书解析与配对撤销联动。
- 全量 `assembleDebug`（含 Rust/JNI 目标 ABI）、lint、IME 回归测试结果以云端 CI 当前状态为准；本地不运行 Gradle。
- 全部 locale 已补齐 54 条 `ime_bridge_*` 键；`values-b+lzh` 因既有古典中文测试要求与英文源串显式空格数完全一致，暂为英文结构回退，需人工补译。其他 locale 翻译为本次新增，建议发布前人工校对。
