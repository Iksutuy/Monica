# Monica Android 1.0.335-imebridge.1 · IME 密码桥预发布（非官方）

发布日期 / Released: 2026-12-25（UTC）

> [!IMPORTANT]
> **非官方预发布（Pre-release）。** 本构建是 Monica Android 的 GPL-3.0 修改版，不是 Monica 官方发布，未获 Monica 上游认可、审核或支持。请勿向 Monica 官方仓库或官方渠道报告本构建的问题。
>
> **安装前必须先备份。** 本 fork 与官方 Monica 使用相同包名 `takagi.ru.monica`，但签名证书不同，Android 不允许覆盖安装。安装本 fork 前需要卸载官方应用，而卸载会清除本地库数据。请先在官方应用中导出加密备份，并保留官方安装直到迁移验证完成。
>
> **没有真机验收。** 本构建未在真机或模拟器上运行认证、迁移与输入法配对流程；仪器测试未运行。详见下方“验证状态”和“未验证范围”。

## 中文

### 版本与来源

| 项目 | 值 |
| --- | --- |
| 基线 | Monica Android 1.0.335，tag `V1.0.335-26121712-02`（`284bb68`） |
| 分支 | `feat/ime-bridge` |
| 构建 commit | `dea1f8e66e11465b7431cf869196dd80bc19f920` |
| 构建来源 | GitHub Actions run [51790078574](https://github.com/Iksutuy/Monica/actions/runs/51790078574)，artifact `17851257303` |
| 本预发布 tag | `V1.0.335-imebridge.1`（在 `dea1f8e` 之上仅包含文档变更） |
| 包名 / 应用版本 | `takagi.ru.monica` / `1.0.335-26122512-01`（versionCode 12） |
| ABI | `arm64-v8a`、`armeabi-v7a` |
| 桥协议子模块 | `libs/monica-bridge-api`，固定 commit `8caa6f4382d389f0bd783581818b72c404085087`（MIT） |

本预发布只发布 Monica fork 的 APK，不包含 Fcitx 端 APK，也不修改 Fcitx 或协议 API 仓库。应用版本字段沿用当前分支构建配置，未修改官方版本文件。

### 本次内容

- 在 Monica Android 内新增 IME 密码桥：`MonicaImeBridgeService` 与 `MonicaBridgeAuthActivity` 运行在独立的 `:bridge` 进程；设置页新增「密码桥」入口，提供开关、允许的输入法白名单、已配对客户端查看与撤销。
- 白名单输入法在获得用户每次批准并通过独立认证后，可搜索本地密码元数据并请求单条密码；授权页不渲染无效 token，且不检查主应用或 IME 的解锁状态。
- v1 **仅支持 Monica 本地密码库**（Room 本地投影）；KeePass、MDBX、Bitwarden 等外部来源延期，不返回假数据。
- 协议实现遵循 `libs/monica-bridge-api` 的 AIDL 与 `BridgeCanonicalizer` 契约；协议仓库固定在上表 commit，未在本 fork 中修改。
- 本次变更的详细安全边界、认证矩阵与评审项见 [docs/ime-bridge/README.md](https://github.com/Iksutuy/Monica/blob/V1.0.335-imebridge.1/docs/ime-bridge/README.md)。

### 下载与校验

| 文件 | ABI | 大小 | SHA-256 |
| --- | --- | --- | --- |
| `Monica-Android-arm64-v8a-1.0.335-26122512-01.APK` | arm64-v8a | 42,241,140 bytes | `e885aea6832c106dbec9c3c7805876fdebc867d44209337a89adf73b49f2d9aa` |
| `Monica-Android-armeabi-v7a-1.0.335-26122512-01.APK` | armeabi-v7a | 39,159,532 bytes | `8c6cb2ee2fa8c777334791cbc285efd6a1cef6e70034ce1b30b2b0b9f5d9c3fb` |

两个 APK 使用同一 fork 专用签名密钥（别名 `monica-imebridge`），由 Android SDK `apksigner` 校验：

- 证书 Subject：`CN=Monica IME Bridge Fork, OU=Development, O=Iksutuy, L=Local, ST=Local, C=CN`
- 证书 SHA-256：`D2:92:C7:1C:EA:0C:5C:72:8E:7C:F3:FC:21:80:2E:2D:68:52:E9:7F:FA:69:9F:07:74:9D:41:37:A9:5F:98:30`
- 无冒号小写：`d292c71cea0c5c728e7cf3fc21802e2d6852e97ffa699f07749d4137a95f9830`
- 签名方案：APK Signature Scheme v2（未启用 v1/v3）

该证书**不是**官方 Monica 的签名证书。校验命令示例：

```bash
shasum -a 256 Monica-Android-*.APK
apksigner verify --verbose --print-certs Monica-Android-*.APK
aapt2 dump badging Monica-Android-*.APK | grep -E '^package:|native-code'
```

### 安装与从官方迁移（仅本地库）

1. 在官方 Monica（`takagi.ru.monica`）中为本地库设置主密码，导出**加密备份**并确认备份文件已保存、可用于恢复。保留官方安装，直到 fork 上的迁移验证完成。
2. 由于本 fork 与官方使用相同包名但不同签名，Android 不允许覆盖安装。先卸载官方 Monica，再安装对应 ABI 的 fork APK。官方卸载会清除本地库数据、系统 Autofill 服务选择及本机设置。
3. 在 fork 中设置与官方相同的主密码，导入加密备份；确认旧记录、搜索、单条密码读取和新建记录正常。
4. 重新选择系统 Autofill 服务（如使用），然后在「设置 → 密码桥」中启用密码桥、按包名添加允许的输入法并核对签名证书指纹；输入法客户端需单独安装。
5. v1 只迁移和读取本地密码库；KeePass/MDBX/Bitwarden 数据不在本次范围，不应声称已迁移。

> 以上迁移步骤尚未在真机执行验收，仅作为操作说明，不代表已经通过。

### 权限、自动备份与安全边界

- **INTERNET 继承**：`android.permission.INTERNET` 由 Monica 主清单继承，`:bridge` 进程与主应用共用 UID 与权限。bridge 实现本身不发起网络请求，v1 仅读取本地库。
- **自动恢复关闭**：`android:allowBackup="false"` 沿用上游配置，Android 自动备份与自动恢复均关闭。卸载、换机或回滚时不会自动恢复本地库；必须手动导出/导入加密备份。密码桥的白名单、配对与身份密钥属于应用私有数据，卸载后需重新配置与配对。
- **调用方校验**：服务不声明自定义权限，`MonicaImeBridgeService` 导出的 BIND 入口在每次调用时按调用方 UID、包名与签名证书校验；每次敏感授权还要求用户确认与独立认证（API 30+ 为强生物或设备凭据；API 26–29 在无强生物时可用主密码）。设置页修改需要设备认证。
- **认证行为**：API 30+ 必须完成平台认证（强生物或设备凭据），不提供主密码回退；API 26–29 在强生物可用时先完成强生物，失败或不可用时保留主密码回退；无安全锁屏或未设置主密码时密码桥不可用。完整矩阵见 [README](https://github.com/Iksutuy/Monica/blob/V1.0.335-imebridge.1/docs/ime-bridge/README.md)。

### 验证状态

- GitHub Actions run [51790078574](https://github.com/Iksutuy/Monica/actions/runs/51790078574) 中：`Compile and run IME bridge unit tests`、`IME regression unit tests`、`Compile imeBridge variant`、`Assemble debug APK`、`Lint debug` 均成功；`Build and verify signed imeBridge APK` 的构建与 artifact 上传步骤成功，但 `Verify APK certificate SHA-256` 步骤以退出码 1 结束，导致该 run 总体结论为 `failure`。该步骤失败原因未在日志中给出；本预发布**不声称该 CI run 全绿**，也没有在本次发布中修改该 CI 工作流。
- 发布前独立校验：对下载的 artifact 中两个 APK 执行 `apksigner verify --verbose --print-certs`，两者均 `Verifies`，证书 SHA-256 均为 `d292c71cea0c5c728e7cf3fc21802e2d6852e97ffa699f07749d4137a95f9830`，与预期一致。
- **未运行/未验证**：真机或模拟器认证矩阵；`MonicaImeBridgeServiceTest` 仪器测试（尚未落地）；真实 BiometricPrompt/Keystore 认证成功路径；真实本地库导出 → 卸载官方 → 安装 fork → 导入迁移；真机已安装 IME 可见性/证书解析；配对撤销联动；Autofill 服务重选。README 中“未验证范围”的其余项目仍然有效，不宣称已通过真机验收。

### 回滚与卸载风险

- 卸载本 fork 会删除本地密码库、密码桥白名单、配对记录与身份密钥；由于自动恢复关闭，没有系统级恢复途径。请在卸载前导出加密备份。
- 回滚到官方 Monica：先在 fork 中导出加密备份，卸载 fork，安装官方同包名 APK，再导入备份。官方无法覆盖安装 fork（签名不同）；官方版本不包含密码桥，原配对关系不可复用，Autofill 服务与密码桥设置需重新配置。回滚流程同样未在真机验收。
- 由同一 fork 签名密钥签名的后续 fork 版本可覆盖安装；若签名密钥变更或与官方互转，必须卸载，数据会清除。
- 官方加密备份与 fork 的导入兼容性沿用同一代码基线，但真实迁移未验证；请先确认备份可恢复再卸载官方。

### 已知限制

- v1 仅支持本地密码库；KeePass/MDBX/Bitwarden 等来源不支持。
- 仅提供 `arm64-v8a` 与 `armeabi-v7a` 两个 ABI，不提供 x86/x86_64 或 universal APK。
- 无真机/模拟器验证；仪器测试未运行。OEM 生物识别、Keystore 密钥丢失/重建、设备凭据回退、屏幕锁定与后台生命周期等场景未验收。
- 密码桥配对文件由主进程与 `:bridge` 共享，采用原子替换、最后写入者胜出，无跨进程互斥锁；allowlist/配置变更会撤销全部会话（v1 设计）。
- 已冻结协议要求 confirm 错误（含限速）仍带签名；未知 handshakeId 的签名成本受每调用方速率限制，但仍有 1 次签名成本的残余风险。
- 部分新增 locale 翻译尚未人工校对；`values-b+lzh` 因既有测试约束暂为英文结构回退。
- 本预发布不修复 CI 证书校验步骤的失败；该 CI 步骤需后续单独处理。
- 本 fork 未启用仓库 Issues；不提供官方支持渠道。请自行评估使用风险。

### 许可证与源码

- Monica 主工程采用 GPL-3.0（见仓库根 `LICENSE`）。本 fork 保留原始版权与许可证；对外分发修改版本时需遵守 GPL-3.0 的源码提供义务。本预发布对应源码见本仓库 tag `V1.0.335-imebridge.1`。
- `libs/monica-bridge-api` 采用 MIT（见子模块 `LICENSE`/`README.md`），固定 commit `8caa6f4382d389f0bd783581818b72c404085087`。
- 本 fork 与 Monica 上游无隶属或背书关系；“Monica”名称仅用于说明本构建基于 Monica 修改。
- 本次发布不修改 Fcitx 端或协议 API 仓库。

## English

### Unofficial pre-release

This is an **unofficial pre-release** and a GPL-3.0 modified build of Monica Android. It is not an official Monica release and is not affiliated with or endorsed by the Monica project. Do not report issues with this build to the official Monica repository or channels.

It uses the same package name as official Monica (`takagi.ru.monica`) but a **different signing certificate**, so it cannot be installed over the official app. You must uninstall the official app first, which deletes local app data. **Export an encrypted backup first and keep the official app installed until you have verified the migration.**

### Version and source

| Item | Value |
| --- | --- |
| Base | Monica Android 1.0.335, tag `V1.0.335-26121712-02` (`284bb68`) |
| Branch | `feat/ime-bridge` |
| Build commit | `dea1f8e66e11465b7431cf869196dd80bc19f920` |
| Build run | GitHub Actions run [51790078574](https://github.com/Iksutuy/Monica/actions/runs/51790078574), artifact `17851257303` |
| Pre-release tag | `V1.0.335-imebridge.1` (documentation changes only on top of `dea1f8e`) |
| Package / version | `takagi.ru.monica` / `1.0.335-26122512-01` (versionCode 12) |
| ABI | `arm64-v8a`, `armeabi-v7a` |
| Bridge protocol submodule | `libs/monica-bridge-api` at `8caa6f4382d389f0bd783581818b72c404085087` (MIT) |

This pre-release ships only the Monica fork APK. It does not include a Fcitx client APK and does not modify the Fcitx or protocol API repositories.

### What is included

- An IME password bridge in Monica Android: `MonicaImeBridgeService` and `MonicaBridgeAuthActivity` run in a dedicated `:bridge` process. A new "Password bridge" settings entry provides the enable switch, an allowlist of IMEs, and a list/revoke view for paired clients.
- After explicit user approval and device authentication, an allowlisted IME can search local password metadata and request a single password. The bridge authenticates independently; it does not check the main app or IME unlock state.
- v1 supports **only the local Monica password vault** (Room projection). KeePass, MDBX, Bitwarden and other external sources are deferred and are not faked.
- Protocol details follow the `libs/monica-bridge-api` AIDL and `BridgeCanonicalizer` contract pinned at the commit above. The protocol repository is not modified by this fork.
- See [docs/ime-bridge/README.md](https://github.com/Iksutuy/Monica/blob/V1.0.335-imebridge.1/docs/ime-bridge/README.md) for the authentication matrix, security invariants and review items.

### Downloads and verification

| File | ABI | Size | SHA-256 |
| --- | --- | --- | --- |
| `Monica-Android-arm64-v8a-1.0.335-26122512-01.APK` | arm64-v8a | 42,241,140 bytes | `e885aea6832c106dbec9c3c7805876fdebc867d44209337a89adf73b49f2d9aa` |
| `Monica-Android-armeabi-v7a-1.0.335-26122512-01.APK` | armeabi-v7a | 39,159,532 bytes | `8c6cb2ee2fa8c777334791cbc285efd6a1cef6e70034ce1b30b2b0b9f5d9c3fb` |

Both APKs are signed with the fork-specific key (alias `monica-imebridge`):

- Certificate subject: `CN=Monica IME Bridge Fork, OU=Development, O=Iksutuy, L=Local, ST=Local, C=CN`
- Certificate SHA-256: `D2:92:C7:1C:EA:0C:5C:72:8E:7C:F3:FC:21:80:2E:2D:68:52:E9:7F:FA:69:9F:07:74:9D:41:37:A9:5F:98:30`
- Lowercase, no colons: `d292c71cea0c5c728e7cf3fc21802e2d6852e97ffa699f07749d4137a95f9830`
- Signature scheme: APK Signature Scheme v2 (v1/v3 not enabled)

This is **not** the official Monica signing certificate.

### Install and migration from the official app (local vault only)

1. In official Monica (`takagi.ru.monica`), set a master password for the local vault, export an **encrypted backup**, and confirm the backup file is saved and usable. Keep the official app installed until migration is verified.
2. Because the fork has the same package name but a different signature, Android will not install it over the official app. Uninstall official Monica first, then install the fork APK for your device ABI. Uninstalling removes local vault data, the system Autofill service selection, and app settings.
3. In the fork, set the same master password and import the encrypted backup. Verify old entries, search, single-password reveal, and creating new entries.
4. Re-select the system Autofill service if needed, then enable the bridge in Settings → Password bridge, add allowed IMEs by package name, and check the signing certificate fingerprint. The IME client must be installed separately.
5. v1 migrates and reads only the local password vault. KeePass/MDBX/Bitwarden data is out of scope and must not be claimed as migrated.

> These migration steps have not been verified on a physical device; they are instructions only.

### Permissions, backup behavior and security boundaries

- **INTERNET permission**: `android.permission.INTERNET` is inherited from the Monica main manifest; the `:bridge` process shares the app UID and permissions. The bridge implementation itself makes no network calls and reads only the local vault in v1.
- **Auto restore disabled**: `android:allowBackup="false"` is inherited from upstream. Android auto backup and auto restore are both disabled. Uninstalling, changing devices, or rolling back will not restore the local vault automatically; export/import an encrypted backup manually. Bridge allowlist, pairing and identity keys are app-private and must be reconfigured and re-paired after uninstall.
- **Caller checks**: the service declares no custom permission. Its exported BIND entry validates caller UID, package name and signing certificate on every call; sensitive approvals additionally require user confirmation and device authentication. Settings changes also require device authentication.
- **Authentication**: On API 30+, platform authentication (strong biometric or device credential) is required and there is no master-password fallback. On API 26–29, strong biometric is required when available; master-password fallback remains when it fails or is unavailable. Without a secure lock screen or a vault master password, the bridge is unavailable. See the [README](https://github.com/Iksutuy/Monica/blob/V1.0.335-imebridge.1/docs/ime-bridge/README.md) for the full matrix.

### Verification status

- In Actions run [51790078574](https://github.com/Iksutuy/Monica/actions/runs/51790078574), `Compile and run IME bridge unit tests`, `IME regression unit tests`, `Compile imeBridge variant`, `Assemble debug APK` and `Lint debug` succeeded. The build and artifact upload in `Build and verify signed imeBridge APK` succeeded, but the `Verify APK certificate SHA-256` step exited with code 1, so the overall run conclusion is `failure`. The reason for that step failure was not shown in its log. This pre-release does **not** claim the CI run is green, and the workflow was not changed by this release.
- Before publishing, both APKs from the artifact were independently verified with `apksigner verify --verbose --print-certs`: both `Verifies`, and both certificate SHA-256 digests match `d292c71cea0c5c728e7cf3fc21802e2d6852e97ffa699f07749d4137a95f9830`.
- **Not run / not verified**: real-device or emulator authentication matrix; instrumented `MonicaImeBridgeServiceTest` (not yet landed); real BiometricPrompt/Keystore success path; real export → uninstall official → install fork → import migration; real installed IME discovery/certificate parsing; pairing revocation linkage; Autofill reselection. The remaining items under “Unverified scope” in the README still apply; no device acceptance is claimed.

### Rollback and uninstall risks

- Uninstalling the fork deletes the local password vault, bridge allowlist, pairing records and identity keys. With auto restore disabled there is no system-level recovery path. Export an encrypted backup before uninstalling.
- Rolling back to official Monica: export an encrypted backup from the fork, uninstall the fork, install the official APK with the same package name, then import the backup. The official app cannot install over the fork (signature mismatch); it does not include the password bridge, existing pairings cannot be reused, and Autofill and bridge settings must be reconfigured. The rollback flow is also unverified on a physical device.
- Later fork builds signed with the same key can be installed over this build. If the signing key changes, or when switching between official and fork builds, uninstall is required and data is deleted.
- The official encrypted backup and fork import share the same code base, but a real migration has not been verified. Confirm the backup can be restored before uninstalling the official app.

### Known limitations

- v1 supports the local password vault only; KeePass/MDBX/Bitwarden sources are not supported.
- Only `arm64-v8a` and `armeabi-v7a` are provided; no x86/x86_64 or universal APK.
- No real-device/emulator verification; instrumented tests have not run. OEM biometrics, Keystore loss/rebuild, device-credential fallback, screen lock and background lifecycle scenarios are unverified.
- The bridge pairing file is shared between the main process and `:bridge` using atomic replacement and last-writer-wins, with no cross-process mutex. Allowlist/config changes revoke all sessions (v1 design).
- The frozen protocol requires confirm errors (including rate limits) to be signed; unknown-handshake signing cost is rate-limited per caller but retains a residual one-signature cost.
- Some new locale translations have not been proofread; `values-b+lzh` falls back to the English structure because of existing test constraints.
- This pre-release does not fix the failing CI certificate-verification step; that CI step needs separate follow-up.
- The fork has repository Issues disabled and provides no official support channel. Evaluate the risks yourself.

### License and source

- Monica main project is GPL-3.0 (see repository root `LICENSE`). This fork retains the original copyright and license; redistributing modified versions requires complying with GPL-3.0 source-availability obligations. The source for this pre-release is the repository at tag `V1.0.335-imebridge.1`.
- `libs/monica-bridge-api` is MIT (see the submodule's `LICENSE`/`README.md`) and is pinned to `8caa6f4382d389f0bd783581818b72c404085087`.
- This fork is not affiliated with or endorsed by the Monica upstream; the “Monica” name is used only to identify the base project.
- This release does not modify the Fcitx client or protocol API repositories.
