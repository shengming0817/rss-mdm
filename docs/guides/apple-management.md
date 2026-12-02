# Apple 原生注册、命令与 Profile 管理

原生采集在设备请求中持久记录签入，由后台逐项准备和恢复；新触发的采集可在后续签入下发。
积压期间保留进行中的策略扫描，并合并为一个最新待处理签入，不补跑全部历史签入。
重启从已提交进度继续；当前回执和实际投递仍即时校验授权与注册身份。

Rust 服务端支持设备和用户通道，使用外部 step-ca v0.30.2 完成 SCEP 签发。原生命令、查询、回执和多 payload Profile 复用Device、Software、Policy 配置、Registration 及 Inventory 采集 owner。DDM 的声明发布与状态证据由 Apple 原生 owner 持有；账户驱动注册和 ADE 使用独立组织授权，ADE 同步与分配状态不代表设备已经完成注册。受控 T2 不代替真实 Apple 组织、APNs 和 Mac 验收，T3 证据另行登记。

## 启用意图与材料就绪

完整部署为 Apple 配置公开 HTTPS origin，可与其它能力共享域名和端口。Nginx 终止 TLS/mTLS，Rust 校验受信网关提供的证书证据及业务权限。可以先保存通道配置，APNs/Profile 版本暂为空；此时管理面正常运行，Apple 显示 waiting 及缺失原因。TLS、设备信任、SCEP webhook 或材料无效时状态为 degraded，相关设备操作拒绝，不能通过省略证书验证获得 ready。

复用现有材料申请、导入、选择与撤销 API。选择后由原 owner 在操作中加载该租户的当前材料，通过当前 revision 与通道状态确认实际生效。进程健康、Apple 就绪、真实 APNs 唤醒和 Mac 管理成功是不同证据。部署不包含旧端口兼容、迁移或升级流程。

## 注册与凭据

### 首次注册的证书信任

公开 HTTPS、Profile 的 CMS 签名、SCEP 设备身份和 APNs 各自验证证书用途与信任链。
公网 HTTPS 证书有效，不表示任意 Profile 签名也受设备信任。面向未预置信任的设备，
Profile 签名材料须能链到设备内置的可信根，并携带完整中间链；通过原 Profile 材料接口
导入并选择版本，后续业务操作由原 owner 加载该租户当前材料。`apple_material_roots` 只控制服务端接受哪些材料，
不会为设备建立信任，不能通过添加测试根把部署验收判为通过。

可以按 [Apple 的签名示例](https://developer.apple.com/library/archive/documentation/NetworkingInternet/Conceptual/iPhoneOTAConfiguration/profile-service/profile-service.html)
使用公开可信的服务器证书签署 Profile，仍须独立验证 CMS、私钥匹配、完整链和实际 Mac 接纳。
若与 HTTPS 使用同一证书，网关续期不会自动替换已导入的 Profile 材料：续期时同时发布新的
Profile 材料版本，并通过原 owner 核对当前版本及到期告警。设备 CA 与 APNs 继续走自己的轮换流程，
不以重建 CA 或重新注册代替材料续期。

首次注册验收先移除旧 MDM 和测试者手工建立的私有 CA 信任，确认公开 HTTPS 仍通过系统校验、
测试 CA 不再受信任；随后下载当前签名 Profile，确认系统未显示 `Not Verified`，再完成
SCEP、Authenticate、TokenUpdate 和实际命令。注册成功后由受管 CA Profile 安装的设备信任
与手工导入分开记录。企业私有 HTTPS 的根与中间链须按
[Apple 的首次信任分发要求](https://developer.apple.com/documentation/devicemanagement/managing-certificates-for-device-management-services-and-devices)
受控交付，不能把普通用户手工设置“始终信任”作为公网生产部署步骤。

管理员在线登录并拥有目标设备的 `enrollment` 权限后，调用 `POST /api/v1/tenants/{tenant}/enrollments`，提交 `deviceId`、`source:"mdm.apple"`、256 位随机 `password`，以及非零 UUID `Idempotency-Key`。返回 HTTP 200 的 pending 授权。注册生命周期管理入口统一使用 V1；Windows 原生注册使用 `mdm.windows`，不接受请求 `channel`。

设备通过 HTTPS `POST /api/v1/enrollments/{id}/profile` 提交 `{"password":"…"}` 下载附带 CMS 签名的 mobileconfig；响应不缓存。口令和配置只交付给授权设备。Profile 配置 RSA 2048 SCEP 身份、设备范围、AccessRights 8191、生产 APNs topic、CheckOutWhenRemoved，以及 `per-user-connections`、`bootstraptoken` capability；`SignMessage=false`，管理传输必须使用原生 mTLS。UserAuthenticate 在已绑定 mTLS 身份下返回空 DigestChallenge；不接收目录密码或建立业务账户身份。服务端保存设备实际安装 profile 的权限；后来启用 Agent 安装配置不会增加已有设备权限，也不会使其原生身份失效。缺少查询或安装权限时，策略返回 missing_native_rights，需通过正常注册流程取得用户/系统授权。

SCEP challenge 在返回 allow 前提交唯一消费事实，绑定 enrollment、签发 attempt、事务 ID、CSR 摘要、公钥和配置身份。相同请求重试也被拒绝。通知丢失时，首次携带匹配有效证书的 Authenticate 可完成绑定；签发响应丢失不能重新签发，须由原管理员 resume，换口令后重新下载 Profile。新 attempt 使用新密钥；活跃已消费公钥不能跨 attempt 复用。

CN 为 enrollment UUID 的 32 位小写 hex 与 attempt UUID 的 32 位小写 hex 直接拼接，长度 64。证书只接受专用 issuer、完整身份绑定、clientAuth EKU、digitalSignature、非 CA、无 SAN 和不超过 90 日的有效期。设备先进入 pending_token；TokenUpdate 验证 topic、UDID 并保存 token/PushMagic 后才允许管理投递。CheckOut、管理员撤销和换代均停用旧设备身份；旧证书、旧 source/epoch 或旧代际不能承接新任务。

## Managed Apple Account 账户驱动设备注册

## ADE 组织注册

ADE 面向企业所有、分配到指定 Apple MDM server 的 Mac，产品 MDM 能力基线为 macOS 15+；账户驱动注册协议从 macOS 14 起可用，不因此承诺 macOS 14 的产品 MDM。首批真机验收以 Apple silicon 为主；Intel 按 Apple 客户端支持和组织分配资格确认。控制台由后续前端任务消费 API。

组织身份共用 `/api/v1/tenants/{tenant}/apple/organizations`，响应为 `id`、可空 `accountEnrollment` 和可空 `ade`。账户驱动设置归 `/organizations/{id}/account-enrollment`，ADE 设置归 `/organizations/{id}/ade`。旧组织管理写入口直接替换；发现和设备原生协议入口保持实际协议语义。

管理员需要 `registration_configuration_write`，查询需要 `registration_configuration_read`；写入带 UUID `Idempotency-Key`，浏览器 Cookie 调用同时带 CSRF 和 Origin。ADE 操作步骤：

1. `PUT /api/v1/tenants/{tenant}/apple/organizations/{id}/ade/configuration`，正文为 `expectedRevision`、`enabled`、Apple `serverUuid`、`orgId` 和 `rotateKey`。新组织 `expectedRevision=0`；组织与 server 身份建成后不能修改。公钥与私钥由服务端独立生成，私钥绑定租户/组织/密钥版本加密保存。
2. `GET .../ade/public-key` 下载 PEM 公钥证书，上传到 Apple Business Manager / Apple School Manager 的对应 MDM server；随后从 Apple 下载加密 server token。
3. `POST .../ade/operations` 提交 `{"kind":"token","expectedRevision":1,"p7m":"<原始 S/MIME 文件的 base64>"}`。服务端解密后检查到期，并读取 Apple `/account` 核对 server 与组织；导入不保存或返回明文凭据。轮换通过同一操作更新 token；公钥变更用 `rotateKey=true`，重新上传公钥、下载并导入新 token。不要替换其他组织的 token。
4. `{"kind":"sync","full":true}` 触发全量同步；后台每半小时执行增量同步。失效 cursor 自动重建全量快照，分页结束前不改变已发布目录，缺席删除仅由完整全量快照证明。`GET .../ade/devices?after=<nextCursor>` 读取每页至多 100 条；同步新鲜度上限为七天。
5. `{"kind":"profile","id":"<UUID>","expectedRevision":0,"configuration":{"name":"Corporate Mac","mandatory":true,"removable":false,"skip":["AppleID","Intelligence"]}}` 定义 Apple 注册配置。更新带当前 revision；`GET .../ade/profiles` 返回本地 revision 和远端 UUID。本期仅开放 mandatory、removable 与 macOS 15 已支持的 Setup Assistant pane，锁定移除必须 mandatory；不等待 DeviceConfigured，不开启 AutoAdvance、Platform SSO 或强制升级。
6. `{"kind":"assign","profile":"<本地 UUID>","revision":1,"devices":["<serial>"]}` 分配；`{"kind":"clear","devices":["<serial>"]}` 取消配置。每次最多 1000 台。取消配置不将设备从 Apple 组织释放，也不撤销已绑定设备证书；注册退役由现有设备生命周期操作完成。

操作入口返回提交回执，`GET .../ade/operations/{operationId}` 读取真实执行结果；重复 Idempotency-Key 必须保持同一主体与正文。组织内外部操作串行执行，`unknown` 禁止盲目再次发送。未知 profile 创建结果需要管理员取得对应远端 UUID，以 `{"kind":"resolve","operation":"<原操作 UUID>","remoteProfile":"<Apple UUID>"}` 只读查询并核对冻结配置；Apple API 没有完整 profile 列表，不能自动猜测 UUID。未知 assign/clear 用 `{"kind":"reconcile","operation":"<原操作 UUID>"}` 查询全部原设备的真实 profile 分配，缺少设备观测时保留未知；完整查询确认结果不一致时，记录原操作失败并发布实际分配，允许管理员重新提交。逐设备 `THROTTLED` 按 Apple 的 `retry_after_seconds` 延时，只重试被节流的设备，保留已成功回执。HTTP 401 刷新 session 一次，持续拒绝标记 token invalid；网络中断和不完整写回执保留未知。

Setup Assistant 下载 URL 由服务端生成，接收 Apple 制造商证书链验证后的 CMS MachineInfo，并核对序列号、UDID、macOS 版本、组织目录与当前 profile 分配。已签字典不提供一次性 nonce，因此签名不等于新鲜性；它只启动五分钟、绑定固定 challenge/CSR/设备身份的现有注册。目录陈旧、取消分配、配置变更、禁用或 token 失效会拒绝未完成注册的后续证书准入。成功绑定之后沿用同一设备/注册/世代、SCEP、mTLS、TokenUpdate 与续期，不消费个人 quota，也不把管理员会话冒充设备主体。

当前 Apple T2 尚未重建，本地协议、持久化与恢复缺少现行 T2 证明。T3 必须另行记录真实 Apple 组织/server、公钥和 token、可重置 Mac 的采购/Configurator 加入来源、macOS/机型、完整 Setup Assistant、SCEP/mTLS/TokenUpdate、后台同步与轮换、mandatory/removal/skip 实际行为。无现成 ADE 资格的 Mac 可以在 Apple 支持条件下用 iPhone Apple Configurator 加入组织：Mac 需 Apple silicon 或 T2、macOS 12.0.1+，iPhone iOS 16+，抹除后停在地区选择阶段；还须核对三十天 provisional release 例外。此次未取得真实组织/token/Mac，T3 尚未验收，不能据 T2 宣称真实 ADE 注册成功。

协议来源：[Apple ADE 认证](https://developer.apple.com/documentation/devicemanagement/authenticating-for-automated-device-enrollment)、[MachineInfo](https://developer.apple.com/documentation/devicemanagement/machineinfo)、[Setup Assistant keys](https://developer.apple.com/documentation/devicemanagement/skipkeys)，以及 NanoDEP `tokenpki/parse.go`、`client/auth.go`、`sync/syncer.go` 固定提交 `f3eedc15d92933b1e793f60001141299e1791f23`。制造商根直接来自 Apple 证书发布站点，溯源见证书 fixtures。

macOS 14 及以上可在系统设置中用 Managed Apple Account 注册组织设备。浏览器控制台另行实施；服务端提供发现、最小认证桥和管理 API。只提供 `mdm-adde`，不提供个人 BYOD User Enrollment。组织域名须将 `/.well-known/com.apple.remotemanagement` 的请求转送到产品浏览器 HTTPS origin；发现请求包含 `user-identifier` 和 `model-family=Mac`。

在 Apple 材料应用 API 的 `accountAlias` 中将组织使用的签名键名绑定到已选择的 `managed_account` 材料版本。RSA 私钥由 Apple 材料 owner 加密保存，对应 Apple 组织登记的公钥，与 Profile/APNs 材料分别管理。管理员从 Apple AccountDetail 取得真正的 `server_uuid` 后，用 `registration_configuration_write` 权限配置 `PUT /api/v1/tenants/{tenant}/apple/organizations/{id}/account-enrollment`：`expectedRevision`（首次 0）、`domain`、`serverUuid`、`signingKey`、`enabled`。再用同一权限配置 `PUT .../organizations/{id}/account-enrollment/accounts/{managed-account}`，提交 `expectedRevision`、`principalId`、`instanceId`、`enabled`。写入要求非零 UUID `Idempotency-Key`，更新采用预期版本；同一请求可重放。账户及域名规范为 ASCII、小写，账户本地部分支持字母数字与 `._+-`。映射必须属于当前 Identity 实例和组织域名。`registration_configuration_read` 可通过分页 `GET .../organizations` 查看组织摘要；`GET .../organizations/{id}/account-enrollment` 读取配置，`GET .../organizations/{id}/account-enrollment/accounts` 分页读取映射，追加 `/{managed-account}` 读取独立映射详情；`externalOrganizationVerification=not_observed` 表示外部组织配置尚未验收。

Apple 的签名 CMS 请求只证明载荷完整性，不作为设备认证或组织授权。首次请求获得 `401` 与 `apple-as-web` 认证地址；认证桥复用 RSS Identity 登录、联合身份和 CSRF 验证。登录人必须与管理员设置的组织账户映射完全一致。认证成功通过 `308` 返回 Apple 原生登录回调和随机 bearer；同一授权可重放。随后同一签名请求携带 bearer 取得固定签名 Profile，使用 `EnrollmentMode=ADDE`、`AssignedManagedAppleID`、`com.apple.mdm.token` 和设备范围。该 Profile 的 SCEP、证书绑定、首次 Authenticate 和 TokenUpdate 沿用共同注册生命周期；注册归属真实 RSS 用户，占用其 macOS MDM 额度。

浏览器流程和未完成注册各有 300 秒期限。进行中的流程不配置续命入口，过期后重新从系统发起。bearer 的持续授权由原 Identity 会话的当前有效性决定，不单独延长会话。账户注册的用户通道每次请求都同时验证当前设备证书、bearer、组织/账户版本和原 Identity 会话；设备通道使用设备证书。登出、停用或会话失效后，用户通道返回新的认证地址，登录后在同一 enrollment/registration 上轮换授权，不增加额度。撤销组织映射或注册后旧授权不能继续使用。密码式 Profile 下载或 resume 不接受账户注册。进度仅报告服务端观察到的证书、首次 check-in、TokenUpdate 和重新认证需求；不声明已观察到系统确认。

原生 `GetToken` 只接受 `TokenServiceType=com.apple.maid`，返回由组织密钥签名的 RS256 JWT，issuer 使用 Apple 指定的服务器 UUID。其有效性还依赖真实 Apple 组织的公钥登记与配置；本地 API 成功不证明 Apple 接受。账户驱动注册的相关 T2 当前尚未重建；真实组织和 Mac 验收由独立后续任务持有。

## 用户通道与 Bootstrap Token

原生用户 GUID 绑定当前租户、设备注册及世代，共用设备身份凭据。UserAuthenticate 不授予资源权限；用户 TokenUpdate 分别保存加密 token/PushMagic、revision、租约与失效状态。operation 的 `target` 为 `{"kind":"user","userId":"规范小写非零 UUID"}`。设备前提只从设备通道查询，实际用户命令、回执和 ProfileList 只在该用户通道关联。每个通道的 410 只停用该通道；设备 token 失效后，已取得设备前提的用户命令仍可收发。设备 CheckOut/撤销/换代统一退役所有通道、Profile history 和 Bootstrap 材料。

GetBootstrapToken/SetBootstrapToken 由已绑定的设备证书认证，只有同一 deviceId 下已接受的原生证据明确确认监督、ADE 及 device enrollment 后可使用；缺失证据返回 Unsupported。没有 token 时 GET 成功但省略 BootstrapToken，SET 缺失或零长度 token 清除 escrow。材料按租户、注册身份、用途及 revision 加密，响应禁止缓存。此接口不把 token、UserID 或 AuthToken 变成浏览器业务授权。

## 采集

Apple 采集通过普通 Resource 的 `native_collection` 模板发布、由 Policy 精确绑定版本。可以从官方蓝图实例化租户模板，再编辑字段和映射；周期执行、启用和显式重执行沿用既有 Policy 路径，见[资产采集](assets.md)。固定的采集 POST 入口已移除。

设备 `/mdm` Idle 获取模板声明的 DeviceInformation 或 InstalledApplicationList 查询。只有准确关联的 CommandUUID 和当前身份才能封存结果。查询 `GET /api/v1/tenants/{tenant}/devices/{id}/collections/{run}` 需要 `inventory_read`，呈现每字段质量、服务端接收时间和真实 Observation 投递状态，Apple 字段没有伪造的 SyncML 数字状态。省略 `scope` 时读取设备范围；用户范围传入 URL 编码的 scope JSON，例如 `{"kind":"apple_user","identity":"规范小写非零 UUID"}`。历史用户范围读取不要求通道当前有效，仍检查当前读取权限；范围选择与规则契约见[资产采集](assets.md#macos-agent-声明式采集)。

采集结果经既有 Observation/Inventory 投影；完整快照只影响该定义选中的字段。失败、缺失或非法字段保留最后已知值，合法部分结果可更新对应字段，质量由 CollectionRun 单独呈现；不拼接旧值伪造新 Snapshot，不引入字段 TTL。纯超时且没有字段结果只记录失败 run，不制造 Observation 报告。

## 原生操作与 Profile

设备控制使用 `POST /api/v1/tenants/{tenant}/devices/{id}/operations`，只接受固定 `restart`、`lock`、`wipe`；请求形状、确认与平台条件见[设备操作](device-operations.md)。此入口不接受 `inputVersion`、`target`、`task` 或任意 Apple 命令。资产采集由 CollectionRun 持有；Profile 与 DDM 配置通过 Resource 的 NativeConfiguration 内容和 Policy 持有。

经典 Apple Profile 的根 `PayloadIdentifier` 归属于同一租户、同一用户或设备通道的一条 Policy。发布该 Policy 的新版本时沿用原标识，设备收到 `InstallProfile` 后直接替换已装版本。另一条 Policy 重复使用同一标识会在发布时收到冲突，即使两条 Policy 的目标设备暂时没有重叠。配置为移除的 Policy 禁用后，设备按 `Identifier` 卸载实际安装的 Profile。

原生字段显式保留 plist 类型：`string`、`boolean`、十进制字符串 `integer`、`unsigned`、`real`、`date`、Base64 `data`、`array` 和 `dictionary`。`RunScript` 返回 Unsupported；原生操作不会转成 Agent 脚本。平台合同来自固定 Apple release 和 macOS 15 起的必要历史定义，实际 OS、硬件、监督、注册方式、通道及安装的 AccessRights 由认证设备证据判定。设备先回答原生前提查询，服务端不会采用浏览器提交的可信平台事实。

既有历史操作保留查询、应用/PKG、安全、账户、控制、设置和 OS 更新的原生结果；历史可读不表示设备控制入口仍能创建这些命令。查询完成可结束共同命令，但报告的 Unknown、安装中或拒绝仍是设备数据；ACK 仅证明接收。待重启、用户延后、错误及 Unknown 单独呈现，不能据此宣布安装、更新或合规成功。详细原生结果读取同时要求 operation_read 和原操作权限；目录只显示摘要。PKG 原生命令不建立固定 Agent 准入，后者继续由既有安装策略与软件 owner 负责。

Resource 的 NativeConfiguration `apply` 使用 `request.kind:"install_profile"` 和 `profile`，其中根及每个 payload 分别指定原生 identifier/UUID、metadata、schema 路径与 fields；Policy 的移除内容由同一 Resource 的 `remove` 提供，使用 `request.kind:"remove_profile"`、identifier 和拥有的 UUID。完整输入见 [Profile 类型](../../crates/apple-mdm/src/native/profiles.rs)。`PayloadVersion=1` 属于 Apple 格式；Policy 冻结 Resource 版本，设备控制不接受内容版本参数。编译器决定 System/User scope，拒绝重复身份、单实例冲突和无效同 Profile 证书引用；客户端不能覆盖这些编译器字段。

同一注册身份及通道内的 identifier 串行。已发出的未知副作用继续占有 guards；取消、超时或错误回执本身不释放它们。Profile owner 加密保存完整派发 manifest；替换或移除必须经当前、关联、接受的 ProfileList 证据确认。安装观测同时比较根和全部 payload 的 type/identifier/UUID/version；缺失、加密或不完整清单不证明替换完成。同一操作的接受 Error 后，完整清单证明安装目标确实缺席，或精确证明待移除的旧安装及全部 payload 仍在，才终结为 rejected 并退休该次失败预留；旧安装所有权继续保留。旧设备身份、旧尝试、晚到或越权回执不能覆盖新所有权。

| 证据 | 含义 |
| --- | --- |
| 事务受理和 outbox 保存 | queued |
| 内部发布完成 | published |
| APNs 200 | 接受唤醒，不推进命令 |
| 精确关联 ACK | received |
| NotNow | 延迟重投同一 UUID 和不可变请求 |
| Profile Error / CommandFormatError | 保留未知副作用，独立查询存在性 |
| 完整且接受的 ProfileList 匹配 | applied，仅证明原生对象存在性 |
| Error 后完整反向证据 | rejected，仅释放本次失败预留，保留旧安装 guards |

不重投已发送且结果未知的变更；只读恢复复用现有 attempt 流并有次数与期限上限。只读观测查询的错误不证明原变更被拒绝，仍保留其不确定性。Profile 存在、OS 设置效果及合规分别记录，`effect:"unknown"` 不证明防火墙或其他设置已生效。结果沿原操作坐标查询；Policy 子命令的取消与移除由 Policy owner 驱动。设备控制的取消和重新批准沿用[设备操作](device-operations.md)的 requestId 与 expectedRevision 契约。

APNs 使用证书认证 HTTPS/HTTP2，token revision 和持久唤醒 lease 隔离过期回执。410 使对应当前 token 回到 pending_token；旧 revision 的 410 不撤销新 token。429 和网络失败按 30、60、120 秒递增退避，5xx 至少等待 900 秒，均封顶 960 秒，不改变命令结果。按闭合 APNs reason 判定 token 失效、配置拒绝或暂时故障；未知/畸形响应可重试，配置拒绝暂停当前 token revision/APNs 证书组合；TokenUpdate 或选择有效的新 APNs 材料后，后续操作使用对应传输恢复。失效授权的采集会延后检查，不能持续占据有界队列前页。

APNs 唤醒在持久 lease 的授权事务完成时取得发送资格。已领取或已被 APNs 接受的提示可能在撤销后才到达；提示本身不包含业务命令，后续设备请求仍必须通过当前注册、代际、来源及操作授权校验。

## DDM 声明与状态

Resource 的 NativeConfiguration `apply` / `remove` 中，Apple 请求为 `{"kind":"declarations","declarations":[…],"assets":[…]}`；两个数组都必填，Policy 移除内容中的空 declarations 撤回该配置 owner 的集合，不是设备控制输入。声明包含 identifier、declarationType 和类型化 payload，四类原生声明使用同一冻结版本/条件编译。StatusItems 订阅是 `com.apple.configuration.management.status-subscriptions` 配置声明中的 Name 数组，Apple 自动报告 management.declarations，无需显式订阅。其它状态按当前作用域合并有效订阅；未知或当前平台不支持的名称被拒绝。

原生客户端经现有 mTLS `PUT /checkin` 发送 DeclarativeManagement plist，Endpoint 支持 tokens、declaration-items、declaration/{activation|configuration|asset|management}/{identifier} 和 status。读取返回原生 JSON，缺少对象返回 404；status 的 Data 为原生 JSON 报告，成功返回 200 空 body。启用/唤醒同步使用现有 MDM attempt 的 DeclarativeManagement 命令，不建立第二套队列。

下载资产的 binding 指定 identifier、resource、version、variant、versionDigest（32 字节数组）、contentType 和 profileSchemas。Resource 必须是已上传受保护内容的不可变 configuration 版本；版本摘要、内容长度/摘要、架构和当前 ResourceRead 均复核。服务器提供 HTTPS DataURL/ProfileURL 和原生 MDM Authentication，拒绝任意外部下载 URL。Legacy Profile 使用未签名 plist 内容，并按载荷顺序列出准确 Profile schema；签名 CMS 不作为这一路径的原始 Profile 输入。

产品支持受保护的 `com.apple.configuration.legacy`；`com.apple.configuration.legacy.interactive` 在准入时拒绝。

operation observation 分别返回 expected、synchronization、nativeStatus、effect 和 compliance。原生状态区分 valid/invalid/unknown、active 与 reasons；共同 applied 仅表示精确版本的声明核验完成。空集合撤回的 ACK 和无版本缺席报告不会证明终端移除。乱序的同版本冲突、未关联版本的增量状态保持 Unknown；receivedAt 只表示服务器收到证据的时间。详细值仍需要 operation_read 及原操作全部权限；Profile 原始清单还需要 inventory_collect，缺少权限时仍可读取核验摘要。每作用域最多 16 个有效 publication，累计状态预算为每个 512 KiB，预算耗尽后明确 Unknown；这些报告不自动成为 Inventory Snapshot 或合规成功。

DDM 及状态接缝的 T2 当前尚未重建。真实 Mac 的同步、状态与 Profile 交接属于独立 T3，缺口登记为 [#2647](https://dev.azure.com/shengming0923/rss/_workitems/edit/2647)。

## 产品配置

完整配置仍由 [mdm-config.example.json](../../fixtures/mdm-config.example.json) 展示数据库与 Identity 装配。必填 `native_protocols` 是闭合对象：`{}` 为 Agent-only；只有 windows 为 Windows-only；只有 apple 为 Apple-only；两者同时存在则挂载各自协议路由。成员缺席表示关闭，显式 null 和旧顶层 windows 均拒绝。Apple-only 不需要 Windows issuer 或 Windows 专用协议保护密钥，但仍必须提供顶层 `native_protection`（显式加密写钥、历史读钥与稳定比较钥，每份恰好 32 原始字节）。全局密钥保护 Apple 原生输入、回执与内容，多实例必须一致；生成、权限和配套恢复见 [安装](../deployment/installation.md) 与 [运维](../deployment/operations.md)。

将 native_protocols 替换为以下 Apple-only 配置，公开 origin 使用最终域名和端口，Nginx 与受信内部 HTTP 接线由部署环境提供：

```json
{"apple":{
  "management":{"origin":"https://apple.example.test"},
  "webhooks":[{"issuer":"REPLACE-issuer-sha256",
    "challenge":{"id":"REPLACE-challenge-id","secret_file":"/run/mdm/challenge-secret"},
    "notify":{"id":"REPLACE-notify-id","secret_file":"/run/mdm/notify-secret"}}]
}}
```

租户 identity seed、材料选择与账户绑定由原 owner 持久化。

网关 TLS 材料与渲染见[安装](../deployment/installation.md)。webhook secret 文件保存 CA 发放的 base64 字符串，解码至少 32 字节。两个 webhook ID/secret 分开配置。Profile、APNs 和 Managed Apple Account 的私钥不再从启动文件读取；旧字段被拒绝。顶层 `apple_material_roots` 指定部署认可的证书根，租户不能通过材料上传增加信任根。APNs topic 从验证后的证书 UID 派生，同一租户已选材料不能更换 topic。产品只接受实际 TCP peer 为受信网关的内部 HTTP 请求；继续独立核验证书用途、撤销、租户与注册，拒绝公网伪造身份头。

使用 `/api/v1/tenants/{tenant}/apple/materials/{purpose}` 查询版本，purpose 为 `apns`、`profile` 或 `managed_account`。向其 `/keys` 提交生成或导入请求，取得 CSR；向 `/certificates` 提交证书链与确切 key revision；向 `/apply` 提交已验证的 material revision，后续业务操作由原 owner 加载当前材料。写操作都要求近期真实会话、`Idempotency-Key` 和 `expectedRevision`；响应丢失时查询 `/api/v1/tenants/{tenant}/apple/material-operations/{operation}`，重试沿用原操作与参数。保存与选择版本不证明 Apple 供应方资格或设备接纳。

`/revoke` 撤销确切材料版本的本地使用资格，不代表已向 Apple 撤销证书。设备入口与推送工作会重新核验已加载版本是否仍有效；过期、撤销或无法读取权威状态时停止使用。新候选应用失败可重启上一份仍有效且曾选择的版本，不能回退到过期/撤销材料或文件。历史版本保留用于调查与恢复。

稳定注册配置身份只包含管理 origin、APNs topic 与两个 webhook ID。SCEP URL/provisioner 与 issuer 指纹由签发代次持有，轮换不会改变稳定注册配置。改变稳定配置会拒绝旧注册继续准入，须安排重新注册；仅更换同 ID 的 HMAC secret 不改变配置身份，但两端必须同步更新。不得把配置漂移当作证书恢复。
## 外部 CA 配置

部署专用 Apple issuer 与独立 CA 数据库，保护 CA signer/decrypter、管理员和 webhook 秘密。使用固定版本 step CLI 的管理员 API 创建 SCEP provisioner 与 webhook；静态 JSON 的 `secret` 不会建立有效 webhook 密钥。固定 step CLI 与 CA 摘要由 [PKI tools lock](../../fixtures/pki-tools.lock.json) 持有，Apple CA 的真实签发和恢复 T2 当前尚未重建。

SCEP provisioner 名为 rss，最小 RSA 公钥 2048、禁用 renewal，默认签发 24h，最大时长应小于 90 日以包含 backdate。配置 SCEP RSA decrypter 证书与密钥。签名模板只使用经 HMAC 回调授权返回的主题：

```json
{"subject":{"commonName":{{ toJson .Webhooks.rss.subject }}},"keyUsage":["digitalSignature"],"extKeyUsage":["clientAuth"],"basicConstraints":{"isCA":false}}
```

通过 `step ca provisioner webhook add rss rss --kind SCEPCHALLENGE --url https://mdm.example.test/api/v1/apple/scep/challenge` 配置 challenge；通过 `step ca provisioner webhook add rss rss_notify --kind NOTIFYING --url https://mdm.example.test/api/v1/apple/scep/notify` 配置通知。命令需附该部署的 ca-url/root/admin 身份参数；分别将输出 ID 和 secret 写入受保护配置。不能把通知类型写成不存在的 SCEPNOTIFY。

配置后重启 CA，确认 `/scep/rss?operation=GetCACaps` 可访问：该版本只在启动时安装 SCEP HTTP authority。Webhook HTTPS 证书须被 CA 的系统信任根或配置 root 信任；`federatedRoots` 不参与该版本 webhook TLS 客户端验证。生产应使用受信任服务证书，不能禁用 TLS 校验。产品要求 Host 与 product_origin 精确一致，反向代理保持 Host 并转发原始请求体和 X-Smallstep-Webhook-ID/X-Smallstep-Signature。

challenge 是一次性事务，先消费提交再 allow；CA 的重复传输不能再次授权。签发完成通知不是唯一绑定通道，真实 mTLS 叶证书可恢复丢失通知；签发响应本身丢失须新口令、新 attempt、新密钥，不能静默重签。
## 健康、告警与排障

`/readyz` 判断核心服务，Apple 材料故障不单独使核心 readiness 失败。通过授权 `/api/v1/tenants/{tenant}/runtime/diagnostics` 的 Apple channel 核对实际状态、路由挂载、材料版本与阻断原因；证书过期或撤销时相应依赖操作拒绝。后台输出 `apple_certificate_health`：用途为 `scep_issuer`、`profile_signer`、`apns`，剩余 30 日进入 `renew_soon`、7 日进入 `critical`、到期为 `expired`。每次进程运行仅在等级变化时输出；应由部署日志告警系统接收。Profile signer 与 APNs 材料选择后由后续业务操作加载新证书，同一用途轮换不改变注册身份。SCEP issuer 按[设备 PKI 运维](../deployment/operations.md#设备-pki-轮换与撤销)完成受控 CA 轮换，无须重新注册；管理 origin、APNs topic 或 webhook ID 等稳定注册配置变化才要求重新注册。

启动失败按闭合类别定位：`AppleListeners`、`AppleScep`、`AppleProfileSigner`、`AppleApns`、`AppleChallengeWebhook`、`AppleNotifyWebhook`；不会输出路径、密钥、口令或 provider 原文。

`apple_push_result` 包含 wake ID、device/user 通道类别、registration、token revision、HTTP status、outcome 及闭合 failure 类别。坏加密推送材料只隔离所属通道为 pending_token，等待真实 TokenUpdate 恢复；`apple_push_material_rejected` 输出闭合完整性类别及带密钥的 scope 摘要，健康候选继续处理。全局数据库失败继续影响 readiness，错误保护密钥由启动绑定拒绝。`transport` 表示连接/TLS/传输失败，`certificate_expired` 表示本地 APNs 材料到期。429/网络失败使用封顶 960 秒的退避，5xx 至少等待 900 秒；已知 token 失效 reason 清除当前 token/PushMagic 并等待 TokenUpdate；配置拒绝暂停相同 token revision 与 APNs 证书组合。选择有效的新 APNs 材料后由后续操作加载，或收到新 TokenUpdate 后恢复。以上状态都不推进命令结果；不得据 APNs 成功判断 Profile 已安装。
## 续期与后台故障观测

设备身份采用服务端受控的注册 profile 更新，step-ca 的通用 renewal 仍保持禁用；每次签发必须消费产品准备的一次性 challenge。配置身份变化仍要求重新注册，不会借续期接受漂移。监控 `apple_identity_health` 的 `renewal_due`/`expired` 和 `apple_identity_renewal`；离线跨过证书到期的设备使用人工重新注册恢复。

APNs 响应体最多读取 4096 字节，仅记录闭合原因类别和可选时间戳，不输出 provider 原始文本。失效 token 退回 pending_token；证书、topic、请求或 payload 错误暂停该配置；限流/网络/服务端错误退避，5xx 至少等待 15 分钟。未知或畸形响应按可重试协议错误处理。

后台 `apple_push_health` 记录连续内部失败数和配置故障。连续三次内部失败使 Apple channel 显示 degraded、原因为 push_unavailable；成功处理后清除连续失败计数。共享数据库故障由核心依赖独立判断，不由 Apple 推送健康直接决定核心 readiness。配置拒绝保持不健康直到有效发送恢复或更换配置并重启。临时 APNs 网络错误使用设备级持久退避，不伪造命令进度。

Mac 的 Legacy 接管以关联的 `ProfileList(ManagedOnly=true)` 证明 MDM 所有权，不依赖 iOS 的 IsManaged 字段。资源读取权限按租户作用域冻结，与设备配置权限分别验证。

## CA 代次与安装确认

顶层 `device_pki` 的 Apple 项配置该代次的 `issuer`、`origin`、`tls_root_file`、JWK 撤销 provisioner/kid/密钥，以及 `scep_url`。SCEP URL 必须位于对应固定 HTTPS CA origin；公开 trust 中的 provisioner 是 SCEP 名称，撤销凭据使用独立 JWK provisioner。旧代次的 provider 保留到未知签发已处理、旧证书已迁移/过期或撤销发布确认。每次 SCEP attempt 冻结原 issuer、URL/provisioner；重试不自动改用当前代次。challenge/notify 沿原 HMAC 接口校验，未知结果不能重新授权 challenge。

CA 公共证书由单独的受管理 `com.rss-mdm.pki.<device>` Profile 持有，不放进 SCEP 身份 Profile，避免两份独立 CA 安装 owner。根载荷是 `com.apple.security.root` DER，中间载荷是 `com.apple.security.pem` PEM。InstallProfile 后发出原通道的 `ProfileList(ManagedOnly=true)`，逐项核对 Profile 与所有证书载荷的 identifier、UUID、类型和有序结构，再记录安装回执；InstallProfile ACK 不代替该证明。退役后的完整信任集合通过替换这个 Profile 移除旧 CA。

服务 HTTPS/SCEP HTTPS 的证书信任独立于设备 CA，设备须预先信任这些服务证书；生产可使用受信任的服务 TLS 入口。当前协议验证不等于真实 macOS 安装/移除行为已验证，真机 T3 仍独立。轮换、撤销和 CRL 发布操作见[设备 PKI 运维](../deployment/operations.md#设备-pki-轮换与撤销)。

真实 Apple 组织上线与 Mac 设备矩阵验收由 [#2687](https://dev.azure.com/shengming0923/rss/_workitems/edit/2687) 承接；本次后端实现关联 #2672，rss-web 管理界面另行规划。

## 设备声明状态汇总

`GET /api/v1/tenants/{tenant}/devices/{device}/ddm?limit&cursor` 分页读取当前 MDM 注册身份的声明，包括 device/user 通道及已撤回 publication。
每项保留 operation、deviceId、通道、inputVersion、声明 ServerToken 和既有 nativeStatus；历史执行通过原设备的操作详情读取。
查询使用 OperationRead 和原生值权限，`nativeValuesRedacted` 明确标识脱敏。缺失、Unknown、原生错误与乱序冲突不会转成成功；
publication 或 synchronized 不证明设置生效、合规或卸载。未注册设备返回 no_current_registration，不能解释为设备已清空配置。

`identity_seed` 在第一次启用前固定。CA 轮换不能改变此种子；`webhooks` 列出 trust 中每个保留 issuer 的独立回调凭据。未知或重复 ID、跨阶段签名和签发者错配均拒绝。

## macOS Platform SSO 服务端

可选配置 `device_access.platform_sso` 固定 `configuration`（`teamId`、`extensionId`、`applicationId`、`applicationVersion`、非零 UUID `clientId`）、`active_key` 和 `signing_keys`（名称到受保护 P-256 PKCS#8 PEM 文件的映射，最多四把）。私钥只从部署材料读取；公钥由 `/api/v1/apple/platform-sso/{tenant}/jwks` 发布。轮转先同时发布新旧公钥，再切 active key，等待旧令牌 300 秒有效期结束后移除旧钥。更改应用、扩展、client 或 origin 会使旧注册失效，须重新部署并注册。

协议固定 Apple PSSO 1.0、共享设备密钥，支持 `UserSecureEnclaveKey` 或原生 Password。运行准入要求 Apple silicon、macOS 26.4 及以上、当前 Device Access 能力和本地 helper/broker；SDK 基线为 26.4。登录、锁屏、FileVault 策略分别配置，默认 local；Require 必须保留独立 maintenanceAccounts 维修路径，grace 由管理员明确指定。当前强化子集只用于 Password。服务端不证明硬件 attestation、用户在场或 MFA，不配置在线创建用户或 ADE 登录流程。签名应用、P5 原生扩展与 P9 真机证据独立交付，服务端协议测试不能代替 Mac 登录验收。

管理员读取 `GET /api/v1/tenants/{tenant}/apple/platform-sso/configuration?deviceId=<当前关联设备>`（`registration_configuration_read`）取得由当前设备已分配 DA Policy 生成的 profile 和端点。业务策略由 Policy 唯一持有，部署应用身份或密钥配置不能另设登录策略。部署方安装签名应用与返回的 ExtensibleSSO profile，再由 `device_access.deployment_authorities` 中预置信任的 Ed25519 authority 向 `/api/v1/da/deployment-evidence` 提交签名观测。观测绑定当前 DA 注册代际、Policy/version、精确应用 ID/版本、profile UUID、平台版本与 helper/broker 事实，有效期最多 24 小时；过期、撤销或配置不匹配均不能授予资格。MDM 软件/ProfileList 观测可作为部署方可选适配的输入，不直接成为 DA 的数据权威。命令 Acknowledged 不证明扩展实际加载。

PSSO 跨进程 DTO 和证明输入由 `rss-mdm-agent-wire::platform_sso` 单一持有，Agent 固定完整 Git revision 消费；服务端不保留旧类型导出。返回的 profile 同时包含 Associated Domains，将 `authsrv:<配置 origin 的域名>?mode=managed` 关联至精确 `TeamID.ApplicationID`。容器须声明 associated-domains 及 MDM-managed entitlement；部署域名必须提供系统信任的 HTTPS，`/.well-known/apple-app-site-association` 返回配置的唯一 authsrv 应用，不按请求参数扩展。此接口与 profile 均不证明设备已加载扩展。

独立 DA mTLS 入口 `/api/v1/da/platform-sso` 与可选 Agent 入口 `/api/v1/agent/runtime/platform-sso` 提供 `POST /bootstrap`、`POST /register`、`POST /sources/{id}/revoke` 和 `GET /status?bindingId=<UUID>`。独立路径锚定当前 DaDevice 注册；Agent 路径须存在绑定具体安装、注册和代际的显式投递授权。用户注册还要求 P1 当前人员绑定、策略和本地账户会话。注册及 Password 初次交换允许尚未 Applied 的集成状态，仍核对当前绑定、Policy 与部署事实；浏览器登录要求当前完整 Applied 事实；独立 DA 由同一签名证据携带绑定 generation/revision 和完整应用结果，证据失效即停止授予登录资格。Agent 路径仍消费真实执行回执。

bootstrap 请求为 `{operationId,kind:"device"|"user",bindingId?,bindingGeneration?}`。响应给出一次性 120 秒 challenge（`id`、`nonce`）、`sourceId`、`sourceVersion`、`loginUserName` 和端点。register 请求为 `{operationId,challengeId,signingKey,encryptionKey,proof}`；两把公钥使用 P-256 JWK 的 `kty/crv/x/y`。proof 为新 signing key 签署的 ES256 JWT，typ 为 `rss-mdm-platform-sso-registration+jwt`，kid 为 X9.63 公钥 SHA-256 的标准 Base64；claims 绑定 `iss`（实际认证的 DA 或 Agent registration UUID）、`aud`（返回 base + `/register`）、`challengeId/sourceId/sourceVersion/nonce/encryptionKeyId`、整数 `iat/exp`（最长 300 秒）。bootstrap 仅通过已认证的 DA/Agent 设备端与扩展的本地 IPC 交付，profile 不嵌入可跨设备重放的 bootstrap secret。

Password 的部署 `password_providers` 只持有 `configuration`（id/revision/issuer/clientId/addresses）、client_secret_file 与 private_ca_file。addresses 为管理员批准的固定 HTTPS 连接地址，协议不进行重定向或代理回退；Keycloak 26.7.3 原生密码账户需要为专用 confidential client 开启 Direct Access Grant，access token 的 aud/azp 必须为该 client。人员与稳定 Keycloak sub 的映射通过企业配置 API 持有，不能写入部署配置。变更 provider revision/端点会使旧原生注册失效。

Password 用户注册的 signingKey 为 null，proof 由当前共享设备 signing key 签署，用户仍提交独立 encryptionKey；Secure Enclave 用户保留自己的 signingKey。

设备先注册共享密钥，再注册用户密钥；重新 bootstrap/register 即修复或替换密钥，并增加 sourceVersion。设备换钥使原用户注册失效；用户换钥、注销、P1 撤销、人员停用、策略失效、关联/注册换代均阻断后续使用。注销设备同时使所属用户令牌失效。注销请求必须携带 `{sourceVersion}`；服务端在同一事务锁内核对源版本，延迟清理不能撤销已重新注册的新版本。成功注销将版本推进一次，相同旧版本请求可核对已完成的注销回执。注册响应丢失时先以 status 中的 source ID、版本和公钥核对结果，不重放已消费 challenge；未完成则申请新 challenge。status 分别返回 `applicationObserved/profileObserved/deviceRegistered/userRegistered/loginReady`，只用于诊断，登录时仍重新校验全部事实。

原生客户端 `POST .../{tenant}/nonce` 获取 nonce，再向 `/token` 提交 form `platform_sso_version=1.0`、jwt-bearer `grant_type` 与双签名 `assertion`。设备/用户签名分别使用 Apple login-request/login-assertion typ，aud 分别为 token URL/issuer，sub 与 username 使用注册返回的 loginUserName；`request_nonce` 必须匹配一次性服务端 nonce。响应为 `application/jose` compact JWE，使用用户加密公钥、ECDH-ES/A256GCM 和 Apple apu/apv 构造，含 id_token、300 秒 access token 和 opaque refresh token。原生续期通过新 nonce 与新的原生登录完成，不开放普通 refresh-token grant，也不把 refresh token 当作 MFA 事实。

Password 原生请求仍使用相同外层 form，但 assertion 是设备签署的 login-request，内部 grant_type 为 password 并携带必要生命周期内的密码，不带 SE 用户内层 assertion。服务端先原子保留 nonce 和无秘密的 attempt，再在 SQL 锁外调用 Keycloak 密码验证，最后复核注册、绑定、配置及主体代际后签发加密响应。密码不进入数据库、事件或审计。状态 passwordExchange 只表示服务端交换结果；中断超时显示 unknown，客户端查询后使用新 nonce 重新认证，不盲目重放原请求。IdP 持有密码权威，正式改密后由 Mac 验证和同步；离线本地修改不会自动回写 IdP。

首个浏览器消费者是当前租户 RSS MDM `/login`。同源 POST `/browser/begin` 携带 `bindingId`，取得 Identity challenge 并设置 Secure/HttpOnly/SameSite=Strict 的浏览器绑定 cookie；POST `/browser/complete` 携带 `challengeId/nonce/proof`。proof 在 Secure Enclave 模式使用用户 signing key，Password 模式使用当前共享设备 signing key，typ 为 `rss-mdm-platform-sso-browser+jwt`，绑定 `iss`（source ID）、`aud`（challenge audience）、`nonce`、`sourceVersion`、尚有效的原生 `accessToken` 与 `iat/exp`。服务端通过 P2 再核验当前人员/绑定/设备/策略状态后返回会话和主体坐标，并将短期待确认凭据封装在同一 HttpOnly Cookie。页面仍然有效时用这些坐标 POST `/browser/confirm`，由 Identity 一次性轮换凭据并签发正式会话 Cookie。关闭页面后普通会话读取无法使用待确认 Cookie。协议不接收任意 ID token，不转换为平台管理员或自助门户会话。密钥、nonce、原始 proof/token 和本地密码不进入审计详情。

### 管理目录与材料历史

组织、账户、ADE 设备和 Profile 管理列表使用 `filter/sort/fields/limit/cursor`，返回 `items/nextCursor`；组织不再嵌入全部账户。原生注册、check-in 与 ADE 协议保持各自契约。

`GET /api/v1/tenants/{tenant}/apple/materials/{purpose}` 返回当前 revision、desiredRevision、versionCount、accountBindings 及其引用的公开 materials；它不承载历史集合。`GET .../{purpose}/versions?limit=64` 按 revision 倒序返回公开版本及 nextCursor，最大每页 200。可遍历全部历史，累计版本数不再限制为 64；创建、上传证书、apply 和 revoke 的 CAS、近期认证及操作恢复不变。保存或选择材料仍不代表宿主已经加载。
