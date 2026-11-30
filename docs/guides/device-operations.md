# 设备操作与原生配置

## 范围与接口

`POST /api/v1/tenants/{tenant}/devices/{device}/operations` 只接受 `operationId`、Unix 秒 `deadline` 和闭合 `action`。不接受 task、inputVersion、target、platform、URI/CSP、脚本、配置、软件、诊断或附加原生参数，也没有旧合同兼容入口。

| 动作 | action 参数 | 权限 |
|---|---|---|
| restart | `{"kind":"restart"}` | device_control |
| lock | kind、confirmed:true、六位 ASCII 数字 pin | device_control |
| wipe | kind、confirmed:true | device_wipe |

`GET /api/v1/tenants/{tenant}/devices/{device}` 的 `capabilities` 包含 `restart`、`lock`、`wipe`（`channel: mdm`）。读取沿用该设备的 `inventory_read` 权限，`permission` 分别说明当前 `device_control`／`device_wipe` 授权；读取权限不授予动作权限。

三栏分别解释产品通道及 PIN 托管配置、设备原生前提和当前管理权限。设备前提 `supported` 只表示当前同一 deviceId的可信证据满足条件；`unsupported/capability_not_supported` 为已知不满足，`unknown/capability_unknown` 为证据不足，`blocked/not_registered` 为没有有效主 MDM 注册。产品配置缺失使用 `productSupport` 的 `unsupported/product_not_configured`；管理权限拒绝只在 `permission` 中表达。离线不等于不支持，平台原生权利也不等于管理员授权。

能力与注册来自同一有界只读快照，返回前复验授权和注册；读取不探测设备、不创建命令、不接收 PIN，也不代表设备在线或实际效果。来源歧义、损坏事实和依赖故障返回错误。提交仍以事务内的当前权限、注册、危险确认及动态能力为准；前端动作确认流程需单独接入这些事实。

危险动作由路由 deviceId、显式 confirmed 和持久操作输入共同确定目标。全新注册的 deviceId 不同，旧操作不会转移到新设备；`GET /api/v1/tenants/{tenant}/devices/{device}` 返回当前主 MDM 身份及来源。

| 平台前提 | restart | lock | wipe |
|---|---|---|---|
| Windows 当前主 MDM；已核实 build/edition | 固定 RebootNow | Unsupported | 固定 RemoteWipe/doWipe |
| macOS Device enrollment；当前原生 schema 要求 macOS >=15 | >=15 | Intel 或 Apple silicon；必须已知硬件 | Apple silicon；DoNotObliterate；不允许 obliteration 回退 |

Intel/T2 状态未知或不满足条件时不开放 Mac 擦除。平台事实必须来自同一 deviceId的已认证原生交换，不能由管理请求提供；未知前提拒绝创建。该矩阵仍受固定平台 schema 与 enrollment access rights 约束，协议测试不替代真机验收。

创建返回 202 和稳定 operation/command 身份；同请求 UUID、主体与内容重放原回执，异内容返回 409。PIN 进入现有加密原生输入，不出现在授权 JSON、查询、审计或 Debug 中。

读取使用 `GET /operations/{id}`（operation_read）。取消使用 `POST /operations/{id}/cancel`，正文 requestId、expectedRevision（operation_cancel）。重新授权使用 `POST /operations/{id}/reauthorize`，正文 requestId、expectedRevision；lock/wipe 另须 `confirmation:{confirmed:true}`。重新授权只刷新原动作权限，不修改动作、PIN、注册或 deadline。Policy 子命令由其 owner 取消，不接受此设备取消入口。

## 结果与恢复

queued 是持久受理，published 是 Outbox 网关接纳，received 是关联原生回执。restart/lock/wipe 的 ACK 不证明终端效果，不转成已核实效果或合规。已派发未知变更不自动重发；取消、deadline、撤权和注册替换阻止后续执行，不表示副作用回滚。

503 operation_unknown 表示提交可能完成：保留原请求和 UUID，先查询并以原内容重试；404 不能证明回滚。命令、Outbox、回执和审计继续共用原事务及现有 reconcile/device-command 恢复设施，重启不产生替代 operation。

Remote 与旧通用直接命令无部署升级义务，已完整退出。当前安装 schema 不接受旧安装账本；不提供历史执行导入或兼容查询。

`GET /api/v1/tenants/{tenant}/operations` 使用 `filter/sort/fields/limit/cursor`，返回 `items/nextCursor`；设备、Policy、状态条件写入 filter，排序以 `(id,kind)` 补足稳定位置，cursor 为签名的不透明值。列表按获授权设备、筛选和游标读取候选。按 ID 升降序时可沿租户或单设备索引取页；多个指定设备先分别取页，再合并。其他排序、无法提取有限设备集合的全租户设备条件，以及设备数乘每次读取宽度超过 4,096 的分支归并，使用有界排序。其剩余候选超过 4,096 条时返回容量错误，可收窄筛选或减少每页数量。收到 `query_cursor_invalidated` 后从首页重读。精确统计单独请求 `/api/v1/tenants/{tenant}/operations/statistics`，使用相同 filter 并返回观察时刻。统计独立限制为 4,194,304 条候选；涉及当前授权分类时，服务在同一快照中按批计算。摘要移除原始输出与诊断流，完整证据沿 detailUrl 检查当前设备范围权限。仅选择 id/kind 等元数据时不读取大型执行证据；证据按选中页批量补齐。每页实时读取执行事实和证据，后台变化不作废普通目录游标；写操作的回滚与恢复仍由业务事务保证。脚本、原生采集、配置和软件继续走各自 Policy owner，见[企业任务](enterprise-tasks.md)。

授权受阻筛选使用 `filter=authorization.state==blocked`；可同时过滤 `authorization.reason` 和 `reauthorization.state`。这些派生字段不参与排序。`authorization.state` 为 `authorized/blocked/not_applicable`，业务阻断原因是 `lifecycle_blocked/device_inactive/input_mismatch/source_invalid`；依赖故障或材料损坏直接返回错误。`reauthorization.state` 为 `available/unavailable/not_applicable`；available 返回 `confirmationRequired`，unavailable 的原因包括 `permission_denied/terminal/already_received/expired/device_inactive/input_mismatch/unsupported`。Policy action_run 对这两个设备命令合同返回 not_applicable。

受阻不等于可重新授权。允许重新授权表示当前管理员符合原写接口资格，不承诺能清除生命周期或来源阻断；实际提交仍重新检查权限、CAS、原注册与危险确认。只有读取权限的管理员仍可查看记录，但不能据此获得操作权限。

筛选在服务端按排序分批遍历，满足完整过滤条件后才组成页面；统计计算同一过滤全集。1000 条／16 MiB 是单批受保护读取限制，不是队列总规模上限。事务沿用 6 秒保护；预算或时限不足时返回失败，不返回部分总数。只选择元数据且不按授权过滤时不读取授权材料。每次请求在只读 RR 快照中使用固定判定时点，按当时的来源、能力、注册、生命周期、截止时间和执行事实分类；后续页重新计算，数据变化或任务过期不作废续页。独立统计请求的 asOf 不代表与另一次列表请求原子一致。单条详情复用同一快照，退出快照并释放连接后复验当前授权及 runtime，DDM 同时复验当前注册。受保护来源先按唯一版本去重，再按实际字节拆批与解密，同一配置的多个移除命令不重复计费。


命令连接 `command_database` 使用首次安装在 `database.command` 配置的登录名。完整运行配置见 fixtures/mdm-config.example.json；恢复和安装要求见[运维](../deployment/operations.md)。

## 统一操作排障

`GET /api/v1/tenants/{tenant}/operation-diagnostics` 按 `device`、`targetId`、`actor`、`from/until`、`operationId`、`requestId`、`owner` 发现已有事实；`limit/cursor` 沿用审计目录的签名游标。发现与 `GET /operation-diagnostics/requests/{requestId}` 要求当前 `AuditRead`。`coverage.complete=false` 表示索引覆盖尚不完整；空页或缺少请求记录均不证明写入没有发生。发现项的 `operationConfirmed` 区分已提交／已重放的关联与仅在请求中声明的尝试；`origin` 为 null 的历史事实不证明 HTTP 来源。

已知操作时直接请求 `GET /api/v1/tenants/{tenant}/operation-diagnostics/operations/{owner}/{operationId}`。`owner` 是原持久记录的命名空间，不能从 UUID 推测。设备执行需要 `device`，内容与来源快照需要 `target`，注册恢复和 FileVault 回执需要原 `device`；可用的 `actor/instance/device` 必须与原命名空间和当前权限吻合。返回 owner 选择的历史安全摘要，并分别报告 `originalResult`、`requestEvidence`、`auditEvidence` 与 `executionEvidence`。后续修改当前对象不会替换原摘要；`currentResourceUrl` 明确指向当前对象，`originalResultUrl` 仅指向已有授权的原结果读取入口。

详情中的请求和审计证据来自同一有界分页窗口；将任一 section 的 `nextCursor` 作为 `cursor` 传回相同详情 URL，保留 `includeAudit=true` 和全部定位字段，继续读取两类证据。修改定位或撤权会使游标失效。PKI 管理回执可显式提供原 `actor/instance`；后台 `service:device-pki` 没有 Identity 实例，使用该 actor 且不传 instance。显式选择其它实例的原 PKI 回执时，审计 section 保持 `restricted`，不附加当前实例的同编号请求。签名与吊销尝试分别使用 `pki_signing/pki_revocation`。自助调用的 `script_invocation/software_invocation/enrollment_invocation` 使用原 owner 输出的 receipt actor 与 `device`，原请求回执包含已确认的 run 编号；run 的执行状态独立读取。

设备自动关联回执使用发现入口返回的 `actor=device-associations`，不传 Identity `instance`；详情会检查原关联全部设备的当前读取权限。退管的 `originalResult` 只保留不可变受理摘要，`executionEvidence` 提供原 owner 的通道阶段、效果、阻塞原因与执行编号；执行推进不会改写原摘要。

原回执和执行证据沿用领域权限，不额外要求 `AuditRead`；只有显式 `includeAudit=true` 才读取请求和审计证据。审计不可用时保留原结果；成功披露审计内容仍须可靠完成敏感访问审计。`not_found`、`no_durable_evidence`、`unavailable`、`restricted` 的含义不同，均不能推断回滚或过期。明确过期仅能由对应 owner 的事实证明。Apple Account Enrollment 当前配置、安装初始化等没有按操作编号保存原结果的流程明确报告无持久证据；不会返回当前配置充当原回执，也不会重放写入、调用 CA、消费一次性证明或恢复任务。

安装管理上下文在 `/api/v1/tenant-administration/operation-diagnostics` 使用同样的三个入口，并复用安装管理认证；DA 上下文使用 `/api/v1/tenants/{tenant}/device-access/operation-diagnostics`。DA 回执通过原 DA 认证 owner 读取；多设备离职操作重新检查全部冻结目标，MDM 设备证明不转换成 DA 证明。后台工作只带真实操作定位，不把后台诊断 UUID 伪装成原 HTTP 请求。历史事实没有新 locator 时仍保留能够证明的原审计坐标，不按事件哈希补猜关联。

## Windows 原生操作

Windows 使用固定 DDF/CSP/ADMX 来源和 Node/Atomic/Sequence 类型化操作树，通过现有 Resource/Policy/Scope 和受保护执行路径管理对象。动态身份、设备/用户 scope、build/edition 和实际操作权限分别校验；客户端不提供可信平台或权限事实。

Resource 元数据入口为 `/api/v1/tenants/{tenant}/resources/{id}`，配置内容通过既有 `/api/v1/tenants/{tenant}/resources/{id}/content` 上传并保护。Policy 与设备动作使用 `/api/v1`；配置内容示例：

```json
{"target":{"kind":"device"},"apply":{"platform":"windows","request":{"kind":"sync_ml","request":{"kind":"node","node":"./Device/Vendor/MSFT/Policy/Config/Experience/AllowCortana","instance":[],"operation":"replace","value":{"type":"integer","value":"1"}}}},"remove":null}
```

Policy 引用精确资源版本/variant；它消费完整操作权限和多对象 claims。软件原生 MSI 输入保持通用，但产品安装准入只允许既有固定 Agent。安全 Policy、证书及凭据载体要求对应 SecurityOperate/Credentials，不能以 configuration_write 或 inventory_collect 绕过。

查询分别返回原生 receipts、执行进度、effect 和 effectReason。ACK 不证明效果；效果为 verified、diverged、waiting 或 unverifiable。DomainProfile/EnableFirewall 仍只有原生 Replace，DeviceStatus 的设备整体状态不能证明该叶效果。Policy Delete 可能恢复默认值；缺少固定检测条件时保留 unverifiable 和 guards，超时/取消不重发已派发未知变更。

机器来源、逐文件摘要和归档摘要分别固定；生成/更新命令见[本地开发](local-development.md)。原始请求、回执和关联绑定租户、deviceId、协议上下文及操作身份并加密保存。用户/linked 身份维护、持续配置与会话增强由对应生命周期 owner 提供；必要前提缺失只拒绝相关操作。受控协议验证不代表真机效果或合规。

安装、升级和后台诊断见[运维](../deployment/operations.md)。ActionRun 与状态型任务分离，脚本退出码不转成变更效果；见[企业任务](enterprise-tasks.md)。


## 设备时间线

管理员通过 `GET /api/v1/tenants/{tenant}/devices/{device}/timeline` 检索现有注册、凭据、资产和管理审计事实，可用 `operationId` 和时间区间筛选。入口复用现有管理读取能力；不需要额外申请时间线权限。时间线只呈现已经持久化的事实，受理、请求结算、执行状态和实际效果分别解释；缺失结果保持未知，202 不表示设备执行成功。

时间线和管理审计检索都在授权成功后按事实身份查缺补齐，无访问时不扫描。每次读取有界推进；长期积压可能需要重新查询。临时故障返回不可用，后续授权查询重新尝试。

排序使用持久记录时间，发生时间另行显示。分页使用响应中的签名游标和相同筛选条件；不承诺跨请求快照，新事实或迟提交事实可通过刷新查看。响应的 coverage.complete 仅表示检查时无可见未索引事实，未完成追赶不表示设备没有历史事件。字段、筛选和预算的唯一契约见 [timeline-service](../../crates/timeline-service/src/model.rs)。

未保存可信设备关联的历史事实不推测归属，仍可从管理审计入口按 operation 查阅。覆盖进度只说明源记录索引进度，不证明设备生命周期或所有业务阶段齐全。

## 实时目录与固定清单

设备、设备视图与关联、执行、注册、Device Access、恢复凭据元数据及企业配置目录使用实时 keyset 分页。
每页按当前权限读取，游标绑定主体、租户、查询和稳定排序；后台上报、执行回执与其他设备变化不会作废续页。
可变排序或筛选字段更新时，对象可能跨页移动；普通目录不承诺跨页固定快照。统计具有自己的 `asOf`，可与独立列表略有时差。

单次响应使用同一数据库读取时点；交付前复验当前授权，DDM 额外核对当前注册身份。查询展示的执行资格不能代替随后写操作的授权。
设备清单续页读取游标选中的原始不可变版本，新上报不会拼接到旧清单；关联成员、来源身份及当前权限仍须有效。
固定报表和导出继续使用既有不可变结果入口。

受影响管理读取将 `query_read_conflict`（读取期间授权依据变化）、`query_cursor_invalidated`（续页上下文不匹配）
和 `query_result_unavailable`（原固定结果缺失或不完整）分别返回为 409；认证和权限失败仍使用 401/403。
旧格式游标直接失效，应重新开始读取，不提供兼容解码。本次只交付后端契约，客户端恢复交互需由消费方另行接入。

## 跨通道设备视图

`GET /api/v1/tenants/{tenant}/device-views` 在服务端按当前可见关联归并，使用统一 `filter/sort/fields/limit/cursor`。`filter` 可组合 search/platform/status/channel/source/assetState，例如 `filter=search=icontains=mac;platform==macos`；完整条件须由同一成员满足，筛选和完整关联在截页前完成。列表返回 `items/nextCursor`；`GET /api/v1/tenants/{tenant}/device-views/statistics` 仅接受同一 `filter`，独立返回 endpointCount、deviceViewCount 和观察时刻 asOf。候选预算为目录 4096 个可见端点、统计 16384 个，原始来源预算分别为 1,048,576 / 4,194,304 行，在历史请求去重和字段值解码前检查；超限明确失败，不返回截断结果。详情使用 `/api/v1/tenants/{tenant}/device-views/endpoint/{device}` 或 `/api/v1/tenants/{tenant}/device-views/association/{id}`；原 `/devices` 继续表达注册端点。主通道的 children 展示当前父注册下各 purpose 的最新子注册，保留父子注册、代次、生命周期和 ready；撤销子注册不替换或撤销主通道。Windows Full 的 userContext 保留原生用户上下文及其父注册状态，不表示用户在线或动作可执行。仅看见一个成员时返回普通端点，不披露关联、另一成员或其数量。

后台按当前已认证采集来源的序列号或硬件 UUID 自动关联同租户的 MDM、Agent 主注册。值须有效、匹配、无其他有效字段矛盾且在当前实例中唯一；大小写与外围空白归一，序列号前导零和标点保留。占位值、主机名、MAC、登录用户和 Manual 赋值不参与自动确认。已关联的两个端点算一个实例。新注册代际有相同证据时自动延续；暂未上报时保留成员和历史，后续上报重新判断。重复、冲突或失效的注册显示 needs_verification。

异常通过 `GET /devices/{device}/association-candidates?channel=mdm|agent` 选定当前主通道，使用 `POST /device-associations` 明确确认。请求携带 operationId、associationId（新建为 null）、expectedVersion、mdm/agent 的 device、channel，以及核实记录 evidence。两个端点均须有当前 inventory_read 和 device_association_write。撤销用 `POST /device-associations/{id}/revoke`，携带 operationId、expectedVersion 和 reason；成员立即释放，同一对端点不会自动合回，显式确认可恢复。重试保持相同 operationId 和请求内容。变化历史从 `GET /device-associations/changes` 读取原审计事实。`nextCursor` 仅用于普通分页导航，绑定租户、用户与实时权限；权限变化后须重新查询。接口不返回 checkpoint，不保证跨请求快照或提交顺序。刷新从首页开始，以看到导航期间迟提交的记录；旧游标直接拒绝。position 仅是记录导航坐标。

目录和详情的 endpoints 共用 displayName、serialNumber、platform、registrationUser 和 currentUser 投影。名称按 Windows device.name、Apple HostName/LocalHostName 的现有字段来源选择，序列号复用 Inventory 解析；未采集和来源冲突保留实际状态。platform 使用注册来源及 Agent 注册平台，未知或冲突不猜测。search 对可读取的名称、序列号及两类后端人员 principalId 执行去首尾空白、忽略大小写的字面子串匹配，最多 256 UTF-8 字节，空白查询和控制字符拒绝；姓名搜索匹配所有可展示且有效的 Identity 来源，本地 login 独立匹配；资料 username 单独标注，不冒充 login。多个过滤条件在同一可见端点命中，关联设备只计一次视图，端点数量单独计数。

registrationUser 沿用 enrollment 读取权限，currentUser 要求现有租户级 inventory_sensitive_read 许可，且目标端点已通过 inventory_read 授权；敏感许可与设备可见范围取交集，不扩大设备范围，也不提供逐设备单独授予敏感读取的能力。Inventory 标量遵循字段敏感性与同一授权交集。无权字段不返回，也不参与搜索、计数或目录游标绑定。目录游标只携带认证的上下文摘要和位置，绑定当前主体、查询、权限和可见投影；与当前读取无关的领域数据变化不会使游标失效；有效授权或查询上下文改变时重新查询。详情仍保留逐端点所有人，关联不会创建或批量覆盖第二份人员关系。关系中的 display 是必需展示字段；未绑定或无权展示时为 null。有原关系读取权限且具备 inventory_sensitive_read 时，人员资料按既有 user_profiles_read（本人沿用原例外）读取，本地 login 按 identity_accounts_manage 读取；API Key 不获得自然人资料上下文。仅有效来源返回姓名/username，过期或不可用来源保留无值状态。修改本地资料后，最新登录观察在该人员再次登录后更新；账户停用和来源撤销使其资料不可用。展示和搜索复用同一请求内投影，人员资料变化在后续请求中实时呈现；当前调用者的身份或权限失效仍会拒绝读取。

字段沿用原有字段优先级策略，各端点的 Manual 值独立保留，同优先级不同值为 Conflict。列表显示每个端点来源的状态、证据及 cursor；以详情返回的来源 cursor 调用 `GET /device-views/{kind}/{id}/inventory-lists/{field}?cursor=...&limit=...`。分页不对不同来源的列表做集合拼接，采集完整性和失败信息保留在 inventorySources。固定清单游标签名绑定当前用户、权限、关联成员、来源与原始版本；新上报不改变已选版本。响应 `query_cursor_invalidated` 或 `query_result_unavailable` 时重新读取详情获取新的来源游标。

重新授权由当前具备原动作权限的操作者执行，不需要第二位审批人。lock/wipe 的危险动作确认不产生额外权限。当前详情与目录统一返回结构化 `authorization` 和 `reauthorization`。例如 `authorization:{state:"blocked",reason:"device_inactive"}` 与 `reauthorization:{state:"unavailable",reason:"device_inactive"}`。旧授权字符串不再支持，消费者须同步适配。已受理命令不会仅因原发起人撤权而自动失效。

## 恢复凭据

恢复凭据按租户、deviceId 和材料对象独立托管。BitLocker 使用稳定卷 ID 与 protector ID，本地管理员密码使用 SID；FileVault PRK、Recovery Lock 和锁定 PIN 保留各自语义。普通资产和操作结果不包含秘密，Bootstrap Token 继续由 Apple check-in 唯一持有，不提供人工明文查询。

`GET /api/v1/tenants/{tenant}/devices/{device}/recovery-credentials` 返回版本元数据，使用现有设备读取权限；最多返回 100 项，通过末项的 `id/version` 作为 `afterId/afterVersion` 继续。`escrowed`、`validity`、`current` 分别表示材料是否存在、核实情况和是否为当前已核实版本。轮换后未核实的材料不会覆盖当前版本；Unknown 不表示旧密码仍然有效。

`GET /api/v1/tenants/{tenant}/devices/{device}/recovery-credentials/{id}/versions/{version}/secret` 直接返回对应材料，只要求有效登录和该设备的 `credentials` 权限。没有额外 MFA、近期认证时限、原因填写、解锁票据或审批。响应禁止缓存，审计结算失败不返回秘密。撤销使用同一路径前缀下的 `POST .../revoke`，账户材料使用 `account_write`，锁定 PIN 使用 `device_control`，其余材料使用 `security_operate`。撤销托管访问不等于删除端上的密码或 protector。

Apple 操作入口为 `POST /api/v1/tenants/{tenant}/devices/{device}/recovery-credentials/operations`，携带 `operationId`、Unix 秒 `deadline` 和类型化 `action`。FileVault 原生命令只针对启动卷，不接受调用方指定任意卷。可配置 FileVault escrow、采集或轮换 PRK、重新核对已有 PRK 候选、设置/清除及验证 Recovery Lock。轮换 PRK 的 `unlockPassword` 只用于官方原生命令；缺少平台前提不自动改走脚本。`reconcile_filevault` 和 `verify_recovery_lock` 引用已有 `material: {id,version}`，核实 Unknown，不重新生成秘密。Recovery Lock 候选未生效时，在原设置操作结束后使用 `reconcile_recovery_lock`，提供原 `operation` 与待核实的 `material`；只有平台确认密码有效才结束未决候选，单次验证 false 不解除保护。FileVault 采集可指定已配置的历史 `recipient` 指纹。

macOS 锁定继续使用原 `lock` 动作，其 PIN 同事务进入托管。部署需先配置恢复凭据密钥和接收证书。原生 ACK、已托管、平台核实与实际恢复效果分别记录；真实 Windows/macOS 恢复效果由独立产品 T3 提供证据。

Agent 核实策略会绑定同一 deviceId中匹配的 Unknown 轮换 task/attempt。Agent 必须先停止原操作的本地执行，再从受保护 journal 核实“原状态未变”或“新材料已生效”，将密文与核实结果持久回传；没有收到任何材料的原操作也可恢复。若受保护日志证明原操作尚未发起 OS 变更且已停止，返回 `not_attempted`，原操作按未执行成功结算；不会要求读取未知旧密码，也不宣称密码已核实或 OS 已回滚。核实完成前不会解除轮换保护，取消不表示 OS 变更已回滚。


## Webhook 对外事件

管理员在 `/api/v1/tenants/{tenant}/webhooks/subscriptions` 查询订阅，通过
`PUT /api/v1/tenants/{tenant}/webhooks/subscriptions/{id}` 创建或修改。写请求使用
`{"operationId":"<UUID>","expectedRevision":0,"change":{"kind":"put","value":{...}}}`；
启停用 `change: {"kind":"enabled","value":true|false}`，删除用 `change: {"kind":"delete"}`。
新建默认停用；后续操作使用返回的 revision。Settings 包含 name、endpoint、eventTypes、
selection、keyReference、networkReference。selection 使用 `allDevices`、`devices`（ids）或
`groups`（ids）；组必须是当前已发布的 endpoint 成员集合。事件目录见
`GET /api/v1/tenants/{tenant}/webhooks/event-types`，精确 V1 载荷见
[事件 schema](../../crates/webhook-service/schema/event-v1.json)。仅输出登记、退役、策略执行终态、
已发布合规结论变化；Unknown 不推断为执行成功。

`WebhookRead` 允许配置及投递查询；`WebhookWrite` 允许配置、启停和测试；
`WebhookReplay` 允许恢复。它们不替代对应设备的 InventoryRead、OperationRead 或 ComplianceRead。
首次 fanout 保存接收订阅版本及组筛选结果，分页恢复沿用该名单；订阅属于租户；发送时检查租户、启停状态及目标版本，不重新筛选组成员，也不复核创建者个人权限。
创建、修改和恢复时检查当前操作者权限；创建者离职或撤权不自动停用租户集成。
设备/组范围更新或目标、密钥引用变化会退休旧 TargetVersion；名称修改只增加 revision。
停用不撤回在途请求，重新启用不恢复旧版本。新订阅不回补启用前的事件。

`POST /api/v1/tenants/{tenant}/webhooks/subscriptions/{id}/test` 使用 `{operationId,deviceId}`，走正式授权与 HTTPS。
`GET /api/v1/tenants/{tenant}/webhooks/deliveries` 返回分页投递及 nextCursor（作为下一次 after），详情地址为
`/deliveries/{id}`。status 来自 RSS 持久状态，transportObservation 只是接收/未知/未发送观察；
attempts 计发布调用，包含发送前准入拒绝。HTTP 2xx 只证明接收，不证明下游业务成功。
每个目标有独立 MessageId；自动重试保持 ID 和精确 body，接收方应按投递 ID 或业务 eventId 去重。

`POST /deliveries/{id}/redrive` 使用 `{operationId,expectedVersion}`，expectedVersion 取查询返回的
recoveryVersion，必须仍处于原自动投递窗口；`POST /deliveries/{id}/replay` 使用 `{operationId}`，
对失败投递创建新身份并关联原投递，保持原 eventId、body 和 TargetVersion。
退休或停用的版本拒绝恢复，不自动改投新 URL。重试未知提交时复用原 operationId。
`GET /api/v1/tenants/{tenant}/webhooks/health` 提供源/目标 Outbox 的规范状态计数，需要 WebhookRead；
源 fanout 死信同样可见，不将无目标记录解释为发送成功。


## Device Access 管理

`GET /api/v1/tenants/{tenant}/devices/{device}/device-access` 使用统一 `filter/sort/fields/limit/cursor`，返回 `items/nextCursor`；`GET /devices/{device}/device-access/bindings/{id}` 读取单条绑定。企业配置目录 `/device-access/enterprise/configuration` 使用同一查询语法，但独立字段目录为 `id/kind/value`，详情为 `/configuration/{id}`。恢复凭据 `/devices/{device}/recovery-credentials` 同样返回元数据分页，秘密仍只通过专用授权披露操作取得。三类游标签名绑定资源、租户、主体、权限、设备（设备级资源）和数据版本；查询、权限或源数据变化后重新开始，不接受旧 `after/afterId/afterVersion` 参数。
`PUT /api/v1/tenants/{tenant}/devices/{device}/device-access/bindings/{id}` 使用 operationId、expectedRevision 和
支持 `put`、`unbind`、`reset_factors`、`repair_binding`、`offboard` 和 `reinstate`；新绑定 revision 为 0。Put 指定同一 Identity 实例的 principal、当前匹配的 DA policy，
以及 existing 稳定账号或 create 平台/账号名。已有绑定换本地目标须新增绑定，不根据名称接管。
Windows 原钥续认沿用员工操作受理时仍有效的来源 ID 和版本；管理员换钥或后台策略推进修订后，原操作的续认资格终止。
管理员按设备 AccountWrite 管理绑定。员工通过现有 RSS 会话及本次用途证明，可对本人已有绑定提交 `{"kind":"reset_factors"}` 或 `{"kind":"repair_binding"}`。目标注册、企业主体和稳定系统账号取自服务端既有绑定，沿原 operations/{operationId} 和 /execution 查询本次回执和端侧结果。
丢失旧手机可使用已登记的独立 WebAuthn 或已关联且获部署授权的 MFA IdP。后者向绑定的 /step-up/oidc/{provider} 发送 {change,returnTarget}，浏览器打开返回的 authorizationUrl，完成 MFA 并经过 Identity 原 callback，携带用途绑定 cookie 提交同一操作。
独立 DA 的 oidc 与嵌入宿主同样显式配置 assurance_profiles 和 private_providers。
选择 WebAuthn 时，向 `/device-access/bindings/{id}/step-up` POST 同一业务正文，完成 Identity WebAuthn authenticate 后携带用途绑定的 operation cookie 写入。证明先于产品锁消费，并与绑定、回执和审计同事务结算。业务摘要不包含 proof handle；成功后精确重试先返回同操作者的原回执，不额外消费证明。摘要不符返回冲突。
响应丢失先读取 `/device-access/operations/{operationId}`，或精确重放原写入。回执保留当次提交快照，最新设备效果另读绑定列表。

`unbind` 必须明确 `disposition: keep|disable|standard`；通常选择 keep 保留账号状态，禁用和降权由管理员显式选择。三种处置均不删除账号或数据。任务摘要绑定该意图，只有一致的原生回读结果才推进 appliedRevision。

通过 `POST /api/v1/tenants/{tenant}/device-access/configurations` 发布 DA 配置，目标仅支持租户默认
（`target.kind=tenant_default`）或单台 DA 设备覆盖（`target.kind=device`，`target.device` 为 DA 设备 ID）。
设备覆盖优先；禁用覆盖会阻止回退到租户默认。当前入口不使用 MDM Scope 分配、排除或 Group；
配置与状态查询使用 DA 独立入口；配置版本由 Policy 唯一持有。
配置持有 selfEnrollment、可选 role（standard/administrator）、mac 登录配置与 Windows 机制配置（`windows.kind=disabled|rss_factor|whfb`）。
role 为 null 时保留已有账号权限，新账号默认 standard。
`rss_factor` 必须提供非空 `accounts` 来源集合（local/active_directory/entra）；`whfb` 固定纯 Entra joined、TPM 2.0 与 PIN，不能配置本地/AD 账号或创建目录账号。变更机制先完成原绑定退役，再建立新绑定；不自动迁移凭据。
serverState、receivedRevision、appliedRevision、effect 各自表达不同事实。
普通配置和角色更新只增加 revision；重新关联人员增加绑定代际及因子世代，Windows 的 `reset_factors` 显式增加因子世代。
撤销立即停止服务端授权；离线本机保持原效果直到实际执行清理，不将接口成功视为即时端侧撤销。

DA 注册授权、凭据替换、撤销、配置签发与查询使用宿主的管理监听器及租户会话。设备注册、续期、获取配置和上报使用设备 TLS 监听器。

设备端使用以下两项能力前，部署方须选用已接入当前 V1 配置快照及撤销回执的 Agent 版本。旧 Agent 会拒绝新的配置响应，也无法领取撤销回执。跨策略本机应用和系统密钥清理由配套 Agent 验收。

管理员通过现有 `POST /api/v1/tenants/{tenant}/da/devices/{device}/registration/revoke` 撤销一次即可。提交前保存 `operationId`；超时或回包丢失时，由原操作者以同一 `operationId` 重试原请求，取回已提交结果。设备回连时用原证书读取 `GET /api/v1/da/registrations/revocation`，得到与管理员相同的原操作回执。安装端将回执的服务、租户、设备和凭据与该安装的 DA 激活记录核对，在本机保存原操作后按该记录释放 DA 密钥；共存的 MDM 继续运行。断网或普通接口返回 401 时保留本机状态。回执表示服务端已撤销，实际清理由安装端记录。

DA 状态上报为 `POST /api/v1/da/status-reports`；注册进度查询为 `POST /api/v1/da/registrations/status`。
状态绑定 mTLS 当前设备身份，sequence 在该设备内严格递增；设备时间仅作描述。精确重试返回原 receivedAt，冲突和历史已清理的旧序号均拒绝。管理员通过 `GET /api/v1/tenants/{tenant}/da/admin/devices/{device}/status` 和 `/reports?kind=status|application&limit=64&cursor=...` 读取最新与历史；新页面不会把旧报告重新算作在线。读取要求 OperationRead，游标绑定主体、权限、设备和查询。

`GET /api/v1/tenants/{tenant}/da/admin/configurations`（可用 `device` 精确筛选）、`/{id}`、`/{id}/versions` 读取配置与不可变历史；`/api/v1/tenants/{tenant}/da/admin/configuration-operations/{operationId}` 为原操作者恢复发布回执。
租户配置要求 RegistrationConfigurationRead/Write；设备配置写入要求 ConfigurationWrite。修改服务端账号角色、自助开通或启用规则同时要求 AccountWrite。
发布 `managedFields` 只授权 mac/windows 客户端设置组；新增或更改授权、受保护配置停用与重新启用须通过 `/device-access/configurations/step-up` 完成用途绑定证明。
`POST /api/v1/tenants/{tenant}/da/configurations` 导出正文只接受 operationId、policy、version、delivery 和 lifetimeSeconds，不能临时提供另一份配置内容。
响应为原始 payload、keyId、signature、digest；`GET /api/v1/tenants/{tenant}/da/configuration-operations/{operationId}` 恢复同一签名回执。
设备安装独立配置签名信任并 ACK 后，以 `GET /api/v1/da/configuration` 获取当前候选，或 `/configurations/{operationId}` 领取精确候选；已撤回或不再选中的版本不能领取。
配套 Agent 使用的当前配置响应一次返回后台候选和本设备所有适用策略的 `authorities`。设备尚未确认候选的签名钥时，响应保留这些授权，候选状态为 `invalid`、制品为空。按每个原签发策略、字段和修订裁决：字段的修订是最近一次授予或显式释放时的策略修订。连续授权期间的旧托管制品可以继续使用；释放后重新授权只接纳新授权期间的制品。按策略保留已见的最高修订，停用、来源缺失和读取失败均不解除已有锁。

`POST /api/v1/da/configuration-reports` 分别报告 received、validated、applied、rejected 或 unknown，不推导状态链，不写入认证资格、绑定效果或签名钥匙 ACK。
报告可以记录已过期或已撤回候选的拒绝/未知事实，但不能使其重新成为可领取或可信应用的候选。
客户端 source 声明始终为 reported；预置信任的部署 authority 才能通过 deployment-evidence 的 configuration 字段证明精确 artifact/digest/nativeDigest 与实际投递。
`GET /api/v1/tenants/{tenant}/da/admin/devices/{device}/configuration` 将可信证明与后台配置裁决分开展示。可信 managed-mandatory 设置优先于 DA 后台设置；授权字段锁定并标明后台值被忽略。合法受管版本在后台发布新版本后仍按授权字段优先；配置来源证明与登录资格的当前策略版本校验分开。设备诊断返回当前签名操作、字段锁及设备自报。确认实际应用需要预置部署方签署完整本地读回，匹配当前后台制品、有效强制字段来源和裁决后的配置。服务端最近回执已过新鲜期且当前制品仍待确认时可显示离线待应用；没有回执时连接状态未知。已存在强制来源的读取失败、过期或冲突会阻断回退；没有配置时安全默认不启用集成。role、selfEnrollment 与服务端启用规则继续取自后台授权。
客户端启动时先读取完整的托管引导快照，再裁决 DA 后台候选；签名内容整体替换，不将省略字段视为增量补丁。服务端按 authority/注册代际及 Policy/字段保留强制来源引用，新的空快照、普通 DA 来源或字段较窄的旧强制包不会清除其他字段的记录；只有通过 step-up 修改原签发 Policy 的 managedFields 才释放相应字段。读取失败、无效或撤除不等同于首次缺失。
原生模板消费者须保持内层 payload 字节和签名绑定的 profile/payload UUID、identifier、version；外层 CMS 可重新签名。完整原生导出装配由 #3093 承接。

RSS 登录恢复密钥沿用本页的恢复凭据列表/查阅入口及 Credentials 权限，轮换/核对使用现有 Credential Policy。独立与嵌入 DA 的管理员须同时拥有租户级 PolicyWrite 和该设备的 AccountWrite，经 `POST /api/v1/tenants/{tenant}/devices/{device}/device-access/credential-policies` 发布精确设备的凭据策略。发布体包含策略 `id`、不可变 `version`、递增 `revision`、设备、RSS Login 操作及绑定、`enabled`、`notBefore`、`expiresAt` 和 `runLifetimeSeconds`。按同一内容和版本重试可取回原结果，`GET /api/v1/tenants/{tenant}/devices/{device}/device-access/credential-policies/{version}` 可读取原版本。定向操作引用该版本；发布新版本、禁用策略或到期会阻止旧版本继续执行。轮换托管后，先完成核验再披露当前值。
它只恢复 Windows 的 RSS 附加因子，仍需正确系统密码；Mac 沿用原生系统及磁盘恢复。
普通列表和事件不返回秘密，系统密码与 Secure Token 不作为可查阅 RSS 恢复材料。


### 离职处置和恢复

绑定 action `offboard` 固定目标人员及其全部当前绑定，先提交本地禁止新 DA 授权的状态，
随后在 `/devices/{device}/device-access/operations/{operationId}/offboarding` 查询分项进度。
POST 子路径 `/identity` 的 `{kind:"execute"}` 使用当前管理员会话停用目标成员并撤销其会话；
需要重新认证时保留 requires_authentication，不保存管理员 session secret。
未知结果使用 `{kind:"reconcile"}` 直接读取被冻结目标账户的当前状态，不扫描账户目录、不接受分页参数，响应为 `{operation}`。只有成功读到目标账户已停用或成员资格失效才确认；读取失败不证明撤销成功。

POST 子路径 `/idp` 使用 `{kind:"execute",target,action:"disable_account"|"revoke_sessions"}`，
target 来自被冻结的分项 ID；先确认账号停用，再撤销会话。使用 `{kind:"reconcile",target}`
读取真实 IdP 状态；负面观察不允许重放未知效果。设备处置沿原任务链恢复，离线时整体保持未完成。
`reinstate` 是另一次 step-up 授权：还需当前 Identity 主体有效且旧外部未知/执行中分项已经核对。
它不会恢复旧绑定、因子或 PSSO 凭据，旧 offboard operation 也不能继续处置新绑定。

DA 因子材料通过 `/devices/{device}/device-access/materials/{id}/versions/{version}/step-up`
发起 WebAuthn，完成 Identity ceremony 后 POST 同级 `/secret`，携带 `{operationId}`。
成功重试保留原 operationId；回执不含秘密，每次披露仍复核当前权限、主体和绑定。
普通 recovery-credentials GET secret 不披露 DA 因子材料。此流程不访问个人 Vault、FileVault 或其他磁盘恢复材料。
`device.access.changed` 生命周期事件复用 Webhook Outbox，包含操作和代际事实，不携带秘密；
事件消费者须自行按 eventId 去重并处理乱序。

### 企业接入配置

`identity.enterprise` 部署配置包含 `key_id/signing_key_file`、`clients` 和 `administrators`。
每个 client 固定 `target`（id/issuer/token_endpoint/client_id/scopes）、provider UUID、Keycloak issuer、
client_secret_file、private_ca_file、private_cidrs、backend_key_id 与 backend_secret_file。
RP assertion issuer 必须各自独立；Keycloak 专用 client 信任对应 ES256 issuer，禁止 assertion 重用，
限制有效期及 access token 到 30 秒，不授予 offline_access。backend secret 至少 43 字符，使用独立随机材料。
管理员 adapter 固定 provider/issuer/clientId/addresses 与受保护服务账号密钥文件，用于显式离职操作。

业务 RP 与人员映射由 GET/POST `/api/v1/tenants/{tenant}/device-access/enterprise/configuration` 管理，
写入用同路径 `/step-up` 发起证明。配置种类为 relying_party、subject、windows_key；
operationId/expectedRevision 保护幂等和 CAS。RP 固定 HTTPS callback、能力和部署指纹；
修改部署配置后先显式更新 RP revision，旧交接立即拒绝。稳定 IdP sub 永久归属其人员，不能重新分配给另一主体。
业务 RP 保存响应丢失时，原操作者使用当前管理会话 GET 同路径的
`/operations/{operationId}`，可加 `?applicationId=<原始 RP ID>` 核对对象。
首次保存只需原操作 ID。成功响应中的应用 ID、修订和启用状态取自该次提交；
当前配置通过详情 `/configuration/rp:<id>` 读取。404 `operation_not_found` 表示没有匹配的原回执，
应保留结果未知并避免自动重提。会话失效须重新认证，撤权或服务故障按相应错误处理。
Windows key 登记使用 wire 的 KeyRegistration.signing_bytes。本人修复或因子重置实际应用后，由受保护客户端向设备端 /device-access/operations/{operation}/windows-key 提交 KeyRegistration，使用已登记的私钥签署原操作和当前修订，同时提供设备 mTLS 与 x-rss-user-session。current 表示原钥已续认；registration_required 表示需要按企业管理流程登记。员工无需选择密钥。


### FileVault 独立托管来源

FileVault 元数据的 subject 包含独立 custody 及 epoch；外层注册字段记录材料最初来源，不再决定 FileVault 托管的生命周期。
材料目录与授权披露通过当前来源映射访问：撤销一个采集来源不撤销另一个有效来源的材料。
`POST /devices/{device}/recovery-credentials/filevault/configuration` 只配置已有 CMS 的采集授权，不安装 profile 或轮换密钥。
`POST /devices/{device}/recovery-credentials/filevault/link` 要求已验证的 MDM/Agent 设备关联和两侧 SecurityOperate 权限；
归并在同一事务中重新保护材料并保留历史，不能按接收顺序决定哪个 PRK 有效。真实恢复解锁仍须独立验证。


## 用户 Vault 同步

每个 DA 用户账号对应自己的 Vault；客户端查看和使用凭据，DA 只存密文。
同步不要求 MDM 注册、OS 账号绑定或管理员权限。新设备登录 DA 后输入自己保存的恢复码；
恢复码仅在客户端派生用途分离的恢复签名和根封装密钥，不上传服务器。
加入时必须显式提供 reset_devices；false 为普通加入，true 表示退出全部旧设备并加入，
由同一恢复证明绑定。后者更换本 Vault 的授权代次并清理旧设备、挑战和回执，保留加密内容；
设备满额或旧设备全部丢失时可用。新代次拒绝所有旧请求，响应丢失后以新挑战查询原操作。
日常设备只保留本地系统保护的 Vault 根与自己的独立设备签名钥，不保留恢复能力。
企业管理员不能恢复或转交此 Vault，账号密码重置不改变恢复公钥。

当前 V1 协议由 `agent-wire::vault` 持有。`POST /api/v1/da/vault/challenges` 签发
绑定当前用户、同步代次、设备、操作和动作正文的 120 秒挑战；`POST /api/v1/da/vault/execute`
完成签名请求。挑战携带服务端认证证明，签发不占持久名额；持钥证明通过后才原子记录一次性消费。
普通操作的有效消费记录最多 256 条，过期自动清理；撤销和恢复不受普通操作的名额限制。Initialize/Join 需要恢复签名和新设备签名；其余动作需要当前有效设备签名。
调用者不提供 owner；初始化、加入、移除和写入支持相同 operation/正文的精确重试，
Operation 动作查询未知提交。所有重试仍检查当前会话、同步代次及设备授权。
Read 返回当前变更和删除标记，每页最多四项；翻页时数据发生变化须从原 after 重新读取，
完整读取之前不能推进本地同步水位。同条目冲突不自动覆盖，Write 批次全成全败。

请求沿用 128 KiB 限制；每批最多四项，每项解码密文最多 24,000 字节；每用户最多
10,000 个活动条目、32 MiB 编码密文、100,000 个保留条目身份（含删除标记）、
100,000 个普通内容写操作回执和 32 个活动同步设备。每个授权代次的历史设备身份最多 10,000 个，不能重用。
授权操作不受普通内容写回执额度限制，保证设备撤销和恢复可用。
达到配额返回容量错误，不静默删去回执或删除标记。
设备移除阻止后续同步，不擦除已下载内容；保留过恢复码的人仍具备重新加入的能力。
本期不提供恢复码更换或整个 Vault 重加密。全部设备和恢复码丢失时无法恢复。

本仓交付同步服务端和协议；Agent 解密、界面、Windows/macOS Provider 同步仍需消费固定
服务端 revision 并独立验收。未开启同步时本机 Vault 保持独立，不上传本机 OS 保护材料。
