# Policy 与设备交付

Resource 持有不可变内容。Policy 持有组织持续分配及六类闭合 Action；Operation、Run、Attempt 持有实际设备执行。管理员会话、岗位或权限变化不撤销已经发布的 Policy；当前管理员可显式停用或修改分配。

执行型 Policy 在 Agent 签入时按当前 Scope、触发、频率、窗口和历史原子受理。发布不展开全部设备 Run，没有 Policy×设备×周期任务矩阵。每次签入分页查询，持久游标循环访问后续策略。Offer、内容下载、Start permit 和事件回执复用原通道，签名绑定 tenant/device/task/attempt、内容摘要与预算。

频率区分每执行版本一次、每次入组一次、每次触发；直接设备分配只记录目标定义变化，不预生成设备任务。显式重执行是一条有期限的持久触发，仍由设备主动领取。定时触发在签入时计算，迟到按 Skip 的明确容忍秒数或 CoalesceOne 处理。窗口支持跨午夜，归属开始日；DST gap 跳过，fold 取较早时刻。已经开始而结果未知的脚本按 tenant、device 和逻辑 Resource 身份阻断后续执行；同一 deviceId 下的新 Policy、版本、续证和取消请求均不能绕过，原 attempt 的迟到结果可以结算 Unknown。新注册使用新 deviceId，不继承原执行或其屏障；旧身份的撤销独立处理。

配置型 Policy 由成员、内容、注册与能力变化驱动。持久批次分页找出必要设备，比较期望配置和已知状态，再复用现有 MDM 队列。Windows 在管理会话交付；Apple 使用已有 APNs 通知及 MDM Profile 协议。经典 Apple Profile 的根标识归属一条策略，同策略更新直接替换。可共享的配置效果在最后一个分配退出时移除。冲突单独报告，Windows 防火墙退出不能声称回滚；Apple 仅移除本分配持有且受支持的 Profile。

## 持有与事务

`policy` 持有定义、状态、CAS 与执行语义版本；`policy-service` 持有管理、发布、重跑、分配、事件批次和所属 worker，`policy-postgres` 持有对应存储、锁及权限准入。Inventory 编排 Group，`scope-service` 独立拥有 Scope，资源目录由 `resource-service` 持有。各业务 owner 独立拥有其设备来源变化扫描和推进。

`script-service` 持有脚本冻结输入、参数、Run、自助服务回执、输出及恢复；Inventory 持有 Agent/native collection task 和逐 attempt 的 collection report。原生采集只保存投递进度，报告是采集终态的唯一来源。`software-service` 持有软件冻结输入、安装和移除、跨渠道效果去重、rollout 统计及 Agent 安装派发；`registration-service` 持有 Enrollment 任务、Bootstrap/SCEP 和注册身份。Software 通过原事务中的窄参与接口消费 Registration，Registration 不依赖 Software。Device 持有固定 restart/lock/wipe 的确认、授权、操作和完整退管阶段；Registration 持有访问控制、登记和凭据退休围栏，Recovery Credentials 持有凭据任务。Agent、Windows、Apple 通道持有协议交付与持久状态，App 按实际存储归属装配具体参与者；重复或缺失 owner 属于完整性错误。

Policy 发布分别消费各 owner 的 `Inputs`，事件批次通过 App 定向受理并读取原操作事实。参与者借入发起方 runtime 的同一事务，成员决定、执行意图、审计和持久 wake 在原 claim 保护事务内提交。各业务 owner 共用设备 fence、128 个活动任务上限、原连接池及恢复并发预算；一个宿主 relay 循环调度所属 outbox。各 owner 持有自己的持久恢复检查点，通知丢失与进程重启不会丢掉工作。

App 生命周期显式装配各 owner，宿主只统一持有 `command_database` 对应的共享事务 runtime、读池和恢复并发预算。资源获取后立即登记到同一 RSS startup/shutdown 栈，后续装配失败也能回收；业务服务借用资源，不负责关闭共享连接。Script、Collection、Device、Task Trust 分别有独立装配入口；Content 的资源获取与关闭归 Content 装配。测试共享资源与材料准备，各真实消费者显式连接其所需业务 owner。

Agent 在同一个有界候选页中按 `(available_at,id)` 排序检查，协议表保存唯一 offer 游标。自助服务先在同一请求锁和事务内检索各 owner 的原回执，只有全部缺席才按当前 Policy 分类；Policy 改类不会改变旧请求归属。Policy 历史由 App 在一个只读快照内合并各 owner 的有界页面，并在返回前复验当前授权。

`task-state` 单源持有 Run/Attempt 的纯转换，业务 owner 持有实例与结果。`task-trust` 持有受保护签名密钥、信任版本、ACK、观察和操作回执；签发在消费者原事务复验 Registration 与安装资格。Agent 通道持有未过期签名引用查询，通过退役窄接口参与同一事务，不拥有信任状态。Telemetry 与信任 HTTP 入口直接消费 task-trust。

Action 直接持有对应资源选择：脚本、原生采集和配置使用 Exact，软件和 Agent 安装使用 Software，Enrollment 无资源。`ResourceIdentity` 只借用资源及版本坐标。`ActionKind` 持有持久标签和目录解析；完整 `Action` 根据显式 channel 决定 AssignmentBehavior，软件候选 SQL 同时限定 action kind 和 channel。显式重跑只支持已有消费者的脚本和 Enrollment。

Script 和 Inventory 的资源准备分别核对参数、采集字段、平台能力与原生权限，Content 单源验证实际制品。预览仅在只读快照内校验资源和当前目录；发布在调用方原事务中冻结业务输入与必要 collection 定义。Device 授权入口只接受固定控制与退管权限。

预览复用资源和内容校验，但不登记采集定义、不封存配置、不发布版本或执行任务。软件草稿只持有 Scope、rollout 和冻结内容，历史版本为 `None`；阶段分母仍读取当前真实 Scope，成功事实为零。持久软件分配使用真实版本并共享准入计算。

软件副作用防重从设备 owner 读取尚未释放的关联端点，独立于 Policy 的 Scope 写法；此读取只扩大冲突检查边界，不赋予目标授权。关联身份待复核时保留阻断，同包依赖、资源别名和跨通道 Unknown 均不能绕过。原生投递登记现有设备命令恢复任务，协议操作与共享 Run 使用同一身份。

当前软件定义要求持久化显式 channel；仅管理输入省略 channel 时规范化为 Agent。Action 自身持有指纹材料；软件指纹包含 channel 和完整变体选择而排除 rollout，Scope 变化也不产生新执行版本。固定的六类身份 fixture 验证此约束，不保留旧 ResourceBinding 或冻结接口。

各业务 owner 不依赖 Flow。App 为各业务装配所需的 Scope 准入、Device 关联事实与 Policy 候选读取；查询消费方组合预览和分配设备页。读取借用调用方原事务，不创建第二事务，也不传递完整 Flow 对象或授权黑盒。原生交付、回执及 Windows 缓存重放都重验当前来源、凭据和授权。分配页锁定当前不可变 Scope 结果，在执行方合并有界来源页与自有执行记录。软件阶段计数保留单 SQL 的声明级快照，避免拆查询造成分母与 Run 事实不一致。

`Queries` 独立持有所需读依赖，不持有完整执行服务、outbox、reconcile 或签名私钥。目录、统计、复合游标、摘要、详情、能力及观察以类型化事实返回。摘要结果与完整详情分离，摘要移除输出和诊断流；详情与能力在事务内检查当前授权。目录先过滤可见设备，再统计和分页。HTTP 装配读写入口统一使用 `/api/v1`，实际路由由 [Management HTTP 装配](../../crates/management-http/src/router.rs) 单源定义。

当前安装按对象 owner 建立最终结构，业务身份和保护 AAD 保持原有语义。Script 持有 `mdm_script`；Inventory 持有 `mdm_inventory.collection_tasks` 及原有逐 attempt 报告；Device 持有 `mdm_devices.control_operations`、`unmanage_runs`、退管进度和恢复检查点；配置操作归 Policy；Scope 持有 `mdm_scope`；各通道持有所属协议投影；Policy 持有 `mdm_policy` 中的定义、版本、回执、触发、事件批次与成员、分配及工作记录。共用操作响应回执由 Audit Integration 单源持有，并借用调用方原事务；业务审计事实仍由实际业务 owner 生成。提交未知与回滚失败不会被转换为成功。


Scope 是目标计算的唯一 owner。成员三值结果与定义版本决定集合准入；Unknown 排除依据不能放行。首次结果尚未完成或定义已变时阻止新执行；完整冻结结果可在普通资产切面消费推进期间继续使用，操作仍重验设备与注册身份。暂时等待不能据此移除已有配置。已受理执行绑定原 deviceId，新注册不接续旧任务；撤销原设备身份后阻止其任务继续启动。

配置持续分配和单次命令期限独立。临时缺少注册或能力时保留分配及诊断，相关事实到达后自动核对。脚本成功只表示退出结果；MDM 收到回执也不等于效果已经核实。采集输出仍通过 CollectionRun → Observation → Inventory，非法、部分、截断和迟到结果保留最后可信值。

Content 持有内容流及其锁、permit 与截止时间；Agent 通道持有 Offer、Start permit 签名、领取、事件去重、取消分页与内容交付资格。各业务 owner 持有自己的命令提交、准入与结果归档。事务消息、后台 claim/lease 和协议状态机复用现有设施。Agent 与 MDM 共享关联身份和管理查询，各自保留状态机；不引入 Agent 推送、SSH 或远程终端。

通道交付借入宿主配置的命令连接和发起操作的 PostgreSQL 事务，业务参与端口只接收原事务或原连接。通道通过自身定义的业务参与端口调用具体 owner，也不新增池、角色或统一交付框架。Registration 是注册身份的唯一权威；原业务 command/outbox/audit 原子性、当前来源授权、fencing、提交未知和回滚失败均保持。

Agent 的原始 Offer/permit 是唯一已交付材料，不另存 execution material；历史读取只解码并核对任务身份，当前下载、启动和事件仍重验当前授权。绑定的原始能力公告单源存储，缺失表示 Unknown。Windows 持有会话、attempt/item/frame、能力查询与逐字节重放；Apple 持有命令、DDM publication、资产交付、用户通道和 APNs。业务查询可读取通道事实，协议写入仅由所属通道完成。当前安装直接建立最终 owner 结构，不提供旧结构兼容层。

## 设备领取与效果归属

Script 的受理事务保存冻结输入、Run、原 Outbox 与审计。Relay 按原消息指纹提交网关接纳后，Agent 即可轮询该 Run。Agent Channel 在同一领取事务写入签名 Offer、原 Attempt 和领取请求回执。未接纳的 Offer 租约到期可换领；Received 保留原 Attempt，Start 重新核对授权并签发执行许可。已开始的脚本超时进入 Unknown，阻挡同设备、同逻辑资源的新执行。有效注册提交的原 Attempt 迟到结果可以结算这次执行，脚本退出码只描述该进程的结果。

原生 Device Control 在创建事务内绑定操作、CommandSpec、原 Outbox 和审计。Windows 和 Apple 从网关已接纳、命令已 Published 或 Received 且仍获授权的候选中领取。Windows 用原会话、消息与命令坐标关联 Attempt，Apple 用注册、设备或用户通道及 CommandUUID。断线后以原协议材料、期限及当前资格决定能否重发。Restart 的 ACK 推进 Received，核实实际效果需要独立观察。超时、撤权与换代阻止新的派发，历史 Attempt 仍归原操作；不确定的写入不能自动换通道重做。

两条路径共享持久回执、交付前资格复验和原 Attempt 归属。设备锁约束并发，候选顺序用于有界扫描。两类 Outbox 当前都没有设备分区键，因此没有同设备全局 FIFO 保证。普通失格候选可以跳过，损坏的候选可能使整次领取回滚；Relay 队首隔离只处理消息层的故障。

Software 在原 Run 中冻结受理时已确认的设备关联坐标。另一通道只有在同一租户、关联及版本仍获确认、目标与请求所需的全部安装效果均有核实证据时，才能将请求判为已满足。重新注册和后补的关联不能追认原结果。未决效果按未释放的关联端点和每个安装步骤的目标阻挡冲突。Agent 在 Offer 和 Start 核对冻结的步骤与安装主体。已核实的设备级依赖可单独满足原生安装，兼容的后续读回保留整份计划的证据。灰度阶段记录当前目标引用的原证据 Run。等待能力的自助请求通过当前授权后可按同一证据结算，执行保持未开始，管理历史和自助状态显示已核实，PolicyTerminal 发送 satisfied。原 Attempt 的迟到或等待重启结果仍只更新原 Run。

RSS Direct 可省去选中原生命令的 Relay 步骤。它为一条命令固定一个领取身份，产品仍需绑定原协议 Attempt、在响应交接前复验、处理唤醒及重连。当前保留 Outbox 和 Agent 的 Offer 租约。以后接入 Direct 时，先固定包含直接领取的 RSS 版本，再以一个原生命令验收响应丢失、按原身份重连和换代后的迟到回执。

## 来源

- jsonschema `c6ee21efc29083422e466aceb2a15bf1e50c83b3`，`crates/jsonschema/src/options.rs`。
- ring `2723abbca9e83347d82b056d5b239c6604f786df`，`src/signature.rs`。
- Jiff `4100a7c71125b9523029566d1d18f8b227ecd18c`，`crates/jiff/src/tz/ambiguous.rs`。
- osquery `1889d51f0d1680672016a801e9d65799eb5fc5dc`，`osquery/config/packs.cpp`、`specs/utility/osquery_info.table`。

- serde `a866b336f14aa57a07f0d0be9f8762746e64ecb4`，`serde_derive/src/ser.rs`（newtype 直接委托内部序列化）。
- kube `45f9c9b18b6ef72ad65769781c5b1e2e90bc3243`，`kube-runtime/src/controller/mod.rs`（闭合调度行为）。

退管由 Device 的同一个 claim 和借用事务推进 cleanup、unenroll、revoke、complete。App 仅连接各 owner 的清理参与接口，不持有阶段机。Registration 的退休回调先建立登记围栏，再调用各 owner 撤销其工作；中间阶段在持久存储恢复，提示丢失由有游标的有界扫描补齐。取消、超时或 Unknown 不证明远端停止，晚到结果不得恢复普通工作资格。Configuration 的详情与 DDM 直接读取配置 owner，Device 不提供跨业务查询回退。

## 共享基础服务的安装边界

Agent、Registration、PKI、Task Trust、Policy、Scope 与 Recovery 的共享存储由宿主在构造时固定选择 `StorageProfile::Mdm` 或 `StorageProfile::Da`。选择不来自 HTTP 参数；SQL 对象由 owner 的编译期字面量选择。每个凭据、任务参与者、签名材料与授权证明必须保持同一 profile，跨 profile 的相同租户、注册和任务编号不代表同一权限。公共 Inventory 和 Group 通过其公开读取与投影接口消费。PKI 的签发、信任、轮换与操作状态同样按 profile 隔离；原生信任下发关系独立安装，DA 不装 Windows/Apple 表。原生注册、软件安装校验和恢复资格是显式参与者，缺席时相应入口返回 Unsupported。

`rss-mdm-install-support` 只拥有有界安装连接、排他锁、单元回执与不可变安装绑定。Identity、Audit 与业务单元的装配由宿主持有。DA 的共享对象集中在 `rss_da`，owner 提供精确对象和权限清单，宿主合并校验；不探测其它 schema，不回退旧存储。当前 V1 直接替换，既有数据升级不属于本次交付。

Agent owner 的 `foundation` T2 使用独立数据库和真实公共安装单元，运行 Enrollment 任务提供者、持久化观测、签名与重放流程。该证明不要求 MDM App bootstrap 或原生 MDM 监听器。`Opened` 只表示系统注册入口已打开；只有服务端实际 MDM 注册与独立采集的观测可分别证明其对应事实。
