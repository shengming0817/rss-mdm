# 本地开发

本仓独立维护 Cargo workspace。工具链、依赖和命令分别以 `rust-toolchain.toml`、`Cargo.toml` / `Cargo.lock`、[Makefile](../../Makefile) 为准。先阅读 [协作入口](../../AGENTS.md) 与 [验证规则](../rules/verification-scope.md)。

```sh
make build
make check
make test
make t2
make ci-plan CI_BASE=origin/develop
```

`make ci` 运行当前影响范围的快速检查并编译/发现测试，不启动真实依赖。`make t2 MODULE=affected` 按直接输入执行已登记的 owner 证明，`MODULE=all` 执行全部活跃登记，`MODULE=foundation.tenants`、`MODULE=task_trust` 等选择专项。`make ci-full` 在同一构建租约中组合快速检查与活跃 T2。入口直接检查当前工作区，无需预先提交源码。

当前证明由 `hack/t2_registry.py` 登记载体、直接输入和资源需求，Rust 函数由 nextest 实际发现。每例在 owner 内建立最小合法前态，测试之间没有运行顺序或输出依赖。普通授权/租户/Task Trust 案例共享兼容的可写库，以独立主体和租户隔离；权限故障、空库恢复和宿主连接观察使用专属库。执行复用现有 Compose PG/TLS、生产角色及迁移，不调用完整产品初始化。Task Trust 的签名证明复用环境级真实 CA/CRL，并验证材料有效期；案例只签发所需隔离设备证书。环境位于 `artifacts/dev-environment/foundation-t2`，`make dev ACTION=reset DEV_ARGS='--group foundation-t2'` 显式清理不兼容或不再需要的环境；包含 Inventory 混合负载的运行使用独立的 `foundation-capacity-t2` 组，其重置命令为 `make dev ACTION=reset DEV_ARGS='--group foundation-capacity-t2'`。

Resource 的常规目录 T2 复用现有 50,000 行 keyset 夹具，检查子串语义、租户边界和前两页。`RSS_MDM_RESOURCE_INDEX_TRIAL=1 make t2 MODULE=directory.query` 额外遍历全部子串结果，并在可回滚事务中对照正式角色的执行计划、GIN 大小与写入 WAL。JUnit 分别记录 HTTP 和计划／写入对照耗时。

`RSS_MDM_FROZEN_INPUT_TRIAL=1 make t2 MODULE=planning.owners` 在独立 PostgreSQL 数据库运行冻结输入实验。热租户有 40,000 条历史事件和 8 组规则，冷租户有 64 条和 1 组规则。任务复用实验以真实启动请求生成冻结来源，保留 2,048 条已发布或已取代的历史。JUnit 的 `frozen_plan` 保存业务角色的原始执行计划，`frozen_reuse` 保存单次查询的 TOAST 访问和单独重放的解码字节，`frozen_lock` 记录持锁区间。覆盖检查在持锁事务内计时；任务复用从另一连接采样，`observed=false` 表示采样未捕获目标锁。实际 Group 发布与 Compliance 捕获各在无变化和单条相关变化下运行。另一连接连续观察同一目标的事务锁，输出从取得到释放的上下界，并核验新成员集或捕获的 ready 状态。常规 T2 以较小数据量验证相同决策。

发现、执行日志、JUnit、资源动作和当前源码状态写入 `artifacts/local-t2`，CI 组合执行写入其自有 `t2` 子目录。显式模块零发现、漏跑、业务失败和清理失败均阻断；合法 affected 空选择记录 `skipped/no-modules-selected`。共享环境按数据库实际代际、schema 清单、角色输入和有效 TLS 材料核对后复用，专属库在 finally 中清理。

当前 `all` 仅表示全部活跃登记的证明：当前授权、授权/Audit 原事务、敏感 HTTP 响应审计门、租户使用屏障、恢复 reservation/资产 epoch 幂等、宿主启停，以及 Task Trust 滚动激活、逐设备当前世代 ACK/CAS、真实签名绑定、原操作回放与待用签名退役屏障，以及 Agent 真实认证领取、Windows TLS 会话重启续传和逐字节重放、Apple CommandUUID/UserID 回执与 DDM 同步提交。协议测试不证明真实操作系统效果；Windows 测试直接使用 TLS listener，不覆盖生产网关部署。恢复例不验证 pg_dump/pg_restore、文件/密钥恢复或恢复后启用。完整安装、整包备份恢复、API key 轮换、网络策略、first-use、用户资料和 baseline 恢复尚未重建；其它领域和 T3 独立，不能由该集合宣称产品全覆盖。`script.delivery`、`inventory.collection`、`task.composition`、`task.locking`、`task.recovery` 与 `device.retirement` 分别验证 Script 的 Offer/Start 资格变化、持久 Unknown 与原 attempt 迟到回执、跨 owner 容量和自助回执，以及 Inventory 报告预留／封存与投影分离。`software.deployment` 验证关联端点跨渠道／别名防重、持久 Unknown 屏障和 rollout 同快照计数；`registration.installation` 验证真实 Bootstrap 证书绑定原安装及注册身份后的唯一 grant 准入与回放。纯模型沿用 owner T1；settings 聚合与纯 HTTP 错误适配没有独立持久动作，不新增重复 T2。

构建需要 libxml2 开发头文件、pkg-config 和 libclang；Linux 使用 `libxml2-dev clang pkg-config`，macOS 使用 `brew install libxml2 pkg-config llvm`。WSTEP 证书签名验证使用 libxml2 的原始 DOM 规范化，运行镜像需提供 libxml2；[Dockerfile](../../deployment/Dockerfile) 持有镜像依赖。

遥测查询（`telemetry.query`）和独立 DA（`device_access.foundation`）的 T2 使用宿主 PATH 中带 HTTP SSL 模块的 nginx，结果记录实际版本。运行 DA 模块前，确保 IPv4 和 IPv6 loopback 均可用，两个客户端分别从 `127.0.0.1` 和 `::1` 连接网关。

## 后台运行预算

运行配置的 `background` 设置设备后台并发、数据库总连接配额及各 owner 的领取、扫描、执行、重试和排空预算。启动按实际物理池及前台、领取、续租、结算预留核算；配额不足或溢出则拒绝启动。进程共享池和 worker，各领域分页发现自己的持久工作作用域。租户总量不参与预算乘算；新增租户不会创建常驻任务或池。

标准部署设备恢复与计算并发各配置为 8，实际按到期任务和空闲槽位运行；领取与扫描页宽分别配置，示例值不表示设备容量或吞吐保证。改变实际资源或并发时通过原部署流程应用，见[安装指南](../deployment/installation.md#运行后新增租户)。

## 构建槽位与缓存

Make 的 build/check/test、CI 和 T2 状态入口由 [启动器](../../hack/build_run.py) 管理：默认四个槽，
每次完整命令独占 worktree 和 target，子进程继承租约。worktree 身份由系统 Git 解析，
从子目录启动仍锁定同一 checkout；子命令保留原启动目录。同 worktree 优先复用空闲槽；槽换属时清理旧产物。
槽满、分配器忙、worktree 或目标目录已占用时立即失败，待原运行退出后重试。槽数不限制每个 Cargo 的编译线程数。
换属或退役清理持有该槽独占租约，可为当前用户拥有的 Go 只读缓存目录补用户写权限；不跟随符号链接，不清理活跃槽。权限或 I/O 错误仍终止构建，解决原因后可重试；清理失败不会登记新 owner。

| 配置 | 行为 |
| --- | --- |
| `MDM_TARGET_POOL_N` | 默认 `4`；正整数调整槽数，`0/off` 改用当前 worktree 的 target |
| `MDM_TARGET_POOL_ROOT` | 默认 `~/.cache/rss-mdm-cargo-target-pool`，必须是空目录或已标记的专用池 |
| `CARGO_TARGET_DIR` | 显式目录绕过池分配，仍须取得独占锁；不能与显式正数槽配置共用，也不能指向池内部 |

例如定向验证使用同一个启动器，不直接运行正式 CI/T2 脚本；这些脚本在缺失有效租约时会拒绝执行。

```sh
python3 hack/build_run.py -- cargo test --locked -p rss-mdm-inventory
MDM_TARGET_POOL_N=2 make ci CI_BASE=origin/develop
MDM_TARGET_POOL_N=off CARGO_TARGET_DIR="$PWD/target" make test
```

`make ci-plan` 仅预览，不占槽或启动缓存。直接 `cargo` 使用当前 worktree 的本地产物，不接入上述锁或自动缓存；
不要同时直接操作受管运行正在使用的 target，也不要在启动器的子命令中通过 `--target-dir` 等参数更换 target。

受管运行直接调用 rustc，复用槽内 target 的增量产物，不启用 sccache。独立缓存服务可能在客户端退出后
继续写入 target，无法由客户端租约保护；因此删除旧缓存 wrapper，不保留自动缓存配置分支。
入口拒绝显式自定义 rustc wrapper，并覆盖祖先 Cargo 配置中的 wrapper。旧共享缓存和服务不自动清理或停止。

锁键统一折叠路径大小写和 Unicode 规范形式，保证目录被 `cargo clean` 删除、以不同拼写重建后仍互斥。
因此在大小写敏感文件系统上，仅拼写大小写或 Unicode 形式不同的目录也可能被保守地判为占用。

INT/TERM/HUP/QUIT 取消信号会转发到运行进程组，五秒后仍存活的进程会被终止。若入口被强制杀死，后代进程可能仍持有租约；
不能只凭入口 PID 消失就删除产物或锁文件。锁独立存放在 `~/.cache/rss-mdm-build-locks`，不随 target 清理。
池损坏或遗留进程无法确认时改用新的专用池，并先排查原进程；不删除活跃锁、不自动接管未标记非空目录。
旧公共 target 不自动迁移或清理，确认所有旧构建退出后再自行处理。

## 原生协议 schema 来源与生成

`rss-mdm-native-schema` 是开发工具，不参与产品服务装配。固定来源由
`crates/native-schema/sources/` 中的确定性 ZIP 与 `lock.json` 持有。生成入口先校验归档摘要，
再还原被 Git 忽略的展开目录，并核对归档内逐文件来源、许可证和摘要。Learn 完整正文不入库；
普通离线生成消费 `windows-mdm/schema/learn-facts.json` 的结构化适用性与来源 URL/摘要。
普通构建和生成检查均不下载来源，不跟随浮动分支。

```sh
python3 hack/build_run.py -- cargo run --locked -p rss-mdm-native-schema -- --write
python3 hack/build_run.py -- cargo run --locked -p rss-mdm-native-schema -- --check
python3 hack/build_run.py -- cargo run --locked -p rss-mdm-native-schema -- --check-windows-sources
```

前两条命令生成或核对两平台实际编译使用的 schema，包括 Windows DDF 节点及 ADMX 参数合同。
Apple 历史正式来源合成为一份带版本条件的字段图，
保留原生字段的引入、移除及设备/用户条件，不为旧 RSS wire 生成兼容执行路径。
最后一条命令校验 DDF/ADMX 字节及模板策略引用；来源引用完整不代表 Windows 原生执行已验证。
schema 检查也不替代操作语义、真实 HTTP/DB 接缝或独立真机验证。

来源更新须固定官方 revision 或归档摘要，再重新生成并验证受影响行为。结构化 Learn 事实保留
实际消费的适用性及可追溯 URL/摘要；ADMX 归档保存模板及可取得的许可文本。只有需要重新导入官方 MSI
时才使用 `--import-admx <来源清单> <显式暂存目录>`；该操作只读取已下载且摘要匹配的归档，
不安装或执行其中程序。临时归档和提取目录放在被忽略的 `artifacts/` 下。

## Inventory 调试

示例程序使用受控操作员提供的 `DATABASE_URL`、`PG_CA_FILE`、`MDM_SCOPE_FILE`；scope 文件不是来自请求的认证声明。输入格式见 [fixtures](../../fixtures)，示例入口见 [examples](../../crates/examples)。

```sh
cargo run --locked -p rss-mdm-examples -- ingest-fixture fixtures/snapshot.json
cargo run --locked -p rss-mdm-examples -- project
cargo run --locked -p rss-mdm-examples -- inspect snapshot-1
```

`inspect` 返回 `assets.scalars` 与 `assets.arrays` 元数据；数组条目通过有界分页读取，不再在调试结果中内联整数组。

持久 receipt 仅证明报告接收，资产查询须另看投影状态。完整 Snapshot 只替换其明确的 scope/coverage，Partial/Failed 不清空最后完整事实；Delta 需要连续来源序列。提交未知时保留原报告和操作身份查询、精确重放，暂时查不到不能证明回滚。

产品运行和初始化使用 [安装指南](../deployment/installation.md)，不以示例 CLI 代替生产入口。

正式部署、完整初始化和开始产品 T3 使用[正式 Compose 入口](../deployment/installation.md#全新实例安装)。以下 worktree 环境含开发 fixture，仅用于开发，不替代真实安装和租户开通。

## Worktree 开发环境

默认四槽共享 target 池及其独占租约保持不变。环境归属由 worktree 绝对路径决定，和槽位分配、复用、换属无关；四个 worktree 可并行开发，槽满时构建明确失败。

```sh
make dev ACTION=up
make dev ACTION=init
make dev ACTION=status
make dev ACTION=stop
make dev ACTION=reset
```

默认管理 `development` 环境。stop 保留数据，reset 核验 worktree 归属后只删除指定环境，不清理共享 target 池。不要依赖 Compose 自动推导项目名。环境数据可丢弃，角色输入不兼容时 reset 后重新 init。

init 使用正式角色 SQL、产品 migrate、initialize 和 initialize-authorization。输出本机 Rust 的配置路径、HTTPS origin 和 nginx 配置路径，账号密码仅写入权限 0600 的 operator/account-password 文件。通过已有构建启动器运行 `rss-mdm serve --config <输出路径>`；`serve` 在绑定管理 listener 后向 stdout 写一行 `{"event":"listener-bound","address":"127.0.0.1:实际端口"}`；`listen` 端口为 0 时由操作系统分配，回执不代表 readiness，仍须探测 `/readyz`。本机 HTTPS 调试使用输出的 nginx 配置，设置 `MDM_WEB_ROOT` 指向已构建 UI，必要时设置 `MDM_NGINX_MIME_TYPES`。私有 CA 仅为该环境使用，不跳过 TLS 校验。

完整容器联调使用已经构建的产品和 UI 镜像，init 固定其实际镜像 ID：

```sh
make dev ACTION=init MODE=container DEV_ARGS="--server-image <产品镜像> --web-image <UI镜像>"
make dev ACTION=up MODE=container
```

产品构建仍使用 release.py 正式入口，`CARGO_BUILD_JOBS` 控制镜像编译并发，BuildKit 缓存按 worktree 命名。网关与应用共享容器网络命名空间，管理端口保持 loopback-only，PG 经 bridge DNS 访问；默认 localhost 模式的外部端口只绑定 127.0.0.1。容器重建导致端口变化时重新 init。运行容器不挂载操作员秘密。

外部签发证书通过实例环境配置加载。复制仓库根目录的 [`.env.example`](../../.env.example) 为 `.env`，
按自己的部署填写公开 origin、宿主绑定 IP、证书链和私钥路径。例如：

```dotenv
MDM_PRODUCT_ORIGIN=https://mdm.example.com
MDM_GATEWAY_BIND_IP=0.0.0.0
MDM_GATEWAY_TLS_CERT_FILE=./deployment/certs/fullchain.pem
MDM_GATEWAY_TLS_KEY_FILE=./deployment/certs/privkey.pem
```

这里的域名和文件名仅为示例；DNS 指向部署宿主机，证书必须覆盖实际 origin 的主机名。
公开 origin 使用小写主机名，默认 443 不显式写入 URL；非默认端口必须写入 origin 并与 TCP 发布端口一致。Nginx 监听与 Compose target 均由公开 origin 的端口生成；开发工具加载生成的 ports 文件，不另行配置容器端口。
路径相对于当前 worktree 根目录解析，也可以使用绝对路径引用 worktree 外的已有证书。
`.env` 和 `deployment/certs/` 被 Git 忽略，私钥内容不放进 env 或镜像。
本入口仍为开发联调环境，包含 fixture 数据库和初始化账号；外部证书不改变其用途。

容器 `init` 默认读取当前 worktree 的 `.env`，也可用 `--env-file <实例env文件>` 指定：

```sh
make dev ACTION=init MODE=container DEV_ARGS="--server-image <产品镜像> --web-image <UI镜像> --env-file <实例env文件>"
make dev ACTION=up MODE=container
```

环境文件由 Docker Compose 解析，shell 中的同名变量优先。这些值用于 Compose 插值和生成产品配置，
不会因为存在于 `.env` 就自动成为容器环境变量；不向容器批量传入整个实例 env。
证书链和私钥作为两个文件只读挂入 `inputs`，由它复制到网关卷并设置 UID/GID 10001、目录 0700、文件 0600。
网关只读消费该卷，CSR 不参与加载，私钥不挂入产品服务。
三个 origin/证书链/私钥值全部为空时保留 localhost 开发证书；部分填写、文件缺失、材料无效或域名不匹配时初始化失败。

初始化保存已解析的配置。替换原路径中的续期证书后，`up` 会重新复制并重建产品/网关加载新文件；
修改域名、路径或端口则重新 `init`。外部证书健康检查连接宿主机回环地址，保持真实主机名的 TLS SNI 与 HTTP Host，
验证系统信任、证书链和主机名，不依赖公网 DNS 回流。自签名模式使用该环境的开发 CA。

每个阶段报告耗时与环境标识。

## 浏览器正常与故障验证

正常模式消费已准备好的测试账号、数据及两个 HTTPS 地址，不要求 Docker 权限：

```sh
MDM_PLAYWRIGHT_MODULE=<本机playwright-core绝对路径> make t3-auth T3_ARGS="--mode normal --input <0600输入JSON> --output <新结果目录>"
```

输入包含 `mode: normal`、`origin`、`otherOrigin`、`tenant`、`otherTenant`、`wrongTenant`、`member`、`ssoMember`、`adminPassword`、`memberPassword`、`issuer`、`idpPassword`、`clientSecret`、`caFile`，不接受容器或服务控制坐标。运行前将该测试环境 CA 配置到本机浏览器信任库，准备专用测试账号与 Inventory 数据；正常用例会通过产品 API 修改这些测试账号及授权数据。

故障模式继续消费固定候选及浏览器工具镜像：

```sh
make t3-auth T3_ARGS="--mode faults --candidate <候选目录> --tools-image <固定工具镜像> --output <新结果目录>"
```

重启、停 IdP、暂停 PG、安装失配及数据库白盒断言只在其新建专用环境运行。normal 和 faults 分别报告覆盖，normal 成功不表示完整候选或故障验证通过。

宿主端口由带锁的跨 worktree 分配记录协调，init 检查占用；出现外部进程占用时停止该进程，或 reset 后重新 init 获取空闲端口。

多个 localhost 端口的浏览器调试使用独立浏览器 profile 或自动化 context；Cookie 按主机而非端口隔离。

## Windows 原生操作与效果证据

原生输入使用 Windows 的类型化 Node/Atomic/Sequence 或通用 MSI 合同；旧 Firewall、AgentInstall、StateVerify 输入和旧原生派发格式不再解码或转换。产品软件准入仍只允许已有固定 Agent，原生 MSI 编码不持有品牌限制。

操作查询分别展示执行进度、原生回执、`effect` 和 `effectReason`。效果可为 verified、diverged、waiting 或 unverifiable；查询本身不证明变更效果。永久节点 Delete 若恢复默认值但缺少固定检测条件，明确保持 unverifiable 和对象 guards。设备控制、敏感操作及受限诊断没有通用效果查询时记录族专属证据需求；没有实际脚本原生映射时拒绝，不自动转 Agent/安装包。诊断制品、用户身份维护与持续配置由对应生命周期 owner 持有。

ADMX 更新先运行 `python3 hack/native_sources.py prepare` 还原现有机器来源，再导入到新的 `artifacts/` 暂存目录；核对暂存清单、字节和许可证后替换展开的 ADMX 来源目录，运行 `python3 hack/native_sources.py pack` 更新确定性 ZIP/lock，最后运行生成器 `--write`。生成和检查会用固定 ZIP 重建缓存，不能把未经打包的缓存改动当成新来源。来源更新提交包含 ZIP、lock 和实际生成结果。

选择范围与证据边界见[验证规则](../rules/verification-scope.md#执行与证据)。未知现存输入、坏基线或分析失败必须修复，不以隐式全量绕过。

## S3 内容适配

`rss-mdm-content-s3` 是 #2665 的独立产品适配。`Config` 由可信宿主提供 HTTPS endpoint、region、固定 bucket、namespace、凭据引用、CA 与并发/连接预算；`Secrets` 根据引用返回凭据，支持宿主刷新，不读取环境默认凭据链。秘密只从可信的只读挂载/秘密 owner 获取，不进入配置示例、URL、日志、Debug 或公开错误。私有 CA 走同一 SDK/TLS 构造入口，不能关闭证书校验。

目标 bucket 必须已开启版本控制，并支持 PUT/分片完成的条件创建、精确版本 GET/HEAD/DELETE、Range、分片上传 SHA-256 以及上传/分片分页查询。生产权限按 bucket/prefix 限定：查询版本控制；读取和写入选定 prefix；删除精确版本；查询/中止分片上传。恢复创建响应丢失还需要按 prefix 限制的 multipart listing。不给 adapter 账号建桶、变更配置、身份管理或任意删除权限。实际权限表达以部署 provider 为准，RustFS 测试不证明 AWS IAM/KMS 已验收。

调用方先持久保存 `Write`，收到 upload ID 后保存 `Upload` 和分片回执；取消 future、超时或断连不证明写入未发生。`Mutation::Unknown` 用原目标/操作标识核实；创建响应丢失时，精确 key 候选查询不自动选择 ID，也不把空结果当作失败。分片状态不存在可能意味着完成或中止。确认写入但回读失败返回 `Written::Unverified`，使用其中精确版本继续 `verify`，不重新上传。

ListParts 的 SHA-256 是可选的分片提示；缺省明确为未知，不能由 ETag 推导。完成前核对原上传、分片号、长度和 ETag；双方有摘要时也核对摘要。写入、恢复共用完整长度/SHA-256 流式回读，只有 `Verified` 可进入内容读取；持久化坐标恢复后重新校验，不反序列化“已验证”标记。Range 绑定同一版本，只验证该响应范围，不能独立证明整文件摘要。读流持有并发许可直到完成或丢弃。预算约束一次调用的字节、页数、并发与截止时间，不代替跨实例上传配额。

删除和中止只针对调用方选定的对象版本/upload ID，不决定保留与引用资格。对象已验证不代表资源绑定、批准或数据库提交成功。未完成上传的生产生命周期、持久恢复关联与最终业务接线归 #2664。

### Inventory 后台规则计算

动态分组、资产查询与合规任务共用元数据快照和分块数组校验。对象展开后的总大小不再受旧 64 MiB 快照限制；字段合法性、规则复杂度与响应大小约束保持有效。任务仅保留冻结对象的扫描进度和规则相关值，不复制数组载荷。

扫描未完成时，外部对象游标和结果不前移；重启从已提交块恢复，终态与结果提交清理进度。规则证据使用 `inventory-manifest-v1` 来源清单摘要，绑定完整数组内容摘要及来源／lastKnown，摘要字符串不兼容旧完整 JSON 算法。查询和展示仍通过列表摘要及条目游标消费数组。

`device_access.foundation` 在独立 `rss_da` 数据库安装共享 owners，通过真实 PostgreSQL、TLS listener 和本地 step-ca 协议签发边界验证 DA 注册、配置导出、逐设备 ACK、滚动激活及凭据更新，并验证完成 TLS 后的匿名连接容量、未完整发送 HTTP 头的超时回收和正常请求恢复；不装配 Agent/native runtime。这是服务端 T2 接缝证明，不替代终端客户端或完整 DA 产品 T3。

该证明同时执行独立 DA 的冷备份与恢复。本机 PATH 需提供与服务端一致的 PostgreSQL 17 `pg_dump`、`pg_restore`；这些客户端属于维护入口的真实依赖。
