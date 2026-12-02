# 候选构建与安装

## 构建当前候选

候选格式为 V1。自有 SQL 直接建立最终结构，安装清单由二进制 `--describe` 唯一派生；服务与安装器必须输出同一清单。V1 是当前格式标识，具体内容由完整 Git revision、schema 指纹和候选摘要固定。

构建使用当前工作区源码，包含未提交修改、已加入 Git 索引的新文件及删除；源码路径由 workspace 成员与构建输入限定。范围内未跟踪文件默认拒绝，新增源码须先逐项检查并加入索引，不要求 commit 或 clean HEAD。复制前后核对文件内容与状态，变化则终止构建；candidate 记录实际复制输入的摘要，运行验收不依赖源码 checkout。构建机需要 Docker Buildx 和私有 Git 只读凭据。部署宿主使用 macOS 或 Linux，arm64 或 amd64；容器平台显式选择 `linux/arm64` 或 `linux/amd64`，不要求宿主安装 Rust、nginx、systemd 或使用 sudo。后端可独立发布；前后端一起交付时，额外提供不可变 rss-web MDM image ID/repository digest。

```sh
# 仅后端
python3 hack/release.py --output artifacts/candidate --git-auth-header-file /private/azure-header
# 前后端一起交付（选择新的输出目录）
python3 hack/release.py --output artifacts/combined --git-auth-header-file /private/azure-header --web-image "$MDM_UI_IMAGE_ID"
python3 hack/build_run.py -- python3 hack/candidate_smoke.py --candidate artifacts/candidate
```

授权头文件须为 owner 独占普通文件，只以 BuildKit secret 供依赖获取使用。构建从一次源码副本生成正式 OCI，复用正常缓存；失败不发布候选目录，已有输出不覆盖。

V1 候选包含 server.oci.tar、installer.oci.tar、candidate.json、正式 `deployment/production.compose.yaml`、卷输入准备程序、角色 SQL、网关配置和设备证书模板。`--web-image` 固定并归档真实 MDM 控制台；正式控制台部署必须包含它。用 `--platform linux/arm64` 或 `--platform linux/amd64` 指定容器架构，服务、安装器和 UI 必须一致；省略时使用 Docker 默认平台并核验实际 OCI。macOS arm64 上运行 amd64 容器属于仿真，不能作为 amd64 宿主已验收的证据。

安装器只以容器镜像交付，不再交付宿主 Linux 二进制。服务和安装器默认 UID/GID 10001。manifest 固定实际镜像身份、平台、归档和部署输入摘要；旧候选须重建，不提供旧 systemd 安装目录转换。恢复前核验归档和部署输入，不以 tag 替换已交付镜像。

安装、smoke 与认证验收不要求 matching checkout、Git 元数据或 clean HEAD。把运行工具与候选放到独立目录也可执行，工具从候选目录读取角色和网关文件。候选摘要保护所交付内容的一致性，不替代分发渠道信任。

smoke 启动实际 OCI、自有 TLS PostgreSQL 与 HTTPS 网关，验证迁移、初始化、权限、重放、健康与关闭；不构建第二个消费者。仅后端候选使用固定 nginx 依赖提供 HTTPS API 代理，页面路径返回 404；包含前端的候选使用交付的前端镜像提供页面。浏览器认证验收要求包含前端，缺失时明确拒绝并提示使用 `--web-image` 重建。成功与资源清理完成后才发布 smoke.json/smoke.log，失败移除旧成功标记并保存脱敏诊断。真机 T3 另行提供。

## 全新实例安装

基础 Compose 声明 PostgreSQL、一次性 `init`、`server`、独立静态 `web` 和 `gateway`，提供可登录的管理环境；完整服务端 SIT 还须完成[下文的 CA、内容存储与通道接线](#服务端-sit-部署)。不挂 Docker socket、不使用宿主 systemd/root/host 网络。产品初始化只建立真实 schema、稳定安装身份、独立平台/业务管理员、首业务租户和基础授权，并导出运行配置；不创建或管理容器，不写模拟设备或业务成功记录。

部署方准备私有目录，提供：`database-password`、`platform-password`、`administrator-password`、`postgres-ca.crt`、`postgres.crt`、`postgres.key`、`gateway-ca.crt`、`gateway.crt`、`gateway.key`。PostgreSQL 证书覆盖 DNS `postgres`；网关证书覆盖公开 HTTPS 域名。密码由组织秘密管理提供，不使用公共默认密码。目录与秘密文件分别设为 0700/0600。

本机 T3 可使用 OpenSSL 创建专用测试 CA 与真实 TLS 证书，仍走同一正式初始化入口：

```sh
mkdir -m 700 /absolute/mdm-secrets
# 在这个私有目录内执行；生产使用组织提供的证书与秘密。
umask 077
openssl req -x509 -newkey rsa:3072 -nodes -days 365 -subj '/CN=MDM local TLS CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -addext 'subjectKeyIdentifier=hash' -keyout ca.key -out ca.crt
for pair in postgres:postgres gateway:mdm.example.test; do
  name=${pair%%:*}; dns=${pair#*:}
  printf 'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' "$dns" > leaf.ext
  openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$dns" -keyout "$name.key" -out "$name.csr"
  openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 90 -extfile leaf.ext -out "$name.crt"
  cp ca.crt "$name-ca.crt"
done
for name in database-password platform-password administrator-password; do openssl rand -hex 24 > "$name"; done
```

首次安装时，`database.identity`、`database.access`、`database.inventory`、`database.scope`、`database.resource`、`database.command`、`database.scope_group`、`database.asset_input`、`database.publication` 和 `database.content` 分别配置 Identity 运行、Access、Inventory/Group 写入、Scope 计算、Resource 写入、命令、Scope 接收 Group 事件、资产输入接收、软件发布和内容上传连接。每项填写 `{"user":"登录名"}`，可指定 `password_file`。安装器为每个不同的登录名创建一个 PostgreSQL LOGIN，生成或读取一次密码，并授予该登录承担的全部权限组。同名配置若分别指定密码文件，文件内容须一致。这些连接使用同一产品数据库。共用登录的服务持有其承担的所有权限组，各服务分别持有自己的连接池。

Compose 部署通过 `MDM_IDENTITY_LOGIN`、`MDM_ACCESS_LOGIN`、`MDM_INVENTORY_LOGIN`、`MDM_SCOPE_LOGIN`、`MDM_RESOURCE_LOGIN`、`MDM_COMMAND_LOGIN`、`MDM_SCOPE_GROUP_LOGIN`、`MDM_ASSET_INPUT_LOGIN`、`MDM_PUBLICATION_LOGIN`、`MDM_CONTENT_LOGIN` 设置登录名，默认各自独立。Scope 可与 Access 共用，Resource 可与 Inventory 共用。Identity、Access、Inventory 支持全分离、任意两者共用和三者共用。Inventory 与 Command、Scope Group、Asset Input 的既有组合也可按需共用。软件发布和内容上传可共用同一登录。安装阶段设置数据库授权并核验租户策略，运行时由 PostgreSQL 对每条业务语句执行授权。将需要共用的变量设为同一名称。DA 管理使用 Identity 登录，RSS Agent 任务使用 Command 登录；两者可以共用普通账号或分别配置。能执行原生 SQL 的服务可以组合共享登录获授的列与可见行。Access 读取的请求字段受限，须与 Command 使用不同登录。将首次安装生成的凭据与原安装材料一同保存，以便重启和恢复。

候选归档通过 `docker load -i server.oci.tar`、`docker load -i installer.oci.tar` 和 `docker load -i identity-ui.image.tar` 导入。按 candidate.json 的固定镜像选择设置环境；Compose 使用当前 Docker context，无宿主 socket 路径准备：

```sh
export MDM_SERVER_IMAGE='实际后端镜像ID或摘要'
export MDM_INSTALLER_IMAGE='实际初始化镜像ID或摘要'
export MDM_WEB_IMAGE='实际MDM前端镜像ID或摘要'
export MDM_GATEWAY_IMAGE='候选providers.nginx的固定镜像'
export MDM_POSTGRES_IMAGE='候选providers.postgres的固定镜像'
export MDM_INPUT_DIRECTORY=/absolute/mdm-secrets
export MDM_PRODUCT_ORIGIN=https://mdm.example.test
export MDM_GATEWAY_BIND_IP=0.0.0.0
export MDM_INGRESS_SUBNET=172.30.86.0/24
export MDM_GATEWAY_ADDRESS=172.30.86.2
export MDM_BACKEND_ADDRESS=172.30.86.3
# 文件来自固定候选的 deployment 目录。
docker compose -p rss-mdm -f /absolute/candidate/deployment/production.compose.yaml up -d postgres
docker compose -p rss-mdm -f /absolute/candidate/deployment/production.compose.yaml run --rm init
# 从初始化卷导出唯一的发布配置；后续 runtime 命令始终加载此文件。
docker compose -p rss-mdm -f /absolute/candidate/deployment/production.compose.yaml run --rm --no-deps --entrypoint cat init /var/lib/rss-mdm/runtime/gateway/gateway-ports.compose.yaml > /absolute/gateway-ports.compose.yaml
docker compose -p rss-mdm -f /absolute/candidate/deployment/production.compose.yaml -f /absolute/gateway-ports.compose.yaml up -d
docker compose -p rss-mdm -f /absolute/candidate/deployment/production.compose.yaml -f /absolute/gateway-ports.compose.yaml ps --all
```

`init` 等待数据库健康后运行并退出；`server` 仅在 init 成功后启动。init 的短暂容器内 root 只将部署 secrets 复制为卷内 0600 文件，然后降为 UID10001 执行 Rust 初始化；没有宿主 root 操作或基础设施管理权限。运行后端、网关均为 UID10001，分别只读挂载自己的运行子目录；PostgreSQL 由官方镜像管理数据属主。

8 核部署的 Compose 默认值为 `MDM_PLANNING_CONCURRENCY=8`、`MDM_DEVICE_CONCURRENCY=8`、`MDM_PG_MAX_CONNECTIONS=200`。PostgreSQL 按最后一个变量设置 `max_connections`。显式卷存储、租户管理和 PostgreSQL 遥测组合的各连接池上限合计 190。保留 3 个超级用户连接和 1 个维护连接时，应用可用 196 个连接。首装在保存操作身份前读实际容量；并发或容量校验失败时，可修正这三个变量后重新运行。已受理的安装重放沿用原并发输入。安装器扣除数据库保留连接与部署维护连接；应用启动按实际物理池与并发配置核对预算。同一执行预算可由一个就绪租户用满；出现竞争后，已发现且在途较少的就绪租户优先取得释放的名额。容量 1 时串行。两个 PostgreSQL 调度池的连接上限各为 2；每池对同一租户同时接纳一个数据库调度操作。一项结算等待业务行锁时，其他租户可通过该池领取并结算。连接池由进程共享，新增租户不增加池、数据库、监听器或运行配置。

外部调用按宿主独立配置。首装的 `MDM_APNS_CONCURRENCY`、`MDM_WNS_CONCURRENCY`、`MDM_ADE_CONCURRENCY`、`MDM_PUBLICATION_CONCURRENCY` 默认各为 8。`MDM_APNS_PER_CREDENTIAL`、`MDM_WNS_PER_CREDENTIAL`、`MDM_PUBLICATION_PER_SOURCE` 首装省略时取对应宿主总额，显式值允许从 1 到总额（含）。单租户可用满共享凭据；凭据内出现多个就绪租户或软件来源间出现竞争时，释放的名额按当前在途工作分配。后续使用 `configure-host` 提交宿主级 `change.kind=external_calls`，`settings` 为运行配置 `background.external_calls` 的完整对象。导出并部署该 revision 后生效。启用 Windows 通道时，宿主为 WNS 回执另计一个最多 2 条连接的池。安装器为 `business_databases.wns` 配置独立登录角色 `mdm_wns_runtime`，仅该角色可以把有效租约上的 406 回执结算为共享 Package SID 的退避期限。

`installation.json` 的 `stage=initialized` 表示安装身份、账户与基础授权已持久化；业务初始化由 baseline 的原步骤回执推进。检查 HTTPS `/readyz`、实际登录与授权，并通过平台会话读取首租户的开通操作，直到 `phase=configured`。`pending` 表示仍在推进，`blocked` 携带实际阻塞原因；缺少尚未选择的 APNs、OIDC 等外部能力不阻塞普通开通。

平台登录名为 `platform`，业务登录名为 `administrator`，密码分别取自部署 secrets。将 `gateway-ca.crt` 的公共证书加入专用浏览器/设备信任；CA 私钥不交付客户端。

用相同 secrets、相同卷重复 `docker compose ... run --rm init` 保持原 tenant/principal/instance/operation、密码和密钥。安装已完成时不覆盖后续配置。停止、重建与重启使用普通 Compose 命令；`down` 保留卷，`down -v` 删除数据，不能用来恢复故障。没有常驻 operator 或自动创建子 Compose 的进程。

首装启动就绪后，按[当前安装联合冷备](operations.md#当前安装联合冷备)运行 `observe-installation` 保存真实部署观察，再执行停写或备份。

### 服务端 SIT 部署

服务端 SIT 交付包含可登录的基础环境、真实设备 CA、内容存储、任务签名、注册设置、已启用通道和运行检查。真实 Mac/Windows、Agent 安装、系统权限与设备注册结果属于后续测试准备和测试结果，不作为服务端部署完成条件。服务健康也不表示设备测试已经通过。

本地基础设施使用交付的 `deployment/sit.compose.yaml` 叠加基础 Compose，复用准备好的持久卷；已有外部 CA/S3 则沿本节的产品接线流程使用其真实地址和信任，不再启动本地副本。两种方式都不消费 `make dev`、T2 fixture 或受控假后端。

| 本地服务 / 卷 | 部署方已有材料与持久状态 |
|---|---|
| `step-ca` / `MDM_CA_VOLUME` | `/home/step/config/ca.json`、公开根/issuer、加密中间 CA 密钥、原 CA 数据库、`/home/step/password`；DNS 覆盖 `step-ca`，监听 9000；Agent、Windows、Apple 使用各自 provisioner |
| `rustfs` / `MDM_RUSTFS_VOLUME` | 原 RustFS 数据，服务 UID/GID 10001 可读写 |
| `MDM_RUSTFS_TLS_VOLUME` | `rustfs_cert.pem`、匹配的 `rustfs_key.pem`、`ca.crt`、`access-key`、`secret-key`；证书覆盖内部 DNS `rustfs`，凭据文件为部署管理员专用 |

这些是外部卷，模板不会创建空目录冒充材料、覆盖原数据或生成新的 CA 身份。新建 SIT 时先由基础设施运维使用固定 step-ca 官方 CLI 初始化 CA 卷、配置 remote management 和签名 CRL，并将根私钥及独立解密密码转移到未挂载的离线目录；普通重放直接复用原卷。CA 目录与秘密须由容器 UID10001 读取，文件 0600、目录 0700；属主准备在一次性维护容器内完成，不在 macOS/Linux 宿主执行 chown 或 systemd 操作。在线 CA 不挂载离线根钥，MDM 运行容器不挂载 CA 管理凭据或 RustFS 管理员凭据。

SIT 的原 CA 配置 `/home/step/config/ca.json` 使用以下 CRL 策略；只修改该节，保留原证书、密钥、数据库、provisioner 和其余配置：

```json
"crl": {
  "enabled": true,
  "generateOnRevoke": true,
  "cacheDuration": "168h",
  "renewPeriod": "1h"
}
```

这是 step-ca 的基础设施配置，由原 CA 卷持有；MDM 的 `step-ca.json` 接入输入保持不变。有效期为 7 天，每小时生成新 CRL，吊销时立即生成；产品每 60 秒获取并验证。已有 CA 修改后用普通 Compose 重启 `step-ca`，核对实际 CRL 的 `thisUpdate` / `nextUpdate` 及各已启用用途的接收结果；重启本身不能证明新策略已发布。停机维护和恢复见[设备 PKI 运维](operations.md#设备-pki-轮换与撤销)。

`sit.compose.yaml` 的 CA 仅开放容器网络，RustFS 禁用控制台且不发布宿主端口。CA 官方二进制携带绑定端口的文件 capability，服务只保留 `NET_BIND_SERVICE`，仍以 UID10001 运行。RustFS 使用独立受信 TLS，不能关闭校验。数据和 TLS 卷名默认见模板；不同部署设置各自的 `MDM_*_VOLUME`，不能共享可写 CA 数据库或 RustFS 数据目录。

从固定候选 `deployment/providers.lock.json` 设置 `MDM_STEP_CA_IMAGE` 和 `MDM_RUSTFS_IMAGE`，沿用基础安装的环境文件与项目名：

```sh
# compose.env 保留原镜像、输入目录、域名、项目名及持久卷配置。
# 两个新增镜像分别取 providers.lock.json 的 step-ca / rustfs，不使用 latest。
# 将基础 Compose、原有卷 override、SIT 文件和已导出的 gateway-ports.compose.yaml 绝对路径加入 COMPOSE_FILE。
# 通道配置变更后重新渲染并导出到同一宿主 ports 文件，再重建 gateway。
docker compose --env-file /absolute/sit/compose.env config --quiet
docker compose --env-file /absolute/sit/compose.env up -d step-ca rustfs
```

接线按下面顺序执行一次，保留维护输入、操作 UUID 和回执。变更通过原领域 API/维护 CLI 完成；不能修改生成的 `runtime.json` 或写 SQL 伪造就绪。

默认首装无内容绑定，首次 S3 通过管理 HTTP 登记后自动启用。确认活动绑定后以真实上传和读回验证运行端。

1. **基础初始化**：沿上节启动一次性 `init` 和管理服务，取得原安装回执及首租户身份，使用真实业务管理员登录。服务就绪后，用原安装输入执行 `observe-installation`，核对宿主已经应用的 revision，再进行存储资格验证。后续维护从原 `installation-input.json` 派生独立输入，不修改首次安装输入。
2. **内容存储**：租户可先登录和开通，后续按下节通过管理 HTTP 登记已启用版本控制的 S3 桶。只有选用持久卷的安装才叠加 `deployment/content-volume.compose.yaml`。
3. **任务签名**：通过 `POST /api/v1/tenants/{tenant}/task-signing/trust` 提交 `{"action":"prepare","expectedRevision":0}` 及稳定 `Idempotency-Key`。无已注册 Agent 的首把密钥由原 owner 生成并加密保存为 active；重放原操作，不再生成另一把钥。已有权威遵循原轮换流程。通过同一租户的任务签名与通道状态核对当前 revision；无需导出启动版本或重启。
4. **设备 CA**：只准备下方的一份 `step-ca.json`。先通过 channels 保存需要启用的通道及最终公开 origin（缺材料可为空）；随后 SIT 的独立 `ca-init` 调用统一初始化，发现真实签发者、准备所有用途、安装固定模板及回调、生成或复用凭据并导出网关。无需填写 purpose、provisioner、kid、模板、回调或每用途操作 ID。已有管理员、租户、设备、历史信任和签发材料保留。
5. **通道**：使用原 `configure-host` 的 `channels` 变更，CA 信任和回调从统一初始化结果自动接入，不再手填 trust/provider；Agent 标准证书期限为 `{"mode":"standard"}`，Windows 为 `{"mode":"production"}`。Windows 首注 origin 必须独立于需要设备证书的入口；例如注册使用 `https://enroll.example.test`，Agent、Windows 管理和 Apple 共用 `https://mdm.example.test`。也可使用同域名不同端口；网关服务器证书覆盖全部公开名称。Windows 配置显式轮询计划，可在无 WNS 时使用轮询。Rust 仅使用隔离网络内的单个 HTTP 地址，Nginx 终止 TLS/mTLS、分流协议路径并覆盖证书证据；内部端口不公开。
6. **恢复材料与注册**：需要凭据托管的 SIT 使用原 `configure-host` 的 `recovery` / `profile=mdm`（DA 用 `da`）/ `recipient.kind=generate`，幂等保存独立加密保护材料及接收证书。核对 `/api/v1/tenants/{tenant}/agent-enrollment-settings` 启用 Windows/macOS，并核对 `/api/v1/tenants/{tenant}/registration-channels` 的已选通道准入；已有租户规则保留，修改须使用当前 revision。Agent 发起 MDM 注册还须通过同一入口发布 `change:{kind:"enrollment_entries",settings:{windows:"https://发现服务入口",macos:"https://注册页面"}}`；未启用的平台填 null。入口使用 HTTPS，按当前 host revision 申请、prepare/restart 并核实 applied；仅启用原生通道不会自动授权 Agent 注册入口。Group/Scope/Policy 等测试业务对象由测试场景创建，不预置假设备或完成记录。

配置导出后，运维重建服务，再复验原操作：

```sh
docker compose --env-file /absolute/sit/compose.env up -d --no-deps --force-recreate server gateway
# 复用已导入卷内的原请求，保留原 operation_id / expected_revision。
docker compose --env-file /absolute/sit/compose.env run --rm --no-deps --user 10001:10001 \
  --entrypoint /usr/local/bin/rss-mdm-installer init configure-host --config /var/lib/rss-mdm/channels-request.json
docker compose --env-file /absolute/sit/compose.env run --rm --no-deps --user 10001:10001 \
  --entrypoint /usr/local/bin/rss-mdm-installer init maintain-materials --config /var/lib/rss-mdm/materials-request.json
```

维护输入、证书和秘密导入命名卷的方法见[Compose 维护材料](operations.md#compose-维护材料与数据库-tls-续期)。领域材料变更完成后读取当前租户状态。只有回执 `deploymentRequired=true` 的实际部署变更才需要导出、重建并复验原操作；此时 `applied=null`、仅文件保存或历史观察均不能算已加载。

服务端 SIT 部署检查必须覆盖：

- PostgreSQL、CA、RustFS 健康；`/readyz` 中当前进程观察与期望 revision、材料摘要、安装实例匹配。
- 原平台/业务管理员均能登录并取得各自授权；匿名管理请求被拒绝，设备保护接口要求真实客户端证书。Agent 公开 trust 可经真实域名 HTTPS 读取，Windows 管理入口无客户端证书时业务拒绝；首注 TLS 握手不得发出客户端证书请求。
- Agent 与 Windows 通道分别返回 `availability=ready`，准入符合租户设置；内容连接为 `qualified` 且实际运行加载对应 revision，任务签名存在 active key，所选恢复材料已加载；正式 `/api/v1/tenants/{tenant}/audit-events` 可查询。
- 用相同输入至少重放一次 `init`，租户、管理员、instance、operation、密码与保护材料不变；重放 CA 准备保持原 issuer/kid；重启依赖并按上述顺序重建 server/gateway 后再次通过运行观察。
- 保存 Compose 环境、固定镜像、维护操作回执和一致数据库/材料备份；不把运行中的卷简单打包作为一致备份。备份和恢复边界见[运维指南](operations.md#当前安装联合冷备)。

Apple 原生 MDM 纳入完整部署清单：通过 channels 配置保存 Apple 入口与启用意图，`materials.apns`、`materials.profile` 可暂为 null。缺 APNs/Profile 或安全材料时显示 waiting/degraded，管理面继续服务。内部 CA 由独立 ca-init 准备，不作为核心 server 的健康启动依赖；APNs 出站与真实组织资格单独验收。ADE、WNS、OIDC、邮件与 Webhook 按所选集成准备真实外部材料。Agent 安装包发布、终端注册和真实任务效果在环境交付后测试，不通过 fixture 或手动勾选状态补成成功。

### 运行后新增租户

平台会话向 `POST /api/v1/tenant-administration/provisionings` 提交 `name`、`administratorLogin`、`administratorPassword` 和稳定的 UUID `Idempotency-Key`。同一进程复用账户、授权及 baseline owner 完成初始化；请求预算内未完成的工作由已有 baseline worker 继续。

响应保留原 operation 外层。`result` 只包含 `tenantId`、`administratorId`、`phase`、`blocked`、`entryPath`。账户未完成时为 `pending`；baseline 沿用 `pending / blocked / configured`。完成返回 200，持久接纳后未完成返回 202；未知提交仍沿原错误语义重试相同 operation。通过 `GET /api/v1/tenant-administration/provisionings/{operation}` 查询原进度。

新租户与已有租户使用相同 HTTPS origin，入口为 `/tenants/{tenant}`，业务 API 为 `/api/v1/tenants/{tenant}/…`。Identity 使用 `/api/v1/identity/tenants/{tenant}/…`。路径租户必须与真实会话和产品权限一致；平台会话不能访问业务资源。公开 host config 仅包含 `serviceId`、`canonicalOrigin`、`managementTenant`。

普通开通只增加租户账户、授权和默认领域数据。部署配置、容器、角色池与默认共享 PostgreSQL 遥测资源保持不变；可选后端由维护入口显式选择。中断重试沿原账户子操作和 baseline 步骤回执恢复，不能以管理员已存在代替初始化完成。

现有 Compose 候选旅程在原服务运行后创建 B，检查真实登录、默认业务、A/B 路径隔离、分页目录、原操作重放及共享数据库恢复。候选中的 `http-contract.json` 由同一 OCI 内的 MDM 二进制只读导出，并将摘要写入 `candidate.json`。rss-web 独立消费本次当前合同；静态页面可达不代表前端已适配本次路由。

### 单机部署设计与配置归属

Docker Desktop/Engine 可承载 MDM 后端、HTTPS 网关、PostgreSQL，以及按所选设备能力准备的对象存储和设备 CA。Identity 嵌入后端，Windows/Mac 与 Agent 在设备侧。本次正式交付为 Compose；Kubernetes/HA 未提供交付或验收承诺。

标准部署只发布 gateway 的 TCP 443，容器同号监听。所有部署均须加载 renderer 生成的 ports 文件；缺文件不能启动发布入口。gateway、web、server 使用各自网络命名空间：gateway 与 server 通过专用 ingress bridge 通信，web 只连接 frontend 网络。后端管理监听使用明确的内部地址，`trusted_gateway` 只信任该网络的固定 gateway IP；不能配置整个子网或接受外部身份头。所有业务租户共享同一 server 地址与管理 HTTPS 入口；原生协议可按部署需求使用独立 origin。

| 公开入口示例（HTTPS 443） | 流向与身份核验 |
|---|---|
| `mdm.example.test/` | Nginx → web:8080 静态页面 |
| `mdm.example.test/api/` | Nginx → 唯一内部 HTTP 入口；管理会话、CSRF 与权限由后端验证 |
| `enroll.example.test/EnrollmentServer/...` | Windows 首注和匿名续期发现；后端验证首注凭据，续期发现只返回证书入口地址 |
| `mdm.example.test/EnrollmentServer/...` | 证书认证的 Windows 续期及 WinDC 路由 |
| `mdm.example.test/ManagementServer/...` | 同一入口的 Windows 管理路由；后端验证设备证书 |
| `mdm.example.test/checkin`、`/mdm`、`/native/apple/ddm/...` | 同一入口的 Apple 路由；材料未就绪时拒绝业务请求 |
| `mdm.example.test/api/v1/agent/...` | 同一入口的 Agent 路由；注册与已注册设备操作保留各自准入要求 |
| `mdm.example.test/scep/...` | Nginx 精确路由 → 私有 CA HTTPS；不发布 CA 管理或通用签发接口 |

需要分离时，各原生 endpoint 与 Agent 首选/候选配置分别指定完整 HTTPS origin；每个域名、端口都必须完成证书、部署与观察检查。
所有 hostname 必须解析到公网入口，证书 SAN 覆盖对应名称。未知/缺失 SNI 及 SNI/Host 不一致均拒绝。Nginx 终止 TLS/mTLS，并在隔离的 HTTP 接缝覆盖真实来源、公开 origin 和 TLS 叶证书证据；Rust 核验实际 socket gateway 后独立验证设备用途与权限。浏览器管理入口保持 Cookie、Origin、CSRF 和请求预算约束。

新部署默认只需一个公网端口；分离端口由部署层显式发布。本方案不提供旧部署迁移、旧格式升级或兼容 overlay。设备身份材料、CA 私钥、数据库秘密不交付 web 容器；PostgreSQL、RustFS 和 CA 保持内部连接及独立 TLS。

SIT 默认共用一个 step-ca/root/issuer，按用途配置独立 provisioner：Agent 为 `rss-agent` JWK，Windows 为 `rss-windows` JWK，Apple 为 `rss` SCEP 及独立的 `rss-apple-revocation` 撤销凭据。各用途保留自己的模板、授权、信任与证书记录，不能只凭共享 issuer 接受其它通道身份。CA 数据库和 CRL 属于同一物理签发者，按一套基础设施停写、备份和恢复；产品的用途记录仍分别保留。原分离部署通过现有 PKI 轮换与退役接口收敛，不清库或替换现有设备身份。相关边界见[设备 PKI 运维](operations.md#设备-pki-轮换与撤销)。

| 输入或产物 | 当前 owner 与操作入口 |
|---|---|
| 镜像、网关 TLS、监听、数据库引导连接 | 运维提供一份[安装输入](../../apps/server/src/installation/install.rs)，冻结真实镜像 ID/digest；运维持有部署权限，产品命令只导出运行输入，业务 API 不接收任意命令/路径 |
| instance/tenant/principal/operation、target/lineage、角色密码及安装保护材料 | 安装器生成并持久保存；首租户、独立平台/业务身份及授权由同一安装流程准备，重放不手工换 ID 或重置密码 |
| 运行快照、网关配置、公开宿主 JSON 与应用摘要 | 由安装/宿主应用 owner 派生；原操作冻结实际文件字节，不能编辑生成文件绕过期望版本及进程观察 |
| 用户、授权、注册设置、Group/Scope/Policy、软件与 Apple 组织 | 真实租户会话调用原领域 API；平台会话不自动获得业务数据权限，目录查询不成为第二个写 owner |
| APNs/Profile/Managed Apple Account、WNS、任务签名、SMTP、Webhook、S3 凭据 | 原领域 API 管理加密材料、版本与适用校验；部分变更直接生效，需运行应用的变更由部署 owner 执行，分别核对 requested/applied 与真实效果，见[运维指南](operations.md) |
| 设备 CA、OIDC 宿主准入、通道和恢复材料的部署设置 | 使用 `initialize-ca`、`configure-host` 及各领域接口；密钥轮换使用对应流程，不把原始 CA 私钥或任意内网准入交给租户 |
| 设备私钥、CSR、注册回执、Agent 本机 trust 与运行 journal | 由设备/注册 owner 生成持久保存；服务端只授权并分发所需公开材料，端侧部署由 [Agent 指南](https://dev.azure.com/shengming0923/rss/_git/rss-mdm-agent?path=/docs/guides/local-service-lab.md&version=GBdevelop)维护 |

安装目录及数据库/材料秘密位于源码仓之外。私有目录、普通秘密文件和读取者权限按现有安装与 CA 规则设置，不使用符号链接或将整个部署根目录挂入运行容器。根私钥及离线根密码独立保管，在线 CA 只取得必要中间签发材料；初始化的 CA 管理凭据、SCEP 解密私钥不进入 MDM 运行宿主。服务 TLS 根、设备 issuer、Profile 签名身份和 APNs 身份分别校验，不能互相替代。

先安装可登录的基础管理宿主，再由授权会话导入组织材料，经原领域校验和受控宿主应用启用通道。缺少 APNs 等外部材料时明确保持相应通道关闭；材料保存、CA 准备通过、当前进程已加载与设备实际生效分别记录。S3 通过部署源站信任和下节连接流程准备，工作负载凭据不使用 RustFS root 身份，必须验证真实版本化及跨租户前缀拒绝。

### 对象存储开通与凭据更新

本节为管理 HTTP 合同。正式控制台需选用已消费 `target`、`credentials` 和可空 `activeGeneration` 的前端版本；原 profile 表单不能操作该接口。前端接入见 [#3467](https://dev.azure.com/shengming0923/rss/_workitems/edit/3467)。

安装器从普通 PostgreSQL 连接数中预留五条给部署操作。S3 监听和发现最多占两条，发布事务及审计读取各占一条，原部署维护保留一条。配置多个可选遥测后端时须按实际连接池总量设置 `MDM_PG_MAX_CONNECTIONS`。

正式 Compose 默认没有内容存储。平台管理员可完成开通，业务管理员可登录并管理设置。内置采集制品及其策略在首次绑定后沿原初始化意图发布。若需使用持久卷，在所有 Compose 命令中叠加 `-f deployment/content-volume.compose.yaml`，供首次授权写入使用。

部署方通过 `configure-material-profile` 为业务租户批准准确的 S3 目标和 CA。使用[维护输入](operations.md#compose-维护材料与数据库-tls-续期)，将 `change` 设为 `{"kind":"approve_s3","profile":{"id":"primary","target":{"endpoint":"https://rustfs:9000","region":"us-east-1","bucket":"content","prefix":"managed"},"ca_file":"/var/lib/rss-mdm/installation/s3-trust/11111111-1111-4111-8111-111111111111/primary-1/ca.pem","boundary_verifier":{"access_key_file":"/var/lib/rss-mdm/installation/s3-trust/11111111-1111-4111-8111-111111111111/primary-1/access","secret_key_file":"/var/lib/rss-mdm/installation/s3-trust/11111111-1111-4111-8111-111111111111/primary-1/secret"}}}`。受限验证身份须可读取桶版本配置并读写 `<prefix>/.rss-qualification/<tenant>/`。业务提交按目标匹配本租户的批准项，同时冻结实际 CA 字节。冻结迁移保留其目标批准，完成或取消后可更换。撤批停止其它待验候选的外呼；已启用材料引用原版本。后台按当前租户 head 自动推进，运维也可把原操作 ID 交给 `maintain-materials`。

维护容器通过共享状态卷读取验证凭据。将含 `ca.pem`、`access` 和 `secret` 的该代运维私有目录只读挂入一次性 `init` 容器，然后批准目标；同样的路径供手动维护和后台使用。

```sh
docker compose --env-file /absolute/deployment/compose.env run --rm --no-deps \
  -v /absolute/private/s3-verifier:/verifier:ro --entrypoint sh init -ec '
  dest=/var/lib/rss-mdm/installation/s3-trust/11111111-1111-4111-8111-111111111111/primary-1
  install -d -m 0700 -o 10001 -g 10001 "$(dirname "$dest")"
  mkdir -m 0700 "$dest"
  install -d -m 0700 -o 10001 -g 10001 "$dest"
  for name in ca.pem access secret; do
    install -m 0600 -o 10001 -g 10001 "/verifier/$name" "$dest/$name.new"
    mv "$dest/$name.new" "$dest/$name"
  done'
```

业务管理员携带稳定的 UUID `Idempotency-Key` 提交 `POST /api/v1/tenants/{tenant}/storage/connections`。示例正文如下。

```json
{"expectedRevision":0,"target":{"endpoint":"https://rustfs:9000","region":"us-east-1","bucket":"content","prefix":"managed"},"credentials":{"accessKey":"<workload-access-key>","secretKey":"<workload-secret-key>"}}
```

共享桶的供应方管理员须先按租户签发权限：对象操作仅授予 `<tenant UUID>/<prefix>/*`，桶级操作限于版本读取和该前缀所需的分段操作。租户管理员导入这一受限身份。准入会独立验证一个同级探针对象的确切版本被拒绝，并验证租户内实际 I/O。该观察不能列出 IAM 组、继承或额外前缀的有效权限；供应方负责核对并持续维持这些权限。真实候选场景使用 RustFS。完整 IAM 权限证明单独跟踪于 [#3468](https://dev.azure.com/shengming0923/rss/_workitems/edit/3468)。

受限身份需要租户内版本化读写与精确版本删除权限。临时材料同时传入 `sessionToken` 和 `expiresAt`。服务加密保存材料，部署维护进程自动验证真实读写及对已确认存在的外部探针版本的访问拒绝，随后处理首绑或同目标凭据轮换。查询原操作 `GET /api/v1/tenants/{tenant}/storage/connections/operations/{id}` 可见失败原因。连接目录的 `activeRevision` 为已提交的活动绑定，`applied` 为当前进程已有的加载观察。更改已有物理目标按[内容存储迁移](operations.md#内容存储迁移)执行。

MDM 宿主公开配置只提供 `serviceId`、`canonicalOrigin`、`managementTenant`，
由当前安装材料生成并在 `/api/v1/mdm-host/config.json` 只读提供。
业务租户由 `/tenants/{tenant}` 入口选择；公开字段不携带凭据，也不授予权限。
Identity 的公开宿主配置仍由其原入口提供。

`/api/v1/tenants/{tenant}/mdm-candidate/workspace` 返回当前会话的真实模块导航提示；提示不授予权限。
Identity callback 固定 `/api/v1/identity/oidc/callback`，其它 API 保留后端路由和错误，不能落入 SPA。
这些宿主配置和 HTTP 接缝由后端验证；前端消费和页面验收由前端 owner 负责。

原生采集持久恢复采用 Inventory 当前 schema 与所属通道投影；旧安装清单拒绝接入，无原地转换或双读。重新安装须使用独立空库，安装器不会自动清理已有数据库。

使用 candidate.json 固定的依赖和二进制 --describe 声明的安装单元。接受空库或完全一致的当前安装记录；失败恢复见[运维](operations.md)。

由数据库管理员创建专用数据库和 `mdm_owner`、`mdm_runtime`、`mdm_api`、`mdm_access` 基础角色。所有产品角色均禁止 SUPERUSER、BYPASSRLS 和高权继承；`mdm_owner` 需要该数据库与 public schema 的 CREATE 权限，但不持有 CREATEROLE。下述角色脚本创建 `da_owner` 后，同样向其授予目标数据库与 public schema 的 CREATE；它仅持有 `rss_da`，不继承 `mdm_owner`。`mdm_api` 是组件 reader 的验证角色，不进入 serve 配置。

再按顺序安装候选目录 deployment/ 中的 `business-roles.sql`、`software-publication-roles.sql`、`identity-roles.sql`、`commands-roles.sql`、`audit-roles.sql`、`webhook-roles.sql`、`device-access-roles.sql`。脚本执行完成后，为下列固定连接角色逐个执行 `ALTER ROLE <固定角色> LOGIN` 和 `GRANT CONNECT ON DATABASE <目标库> TO <固定角色>`。在 psql 中使用 `\password <固定角色>` 设置独立密码，并将同一密码写入该角色配置的私有密码文件。运行配置使用这些凭据建立真实连接。

| 连接用途 | 固定角色 |
|---|---|
| 迁移及 Device Access | `mdm_owner`、`da_owner`、`da_access` |
| 身份及租户 | `mdm_identity_maintenance`、`mdm_identity_provisioning`、`mdm_tenant_registry` |
| 主服务及业务 | `mdm_runtime`、`mdm_policy_runtime`、`mdm_software_runtime` |
| 遥测、调度与投递 | `mdm_telemetry_runtime`、`mdm_scheduler_runtime`、`mdm_wns_runtime`、`mdm_webhook_operator` |

下面的 NOLOGIN 权限组按实际部署登录授权。对每个不同的新登录执行一次 `CREATE ROLE <实际登录> LOGIN INHERIT`，通过 `\password <实际登录>` 设置其私有密码文件中的密码。密码文件须提供客户端实际使用的密码，MD5 验证器和以 `SCRAM-SHA-256$` 开头的验证器格式会被拒绝。按下表授予脚本创建的 NOLOGIN 权限组。

| 首装配置 | 授予实际登录的权限组 |
|---|---|
| `database.identity` | `mdm_identity_runtime` |
| `database.access` | `mdm_access` |
| `database.publication` | `mdm_software_driver` |
| `database.content` | `mdm_content_runtime` |
| `database.inventory` | `mdm_inventory_runtime` |
| `database.scope` | `mdm_scope_runtime` |
| `database.resource` | `mdm_resource_runtime` |
| `database.command` | `mdm_command_runtime` |
| `database.scope_group` | `mdm_scope_group_consumer` |
| `database.asset_input` | `mdm_asset_ingress_consumer` |

对每一行执行 `GRANT <权限组> TO <实际登录> WITH INHERIT TRUE`。同一登录承接多行时逐项授权，遵循上述入口组合约束。为每个登录执行 `GRANT CONNECT ON DATABASE <目标库> TO <实际登录>` 和 `ALTER ROLE <实际登录> SET default_transaction_isolation TO 'read committed'`。将占位符替换为正确引用的 PostgreSQL 标识符。Identity runtime/maintenance/provisioning 不继承 owner；owner 的准入检查所需切换关系由随附 SQL 设置。

Audit 与 Ledger 的组件 SQL 分别由 `mdm_audit_owner`、`mdm_ledger_owner` 安装，两个 owner 均为 NOLOGIN、NOSUPERUSER、NOBYPASSRLS。管理员须对目标数据库执行 `audit-roles.sql` 中的 CREATE 授权。实际业务运行角色只取得组件表 SELECT 和固定追加函数 EXECUTE；业务状态、操作回执与最终审计共同提交。Plain 默认安装不创建 Ledger schema，显式 Ledger 才安装和授予其能力。

`migrate` 分别使用 `mdm_owner` 和 `da_owner` 安装各自数据；`initialize` / `recover-password` 使用 mdm_identity_maintenance；`initialize-authorization` 配置显式指定 `profile:"mdm"`，使用 Access 配置的实际登录初始化宿主唯一授权来源；`serve` 只使用对应运行角色。安装会检查产品业务接缝的权限，以及 Identity 的存储身份、结构和部署角色安全属性。Identity 业务授权由 PostgreSQL 在实际操作时核验；存储核验成功不证明主体共享、建账或维护操作已获授权。部署方须为实际登录授予对应操作所需的权限。

手动部署在 `migrate` 完成后、`serve` 启动前执行 `rss-mdm verify-database-access --config /absolute/runtime.json`。使用将交给服务的同一份私有运行配置。命令以实际配置的业务登录核验 Group 写入、Scope 配置与计算、Access 投影读取、Resource 字段引用写入和 Inventory 读取所需的授权与租户隔离，并核验 DA 设备、管理、Agent 和 Timeline 权限。Scope 与 Access、Resource 与 Inventory 各自可使用同一普通登录和独立连接池。更换业务登录或调整授权后重新运行该命令，退出码为零后继续部署。自动首装与冷恢复会执行同一检查。

新安装输入含 `database`（`mdm_owner`）、`device_access_database`（`da_owner`）和 `installation`；installation 只固定 instance_id、target、lineage 和 audit_mode（plain 或 ledger，与运行配置 audit.mode 一致）。安装创建唯一保留管理租户及 epoch=1，不创建账户、密码或权限；重放只核稳定安装身份、保留管理租户绑定、完整当前 schema、产品运行权限及 Identity 存储准入条件，不比较租户全集，不改租户 epoch。安装按 audit mode 授予实际业务与 Identity 写角色权限，模式不能随重放改变。

新增租户统一使用平台会话调用 `POST /api/v1/tenant-administration/provisionings`，包含 `name`、`administratorLogin`、`administratorPassword`，并提供 UUID `Idempotency-Key`。返回可查询开通回执；202 表示管理员或宿主阶段尚未完成，不能解释为租户已启用。旧裸创建 HTTP 入口与 `tenant-create` 命令已移除。元数据维护、查询和追加管理员保留独立用途。

下列维护命令由实际 `mdm_owner` 登录连接执行，使用 `--config /absolute/private-config.json`，公共输入为 database 和稳定 installation：

| 命令 | 其它输入 | 输出与约束 |
|---|---|---|
| `tenant-get` | tenant_id | 当前租户详情，包括 name、notes、revision、deletable、management |
| `tenant-list` | 无 | 所有未删除租户详情，按 UUID 排序，最多 1024 个业务租户与 1 个管理租户 |
| `tenant-update` | tenant_id、expected_revision、operation_id；可选 name、notes | 全量替换元数据；省略或 null 清空字段；成功时 revision 加一，即使值未改变 |
| `tenant-delete` | tenant_id、expected_revision、operation_id | 仅允许删除从未声明使用的租户，revision 加一；保留墓碑、epoch、默认设置和回执 |
| `tenant-operation-status` | operation_id | 返回 committed 与原始 receipt，或 not_found 与 null |

tenant_id 与 instance_id 须为非空规范小写 UUID；operation_id 须为非空 UUID；initial_epoch 和 expected_revision 须为正整数。name 可为 null，否则最多 128 个 Unicode 字符且不能全为空白；notes 可为 null，否则最多 2048 个字符。元数据不控制权限或宿主绑定。tenant_id、installation 和 epoch 不通过更新命令修改；current_epoch 由 RSS fencing 持有。

容量按未删除业务租户计数，管理租户不计入 1024 上限，且不能更新、删除或作为业务宿主租户。删除释放容量，但租户 ID 永不复用。删除后新 get/update/delete 返回 NotFound，列表隐藏墓碑；没有强制删除、恢复、数据清扫、旧命令别名或旧 schema 迁移。旧安装与当前安装清单不匹配时拒绝运行，必须重新安装当前契约。

create/update/delete 的 operation_id 共用一个全局命名空间。同一操作、同一规范业务输入返回原始回执，包括删除后及后续元数据/epoch 改变后的重放；同操作异参、重复租户、过期版本或版本溢出拒绝。回执为 `{operationId, action, result}` 的提交时快照；数据库凭据不进入持久化业务请求。

提交确认丢失、命令超时或成功后连接清理失败时，保留 operation_id，使用 `tenant-operation-status` 查询回执，或用原输入重放。查询与写入共用安装级锁；锁等待失败不能解释成没有提交。`not_found` 仅表示查询取得锁后未发现已提交回执，不取消后来发起的操作。

账户初始化、授权初始化和 serve 在后续工作前，通过受限数据库能力核验安装身份、当前期望 epoch 和租户状态，并提交永久 used 标记。标记不改变元数据版本，后续初始化或启动失败也不会恢复可删除性。删除与首次使用共用安装锁；先删除则使用被拒绝，先声明使用则删除返回 InUse。运行角色仅有该固定函数 EXECUTE，不能直接更新租户表。

账户初始化输入另含 tenant_id、expected_epoch、principal_id、login、password_file；授权初始化沿用 user.tenantId，并显式提供 `expectedEpoch` 和 `profile:"mdm"`，使用 Access 配置的实际登录初始化宿主唯一授权来源，DA 同样读取此来源。账户与授权初始化分别使用各自受限角色，从数据库核验登记及当前 epoch。日常账户与 IdP 管理使用受保护 HTTP 接口。

通过 `tenant-list` 找到 `management=true` 的唯一管理租户。部署方沿用现有 `initialize` 配置，把 tenant_id 填为该 ID、expected_epoch 填 1，显式创建初始账户；随后用同一账户执行 `initialize-authorization`，其 user.tenantId 也填该 ID。初始规则授予租户 CRUD、创建租户管理员、账户管理与授权读写，不授予设备业务权限。

账户、IdP 和业务授权统一保存在 authorization rules 中。旧 `identity_management` 配置已删除，提供该字段会被拒绝。管理租户初始主体持有 `identity_accounts_manage`、`authorization_read/write` 以及租户 CRUD、`tenant_administrator_create`；前三项受防锁死保护，其余可分别委派或撤销。管理租户不支持 IdP/联合登录。业务租户的账户与 IdP 管理分别使用 `identity_accounts_manage`、`identity_providers_manage`，规则变化即时生效。

可选 `tenant_administration` 配置启用租户管理 HTTP API；完全省略时七个入口均不挂载，配置不完整或权限不匹配会拒绝启动：

~~~json
{
  "tenant_administration": {
    "registry_database": {"host":"db","port":5432,"name":"mdm","user":"mdm_tenant_registry","password_file":"/run/mdm/registry-password","ca_file":"/run/mdm/ca.crt"},
    "provisioning_database": {"host":"db","port":5432,"name":"mdm","user":"mdm_identity_provisioning","password_file":"/run/mdm/provisioning-password","ca_file":"/run/mdm/ca.crt"},
    "fingerprint_key_file":"/run/mdm/tenant-operation-key"
  }
}
~~~

密钥文件为安装级固定 32 字节随机密钥，使用与其它秘密相同的文件保护；重启必须保留，用于请求 HMAC 指纹，不保存明文密码或快速密码摘要。两种数据库角色按安装 SQL 创建，仅赋予各自的 registry、provisioning、授权读取和审计权限；不要使用 mdm_owner 或维护凭据替代。管理 API 复用当前 HTTPS、origin、cookie、CSRF 与管理租户登录。

| 方法与路径（前缀 `/api/v1/tenant-administration`） | 请求 / 结果 |
|---|---|
| POST `/provisionings` | `name`、`administratorLogin`、`administratorPassword`；返回完整开通操作 |
| GET `/provisionings` | 开通操作分页列表；`after` 为上一页游标，`limit` 为 1–1024（默认 100）；返回 `items` 和 `nextAfter` |
| GET `/provisionings/{operationId}` | 查询原开通操作与当前恢复阶段 |
| GET `/tenants` | 未删除租户列表，包含保留管理租户 |
| GET `/tenants/{tenantId}` | 当前元数据 |
| PUT `/tenants/{tenantId}` | `expectedRevision` 与替换元数据 |
| DELETE `/tenants/{tenantId}` | JSON `expectedRevision` |
| POST `/tenants/{tenantId}/administrators` | `login`、`password` |
| GET `/operations/{operationId}` | 原始已提交回执；不存在为 404 |

所有写入仅从 `Idempotency-Key` 读取规范 UUID；JSON 拒绝未知字段。开通操作尚未完成时返回 202，完成及完成后的重放返回 200；其它写入成功及重放返回 200。回执统一为 `{operationId,action,result}`；CLI 的回执采用同一格式，字段使用 camelCase。相同操作号请求内容不同返回 409，重放保持最初结果与操作者，后续修改不改变回执。

创建管理员要求管理租户 `tenant_administrator_create` 及 300 秒内认证。服务生成新主体，原子写入账户、目标租户全部业务/设备 AllDevices 与账户/IdP 管理权限、审计和回执；不授予安装级租户管理权限，也不签发目标租户会话。可持续添加多个管理员；重复登录名返回 409，不重置或接管已有账户。重放会复核操作者当前会话与权限，但不重新赋权。开始账户初始化前永久登记首次使用，失败也不恢复可删除性。

进程通过 storage_binding 固定经过安装验证的 target、lineage 与业务 epoch，identity.management_tenant 只定位管理域。请求、设备凭据与原工作记录提供业务租户；原工作保留最初的 epoch，恢复不能用数据库当前 epoch 重新标记。

新实例使用前述 `install` 单输入入口，后续租户使用完整 provisionings 资源。`migrate`、`initialize` 与 `initialize-authorization` 保留给各自维护用途，不能组合成另一条公共租户创建路径。安装器按固定镜像身份准备运行输入，秘密由 UID 10001 持有且权限 0600；镜像不嵌入配置或私钥。

## 客户端入口与服务器证书交付

浏览器网关的 `/api/v1/mdm-host/config.json` 只提供当前安装的 `serviceId`、`canonicalOrigin` 和 `managementTenant`。业务租户入口来自当前租户目录或明确链接；前端由 rss-web 独立消费当前合同。

安装与宿主部署直接使用产品的公开配置生成器。需要为既有受控网关重新生成文件时，运行 `rss-mdm public-host-config --config /absolute/runtime.json`，标准输出仅含 `ui.json`、`mdm.json` 的公开 JSON；该命令使用运行配置中的数据库角色读取原安装的管理租户，不创建账户、会话或新身份。将两份 JSON 分别放入网关既有的只读配置位置。数据库不可用、租户坐标无效或业务与管理租户相同均失败，不能手填替代身份绕过。

网关加载部署方配置的服务器证书链与私钥。使用私有 CA 时，把签发该服务器证书的 CA 公共证书通过可信部署渠道分发到设备；CA 私钥留在部署端，不放入 Agent 配置、客户端安装包或前端静态资源。数据库连接的 `ca_file` 属于 PostgreSQL 信任，不复用为组织网关 CA。

服务端向桌面客户端部署方提供 HTTPS `product_origin`、所选组织的 tenant ID 和签发网关证书的 CA 公共证书。桌面构建与组织信任配置由 [rss-mdm-agent 桌面开发指南](https://dev.azure.com/shengming0923/rss/_git/rss-mdm-agent?path=/docs/guides/desktop-development.md&version=GBdevelop) 维护。

服务端通过受保护安装渠道向 Agent 部署方交付绑定 `instance_id` 与 tenant 的注册文件、当前签名连接配置及验证公钥、HTTPS 服务器 CA 公共证书和设备 purpose trust。Agent 使用已签发配置中的首选和候选入口，地址变化不改变服务身份，也不扩展已授权 CA。控制台与 Agent 入口分别核对对应服务器证书；同 CA 签发时可交付同一公共证书。HTTPS 信任与设备 purpose trust 分别校验，不能相互替代，也不跳过证书链或主机名校验。Agent 的配置生成、安装、升级与恢复由 [rss-mdm-agent 服务部署指南](https://dev.azure.com/shengming0923/rss/_git/rss-mdm-agent?path=/docs/guides/local-service-lab.md&version=GBdevelop) 唯一维护。

服务端网关配置服务器证书链和私钥；向客户端交付的信任材料只含公共证书。

本仓开发环境生成的组织 CA 位于 `artifacts/dev-environment/development/ca.crt`；分发此公共文件即可，不分发同目录的 `ca.key`。浏览器控制台的信任仍由浏览器管理，客户端的应用内信任不会修改浏览器。

## 管理员密码恢复

按[Compose 材料导入](operations.md#compose-维护材料与数据库-tls-续期)准备并导入独立 recover.json，沿用初始化配置的 installation、tenant_id 与既有 principal_id；`login` 必须为 null，`password_file` 指向新密码文件，database 使用 mdm_identity_maintenance，audit 与原安装完整性模式一致；Ledger 同时提供原密钥文件。该操作轮换密码并撤销旧会话，不创建主体，也不恢复 MDM 业务授权。

```sh
docker compose -p rss-mdm -f /absolute/candidate/deployment/production.compose.yaml run --rm --no-deps --user 10001:10001 --entrypoint /usr/local/bin/rss-mdm-installer init recover-password --config /var/lib/rss-mdm/recover.json
```

配置与秘密为 owner 独占的普通 0600 文件，末级路径不得为符号链接；CA 为可读 PEM。maintenance 密码与恢复文件仅挂入 一次性维护容器，不挂入运行服务。恢复后验证新登录并按受控秘密管理流程处置临时密码文件。

## 运行配置与网络

运行配置必须显式包含 `identity.runtime`、`background.scheduling`、`http`、`inventory_runtime` 与 `audit_query`，完整形状见 [MDM 配置示例](../../fixtures/mdm-config.example.json)。安装生成器写入当前保守值；恢复时保留原安装 target、lineage、tenant epoch 和 `rp_generation`，新安装 RP generation 为 1。Identity 公共数据库 schema 使用固定 RSS 的版本 1，自有 HTTP、Agent 和安装格式仍为 V1。

`background.scheduling` 分别配置 device、commands、tasks、planning、policy 的领取量、扫描量、lease、执行、重试及排空预算。标准部署的 `MDM_DEVICE_CONCURRENCY` 和 `MDM_PLANNING_CONCURRENCY` 各取 8，由安装器写入 background 配置。设备恢复共用执行容量，每类计算的租户共享该类总额度。领取／扫描默认 64；领取支持至 1024，扫描独立配置。`command_recovery_batch_size` 和 `command_supersede_batch_size` 分别控制恢复遍历与替代命令的处理批次，默认 64。并发对应的物理池预算在启动前统一 checked 校验。

Identity 默认 KDF 并发 4、预留内存 128 MiB，请求 10 秒、认证 claim 60 秒、KDF 排空 5 秒。claim 必须覆盖当前配置允许的请求与维护密码操作总时长；密码计算在请求取消后仍由原 KDF 排空。OIDC 请求／连接默认 5／3 秒；JWKS TTL 60 秒、128 租户、刷新间隔 1 秒，租户容量可配置至 1024。独立 DA 使用 [DA 配置示例](../../deployment/da-config.example.json) 中必填的 `identity_policy` 和 `http`：启动总预算默认 60 秒，请求／连接排空 15 秒，宿主总排空 45 秒，维护总排空 30 秒。请求与 KDF 排空必须放入对应父预算；增大请求时需同步请求和连接排空。

`audit_query` 默认允许 1024 行、8 MiB 的完整查询页；超出行或文档字节预算明确失败。Ledger 恢复使用 `recovery_rows`、`recovery_bytes`、`recovery_seconds` 的一次总预算，默认 64 条／4 MiB／10 秒。`inventory_runtime` 分别约束启动、每轮交付／投影、排空和读取批次／字节；Telemetry 的 `maintenance` 单独约束每次维护的 rows、buckets 和 step_seconds，首次接纳的行／桶预算随操作持久化。

运行配置从交付的 mdm-config.example.json 填写：实例、租户、产品域名、数据库地址、独立秘密、Windows 公开设备 trust、协议密钥和独立 TLS 输入。各数据库角色连接同一 MDM 数据库。OIDC 可不配置，本地认证无需参考应用或企业 IdP；企业接入使用产品自己的 `/api/v1/identity/oidc/callback`。账户坐标及旧、新主体不自动对应的边界见认证指南。

MDM 和 Identity 使用各自原业务连接直接追加 Audit，不配置审计 worker、投影数据库或审计恢复密钥。Plain 为新安装默认；Ledger 由安装输入显式选择，业务角色不能直接修改审计表。旧候选须保留原制品和数据，本版本不提供旧库或旧配置转换。

收到 SIGTERM 时，Runtime 同时关闭原生请求准入并让遥测停止领取新工作。已接纳的 HTTP 请求与已领取的遥测批次并行排空。启用遥测时，进程总停机预算须大于 HTTP 准入排空与遥测结算两者中的较大值。默认 HTTP 准入排空为 35 秒，遥测结算上界为 51 秒，进程总停机预算为 60 秒。Compose server 的 `stop_grace_period` 为 75 秒，另留 15 秒供进程退出。

所有运行模式（含 Apple-only 与 Agent-only）必须配置顶层 `native_protection`，包含 `active_file`、`historical_files` 与 `fingerprint_file`。每个文件恰好包含 32 字节原始随机密钥，权限 0600；不是 hex/Base64/PEM 文本。全新安装分别生成加密钥与比较钥。`active_file` 只用于新密文，最多保留 15 个历史解密钥，按密文中确切 key ID 读取。`fingerprint_file` 维持原有请求、材料与设备比较身份，不能随密文重加密替换。Ledger、Windows 协议保护材料和恢复凭据专用钥集合仍分别保管。旧 `native_protection_key_file` 配置不再接受，也不提供转换入口。

身份初始化/恢复和 `initialize-authorization` 配置的 `runtime` 沿用当前安装的 `identity.runtime`，明确密码计算、认证和操作预算。运行配置及这些维护配置必须显式填写 `audit`：Plain 为 `{"mode":"plain"}`；Ledger 为 `{"mode":"ledger","key_id":"部署提供的标识","key_file":"/run/mdm/audit-key"}`。密钥文件保存至少 32 字节的原始密钥，必须受文件权限保护；服务不自动生成、轮换或在错误时降级。所有运行角色使用 READ COMMITTED，恢复入口拒绝其他隔离级别。

只支持 Nginx 公网网关。gateway 与共享 server 使用受控主机上的隔离网络；Rust 只保留一个不公开的内部 HTTP 入口。Nginx 终止 TLS/mTLS，覆盖公开 origin、TLS 客户端叶证书和真实来源地址；Rust 先核验实际 TCP peer 等于 `trusted_gateway`，再按通道验证证书用途、撤销、租户和注册。设备路由清除管理会话 Cookie；Windows 原生 Entra 凭据由原生通道验证。

运行配置中的 Windows enrollment/management、Apple management 与 Agent endpoint 只保存公开 `origin`；不再接受设备 listener、TLS 私钥或 PROXY 配置。Windows 首注 origin 禁止与 Windows 管理、Apple 管理或 Agent 证书入口重叠；其余证书入口可共享域名和端口。仅控制台可与任一类入口共享，TLS 策略由该 origin 的通道决定。标准部署以 `https://enroll.example.test` 作为 Windows 首注、`https://mdm.example.test` 作为设备入口，两者共用公网 443；DNS 与服务器证书必须覆盖两个域名。注册地址来自实际 `windows.enrollment.origin`，变更时须显式更新通道配置、重新导出并渲染运行文件，再应用生成的 ports 文件重建 gateway；改 Docker 映射不会改注册地址。首注使用 `ssl_verify_client off`，证书入口使用 `optional_no_ca`，由后端验证链、用途与当前凭据。TLS 策略在 HTTP 路由选择之前生效，不能按 location 区分。部署层 `deployment/render_gateway.py` 消费安装工具导出的 `deployment.json`，生成 Nginx HTTPS 路由及 `gateway-ports.compose.yaml`。业务 API 不执行渲染、shell 或容器操作。新增域名必须已包含在网关证书中；新增端口须在部署环境应用生成的 Compose ports override。公开 origin 的端口同时决定 Nginx listener、Compose target/published 和维护 `probe_addresses`；绑定 IP 由 `MDM_GATEWAY_BIND_IP` 提供。标准初始化从 origin 生成控制台 probe 地址；新增或删除入口不会改变其余入口端口。生产、开发与候选使用同一 renderer，隔离验证仅可改变宿主 published 端口，不改 Nginx listener。网关容器的独立网络命名空间设置 `net.ipv4.ip_unprivileged_port_start=0`，允许非 root Nginx 绑定这些端口，不改变宿主设置。

Agent 连接配置使用稳定安装 `instance_id` 与 tenant。运维通过 `configure-host channels` 设置 Agent 首选和候选 HTTPS 地址，准备运行文件并应用 Compose 与 Nginx 配置。部署层可用以下命令刷新网关（对应宿主准备必须先完成）：

```sh
docker compose run --rm --no-deps --user 10001:10001 --entrypoint python3 init /usr/local/lib/rss-mdm/render_gateway.py --root /var/lib/rss-mdm/runtime/gateway
docker compose exec -T gateway nginx -t -c /run/gateway/nginx.conf
docker compose exec -T gateway nginx -s reload -c /run/gateway/nginx.conf
```

宿主维护命令通过各公开入口的 HTTPS `/readyz` 核对运行的实例、宿主、材料摘要和配置版本。`probe_addresses` 可按公开 origin 提供隔离网络的物理探测地址，证书和 Host 使用公开身份。Agent 验签、拒绝回滚并原子保存，随后回报实际连接地址和版本。

启用新入口后，租户管理员新建的安装文件包含当前地址；原文件及已接纳任务保留原 URL。更换域名时，运维根据仍有效的安装材料、离线设备和未完成任务安排旧入口的可达窗口。所有已知入口失联时，管理员可从管理端下载该租户最近签发的连接配置。文件包含可达入口时，可在设备通过受保护的离线导入恢复；不得重建注册、密钥、缓存或未决操作。程序更新保留这些状态。Windows/Apple 原生注册 URL 继续由各自原生配置持有，Agent 连接配置不改变其换址机制。

Group、Scope、查询、合规与剩余任务共享容量为 2 的调度池，Group→Scope 和资产事实投影各使用独立的 4 连接池。每条投影通道支持最多 3 个并发队首，同租户最多 2 个，预留 1 条连接续租。App 负责关闭这些池。运行配置中的 `scope_group_database` 和 `asset_input_database` 指向同一产品库，使用首次安装指定的登录名和秘密。两条通道分别绑定自己的消息域、消费者组和接收逻辑。
投影池的租户绑定跟随当前 host，恢复使用既有 native protector。Scope 的 `mdm.scopes` worker 独立注册、监视和关闭，复用原业务 runtime 与共享调度池，不另建数据库连接池。

资源、Scope 与执行使用当前全新安装结构。产品配置中的 `storage_binding` 持有 target/lineage/epoch，`business_databases` 持有具名 owner 的独立数据库身份，`publication` 持有发布数据库与 sources，`command_database` 持有共享命令 runtime 数据库连接；具体字段以[配置示例](../../fixtures/mdm-config.example.json)为准。旧 `flow`、综合 `management` 和混合 `tasks` 配置不再接受。`content.storage` 默认为空，显式卷使用 `volume`；S3 由租户管理接口提交；PostgreSQL 持有内容控制状态，`content` 配置共享内容仓，任务签名由当前租户的签名 owner 读取；脚本执行要求内容与有效私钥齐备，软件入库/启用不需要任务私钥，原生协议的 `management` 公开 origin 配置保持独立。本版本按全新安装交付，安装清单只持有当前完整 schema。

安装器把当前管理接口的方法、路径、正文上限与读取方式一并写入每个宿主的 `deployment.json`。配置变更后用相同候选的 renderer 重新生成网关。大正文在网关流送。Compose 的 `MDM_HTTP_REQUEST_SLOTS` 配置 MDM 在途请求数（默认 32），`MDM_HTTP_BUFFERED_BODY_BYTES` 配置缓冲正文总字节（默认 128 MiB）；受保护的管理路由先验证请求头和权限。大正文开始读取时须有两份路由上限的可用空间，读入与解码期间保留其中绝大部分，归还一份普通请求额度（16 KiB）供登录等小请求使用。普通请求按其正文上限预留，各请求处理结束时释放。解析后的业务结构和数据库驱动另占内存。监听连接和数据库物理池分别按各自预算准入。选卷时须将可写持久卷提供给服务，签名秘密仍使用独立只读挂载。

## 时间线索引恢复

时间线索引是产品派生数据，`rss_audit` 持久事实仍是唯一来源。当前全新安装包含 `timeline-service-schema-v1`，索引不维护消费 checkpoint；旧安装清单不能用于当前候选，启动和安装校验会拒绝不匹配的清单，不提供旧结构自动升级。授权访问设备时间线或管理审计检索时才按事实身份有界查缺补齐，故障返回不可用，后续请求重新尝试。

需要重建时先停止本安装的服务，由数据库 owner 删除目标租户的 `mdm_timeline.facts`，保留全部 Audit/Ledger 数据。重启后由授权查询有界查缺补齐。分页为普通导航，不提供索引 generation 或冻结窗口；重建后从第一页重新查询。不得删除 Audit 事实或改写安装清单来恢复索引。

安装包含 `certificate-archive-schema-v1`。运行不需要存档主密码；存档通过现有租户授权管理授予独立权限，详见[证书目录](../../crates/certificate-archive-service/README.md)。

## Agent 专用 PKI

缺少 Agent 模板或必填配置的新部署须用当前源码重建候选。配置必须显式包含 `agent_pki`：未启用时使用 `{"mode":"disabled"}`，缺失、旧字段和未知成员拒绝。启用示例：

```json
"agent_pki": {
  "mode": "step_ca",
  "endpoint": {
    "origin": "https://mdm.example.test"
  },
  "trust_file": "/run/pki/agent-trust.json",
  "lifetime": {"mode":"standard"}
}
```

启用 Agent 时，任务签名 owner 在操作中读取该租户的当前 revision 和加密私钥；首次准备和轮换不导出启动版本，也不要求重启。注册 owner 使用独立签名域签发注册文件和连接配置，固定服务身份、tenant 与配置验证公钥；任务密钥轮换不能替换连接配置根。授权期限和平台启用设置由领域接口持有，见 [Agent 接入](../guides/agent-integration.md)。

Agent 证书由统一 step-ca 初始化准备，默认有效期 365 天；Windows 为 90 天。签发者必须覆盖完整证书窗口，剩余不足会拒绝签发。私钥留在设备，产品运行端只取得受限用途凭据，CA 根/中间私钥及管理员凭据不进入运行容器。任务签名仍由原产品 owner 管理，不与设备 CA 混用。

## 设备 PKI 配置

普通部署只维护一套 step-ca。将以下内容保存为输入目录中的 `step-ca.json`，文件引用可以相对于此 JSON；完整字段由 [Settings](../../apps/server/src/installation/providers/step_ca/initialize.rs) 持有。

```json
{
  "origin": "https://step-ca:9000",
  "root_certificate_file": "ca-root.crt",
  "root_crl_file": "ca-root.crl",
  "administrator_certificate_file": "ca-admin.crt",
  "administrator_key_file": "ca-admin.key"
}
```

这四份材料分别是公开 CA 根证书、离线根发布的公开 CRL，以及仅供初始化使用的管理证书和私钥。不提供 CA 根或中间签发私钥。管理员证书的主体和 CA 当前内部地址自动发现，不填写容器 IP。管理证书须有该 CA 的 provisioner 管理权限；根 CRL 由根 CA 运维续发。管理身份续期或根 CRL 更新后，用原输入重跑 CA 初始化。SCEP 解密身份在剩余不足 30 天时由该次初始化自动续期，保留原回调和设备身份。

SIT 的 `ca-init` 等待基础安装完成和 step-ca 健康，然后从安装回执取得首个业务租户的 `tenantId`。使用基础 Compose 接入外置 step-ca 时，先完成基础安装和通道配置，再对原项目运行以下命令。示例沿用基础安装一节导出的环境变量、项目名和网关端口文件。CA 的内部地址需能从初始化和服务容器访问。

```sh
docker compose -p rss-mdm -f /absolute/candidate/deployment/production.compose.yaml \
  -f /absolute/gateway-ports.compose.yaml run --rm \
  -e MDM_INITIALIZE_CA_ONLY=1 -e MDM_STEP_CA_CONFIG=/inputs/step-ca.json init
```

SIT 保存通道的公开地址后，用原 Compose 项目、卷和输入目录执行以下命令。

```sh
docker compose --env-file /absolute/sit/compose.env run --rm ca-init
# step-ca 0.30.2 首次增加 SCEP 后需要重新挂载其协议路由；不重新初始化 CA。
docker compose --env-file /absolute/sit/compose.env restart step-ca
docker compose --env-file /absolute/sit/compose.env up -d --force-recreate server gateway
```

`ca-init` 输出 CA 配置回执。保留 `operationId` 和 `requestedRevision`。如果 `deploymentRequired=true` 且 `applied=null`，在服务和网关应用配置后用相同输入再运行 `ca-init`，核对同一操作的 `applied.revision`。重放会核验远端 provisioner、模板和原回调身份。

统一初始化自动处理 Agent、Windows、Apple 和可选 Agent bootstrap 所需资源。首次为缺失资源生成受限密钥；已有资源从当前部署材料及认证 CA 管理接口核对、复用。产品内部仍保留各通道授权、证书用途和租户隔离。其他租户由维护命令 `initialize-ca` 明确指定 `tenant`，复用安装中按用途与 issuer 管理的 CA 资源和回调凭据；证书 SAN、原注册授权与领域 Trust 绑定租户。原逐用途准备入口已移除，初始化只使用这一套输入；旧维护记录与材料继续保留。

通道启用时只提供该通道公开 origin 和必要业务材料；公网 TLS 由部署网关统一持有，省略 `providers`、CA `trust_file` 和回调配置。首次启用时按实际 endpoint/management 地址绑定信任，并在同一维护操作内同步尚未使用的 bootstrap 回调，支持非默认公开端口；不把 CA 准备阶段的默认端口当作最终地址。原有已启用通道的协议密钥与信任历史保持不变。Apple 的 APNs/Profile 属于独立业务材料，未提供时只完成 CA 准备，不伪造 Apple MDM 就绪。

### Apple SCEP 与内部 CA 地址

SCEP 是设备向 CA 申请证书的协议，由同一套 step-ca 直接提供。设备地址默认使用当前租户的产品 HTTPS 域名；需要独立入口时只在 `step-ca.json` 设置 `public_scep_origin`。内部 `origin` 与公开入口独立。

同域名时，网关自动生成精确的 SCEP 路径及 `/pkiclient.exe` 兼容路径，只转发 GetCACert、GetCACaps、PKIOperation，验证内部 CA TLS，不转发浏览器 Cookie/Authorization。其余 SCEP 路径与 CA 管理 API 拒绝访问，不发布整个 CA 端口。独立入口由运维设置同样的路径限制。

SCEP 解密身份、模板和 challenge/notify 回调由初始化自动处理，秘密留在 CA 和受保护的维护目录；运行容器只取得原业务所需回调验证凭据。Mac 从描述文件读取自动生成的 SCEP 地址，在本机生成私钥，CA 经产品后端校验本次注册授权后签发。APNs 负责唤醒，Profile 身份负责签名描述文件，均不替代设备 CA。

### 恢复凭据密钥与接收证书

启用恢复凭据时配置顶层 `recovery_credentials`：

```json
{
  "active_key": "recovery-2026",
  "key_files": { "recovery-2026": "/run/mdm/recovery.key" },
  "recipients": [{
    "certificate_file": "/run/mdm/recovery-recipient.crt",
    "private_key_file": "/run/mdm/recovery-recipient.key"
  }]
}
```

接收者由 `configure-host` 的 recovery 变更针对明确 profile 与 tenant 选择，选择保存在恢复凭据 owner；运行配置只列出共享持有的实际密钥资源。每个密钥文件恰好 32 个随机原始字节，私密文件权限为 0600。凭据密钥、接收 RSA 私钥、现有 native protection 密钥及 APNs/身份密钥分别生成与保管。接收证书和私钥必须匹配，RSA 至少 2048 位。FileVault 使用该证书接收 CMS，Agent 使用其公钥包裹 AES-GCM 数据密钥；不在客户端配置服务端私钥。未配置时不开放恢复凭据接口或派发该类 Agent 任务，macOS 锁定 PIN 托管也不可用。


### Webhook 宿主输入

顶层 `webhooks` 是必填闭合配置，示例中的空 networks 表示没有获准的接收端。
recovery_database 使用独立登录角色，具备 `mdm_webhook_operator` 的能力；按现有角色文件先部署
`webhook-roles.sql`，密码由部署秘密提供，不与访问或投递角色混用。恢复能力不暴露原始 runtime。

Webhook 密钥由 `/api/v1/tenants/{tenant}/webhooks/materials` 的领域权威加密持久化，接收端持钥确认后才能激活。安全交付、确认与旧签名退出见[Webhook 材料运维](operations.md#出站-webhook-签名材料)。运行配置不接受 keys/current_file/retiring，修改旧文件不能覆盖数据库材料。

每条 networks 配置包含 tenant、reference、hostname、port、addresses（IP:port）、cidrs 和 ca_files。
所有地址端口须匹配，地址须全部在允许 CIDR 内；CA 为 PEM。首版 DNS 策略为宿主固定地址快照，
adapter 按批准 IP 连接并验证原 hostname；地址变更需更新配置并重启。可显式允许企业内网。
不接受 URL 凭据、query、fragment，不跟随重定向或使用环境代理。

这些配置只描述允许范围；管理员仍须创建并明确启用订阅。访问池的 storage target、lineage 和
execution epoch 来自原宿主配置，在连接建立时固定；源事件复用 RSS 正式 SQL Outbox append 与
原 Audit 事务原子提交，失败不会触发事务后的直接 HTTP。新增组件迁移由既有 installer 执行。

### 固定候选的完整安装资格

`python3 hack/candidate_installation.py /absolute/candidate` 使用普通 Compose 和空库运行正式初始化，覆盖幂等种子、独立管理员真实认证与授权、原服务运行后新增 B、原开通操作重放、默认业务、A/B 路径隔离和租户目录分页。旅程检查容器、监听器、部署配置和数据库角色保持不变，并验证共享产品库停写后的真实 pg_dump/pg_restore、重开、原回执重放及新写入。协议 smoke 的合法预置独立于正式安装旅程；可选遥测后端、密钥与内容恢复以各 owner 的实际验证记录为准。

只有验证与清理都完成才发布 `installation-result.json`，绑定候选/Compose 摘要，并分别记录执行客户端 OS/架构、Docker daemon OS/架构和系统说明、容器目标平台及 daemon 与容器架构是否相同。客户端可能连接远程 Docker，架构相同也不能独立证明物理宿主原生运行；验收人员补充实际宿主和仿真方式。arm64 与 amd64 候选分别运行；仿真、原生及不同宿主的结果分别记录，不能由一台 Mac 推导所有宿主均通过。协议 `candidate_smoke.py` 的合法预置仅证明相应协议接缝，不是本入口的完整初始化证据。浏览器与真机 T3 按各自输入继续，不能用安装、readiness 或 smoke 代替终端效果。

Native 保护轮换重加密运行凭据及 Apple 的 ADE、账户开通、设备令牌、命令和 DDM 证据行，不修改逻辑版本或重放 MAC。不可变内容对象、已有执行快照、证书归档以及历史备份仍可能依赖旧读取钥；因此本入口保留旧钥，未提供可绕过这些保留条件的删除动作。历史读取钥最多 15 份，达到上限会明确拒绝继续轮换，须完成对应历史数据和备份退出后再处理，不能删除旧钥冒充完成。

当前冷备/恢复操作要求部署侧 PostgreSQL 管理员为 superuser，并在停宿主或撤销 CONNECT 之前检查；该连接只交给离线部署操作员。它用于停写后重新连接、检查全部会话和原角色恢复，不能下发给业务服务。普通运行账户仍保持既有最小权限。

`configure-host channels` 不允许删除已经建立身份的 Windows/Apple 配置，避免重新启用时更换固定 fingerprint 或 identity seed。未配置通道可保持关闭；已配置材料过期或撤销时由领域运行校验降为不可用，更新仍沿原身份进行。

## 真机验收清单与证据

本节提供部署后的执行清单，不是自动判定器或已通过记录。正式 T3 的需求及稳定编号以 [PRD 产品验收](../product/rss-mdm-prd.md)第 10 节为准，独立任务先冻结本轮发布能力、必要场景、真实设备矩阵及故障范围。安装资格、readiness、协议 smoke、浏览器合成数据和已有 T2 均不能替代真实终端效果；不要求每个文档 PR 执行完整真机矩阵。

### 输入就绪与范围冻结

- 保存候选 manifest 摘要、后端/UI/Agent 制品实际镜像或包摘要、依赖 lock 和实际镜像身份、实际宿主 OS/CPU、容器 OS/架构、原生或仿真方式及 Docker/Compose 版本。含控制台的验收必须使用真实 MDM 前端；Agent 包提供匹配 wire 和信任材料；后台允许未签名、ad-hoc 或未公证的包，真实签名与公证状态如实记录，安装许可由目标系统处理。
- 从设备网络检查域名、公开端口、TLS 完整链、主机名及设备时间；从实际服务身份检查 PostgreSQL/RustFS/CA TLS、权限、持久目录与可恢复空间。容器内部可达不代表设备可达，不使用跳过证书验证的参数。
- 按所选能力提供真实 APNs/Profile、ABM/ASM/Entra/IdP 等组织资格和受控签名材料；CA 模板与回调由上述统一初始化准备，根 CRL 沿原输入更新。冻结设备 OS edition/build、架构、注册方式、用户/系统执行身份、浏览器及 Agent 版本；不从一次注册推断所有平台或权限组合可用。
- 准备平台管理员、独立业务管理员、只读/受限账户及合法第二租户宿主；通过领域 API 发布测试资源、软件版本、Group/Scope/Policy。安装器不制造业务成功数据，跨租户场景不能只修改请求中的 tenant。
- Windows/macOS 的服务、桌面/helper 及 PowerShell、osquery、Node/worker 等运行依赖按实际 Agent 包和所选动作准备；它们属于端侧，不能误列为服务器常驻容器。
- 每项能力在开测前明确 required 或 excluded，写明需求编号与理由；缺组织资格、设备或实现时对必选项记 blocked/unknown，不以临时改为 excluded 获得通过。输入变化开新轮次并重测受影响项。

### 真实闭环与反例

| 验收域 | 必须观察的结果与边界 |
|---|---|
| 入口与会话 | 设备网络上的真实页面、登录/刷新/退出、Cookie/CSRF；只读/无权限账户拒绝且无业务副作用 |
| 安装与租户开通 | 独立平台/首业务身份和合法宿主；第二租户完整开通；失败或容量不足沿原操作恢复，跨租户数据、操作与对象前缀均被拒绝 |
| Windows 原生 | 真实注册、设备证书及认证签入、原生采集进入产品资产；至少一项本轮支持的配置/命令有终端效果 |
| Apple 原生 | Profile 签名、SCEP challenge/notify、mTLS Authenticate/TokenUpdate、APNs 唤醒以及 Mac 上的命令/采集效果 |
| Agent Windows/macOS | 各平台真实签名包安装、登记与证书激活、采集报告、任务信任 ACK、签名任务领取/执行/结果与终端效果；重启后信任与身份持续有效 |
| 软件与对象存储 | 上传/冻结版本、RustFS 确切对象版本及摘要、设备下载/安装/版本检测；重启后原版本仍可读，错误摘要和被撤销凭据明确失败 |
| 内容边界 | 按本轮支持范围验证 Range、分块/多段上传、重放和内容完整性；失败不发布半成品，租户前缀之外访问被拒绝 |
| 策略与资产闭环 | Group/Scope/Policy、三类采集和合规按需求产生分配、设备效果及投影；旧结果/空值/来源冲突不误覆盖或误删，不把服务端入队当作设备完成 |
| 跨通道与结果未知 | MDM 与 Agent 的重复副作用保护；超时、断网、晚到结果和重启沿原身份恢复，未知操作不自动换 ID 或双发 |
| CA 与撤销 | 各用途模板/期限/凭据正确，跨用途证书不能取得设备身份；撤销持久生效并在签名 CRL 实际发布，既有 TLS/恢复会话仍受当前凭据校验 |
| 共享 CA 专项 | 在同一套 CA 上分别验证三用途签发、SCEP/JWK、共享 CRL 传播、单用途撤销与其它合法用途继续工作；保留同一物理 CA 上的实际结果 |
| 故障与联合恢复 | 服务/宿主重启、PG/CA/RustFS 不可用、原操作续跑及同址冷恢复；原账户、设备凭据、密钥、对象版本和审计关联可核验，见[单机恢复边界](operations.md#单机部署的重启与恢复边界) |

### 按发布能力补齐的外部条件

| 能力 | 真实输入与追加验证 |
|---|---|
| OIDC / Windows Entra | 真实 issuer/组织、批准的回跳与网络；宿主准入由部署方配置，租户 provider/Entra policy 经领域 API；验证认证、权限映射和对端故障 |
| WNS | 真实 PFN/SID/secret 经 WNS API 校验和宿主应用，验证设备实际唤醒；OAuth 成功或轮询成功不能代替推送效果 |
| ADE / Managed Apple Account | 真实 ABM/ASM 组织、设备资格、token/映射和账户签名材料，经组织/材料 API；验证真实注册、到期及恢复，合成 fixture 不替代组织资格 |
| MDM→Agent / Agent→MDM | 已签名 Agent 包、bootstrap 用途 trust/provider/webhook 与真实注册入口；验证原生安装/系统确认、引导交换、激活与清理，opened 不等于注册完成 |
| WinGet / Brew 私有发布 | 受控来源、仓库/产物、访问身份及具备相应执行能力的实际 Agent 包；按声明验证原生源、架构/上下文和安装检测，直接下载不能冒充原生源已验证 |
| 恢复凭据 / Ledger / 证书存档 | 对应密钥、接收证书及授权；真机分别证明 BitLocker/FileVault/Recovery Lock 等选定恢复动作；Ledger 使用原安装密钥核验历史；存档不能替代 APNs/Profile 运行材料 |
| SMTP / Webhook | 经批准 profile/目标及真实对端凭据；核对 TLS、权限、实际投递/签名确认、失败和未知结果；不将资格消息接受视为收件箱或业务处理完成 |

### 每轮记录与结论

在源码仓外的受控验收目录保存 run-id、UTC 开始/结束时间、输入摘要、范围及设备矩阵。每项记录需求/场景、required/excluded 及理由、预期/实际、结果、操作者、tenant/device/registration、原 operation/request ID 和脱敏证据路径。初始结果为 not_run；执行后区分 passed、failed、blocked、unknown，未知或缺依赖不能填成 passed。

保存产品审计关联、设备侧观测、必要截图和真实制品摘要；不收集密码、Cookie/token、私钥或恢复秘密。ACK、APNs 200、上传成功和健康探针只证明各自阶段。失败保留原操作与诊断，修复后开新轮次，不清库、换 CA 或重新注册来覆盖旧失败。

只有本轮必选项均有实际证据且通过，才能声明确切候选、OS/架构、注册方式、能力和拓扑范围内的结论；共享 CA、同机全部组件和各设备组合分别限定。未选能力、未测组合、HA/容量/性能、异址恢复及未来跨版本升级均不能从该结果推导为支持；升级边界见[版本切换](operations.md#版本切换)。

## 安装遥测存储

PostgreSQL、Timescale shared 和 dedicated 资源的 `backend.prepare` 必填。`max_prepare_batches` 是每个物理 store 的并发批数（至少 1），`max_prepare_bytes` 是准备编码和 SQL 参数的总字节数（至少为所选候选的 `Limits::MIN_PREPARE_BYTES`，本候选 64 位环境为 17,813,504 字节）。必填的 `max_prepare_waiters` 限制每个进程内已打开的 store 可排队的批次数，同一 store 的租户共享该额度。设为 0 时有容量即可写入，需要排队则立即拒绝；容量恢复后，投递器按原批次身份重试。标准安装允许两个并发批次、两个等待者，准备字节为最低值的两倍。查询输出上限由 `limits.max_bytes` 单独控制。

遥测为显式可选配置。先以部署管理员执行 `prepare-telemetry --config /absolute/private-request.json`，再通过 `configure-host` 的 `telemetry` 变更启用。请求结构由 `installation::providers::telemetry::Request` 持有，运行结构由 `telemetry::Config` 持有；安装请求、操作 UUID、私有安装目录与回执一起保管。重复执行使用原请求，变更同一 UUID 的内容会冲突。

遥测数据库与产品主库分开。PostgreSQL 模式在安装请求中显式提供 UTC 微秒分区边界；Timescale 模式先由部署方安装要求的扩展版本。dedicated 模式为每个租户配置独立数据库、运行角色、维护登录与池，维护登录只能切换到该库的 NOLOGIN owner。运行启动只做准入，不创建对象，不自动选择或回退存储模式。支持版本与预算由安装器及固定 RSS adapter 校验，不能用“能连接”替代准入结果。

ClickHouse 使用固定 HTTPS origin 和显式 CA，运行读、写、维护及部署管理员凭据分离。部署安装账户须获准使用 named collection（XML 管理账户显式启用 `named_collection_control`）；运行账户不继承安装权限。部署方须提供固定的 `rss_ts_ch_guard` named collection，连接对应 PG 控制库并验证 TLS；不得把控制库替换为产品主库。原生备份使用名为 `mdm_backup` 的本地磁盘，挂载目录须与请求的 `backup_directory` 一致，`server_configuration_files` 列出实际配置、named collection 和 libpq 信任材料。安装器验证服务版本、账户权限和实际 adapter，配置缺失时拒绝启用。

分区准备及 dedicated 原生列存转换使用 `maintain-telemetry-storage`，传入原安装请求和固定维护操作 UUID。操作要求停写，并核对原安装身份；返回 `more` 时沿用原请求继续，`unknown` 时不得生成新操作身份。该入口不提供在线后端迁移。

用 `prepare-telemetry` 安装物理资源。向 `configure-host` 提交 `change.kind=telemetry` 时省略顶层 `tenant` 或传 `null`，部署新宿主配置，并让原配置操作观察到 `applied`。ClickHouse 的 `backend` 指定 control、endpoint、CA、writer、maintenance 和扫描预算。每个物理资源使用 `connections` 个执行许可、等量在途请求和等量等待位置，查询使用一个线程，每个租户 namespace 的 fence 上限由 `backend.max_fences` 设置，为正整数，省略时取 100。自动保留每步的行数取所选资源的 `limits.max_points`，桶数取该值与 64 的较小者；这两个值控制单次工作的大小。自动保留为每个独立 stream/series 维护 cutoff 和 prune 两个边界，显式删除也会占用额度。部署可用 `configure-host` 调整该资源的预算并应用新配置，例如设置 1000；该预算独立于 reader 身份。预算耗尽时自动保留报告 `blocked/budget_exceeded`，查询队列已满返回 503。游标密钥随租户 reader 提交。PostgreSQL 系列的物理配置提供 `cursor_key_file`。

新增业务租户完成开通后，部署管理员运行 `prepare-telemetry-tenant`。输入含原产品安装输入 `product`、原物理安装请求 `installation`、租户 UUID `tenant`、本次 `operationId`、`expectedRevision` 和 `action`。首次使用修订号 0。
原产品库保存供应方变更、运行期资格检查、撤销及发布状态。每个已接入 ClickHouse 的租户另有一个由安装方提供独立密码、受原生保护的后台 reader，专供原 relay、定义同步和保留维护使用，与对外 reader 共享同一物理 owner。`telemetry-tenant-operation-status` 使用产品安装输入、租户和操作 ID 查询，支持遗失原 reader 输入后的回执核对。对长期无法准入的候选执行 `cancel-telemetry-tenant-operation`，提供同一产品、租户、操作 ID 和原物理安装输入，恢复旧版本后可用新操作修正。轮换时提交不同密码和相同游标密钥，保留先前签发的游标。

- PostgreSQL、TimescaleSharedRls 和 TimescaleDedicatedTenant 使用 `{"kind":"select"}`。Dedicated 校验物理安装已指定的租户。
- ClickHouse 首次接入使用 `{"kind":"reader","password_file":"…","worker_password_file":"…","cursor_key_file":"…"}`。为每个租户分别生成两份满足该安装密码策略的私密文件，并提供 32 字节游标密钥。对外 reader 轮换时省略 `worker_password_file`，提交独立的新密码并沿用原游标密钥。重新接入时，曾有已接收工作的租户沿用封存的后台账号；已退役且没有工作记录的租户重新提供后台密码。退役使用 `{"kind":"retire"}`。
- 保管成功回执中的 `operationId` 和 `materialRevision`，下一次操作把最新 `materialRevision` 作为 `expectedRevision`。命令中断或返回忙时，恢复原服务和存储后用同一操作 ID、原请求和私密输入重试。待结算的租户操作阻止竞争改选和冷备，其他租户继续使用各自的绑定。对权限漂移，先修复该安装的 reader 权限再重试。
- 运行中的遥测服务使用自己的物理资源核验待发布的材料。成功后，通过该租户的运行诊断和实际业务读写检查接入。已有批次、定义进度或维护任务的租户继续使用原安装。

主业务库、普通遥测 PostgreSQL 和 Timescale profile 统一采用 PG17；普通 PostgreSQL 共用 `postgres` 固定镜像，Timescale 固定为 `2.30.2-pg17`。联合备份统一由安装器携带的 PG17 `pg_dump`/`pg_restore` 执行。缺少或不匹配的客户端明确失败。ClickHouse 的备份磁盘和配置恢复仍遵循原 UID/GID 与权限约束，部署时应使其与恢复执行身份兼容，不能依靠恢复命令隐式 chown。

首个启用遥测的宿主会在产品控制库登记该租户的存储安装身份、接收限额、存储保证和游标密钥摘要。后续副本必须匹配，不能通过增加副本、换一份配置或在原地址新建空库把已接收工作转移到另一个后端。接收速率在租户内共享；待交付批次数仍按注册身份限制。当前安装的这些保证固定不变，只有本地连接池规模可独立调整；Profile 内的较低预算仍可按业务版本发布。恢复须同时恢复产品控制库和对应存储安装身份。

当前开发基线的自有布局直接替换；不提供历史库迁移或兼容 reader。已有开发数据库、凭据和
journal 必须保留：新布局使用新建实例，不能修改旧安装账本的版本或摘要来绕过检查。
同一当前制品的重复安装、失败恢复及权限检查仍须成立。

## 新租户默认基线

当前格式仅支持全新安装。首装和后续新租户在真实账户及授权创建后保存一次基线意图，服务启动后按稳定操作身份恢复；不对历史部署补种。后端唯一声明默认值，初始化后均为普通可管理对象：全部受管设备、Windows、macOS 三个系统组；平台 Scope；身份、OS、硬件、软件蓝图及每小时采集策略；性能模板、字段、保留策略与 Profile。

系统组允许改名称、描述、重算及在解除引用后删除，成员与平台选择器由注册生命周期维护。未采集资产的已注册设备也可入组；平台冲突不进入平台专属组。普通 Scope 和自定义策略继续使用原 Group 引用及现有排除、限制与执行防重。

性能默认每 60 秒采样、5 分钟上传，同时投影当前值和历史；原始保留 7 天、汇总 30 天，恢复及补传窗口各 24 小时。预算为 4096 points、1 MiB、128 resources、执行 10 秒、输出 256 KiB，文件系统最多 64 项。仅发布 CPU busy%、内存 total/available、文件系统 total/free；不默认启用 boost、用户活动、SMART 或网络速率。MDM-only 通道不支持 Agent 遥测。

显式选卷的宿主使用自身 `deployment.content_volume`。运行配置与冷备份、恢复校验同一内容位置；共用存储时在各宿主显式声明相同卷路径。

标准安装自动准备独立 PostgreSQL 遥测数据库及受限 runtime 角色。显式选用的 `content` 卷由初始化进程和服务共用，内容键按租户隔离；供应方管理凭据保存在安装状态卷，业务服务没有 DDL 权限。保留安装目录及其中的遥测请求、密钥和回执，恢复使用原材料，不能重新生成后冒充原安装。

运行诊断的 `baseline` 分量区分资产待配置、遥测待配置和依赖阻塞；`configured` 只表示配置发布完成，设备是否产出数据应查看 CollectionRun、Observation、Inventory 和遥测历史。完成步骤不会因对象被编辑、禁用或删除而重建；未完成步骤若遇到 CAS 冲突，应按原对象和操作回执诊断，不能强制覆盖管理员变更。授权被撤销时恢复必须重新验证原授权依据，不能替换成服务管理员。

设备指标（CPU、内存）与文件系统分别发布普通采样模板和 Profile，保持每个 Profile 的 128 resources 预算，同时完整支持最多 64 个文件系统；两类均采用 60 秒采样、5 分钟上传及当前值/历史双投影，可通过普通资源和策略分别管理。


### Device Access 业务装配

当前安装直接创建 `rss_da` 的注册、业务、配置、PSSO 与 RSS Login 恢复材料；没有历史数据迁移或旧部署升级路径。Identity、Audit 与 RSS 事务组件在同一数据库内由原 owner 唯一安装。`device_access.database` 使用 `da_access`，并与宿主 Identity/MDM 数据库保持同一物理数据库；DA 数据池和事务池各占 4 个连接。

`device_access.registration` 显式配置独立 DA TLS listener、设备 PKI 与配置签名版本；未提供时不启动注册 listener。`deployment_authorities` 是部署方预置的 Ed25519 验证公钥，不从请求或 Agent ACK 导入。部署观测绑定租户、安装实例、当前 DA 注册代际、配置版本和有效期；Windows 原生会话不要求 macOS PSSO runtime。Mac PSSO 另需匹配应用、配置描述文件、平台版本与辅助进程的完整可信观测。

当前宿主的 DA 复用原授权规则，现有 Web/API 的授权和撤销立即作用于 DA；DA 业务和审计归属仍为 DA。独立 DA 以自己的授权来源装配，不镜像权限规则。DA 最小配置支持租户默认与单设备覆盖；禁用覆盖会阻断默认回退。Agent 作为可选投递通道，须通过当前 DA 管理员的 step-up 显式授权到具体安装、注册和代际。DA 业务与 RSS 恢复材料保持 DA 锚点，任务签名、wire、ACK 和密文投递 AAD 继续使用真实 Agent 身份。可信 managed-mandatory 配置优先级与诊断由 DA 配置闭环持有，MDM 不成为 DA 业务数据权威。

`device_access.reports` 可配置 `historySeconds`、`historyCount`、`staleSeconds`、`bodyBytes`、`reportsPerMinute` 与 `bytesPerMinute`。
默认每注册身份/报告类别保留 30 天、最多 10000 条，900 秒后 stale，正文上限 64 KiB；每租户每分钟最多 10000 条/64 MiB。
历史按服务端接收时间读取和清理；最新快照与序号水位独立保留，清理不会重新接受旧报告。请求重放不刷新 freshness、不重复消耗限额。实际 OS 强制安装仍需独立可信部署观测，普通状态与应用回执不会授予此资格。

### 独立 Device Access 宿主

`rss-da`（Cargo package `rss-da-app`）拥有独立进程和两条 TLS listener：浏览器/Identity 与 DA 设备协议。独立 DA 在本库安装 Observation 和 Projection，设备状态及配置应用报告由 `inventory_database` 的实际登录执行有序批投影。安装配置须指定同库的 `inventory_database`、每页最大报告条数 `projection_batch`（1–1024）和 `projection_page_bytes`（规范 Observation 正文字节，至少 4 MiB）。`GET /api/v1/tenants/{tenant}/da/admin/devices/{device}/inventory` 以设备级 OperationRead 读取当前注册代际已提交的自报资产。资产响应的 `assets` 保存已提交事实，`projection.state` 报告 running、history_expired 或 fenced。停止的租户保留新收报告的待交付状态。即时报告与配置诊断沿用各自的接收时间。积压达到每设备每种报告的 historyCount 时，精确重试仍能取得原接收回执，新报告待容量恢复后重试。独立维护角色为 `da_observation_maintenance`，主服务对应 `mdm_observation_maintenance`，按已授权的退休历史范围单独使用。MDM 配置的 `device_access` 为 `null` 时不装配 DA 路由、listener 或 Identity 平台 verifier；旧 DA 执行仅允许按原坐标结算，停止新 offer、Start、策略推进和 relay，其他 MDM 工作照常。

当前安装采用全新 V1 基线，不提供历史结构升级或数据迁移。`--describe` 输出该二进制的精确安装单元；独立和嵌入模式共用 DA owner 清单。`prepare-database --config <绝对路径>` 在已由部署方建立的空 PostgreSQL 17 数据库中创建固定角色；输入为 `administrator` 数据库连接、指向正式运行配置的绝对路径 `runtime_file` 和三个安装专用账号（`da_owner`、`da_identity_maintenance`、`da_identity_provisioning`）的 `passwords` 文件映射。运行配置中的 `database`、`identity_database`、`inventory_database` 分别提供 Access、Identity 和报告投影的用户名及密码文件。使用自定义普通登录名，可任意共享；共享者持有合并的数据库权限，且密码文件内容必须一致。能执行原生 SQL 的服务可组合这个 LOGIN 获授的列与可见行；需要数据库分别限制两条路径时，为两者配置独立 LOGIN。首装为每个不同的登录创建账号并授予对应权限组。DA 管理使用 identity_database 建单，设备 mTLS 入口使用 database 领取和回报。部署时用实际普通登录核验数据库授权；运行中的管理入口核验目标设备授权，设备入口核验注册身份、任务归属和执行上下文。冷恢复按实际连接核验本组件使用的对象；部署方负责审计另行授予这些账号的其他业务权限。集群中的同名账号会导致首次准备失败。同一安装重入保留原密码。`install --config` 输入为 `da_owner` 的 `database`、同一 `installation` 和 `audit`。

运行配置参见 `deployment/da-config.example.json`；示例中的身份、provider、证书、保护钥和 trust 必须替换为实际部署材料。秘密文件使用绝对路径和仅所属用户可读权限，不能将演示值投入部署。安装、维护与运行分别使用 owner、maintenance、runtime 数据库角色。`initialize-account --config` 的输入为 `runtime_file`、`maintenance_database`、`tenant`、`principal`、`login`、`password_file`、`operation_id`；分别初始化业务和管理租户的原管理员。账户创建与授权初始化分阶段持久化；若创建已成功而后续中断，使用同一主体、原密码和 operation 执行 `initialize-authorization`，不重新建账户。`recover-account` 只恢复指定原账户的本地密码。`diagnose` 装配并检查实际 owner、身份、密钥与权限后关闭资源，不绑定 listener。`public-configuration` 只输出公开坐标。

`deployment/initialize_da.py` 顺序消费安装目录中的 `database.json`、`install.json`、`accounts.json` 列出的维护配置和 `runtime/runtime.json`，所有持久操作仍由 Rust CLI 执行。安装根及 `runtime/` 使用 0700，秘密文件使用 0600；`runtime/` 只保存运行配置、runtime 数据库密码和运行所需证书/密钥，维护配置的 `runtime_file` 指向该目录内的原文件。server 仅只读挂载 `runtime/`，installer 挂载安装根；管理员、owner、maintenance 密码、账户原密码及恢复请求必须放在 `runtime/` 之外，仅向 installer 提供。`deployment/da.compose.yaml` 使用独立 server/installer 镜像，直接发布 8443/8444 TLS 端口。PostgreSQL、CA 和证书材料由部署方提供。发布入口 `hack/release.py --product da` 生成对应 OCI/Compose 输入和精确 HTTP、状态映射合同；构建输入与镜像 digest 仍由原发布机制固定。

独立 DA 的运行配置必须声明 `browser_ingress`。浏览器直接连接 DA 时使用 `{"mode":"direct"}`，来源为实际 TCP 对端。浏览器经单跳 HTTPS 网关时使用 `{"mode":"gateway_mtls","client_ca_file":"/srv/rss-da/runtime/browser-gateway-ca.pem"}`。为本部署的网关单独建立客户端 CA，只向受控网关签发带 clientAuth 用途的证书；该 CA 下的每个有效客户端凭据都有声明来源的权限。客户端证书续签后在网关重载，替换信任 CA 后在 DA 重新运行 `diagnose` 并重启。

全新安装的程序化来源列表为空。先以管理租户管理员通过 Cookie 登录，在 `/api/v1/tenants/{managementTenant}/api-access/network-policy` 用 GET 读取当前 revision，用 PUT 提交唯一的 `operationId`、读取的 `expectedRevision` 和 `networks`（例如 `["192.0.2.0/24"]`）。写入沿用 Cookie 的同源与 CSRF 检查，并记录审计。独立 DA 在每次直连 Bearer 签发、注销及访问受保护资源时读取同一份策略，以实际 TCP 对端匹配 CIDR。撤空列表后仍可用管理 Cookie 更新策略。

将候选中的 [da-browser-upstream.conf](../../deployment/da-browser-upstream.conf) 放在 Nginx 主配置旁，在已有 Cookie API 的 `location` 内引用。相对于主配置，在 `da-upstream/` 放入上游服务端 CA `server-ca.pem`、网关客户端证书链 `gateway.pem` 及只供网关读取的 `gateway.key`。该 location 保留 Cookie 路由限制，使用实际部署坐标替换以下示例，并把来源头与上游 TLS 指令统一交给片段：

```nginx
proxy_pass https://da_backend;
proxy_set_header Host da.example.com;
proxy_ssl_name da.internal.example.com;
include da-browser-upstream.conf;
```

网关必须直接观察客户端 TCP 地址，且 `$remote_addr` 必须来自该连接。网关逐请求覆盖来源，处于同一 NAT 出口的客户端共享租户内来源额度。在网关模式下，Cookie 登录与近期认证要求网关客户端证书和单值 IP；程序化客户端直连 DA，按真实 TCP 对端执行原有来源与凭据规则。直连也须使用 `browser.origin` 的 Host（含非默认端口）。例如使用分流 DNS 让程序化客户端以公开域名直达 DA，并让 DA 证书覆盖该名称；网关仍可使用证书覆盖的内部 DNS 名校验上游。沿用 DA 的 Cookie Origin、CSRF 及设备注册证书配置。

独立冷备入口为 `backup-installation --config`，包含操作 ID、独立归档目录、安装目录、runtime 文件、管理员数据库连接和完整在线/离线 CA 材料。先停止应用、CA 和所有写入进程，并在恢复完成前隔离目标库的业务流量。原账户和投影核验期间，只有配置的业务登录临时获准连接；服务按恢复标记拒绝启动。若恢复进程被强制终止，保持隔离并以同一操作重入，入口会先重新收紧 CONNECT。备份保留原数据库、Identity、签名回执、Audit/可选 Ledger、保护钥、配置和 CA 身份；失败后保持数据库 CONNECT fencing，使用同一操作查询/重入。`restore-installation` 必须提供独立保存的 manifest SHA-256、原数据库坐标、操作 ID，以及每个原租户管理员的 `tenant/principal/login/password_file`；仅接受空目标或同一恢复操作的中断状态。同一集群重建空库可复用原角色，现有冷恢复验收覆盖此路径。替换 PostgreSQL 集群时，先在原坐标准备空目标库，使用原安装的 `database.json`、运行配置和原密码文件执行 `prepare-database`，以恢复原 owner、权限组、LOGIN 和成员关系。按原部署另行准备独立维护登录与归档所需的集群级角色，并核对确为原安装的凭据，再运行恢复。单库归档不含集群角色和密码。恢复核验原 owner、原 Audit 链和原账户。

独立 DA 撤销登记时关闭旧流的上报入口。重新注册通过新 grant 建立独立设备 UUID、登记代际和报告流。已接受的状态和应用报告仍按序交付，最后一次确认后由后台持久退休对应流；设备可以一直离线。仅轮换同一登记的证书时沿用原流。每条流在关闭时固定当时的 `reports.historySeconds`（默认 30 天），从关闭和最后交付确认的较晚时间计算。DA 后台向 Observation 重投同一批次时，从 Observation 首次持久接收起保留一天，并为中断恢复预留一小时。满 25 小时后，重投仍可取得原 Observation 回执，直到维护员按下述冷备和投影覆盖条件执行回收。设备重新提交 HTTP 报告时，其原接收回执受 DA 自己的 `reports.historyCount` 和 `reports.historySeconds` 约束。完整快照的增量基线自其 Observation 接收时起有效一小时。DA 的状态和配置应用报告每次都提交完整快照。

维护员用独立保管的 `da_observation_maintenance` 登录执行 `rss-da reclaim-report-history --config <文件>`。`database` 使用此维护登录，`audit_database` 使用同库已配置的 Access 业务写入登录。维护登录按实际写事务逐页批准坐标和审计摘要。其余输入含 `installation`、与安装一致的 `audit`、`tenant`、`device`、`registration_epoch`、`kind`（`status` 或 `application`）、稳定的 `operation_id`、已封存冷备的 `backup_id` 和独立保存的 `backup_manifest_sha256`。冷备成功输出的 `operation` 和 `digest` 分别对应这两个字段。数据库管理员可从 `rss_da.report_retirements` 按租户、设备和种类查出已退役的 `registration_epoch`。使用 Compose 时，通过 installer 服务执行 `docker compose run --rm installer reclaim-report-history --config <容器内文件>`。从 `page: 1` 开始，`page_size` 取 1 至 1024。回执包含扫描数、释放数、字节数、最后序号和 `complete`。相同输入和页码可在断线后重试；收到回执再推进下一页。整次操作固定截止时间。窗口尚未结束时待到期重试，覆盖不足时重新封存合格冷备，结果未知时重试原页。完成后如有在该截止时间后才满足保留条件的原文，用新操作编号重新扫描。每页与审计事实及可选 Ledger 共同提交。冷备保留回收作业、页码和回执。恢复完成后用原操作编号续页，维护登录为新事务重新授权。

冷备在停写后按租户核对完整日志前缀的投影回执、各流最新资产与 checkpoint，把坐标及摘要纳入清单，封存验证成功后才发布维护依据。旧备份未覆盖某条流最后位置时，先取得覆盖该位置的新备份。释放后保留已投影的资产、完整去重回执和维护审计，原始 Observation 查询返回 `Expired`。恢复以所选冷备的停写时点为界；两次备份之间新增的原始报告可能永久丢失。归档与清单摘要由备份操作方独立保管。

独立 DA 报告出现 `HistoryExpired` 或启动拒绝 `DA Inventory checkpoint requires a verified recovery baseline` 时，停止该实例的进程和写流量，保留原库。在隔离恢复环境选择受信冷备，核对安装实例、target、lineage、租户、投影代际和报告覆盖范围。该备份须同时覆盖缺失前缀的资产、完整投影回执、对应 checkpoint，以及继续投影所需的报告后缀和待交付记录。用独立保存的 manifest SHA-256 按上面的 `restore-installation` 恢复到空库；该入口在开放运行前用实际 Inventory 凭据检查角色、执行围栏、数据源边界与 checkpoint。随后运行 `diagnose`，启动隔离实例，对照备份的资产、回执和重放后的 checkpoint，再恢复对外流量。覆盖不全时保持原库封存和入口关闭。维护时由数据库管理员为指定的 Observation 维护角色单独启用 LOGIN，授予目标库 CONNECT 并分发仅限维护作业的凭据；作业结束后撤销 CONNECT 和登录资格。

DA 管理 API `GET /api/v1/tenants/{tenant}/da/configuration-operations/{operation}/templates` 从原签名回执派生原生材料。macOS 需提供 `macosVersion`；可选 `profileUrl` 必须是部署方实际 MDM 内容传输地址，否则 DDM Legacy 明确返回 `mdm_profile_transport_required`。Classic Profile 和 DDM 使用同一 Profile 身份、载荷顺序和内层包。仅允许部署方调整 `PayloadDisplayName`、`PayloadDescription`、`PayloadOrganization` 后重签外层 CMS；内层 payload、绑定身份和原生业务字段必须保留。Windows 材料使用应用自有 ADMX/ADML 和单个 `SignedConfiguration` Registry 字符串；删除 delivery 不等于解除 managed lock。`status-mapping` 输出 RSS/Jamf/Intune 字段声明；未提供 vendor connector 时仍标记 unavailable，reported/ready/applied 均不推导为 verified 或 compliant。

DA 维护 Compose 要求 `DA_ARCHIVE_ROOT` 为独立的持久目录，与 `DA_INSTALLATION_ROOT` 互不嵌套，二者在容器内外保持相同绝对路径、由 UID 10001 可读写。备份请求的 `directory` 选在 `DA_ARCHIVE_ROOT` 下；不要使用容器临时层保存唯一归档。CA online/offline 目录若在安装目录外，使用 Compose override 为每个原目录增加同路径 bind mount（`create_host_path: false`）；备份只读、恢复时可写。管理员数据库 CA/密码及原账号验证文件也必须通过 installer 专属的受保护挂载可见。额外运行材料应只向 server 挂载所需文件，禁止把包含维护秘密的父目录或 CA offline 目录挂入 server。恢复前停止 server，保留归档与原 CA 材料，完成恢复后才重新启动。
