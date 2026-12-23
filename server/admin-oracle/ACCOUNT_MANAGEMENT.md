# Administrator account lifecycle and official usage

Only the configured administrator can use `/api/control`: the deployed local-password session, or GitHub OAuth + MFA when that authentication mode is explicitly enabled. Native client credentials never grant dashboard access. The single user form saves display name, client username/password, quota, expiry, enabled state and device limit (default 3). A blank password during editing preserves the hash. Password/username changes invalidate bearer sessions; disabling the user or revoking a device stops tunnel traffic.

Deletion tombstones the root policy and revokes every attached public key before removing credentials/sessions. Users disappear from the active list; accounting, addresses and audit history remain. Revoked public keys cannot enroll again, including after controller restart. Recreate a user with a new identity and new device keys. Changes across the web credential database and root policy ledger stage access disabled; a partial failure leaves a disabled row that the administrator can edit and retry. Saving does not reset usage.

The independent `oracle-proxy-oci-usage.timer` queries official APIs approximately every 10 minutes. It uses short-lived instance-principal authentication; no API private key is requested, saved in GitHub or exposed to the web application. The probe is bounded separately from the 5-second kernel lease loop. Its root-only cache contains structured observations and non-secret resource identifiers for IAM setup. Raw exceptions, IMDS certificates and tokens are never logged. Web/collector systemd units deny access to the IMDS credential endpoint.

Monitoring queries `oci_vcn.VnicToNetworkBytes[1h].sum()` for attached VNICs, from UTC month start through completed hours. VNIC metrics include internal traffic and traffic before drops. They are not a billable internet-egress balance. Usage API rows retain SKU and units for review; absent rows and pagination never imply zero usage. Unverified coverage and billing delays leave the remaining allowance unknown; the probe does not silently overwrite a manually confirmed baseline or enable budget enforcement.

When instance-principal authentication is available but API access is denied, create an Oracle dynamic group matching **only this instance**. The administrator dashboard shows the resource identifier. Grant only `read metrics` in the subnet's compartment, conditioned on `target.metrics.namespace='oci_vcn'`. Cost Analysis additionally needs tenancy-level `read usage-report`. Do not grant tenancy management or account write permissions. Changes to IAM must be performed by the tenancy owner; server root is not equivalent to Oracle IAM authority.

References:
- https://docs.oracle.com/en-us/iaas/Content/Network/Reference/vnicmetrics.htm
- https://docs.oracle.com/en-us/iaas/Content/Identity/Tasks/callingservicesfrominstances.htm
- https://docs.oracle.com/en-us/iaas/Content/Billing/Concepts/costanalysisoverview.htm


## FlClash UDP 配置

在 **FlClash · 仅 UDP** 找到原设备，点击 **复制订阅链接**。在 Android 或 Windows 的 [FlClash v0.9.5](https://github.com/concord-net/FlClash/releases/tag/v0.9.5) 中通过 URL 导入并启用，使用规则模式和 TUN。迁移时先停止旧配置，再选择新订阅。不要撤销后台设备。新链接同时授权这台设备可用的线路，旧链接保留原有权限，仅刷新旧地址无法获得自动切换。之后直接刷新新订阅即可。若刷新失败，先暂停代理，手动更新原自动订阅，确认当前选中该配置后重新启用。不同设备各自使用对应的订阅链接，避免同一 WireGuard 密钥同时连接时相互抢占。下载配置得到同一策略的离线文件，无法自动更新。

Android v0.9.5 使用默认 User-Agent 更新原自动订阅即可。单入口双协议配置通过 `Proxy UDP` 自动选路，初始顺序是 Hysteria2、WireGuard。每 8 秒用 HTTPS 域名比较两路，超时 4.5 秒，延迟容差 650 毫秒。切至 WireGuard 后，Hysteria2 刚恢复时可以继续用 WireGuard。如果之前手动设置了首选节点且希望自动选路，请点有图钉的节点取消首选。使用自定义 User-Agent 可能取到通用配置。

安卓启动时和有流量时还会通过另一个 HTTPS 站点复核当前路径和两个原有节点，间隔 5 秒，超时 3.6 秒。当前路径停在 WireGuard 时也能单独切换至 Hysteria2。额外检查会消耗流量和电量。Windows 仍每 10 秒检查两条线路，超时 5 秒，优先使用 Hysteria2。探测间隔不等于切换时长。切换影响新连接，中断的下载、通话或网页请求可能需要重试。两条线路共用 UDP 和同一台 Oracle 服务器，均不可用时不会改用本地网络访问普通网站。管理站域名直接使用 HTTPS 以便更新订阅。

FlClash v0.9.5 在双栈 WireGuard 隧道内优先连接网站的 IPv4 地址，保留 IPv6。连接列表中的 `DIRECT` 可能是发往 Oracle 固定地址的 WireGuard 加密 UDP 连接。这样 FlClash 可以在安卓切换网络时清掉旧连接。Windows 切网后如果仍超时，可暂停代理再启用。

若两端经常同时掉线，在两端「配置 → 编辑 → URL」本地核对 `/api/flclash/import/` 后到下一个 `/` 之间的设备编号。相同就共用了一个密钥。保留一端，另一端使用该账号下另一台设备的专属订阅。重复复制同一行的链接仍会共用密钥。不要发送链接、编号或截图。

账号设置限速、只允许备用入口或服务端缺少中继配置时，订阅只提供 WireGuard。标准客户端继续使用隧道内 TCP BBR。设备禁用、到期、撤销或超额后，两条线路都受同一授权和计费策略约束。

链接和文件都是接入凭据，不能公开、写入工单或共用；每台设备单独创建。私钥和链接材料在数据库加密，列表与审计不返回密钥；SECRET_KEY 轮换后需重新签发。撤销会立即停止该设备，已下载配置同样失效，并删除 FlClash 配置数据库行及加密密钥材料。安全策略账本仅保留拒绝旧密钥和历史计费所需记录，不再在 FlClash 列表保留撤销行。创建中断的“待核查”项不会下发配置，可撤销后重建。账号禁用、到期、超额和总量保护沿用服务端策略。

FlClash 应启用 TUN（配置包含请求），DNS 按规则走该节点。操作系统 TUN 权限、规则覆盖、保护开关由 FlClash 控制，不继承本软件 WFP 防泄漏或 UU 直连例外；仅开系统 HTTP 代理不能覆盖所有应用。复制或修改配置、关闭 FlClash/TUN 都可能改变流量路径。此出口只提供 UDP，不承诺第三方客户端故障时的系统级断网保护。


### 原版 FlClash 名额与运行监控

FlClash 页面只选用户并生成配置，不再要求填写设备名或单独确认。生成前读取最新策略并核对账号可用、设备剩余名额与服务器预算，根策略进程再次原子检查名额。自研设备与 FlClash 独立密钥共用设备上限：上限 3、已有 2 台时只可再生成 1 份。生成即预留名额；重复下载或复制已有链接不新增名额。达到上限后可下载已有有效配置，不能生成新配置；先删除或撤销旧设备才能释放名额。

未知物理身份按“账号的第 N 个 FlClash 设备”命名，列在该用户设备组；首次 WireGuard 握手后保留 FlClash 已使用标记。原版 FlClash 不上报可信硬件身份，同一配置复制到多台电脑仍是一个密钥，无法可靠按物理设备限台或与自研设备自动去重。不能用源 IP、UA 或握手漂移冒充设备识别。该边界同时显示于页面说明。

总览内每 10 秒读取一次主机 CPU、负载、可用内存、根磁盘空间和 inode、物理网卡收发速率/包速率/错误/丢包，以及可读取的 TCP 重传和连接跟踪容量。页面每 5 秒刷新；曲线支持近 1 小时、24 小时、7 天、30 天，分别以 1 分钟、15 分钟、1 小时、6 小时均值展示；纵轴自适应并标注刻度。原始样本保留 6 小时，分钟汇总保留 35 天，迁移现有留存，丢失历史不补零。历史读取缓存 30 秒，实时状态仍每 5 秒刷新。只计物理网卡避免重复统计隧道流量。重启、计数回退或首轮采样显示未知，不伪造零值。超过 30 秒未采样明确标为过期。阈值变更写入审计，不自动封禁或据此认定攻击。

账单按 UTC 自然月查询（北京时间每月 1 日 08:00 起），不是注册后滚动 30 天。页面分开标注账期起点、查询上限和已用量。查询上限不代表该时刻之前已经完整入账。官方 Usage API 是租户计费条目，本机仅是当前服务器物理网卡采样增量，不能直接视为同口径实时余额。


流量总览将官方剩余与本机本月出站并入同一卡片，不再展示 VPN 可用预算卡。策略执行检查依据同一控制服务上报的采样/执行时间、错误状态和租约期限；执行时间对应内核租约更新命令成功，不是浏览器逐包审计，也不保证所有设备连通。未开启的服务器总量保护不能被误认为已经开启。


### FlClash 节点 DNS

WireGuard 节点自身的远程 DNS 与顶层 DNS 均使用 `https://1.1.1.1/dns-query` 和 `https://dns.google/dns-query`。仅设置顶层 DoH 不会覆盖节点 `remote-dns-resolve` 使用的解析器；节点仍走明文 UDP/53 时可能出现数字 IP 可访问、域名全部解析超时并导致本地 502 的情况。自动订阅中的 DoH 请求通过当前可用线路转发，保留 TLS 校验。
