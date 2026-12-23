# FlClash v0.9.5 订阅验证

Android 与 Windows 的 [v0.9.5](https://github.com/concord-net/FlClash/tree/deba70d80d2af509171f9c6465de9d14719f0399) 使用同一个 [Clash.Meta 提交](https://github.com/chen08209/Clash.Meta/tree/fea29264f541cba170bb8b7dda84697aa1dbcc3b)。应用构建配置标记内核版本为 v1.19.34，构建时开启 `with_gvisor`。历史 v0.8.96 的 APK、Windows 和内核实验仅代表该版本。

## 单链接与断线恢复

管理后台只提供一个订阅链接。新 `auto-link` 和两个历史链接使用不同的凭据。旧链接仅能读取原来的协议，切换时要在原设备上重新复制一次，不能给旧链接追加参数取得另一种协议的密钥。保留历史测速策略仅用于旧链接兼容与对照测试。

在使用旧版 15 秒 IP 探测的 v0.9.5 内核 Linux 回环测试中，使用真实 Hysteria2 与 WireGuard 测试对端、受控 TLS 健康检查和新建的 HTTP 请求。停止转发 Hysteria2 报文后约 16.8 秒观察到 WireGuard 响应，恢复后约 12.6 秒观察到 Hysteria2 响应。两路同时中断时请求失败，测试用的直连服务没有收到流量。该测试未开启系统 TUN，不代表用户所在地的切换时间。

2026 年 12 月 17 日在隔离回环环境中只让 Hysteria2 的域名请求失败，同时保留 IP 通信、WireGuard 隧道内的 DoH 解析和 HTTPS 证书检查。旧版 15 秒 IP 探测连续 32 秒将两路都判为可用，102 个域名请求全部失败。仅缩至 10 秒仍有 71 个请求连续失败。改用每 10 秒对 `https://www.cloudflare.com/cdn-cgi/trace` 做 HTTPS 探测，在这一轮中约 10.1 秒后新请求经 WireGuard 成功，恢复后约 9.9 秒回到 Hysteria2。测量使用临时测试账号和本地 TLS 证书，不包含真实客户端到 Oracle 的线路。该轮两路共用同一公网 IP、UDP 和探测站点，均不可用时不能提供可用的备用路径。

### Android v0.9.5 的单入口双协议配置

更新时用默认的 `FlClash/v0.9.5 clash-verge Platform/android`。服务端按 User-Agent 区分响应，保留用户原有的配置链接、节点密钥、授权和计费。Windows 保持原来的优先顺序。安卓使用以下策略。

- `Proxy UDP` 用 `url-test` 每 8 秒通过两个协议探测 Cloudflare 域名。超时 4.5 秒，容差 650 毫秒，减少短时故障后立即切回。这是选路容差，无法将网络时延限制在 650 毫秒内。
- 隐藏的 `Mobile Auto` 在启动时和活跃时每 5 秒用 `www.gstatic.com` 检查当前选择、原有 WireGuard 和 Hysteria2 节点。超时 3.6 秒。该站点两路均失败时内核仍尝试第一个候选 `Proxy UDP`。没有新增 WireGuard 实例或直连后备。额外探测会增加流量和电量开销。
- Hysteria2 设置 5 秒握手超时，以共享进行中的握手。纯 IPv4 WireGuard 的 MTU 调为 1200，双栈保持 1280。Android 系统 VPN 的 MTU 由应用自身决定。
- `ANDROID_FAILOVER` 仅在临时执行器内将 Hysteria2 指向本机无响应 UDP 套接字，并把第一组探测目标换成无效域名。保留第二组的实际域名和真实 WireGuard 对端，核对 IP、域名两种 HTTPS 请求的 Oracle 出口。线上对端不受故障模拟影响。

在 v0.9.5 内核和本机受控双端上，双向各增加 150 毫秒时延，使用受控 TLS 和隧道内 DoH，每 0.5 秒新建一个请求，请求超时 3.5 秒。于启动后 4.2、7.7、11、14.4 秒分别注入故障，比较原版十秒单站点策略和 12 月 17 日安卓配置（第二站间隔 6 秒）。Hysteria2 连续断开 18 秒时，四轮首个新请求通过 WireGuard 成功返回平均从 12.03 秒缩短到 6.03 秒，36 秒观察窗中失败从 89/288 降到 41/288。前 40 秒每 13 秒中断 6 秒时，49 秒观察窗中失败从 94/392 降到 32/392。模拟期间 WireGuard 始终可用，不代表手机实测，也不涵盖两个协议同时断网的情况。

### WireGuard 断线与切网测试

Android 和 Windows v0.9.5 使用 `dialer-proxy: DIRECT` 追踪到服务器的 WireGuard 加密 UDP 套接字。网站流量继续按原有规则走隧道。Android 切换首选网络时调用 `handleResetNetwork`，会关闭追踪到的连接。Windows 的网络变更通知只刷新 DNS 和探测状态。双栈节点使用 `ip-version: ipv4-prefer` 降低 IPv6 握手成功而传输停滞时的影响。此设置不会修复外层 UDP 丢包。

在 v0.9.5 内核回环环境中，模拟旧 UDP 源端口失效和 Android 关闭连接，阻断 Hysteria2 后测试 IPv4、双栈 IPv6 数据停滞和仅有 AAAA 记录的站点。每种场景切换 4 次，12 次首次域名请求均通过 WireGuard。仅有 AAAA 记录的网站仍需要可用的 IPv6 路径。

另在约 300 毫秒往返的回环环境下，先仅允许 WireGuard 工作，再同时恢复 Hysteria2、阻断 WireGuard 22 秒。四轮从不同时间点开始，每 0.5 秒发起一个新请求，超时 3.5 秒。与 12 月 17 日配置相比，31 秒观察窗内失败从 72/248 降至 42/248，首个 Hysteria2 成功响应平均从 9.30 秒缩短至 5.55 秒。仅代表模拟结果。

### 线上检查与回滚范围

`ANDROID_WG_FAILOVER` 只在执行器临时配置里将 WireGuard 指向本地无响应端口，并让第一组选路停留在 WireGuard，要求第二组经 Hysteria2 访问真实出口。勾选 `wg_continuity` 可在 Linux 单独保持 Android WireGuard 核心运行 140 秒，分 6 轮核对 IP 与域名的 HTTPS 出口，并要求固定设备产生新的握手。Windows 另在仅启用 WireGuard 的条件下复测两种 TUN 设置。两端串行复用固定测试设备。

GitHub 的只读健康检查只核对入口与授权。需要定位故障时，在 main 手动运行 `oracle-health.yml` 并选择 `review_profiles` 查看匿名汇总，再运行 `flclash-issued-profile-check.yml` 测试实际出口。握手标记按账号组汇总，少于两个有效账号时隐藏。WireGuard 握手可能由客户端健康检查触发，不能证明用户网页访问成功。

Hysteria2 v2.7.1 默认只在流量回调拒绝时关闭 QUIC。空闲会话的策略复查失败后，服务端之前只关闭数据流，保活仍可使客户端持续复用失效连接。发布流程校验模块版本和源文件摘要，在隔离的依赖副本中注册关闭当前会话的回调。新连接仍须重新认证，失败时不放行。发布前可在 `ops/flclash-relay` 运行以下回归测试。

```bash
workdir=$(mktemp -d)
python3 -B session_overlay.py "$workdir/patch"
GOFLAGS="-modfile=$workdir/patch/relay.mod -tags=relay_close" go test -mod=readonly -race -count=1 ./...
```

发布后从外部验证 UDP 8443 的 QUIC 握手与证书指纹，并通过管理站点确认单一入口和可用配置数量。检查不提取现有设备凭据，也不代表用户线路的端到端测试。

## 复核配置链接

在项目根目录运行，使用 Go 1.26.4、Python 3.12 和已装好 `server/admin-oracle/requirements.txt` 的虚拟环境。全程使用临时账号和合成密钥，无需 Oracle 凭据。

```bash
set -euo pipefail
lab=$(mktemp -d)
git clone --depth 1 --branch v0.9.5 https://github.com/concord-net/FlClash.git "$lab/app"
test "$(git -C "$lab/app" rev-parse HEAD)" = deba70d80d2af509171f9c6465de9d14719f0399
core=$(git -C "$lab/app" rev-parse HEAD:core/Clash.Meta)
test "$core" = fea29264f541cba170bb8b7dda84697aa1dbcc3b
git init -q "$lab/core"
git -C "$lab/core" fetch --depth 1 https://github.com/chen08209/Clash.Meta.git "$core"
git -C "$lab/core" checkout --detach FETCH_HEAD
(cd "$lab/core" && CGO_ENABLED=0 go build -buildvcs=false -mod=readonly -tags with_gvisor -trimpath -o "$lab/core-095" .)
(cd server/admin-oracle && FLCLASH_STOCK_CORE="$lab/core-095" python manage.py test console.test_flclash console.test_flclash_hysteria2 console.test_ingress_access --settings config.test_settings)
(cd ops/flclash-relay && go test -race -mod=readonly ./... && python -B -m unittest test_policy)
```

测试通过 HTTP 视图签发同一设备的订阅，分别模拟两端默认 User-Agent，使用未经修改的内核执行 `-t` 检查。覆盖自动订阅及六种历史配置组合。检查还覆盖令牌隔离、已限速账号拒绝、设备名额与撤销。使用说明和恢复原策略的方法见[账号管理](../../server/admin-oracle/ACCOUNT_MANAGEMENT.md#flclash-udp-配置)。

## 云端回环对照

本次 Linux 回环实验在相同提交的内核中应用仓库已有的命令行监听补丁，用 HTTP 代理代替 Flutter 启动监听。模拟往返 120 ms、上行 12 Mbps、下行 45 Mbps、排队上限约 80 ms。对上行大于 250 字节的 UDP 载荷以 1% 概率额外丢包。每组用三个种子交替测试，报告包含建连时间的单次有效吞吐中位数，传输数据均通过 SHA-256 校验。

| 组合 | 上传 Mbps | 下载 Mbps | 上传期间小请求 ms | 下载期间小请求 ms |
| --- | ---: | ---: | ---: | ---: |
| WireGuard 原策略 | 1.11 | 17.41 | 未测 | 未测 |
| WireGuard BBR | 3.17 | 17.52 | 未测 | 未测 |
| Hysteria2 固定目标 | 9.15 | 35.79 | 205 | 194 |
| Hysteria2 上传自适应 | 8.84 | 36.50 | 139 | 271 |
| Hysteria2 双向自适应 | 8.66 | 23.84 | 139 | 133 |

WireGuard 使用 `windows-stock/origin` 的临时对端和 HTTP 服务，上传 1 MiB、下载 4 MiB，目标是隧道内数字地址。Hysteria2 使用同版本服务端依赖和同样的窗口及速率目标，限制出口为本机临时 HTTP 服务，上传 2 MiB、下载 4 MiB。负载中每隔约 150 ms 发起一个小请求，表中先取每轮中位数，再取三轮中位数。两种协议的对端和上传大小不同，表格用于同协议内对照。模拟网络、短传输和主机调度均会影响结果。以上数据不代表 Oracle 公网、真机 TUN 或运营商线路。

## 验证 50 Mbps 目标

旧高速订阅的上行和下行目标均为 72 Mbps。服务端单流初始接收窗口由 2 MiB 调为 4 MiB，连接初始窗口由 4 MiB 调为 8 MiB，单连接总上限仍为 8 MiB。按上面的方法，在无额外随机丢包的 100 Mbps 对称模拟链路上，往返 270 ms，上传和下载各 16 MiB。两轮高速档的上传中位数为 61.10 Mbps，下载为 61.38 Mbps。仅比较接收窗口时，往返 350 ms，上传中位数从 54.44 提升至 58.79 Mbps。该实验无法预测公网限速或丢包。

在 GitHub Actions 手动运行 `flclash-095-performance.yml`。`issued` 比较直连与 Windows 自动订阅，`compare` 还会分别选取 Hysteria2 和 WireGuard 对照，并验证同一个链接下发的 Android 自动配置。先核对出口，再按方向并发传输六份 4 MiB 数据，计时包含建连。只要有一份不完整就标为 INCOMPLETE。测试使用内核的本地代理端口，不包含系统 TUN 栈。

`flclash-issued-profile-check.yml` 按 Linux、Windows 的顺序验证两种平台的自动订阅、两条线路和备用 DNS，并在 Windows 对下发的 mixed 栈及模拟应用默认设置的 mips 栈分别检查 TUN 路由、实际出口和退出后的路由恢复。两端均从 v0.9.5 的固定内核提交构建。命令行测试在核验源文件摘要后启用监听和 TUN 初始化，代替 Flutter 完成这两步。测试不涵盖 Android 真机、用户接入网络或 Flutter 界面。

云端测速与兼容性验收串行使用 [固定测试账号](../../docs/github-environments.md#固定测试设备与原生验收隔离) 的同一台设备和地址。每次运行均校验固定绑定，不生成临时设备。2026 年 12 月 15 日，[自动订阅](https://github.com/Morandi-official/Oracle-Proxy-Infrastructure/actions/runs/49480683554) 测得下载 49.39、上传 46.19 Mbps。[另一台云端运行机的对照](https://github.com/Morandi-official/Oracle-Proxy-Infrastructure/actions/runs/49481566591) 测得自动订阅 45.14 / 41.24、单独 Hysteria2 44.32 / 39.49、单独 WireGuard 22.94 / 36.46 Mbps。两次均未达到双向 50 Mbps。

## 历史固定速率对照

[Oracle 直连测试](https://github.com/Morandi-official/Oracle-Proxy-Infrastructure/actions/runs/49097937303)从服务器到伦敦 Clouvider 测到下载 53.17、上传 58.24 Mbps。为比较接近这一量级的链路，在 60 Mbps 对称限速、180 ms RTT、无额外随机丢包的回环环境下，使用上述 16 MiB 负载，每档两轮。下表为中位数，不能推定 Oracle 有固定 60 Mbps 上限。

| 配置 | 下行 Mbps | 上行 Mbps | 上传期间小请求 ms |
| --- | ---: | ---: | ---: |
| 原 Android 自适应上传 | 49.82 | 37.50 | 200 |
| 原 Windows 上传 72、下载 62 | 49.77 | 48.27 | 264 |
| 双向 57 | 51.15 | 51.29 | 189 |
| 双向 59 | 52.67 | 52.87 | 196 |
| 双向 72 | 50.25 | 49.85 | 265 |

旧普通订阅采用 59 Mbps。当前自动订阅采用双向自适应。55 Mbps 及以下的瓶颈、共享出口、协议开销与重传都可能使有效吞吐低于 50 Mbps。

## 发布范围

`flclash-hysteria2-release.yml` 在部署前构建 v0.9.5 内核，验证代理、计费及拒绝无效凭据。仅从已知版本 `c61f9cd` 或 `1738319` 升级且策略、计费、服务单元和旧二进制均通过校验时，可只重启中继。监听校验失败会恢复旧中继和 DNS 设置。切换可能中断已有 Hysteria2 会话。从 `c61f9cd` 升级后用 48 MiB 固定 HTTPS 传输检查 Oracle 至伦敦测速站的直连吞吐。直连成绩不包含客户端到 Oracle 的链路。其他版本仍需按完整发布步骤操作。
