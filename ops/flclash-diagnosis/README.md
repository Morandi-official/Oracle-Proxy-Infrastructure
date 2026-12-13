# FlClash v0.9.5 订阅验证

Android 与 Windows 的 [v0.9.5](https://github.com/concord-net/FlClash/tree/deba70d80d2af509171f9c6465de9d14719f0399) 使用同一个 [Clash.Meta 提交](https://github.com/chen08209/Clash.Meta/tree/fea29264f541cba170bb8b7dda84697aa1dbcc3b)。应用构建配置标记内核版本为 v1.19.34，构建时开启 `with_gvisor`。历史 v0.8.96 的 APK、Windows 和内核实验仅代表该版本。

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

测试通过 HTTP 视图签发同一设备的订阅，分别模拟两端默认 User-Agent，使用未经修改的内核执行 `-t` 检查。覆盖普通 WireGuard、指定分流及备用端口、普通 Hysteria2 与双向自适应四种组合。检查还覆盖令牌隔离、已限速账号拒绝、设备名额与撤销。使用说明和恢复原策略的方法见[账号管理](../../server/admin-oracle/ACCOUNT_MANAGEMENT.md#flclash-udp-配置)。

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

## 发布范围

订阅更新需要发布管理控制台，清单校验前一版和新版本的四个文件。项目的常规预检不会替换正在运行的中继。TCP 拨号和 DNS 超时改动需要单独发布 ARM64 中继。已有其他版本运行时，安装器会返回 `FLCLASH_RELAY_ROLLBACK_REQUIRED`。撤下旧中继会中断现有 Hysteria2 会话，需安排维护窗口。刷新订阅本身不会替换中继。
