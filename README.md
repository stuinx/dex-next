# dex-next

首批链路使用 Linux IPv4 策略路由、nftables 和 WireGuard。Go CLI 读取每台机器的 JSON，校验字段并生成可审阅的首次安装脚本。使用 `plan` 预览，使用 `dex-next apply node.json` 在实验 Linux 节点上执行同一计划。

## 构建与预览

```sh
go test ./...
go build -o dex-next .
./dex-next plan examples/gateway.json
./dex-next plan examples/relay.json
```

网关按终端来源网段选择专用路由表，再按最长目的前缀选择下一跳或禁止访问。没有匹配项时继续 Linux 通常的策略路由查找。下一跳须为指定接口可达的路由器。中转按入口 IP、协议、端口和来源范围做 DNAT，并对该映射做源地址转换。后端看到转发机地址。

穿透由两台节点配合。公网入口把获准的流量映射到连接端的隧道地址；连接端主动联系公网入口，之后只将配置中的协议和端口映射到内网服务。每端独立生成并保存 WireGuard 私钥，配置填写本机私钥文件路径、每个对端的公钥和各自的隧道 IPv4 地址。双端示例及运行时密钥生成见 tests/network.sh。

## 域名分流、DNS 与代理出口

网关可以按域名后缀选择解析器和出口，更长的后缀优先。完整节点配置见 [examples/domain-gateway.json](examples/domain-gateway.json)。本轮使用 sing-box 1.12.12，Go CLI 生成其运行配置并通过标准输入交给子进程。

| 配置 | 行为 |
|---|---|
| 未命中域名规则 | 查询 `defaultDNS`，返回真实记录，连接沿现有 IP 路由转发 |
| `exit: gateway` | 向规则指定的 DNS 查询真实记录，保留原有网段路由 |
| `exit: direct` | 网关按指定解析器解析真实地址，从本机直连 |
| `exit: 节点名` | 网关按指定解析器解析真实地址，经该节点连接。支持无认证 SOCKS5、VLESS + TLS，可选 WebSocket；SOCKS5 的 UDP 需要上游支持 UDP ASSOCIATE |

指定直连或节点的 A 查询返回虚拟 IPv4。终端连接时，网关用该地址还原域名，因此共享同一真实 IP 的站点仍可使用不同出口。受控域名的 AAAA、HTTPS 和 SVCB 查询返回空应答，避免客户端通过地址提示绕开这条 IPv4 路径。网关 DNS 接受来源网段内的 UDP 和 TCP 查询，上游当前配置为 IPv4 地址与端口上的 UDP DNS。终端需要使用本机作为网关和 DNS；硬编码 IP、独立 DoH 以及未接管的 IPv6 按终端及原网络配置处理。

### 在隔离网关启动

先替换示例中的文档地址、接口参数、域名和节点身份。将 `sing-box` 放入 PATH 并准备 Linux TUN。VLESS 身份从配置指定的环境变量读取，TLS 默认验证系统信任链及服务名，私有 CA 可填写 `caFile`。SOCKS5 明文传输适用于受信链路。

```sh
dex-next plan examples/domain-gateway.json
dex-next apply examples/domain-gateway.json
dex-next serve examples/domain-gateway.json
```

`apply` 安装网关规则及虚拟网段的禁止路由；`serve` 前台运行 DNS 和代理引擎。服务退出后，来自受管终端的虚拟地址流量被禁止路由拦住。域名映射保存在 `/var/lib/dex-next/fakeip.db`，同一网关重启时应保留该文件。

此阶段为单网关实例设计。部署前确认专用资源可用：`dexdns0`、TUN 接口地址 `172.31.255.1/30`、虚拟地址池 `198.19.128.0/17`，以及用配置的 `table + 33000`、`priority - 20` 派生的引擎路由表和起始优先级。显式节点故障不会自动回退到直连。DNS 上游按网关自身路由访问；需要经过加密代理的 DNS 传输仍属后续工作。

## 隔离链路验收

在一次性 Linux VM 中使用 root 执行，准备 Go、sing-box 1.12.12、iproute2、nftables、wireguard-tools、ping 和支持 TUN、netns、veth、NAT、WireGuard 的 Linux 内核。

```sh
labbin=$(mktemp -d)
go build -o "$labbin/dex-next" .
go build -o "$labbin/dex-probe" ./tests/probe
PATH="$labbin:$PATH" sh tests/network.sh
```

脚本建立七个独立网络命名空间。终端分别访问策略出口、默认出口、中转目标和 NAT 后的内网服务，通过返回不同的服务标识确认实际路径。另测禁止路由、未获准来源和连接端恢复。退出时清理本次创建的命名空间和临时密钥。

## WireGuard 多对端、MTU 与 DDNS

- `tunnel.mtu` 缺省或为 `0` 时使用 `1420`，可显式填写 `1280` 至 `1500`。发往 `dexwg0` 的转发 TCP SYN 按路由 MTU 调整 MSS。
- 单对端继续填写顶层 `peerIP`、`publicKey` 和可选的 `endpoint`。多对端使用 `tunnel.peers` 数组，每项填写同名字段。两种写法互斥，各 Peer 的地址和公钥须唯一，每条 AllowedIPs 为该 Peer 的 `/32`。
- `endpoint` 可填 `IPv4:port` 或 `hostname:port`。配置 Endpoint 的 Peer 使用 25 秒 keepalive。安装或更新时脚本通过 `getent` 从系统解析器获取 IPv4。
- 在 Linux 上用定时器周期执行 `dex-next check-tunnel /etc/dex-next/node.json`，例如每分钟一次。命令单次检查，给从未握手或最近握手至少 3 分钟前的已配置 DDNS Peer 重新解析 IPv4 并刷新 Endpoint。DNS 失败时保留原 Endpoint，并返回错误。请把例行检查与 `reconcile`、`down` 串行运行。

## 更新、清理与启动

| 命令 | 行为 |
|---|---|
| `plan-reconcile node.json` | 输出热更新脚本供审阅 |
| `reconcile node.json` | 原子重建 nftables 自有表，使用 `wg syncconf` 更新现有隧道，或在首次执行时创建接口 |
| `down node.json` | 清理配置对应的专用策略路由、nftables 表和 WireGuard 接口，可重复执行 |
| `status` | 在 Linux 上显示 `dexwg0` 和 `ip dex_next` 的状态 |
| `service /etc/dex-next/node.json` | 将 systemd unit 输出到标准输出，便于审阅 |

`apply` 仍用于首次安装，资源已占用时拒绝运行。systemd unit 以 `/usr/local/bin/dex-next` 为默认安装路径，启动及 reload 执行 `reconcile`，停止执行 `down`。渲染时使用目标 Linux 上的配置绝对路径，或者在部署前调整输出的路径。域名分流仍按前文独立执行 `serve`。

## 适用边界

目标须事先启用 IPv4 转发、配置基础地址与可达路由，并允许对应转发流量及 WireGuard 的 UDP 入站。每节点使用一份配置，独占策略路由表、优先级、`ip dex_next` 和 `dexwg0`，由一个操作者串行更新。更换或删除网关的来源网段、表号或优先级前，先用原配置执行 `down`。移除 Tunnel 或所有 Forwards 后，`reconcile` 会清理相应的独占接口或表（只要另一功能仍需 nftables，就保留该表）。

nftables 重建在单个事务中提交。路由和 WireGuard 分别更新，失败后可修正配置并重试。变更公钥、隧道地址、MTU 或路由可能影响关联流量。IPv6 数据面、加密上游 DNS、超时确认回退仍属后续工作。公网 UDP、DDNS 换址、热更新中的既有连接和实际 systemd 启停需在目标 Linux 环境验收。

## 本轮验证记录

2026-12-10 在 QEMU 的 Alpine Linux 3.22、x86_64 内核 6.12.115 中运行 tests/network.sh，退出码为 0。TCP 与 UDP 各自抵达策略出口、默认出口、普通中转目标和 NAT 后的内网服务。禁止路由与来源限制均生效。连接端使用无效私钥时撤销了部分创建的接口；WireGuard 接口关闭后业务中断，重新启用后同一公网入口恢复 TCP 访问。宿主机另通过 go test -race 和 go vet；Linux arm64 已交叉编译，运行验证限于 x86_64。

同一隔离拓扑加入 sing-box 1.12.12 后，全量验收再次返回 0。两个解析器为同名测试记录提供不同答案；终端通过 UDP/TCP 查询确认所选上游。直连、SOCKS5、VLESS + WebSocket + TLS 三条路径访问同一真实 IPv4，TCP 和 UDP 分别收到预期出口的标识。另通过 TLS 名称不匹配、代理节点中断与恢复、服务停止时虚拟地址被禁止、服务重启后终端缓存地址仍可用的检查。最后复跑了中转、内网穿透、来源限制和 WireGuard 接口恢复。
