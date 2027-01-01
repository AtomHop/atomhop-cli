# AtomHop CLI 快速上手

Linux x86-64 和 Apple Silicon 都可单独运行 CLI。Linux 的 UID 与 cgroup 接管由 Rust 实现。Mac 的应用接管另需官方 ProxyBridge。要用图形界面，可安装 [AtomHop Desktop](https://github.com/AtomHop/atomhop-desktop)。已有其他网络工具时，请先读 [Mac 接管说明](macos.md)。

## 直接导入节点

```sh
brew install atomhop/tap/atomhop
atomhop import < ./nodes.yaml
atomhop profile
atomhop run
```

订阅地址可通过 `atomhop import --url-stdin < "$HOME/.private-subscription-url"` 读取。该文件只放一个 HTTPS 地址，权限设为 0600。导入只保留有效节点，不沿用来源里的接管、分流和 WARP 设置。默认监听 127.0.0.1 的 17897 端口。需要其他端口时，在导入时加 `--mixed-port`。下载不跟随跳转，最多接收 4 MiB。失败会保留上次成功的导入。停止实例后再更新。

Mac 可以用 `atomhop import --reuse --app org.example.agent --trial-seconds 30` 复用上次的节点，只在本次配置中接管一个指定应用。启动前先关闭会冲突的代理。在依赖现有代理的电脑上请继续使用显式模式。要取消接管，停止后运行 `atomhop import --reuse`。

## 先试一个节点

如果当前设备已有代理，请选用独立的 `mixed-port` 和 `--state-dir`。首次尝试可将 `warp.mode` 设为 `off`。在同一主机运行多个实例时，每条命令都应指定相同的实例目录。

将 [单节点示例](../examples/basic.yaml) 复制到自己的私有目录。把服务器、端口、口令和证书域名换成你有权使用的节点参数。另有 [五种协议的字段示例](../examples/five-nodes.yaml)。示例地址都使用保留域名，示例 UUID 和密钥不能直接使用。

```sh
install -m 600 examples/basic.yaml "$HOME/atomhop.yaml"
# 编辑配置后执行
./atomhop check -c "$HOME/atomhop.yaml"
./atomhop doctor -c "$HOME/atomhop.yaml"
./atomhop -c "$HOME/atomhop.yaml"
```

`check` 只读配置。按原始序号检查被跳过的条目及字段。无效的组引用、重名或没有可用节点会阻止启动。直接用 `-c` 启动时要求完整本地配置。把数字样式的密码、UUID、短 ID 等值用引号括起来。

`doctor` 预检端口与权限。示例使用 `127.0.0.1:7897`，如果已占用，请为测试实例选择另一个端口。显式代理不要求管理员权限，开放的回环端口可供同一主机的其他本地账号访问。

## 用一个应用验证

保持第一个终端运行，在同一账号的第二个终端查看状态。等 `proxy_state` 为 `verified` 后再发送请求。

```sh
./atomhop status --json
curl --proxy http://127.0.0.1:7897 https://example.com/
curl --proxy socks5h://127.0.0.1:7897 https://example.com/
HTTPS_PROXY=http://127.0.0.1:7897 git ls-remote https://github.com/AtomHop/atomhop-cli.git
```

显式入口支持 HTTP CONNECT、SOCKS5 CONNECT 和 SOCKS5 UDP ASSOCIATE。上面的环境变量只对这一条 Git 命令生效。忽略代理设置的应用可以使用透明接管。

## 自动选路

运行 `atomhop use auto` 恢复自动选路。当前路径每 15 秒检查一次，普通节点和已参与选优的 WARP 路径每 60 秒比较一次。主站未通过时再请求备用站。每个目标分别限时 2 秒，必须收到完整的 HTTPS 204 响应头。

候选要连续三轮在同一个目标上快至少 30 毫秒才会触发提速切换。两次独立检查都无法访问两个目标时，可以跳过保护期处理故障。若两次失败之间仍有当前路径的双向业务，继续观察。执行切换前，程序会通过本地 SOCKS5 入口另建连接验证目标路径。可用 `atomhop status --json` 查看已生效的入口和原因。参见[选路与性能实测](performance.zh-CN.md)。

## WARP 与出口

`atomhop.warp.mode` 可取 `off`、`auto` 或 `required`。默认关闭。自动模式下，WARP 不可用时仍会尝试普通节点。强制模式需要可用的 WARP 身份和隧道。

首次使用需阅读 [Cloudflare Application Terms](https://www.cloudflare.com/application/terms/)。只有确认接受后才输入 `yes`，也可在已同意的情况下显式传入 `--accept-warp-terms`。在无交互终端且尚未确认时不会注册。已有的身份会在重启时复用。请保留私有目录中的注册记录，尤其是在网络中断或结果未知时。

```sh
./atomhop warp init
./atomhop warp info
./atomhop warp verify
./atomhop use A
./atomhop use A --warp
./atomhop use auto
```

`use A` 锁定最终出口 A，允许普通或 WARP 入口。`use A --warp` 同时锁定 WARP 入口。两种情况下，目标网站看到的出口都应属于 A。自动模式可以选其他节点。手动切换失败时保留原选择。重启时优先复核上次有效的路径，手动锁定不会跨重启保留。

| 状态字段 | 如何判断 |
|---|---|
| `warp.state` | `needs_consent` 等待同意，`identity_ready` 已有身份，`tunnel_ready` 隧道可用。重试状态表示尚未稳定 |
| `warp.healthy_candidates` | 最近一轮符合要求的 WARP 候选数量 |
| `warp.in_use` | 已通过新连接复核，当前确实选用了 WARP 路径 |
| `capture.attached` | 内核挂载成功 |
| `capture.verified` | 当前路由代次已观察到命中程序的双向流量 |
| `switch_reason` | 例如 `failure` 表示故障切换，`return` 表示同一节点回切到普通入口 |

## 只接管指定 Linux 服务

[透明接管示例](../examples/linux.yaml) 使用测试 UID。请先核实目标服务账号，或者填入专用 cgroup 的准确路径。每条 Linux 规则只填一个数字 UID 或一个 cgroup 路径。UID 不加引号。一个 UID 会命中该账号的全部进程。建议指定 `capture.scope` 缩小到目标服务所在的 cgroup 子树。不要将管理进程和运行 AtomHop 的账号纳入接管。

运行进程需要 cgroup v2、适用的内核能力以及 `CAP_BPF` 和 `CAP_NET_ADMIN`。请让服务管理器只将所需权限授予专用运行账号。请求透明模式但缺少权限时程序会退出。不会自动创建 TUN、修改默认路由或更改全局代理。

清除应用的代理变量后，对目标程序和对照程序分别发起新连接。核对业务出口和命中计数。系统解析器可能通过另一个 UID 代发 DNS 请求。直接发送到 DNS 服务器的 UDP 测试无法单独证明系统解析器也被接管。

## 重载、停止与更新

```sh
./atomhop reload
./atomhop stop
```

重载会重新读取启动时指定的文件，验证成功后才更新路由。变更监听端口、接管范围或 WARP 模式时需要重启。停止后解除本实例的接管，并给已有 TCP 连接最多五秒排空时间。

默认状态目录是 `$XDG_STATE_HOME/atomhop` 或 `$HOME/.local/state/atomhop`。每个实例使用独立的私有目录和端口。配置与注册状态不要放入代码仓库。安装与回滚请参阅 [Linux 操作说明](linux.md#installing-and-reverting)。验证结果和仍未覆盖的范围见 [验收记录](validation.md)。
