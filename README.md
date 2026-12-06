# cfsm-agent-c

`cfsm-agent` 的轻量 C 重写版。C 程序只负责 **run（上报/采集/配置/WSS）**，安装、卸载和服务管理由外部脚本完成。支持 Linux、macOS、FreeBSD 和 Windows（MinGW 交叉编译），目标是把常驻进程 RSS 控制在 1 MiB 左右，同时保持原 Go 版本的核心上报协议兼容。

仓库地址：https://github.com/noyrat/cfsm-agent-c.git

构建时 `make` 会先编译 `bearssl/` 下的内嵌 BearSSL 静态库；`make musl` / `make windows` / `make linux-arm64` 分别使用 musl-gcc、MinGW、aarch64 交叉工具链构建对应的 BearSSL 库。POSIX 下设置 `CFSM_INSECURE_TLS=1` 才回退到 `openssl s_client` 子进程，仅供排障。

`.github/workflows/build-debian11.yml` 覆盖 Linux x86_64 glibc/musl、Linux arm64 交叉编译、macOS x86_64/arm64、FreeBSD x86_64 和 Windows x86_64，上传各平台安装包；推送 `v*` 标签时创建 GitHub Release，附带各平台归档与 `SHA256SUMS`。

## 参考基线

本 C 版协议兼容实现基于以下 Go 版 `cfsm-agent` 仓库状态：

| 项目 | 值 |
|---|---|
| 源项目 | Go 版 `cfsm-agent`（上游路径以实际部署为准） |
| 分支 | `main` |
| Git commit | `4645cca395a96061e1a979c970507fce12053123` |
| 短版本号 | `4645cca` |
| `git describe` | `4645cca` |
| 提交说明 | `refactor(cfprobe): 清理无调用方的死代码` |
| 提交时间 | `2026-11-20T14:01:23+08:00` |
| 工作区状态 | 干净，无未提交修改 |
| C 版版本 | `0.1.0` |

后续同步 Go 版协议或行为变更时，应先对比该 commit 与当前上游差异。

## 设计取舍

- 单进程、单线程 `poll()` 事件循环，固定大小缓冲区，不使用 Go runtime、gopsutil、pro-bing 库；WebSocket 帧自行解析，TLS 由内嵌 BearSSL 0.6 承载（MIT）。
- 指标直接读取 `/proc`，GPU 与 ICMP 探测按需调用外部命令/原始套接字，JSON 手工拼接，不依赖 cJSON/jansson。
- HTTPS/WSS 默认由内嵌 BearSSL 承载（TLS 1.2）；POSIX 下设置 `CFSM_INSECURE_TLS=1` 才回退到 `openssl s_client` 子进程，Windows 始终使用 BearSSL。
- 支持 `http`、`https`、`ws`、`wss` 四种 URL scheme。
- 保留核心协议：自动发现、POST 上报、WSS 上报/配置/ack、动态配置、流量统计、TCP/ICMP 探测、公网 IP、上报熔断与退避。
- GPU 采集通过 `nvidia-smi`（详情查询失败时回退简短查询）或 `rocm-smi` 获取，字段与 Go 版一致；命令不存在时 `gpu_info` 仍为 `null`。
- `ping_mode=icmp` 使用 ICMP Echo：优先原始套接字（需 root/CAP_NET_RAW），非特权环境回退到 Linux ping socket（`net.ipv4.ping_group_range` 允许时）；不可用时按探测失败处理。
- 时间校准基于单调时钟和 Worker 响应 `Date` 头，回溯校正 `samples[].ts` 与 `metrics.boot_time`；公网 IP 按 IPv4/IPv6 分别做多源回退。
- 磁盘容量按完整 `f_fsid` 去重，ZFS 按 pool 合并，overlay 视图与真实块设备去重；磁盘 IO 按同一组块设备指纹聚合，设备变化时清零重采。高频样本最多保留 300 个。
- 平台适配：`platform.h` / `platform.c` 封装 socket、时钟、随机、锁、目录与指标采集；Linux 走完整 `/proc` 口径，macOS/FreeBSD 走 `sysctl`/`getifaddrs`，Windows 走 Winsock 与系统 API。非 Linux 平台的磁盘 IO、TCP/UDP 连接数等部分指标为 0。
- 暂不支持：自动更新执行、命名实例的复杂迁移、Windows 原生 MSVC 构建（请用 MinGW）。

## 构建

```bash
make                 # Linux：musl-gcc 可用时产出 cf-probe-musl，否则产出 cf-probe
make dynamic         # 强制动态链接
make musl            # 强制 musl 静态链接
make macos           # macOS 上同 make dynamic
make freebsd         # FreeBSD 上同 make dynamic
make linux-arm64     # 需要 aarch64-linux-gnu-gcc，产出 cf-probe-arm64
make windows         # 需要 x86_64-w64-mingw32-gcc，产出 cf-probe.exe
```

两个 POSIX 产物和 Windows 产物都只链接 BearSSL，不依赖 OpenSSL 运行库。

## 使用

C 二进制只接受 `run`（可省略）、`version`、`help`：

```bash
./cf-probe run -config=/etc/config/cf-probe/config.conf
./cf-probe -config=/etc/config/cf-probe/config.conf -debug=1
./cf-probe version
```

安装、卸载和服务管理交给脚本：

```bash
# POSIX（Linux / macOS / FreeBSD）
./install.sh install -id=SERVER_ID -secret=SECRET -url=https://example.com/update
./install.sh start
./install.sh status
./install.sh uninstall

# Windows（PowerShell 或 cmd 包装）
powershell -NoProfile -ExecutionPolicy Bypass -File install.ps1 install -id=SERVER_ID -secret=SECRET -url=https://example.com/update
install.cmd install -id=SERVER_ID -secret=SECRET -url=https://example.com/update
install.cmd uninstall
```

脚本会写 `KEY="value"` 配置（格式与 Go 版一致）、复制二进制、注册服务并启动：

- Linux：systemd / OpenRC / procd(OpenWrt)，按环境自动选择
- macOS：launchd plist
- FreeBSD：`/usr/local/etc/rc.d`
- Windows：任务计划程序（SYSTEM 权限，开机启动）
- 找不到服务管理器时退化为 `background`，只提示手动运行命令

配置默认路径：root `/etc/config/cf-probe/config.conf`，普通用户 `~/.cf-probe/config.conf`；Windows 为 `%ProgramData%\cf-probe\config.conf`。`-traffic=PATH` 可单独指定流量状态文件，默认与配置同目录的 `traffic.dat`。`-instance=NAME` 用于命名实例隔离。

## 环境变量

- `CF_PROBE_DEBUG=1`：打开调试日志。
- `CFSM_CONFIG_DIR`：覆盖默认配置目录。
- `CFSM_CONFIG_FILE`：覆盖默认配置文件路径（等价于 `-config`）。
- `CFSM_CA_FILE`：指定 PEM 格式的 CA 证书包；Windows 或自定义系统必须设置才能使用 HTTPS/WSS。
- `CFSM_INSECURE_TLS=1`：仅在 POSIX 下跳过 `openssl s_client` 证书校验，用于排障。

## 内存

实测结果（Ubuntu 24.04 / x86_64，HTTP 模式运行态）：

- `make musl`（推荐）：二进制约 174 KiB，主进程 RSS 约 420 KiB。
- `make dynamic`：二进制约 67 KiB，主进程 RSS 约 2.3 MiB。
- glibc `-static`：二进制约 1.2 MiB，主进程 RSS 约 1.35 MiB。

只有 POSIX 下启用 `CFSM_INSECURE_TLS=1` 时才会派生 `openssl s_client`，默认 BearSSL 路径没有子进程；如需整机总内存也低于 1 MiB，请使用纯 `http://` Worker 地址。

## 验证

- `make` / `make dynamic` / `make musl` 编译通过；`make windows` 需要 MinGW 工具链。
- 用本地 HTTP 服务验证 POST 上报、自动发现响应头、动态配置响应体。
- 用临时目录验证 `install.sh install/uninstall` 的配置写入与二进制复制。
- 用 `pmap` 或 `/proc/<pid>/status` 的 `VmRSS` 字段测量常驻内存。

## 许可证

本项目沿用上游 Go 版 `cfsm-agent` 的 MIT License，属于基于上游项目的衍生实现。

- `LICENSE` 保留上游版权：`Copyright (c) 2026 huilang-me`。
- `NOTICE` 记录上游来源、commit 与版权归属。
- `cfsm-agent.c` 和 `Makefile` 头部使用 SPDX `MIT` 标识，并同时保留上游与本 C 版贡献者版权。
- 如以你或你的组织名义发布，可将 `cfsm-agent-c contributors` 替换为实际权利人；不得删除上游 `huilang-me` 的版权与 MIT 授权声明。
- 上游 README 提到部分监控指标口径参考了 `komari-agent`，但本仓库未复制其源码，因此不引入其许可证义务。
