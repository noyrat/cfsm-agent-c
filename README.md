# cfsm-agent-c

`cfsm-agent` 的轻量 C 重写版，面向 Linux x86_64/arm64。目标是把常驻进程 RSS 控制在 1 MiB 左右，同时保持原 Go 版本的核心上报协议兼容。

## 参考基线

本 C 版协议兼容实现基于以下 Go 版 `cfsm-agent` 仓库状态：

| 项目 | 值 |
|---|---|
| 源仓库 | `/workspace/cfsm-agent` |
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

- 单进程、单线程 `poll()` 事件循环，固定大小缓冲区，不使用 Go runtime、gopsutil、pro-bing、WebSocket/TLS 库。
- 指标直接读取 `/proc`，JSON 手工拼接，不依赖 cJSON/jansson。
- HTTPS/WSS 通过 `openssl s_client` 子进程承载 TLS；主进程不链接 OpenSSL，因此主进程 RSS 很小。子进程仅在 TLS 连接存在期间运行。
- 支持 `http`、`https`、`ws`、`wss` 四种 URL scheme。
- 保留核心协议：自动发现、POST 上报、WSS 上报/配置/ack、动态配置、流量统计、TCP 探测、公网 IP、上报熔断与退避。
- 暂不支持：Windows/macOS/FreeBSD、systemd/openrc/procd/launchd 全套安装器、自动更新、ICMP 探测、GPU 采集、磁盘 IO 精细去重、命名实例的复杂迁移。

## 构建

```bash
cd cfsm-agent-c
make
```

如果系统安装了 `musl-gcc`，`make` 默认产出 `cf-probe-musl`；否则回退到动态链接的 `cf-probe`。可用 `make musl` 或 `make dynamic` 显式选择构建方式。两个产物都不链接 OpenSSL。

## 使用

```bash
./cf-probe install -id=SERVER_ID -secret=SECRET -url=https://example.com/update
./cf-probe run -config=/etc/config/cf-probe/config.conf
./cf-probe run -config=/etc/config/cf-probe/config.conf -debug=1
./cf-probe uninstall
```

配置格式与 Go 版本一致，为 `KEY="value"`，默认路径：

- root：`/etc/config/cf-probe/config.conf`
- 普通用户：`~/.cf-probe/config.conf`

运行时可用 `-config=PATH` 指定配置文件；同目录下的 `traffic.dat` 用于存储月度流量。`install` 会写 systemd unit，并尽力调用 `systemctl enable --now`。

## 环境变量

- `CF_PROBE_DEBUG=1`：打开调试日志。
- `CFSM_INSECURE_TLS=1`：跳过 `openssl s_client` 的证书校验，仅用于排障，不建议生产使用。

## 内存

实测结果（Ubuntu 24.04 / x86_64，HTTP 模式运行态）：

- `make musl`（推荐）：二进制约 174 KiB，主进程 RSS 约 420 KiB。
- `make dynamic`：二进制约 67 KiB，主进程 RSS 约 2.3 MiB。
- glibc `-static`：二进制约 1.2 MiB，主进程 RSS 约 1.35 MiB。

`openssl s_client` 子进程只在 HTTPS/WSS 连接存在期间运行，会额外占用数 MiB；如需整机总内存也低于 1 MiB，请使用纯 `http://` Worker 地址。

## 验证

- `make` 编译通过。
- 用本地 HTTP 服务验证 POST 上报、自动发现响应头、动态配置响应体。
- 用 `pmap` 或 `/proc/<pid>/status` 的 `VmRSS` 字段测量常驻内存。

## 许可证

本项目沿用上游 Go 版 `cfsm-agent` 的 MIT License，属于基于上游项目的衍生实现。

- `LICENSE` 保留上游版权：`Copyright (c) 2026 huilang-me`。
- `NOTICE` 记录上游来源、commit 与版权归属。
- `cfsm-agent.c` 和 `Makefile` 头部使用 SPDX `MIT` 标识，并同时保留上游与本 C 版贡献者版权。
- 如以你或你的组织名义发布，可将 `cfsm-agent-c contributors` 替换为实际权利人；不得删除上游 `huilang-me` 的版权与 MIT 授权声明。
- 上游 README 提到部分监控指标口径参考了 `komari-agent`，但本仓库未复制其源码，因此不引入其许可证义务。
