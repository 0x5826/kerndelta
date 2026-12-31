# kerndelta

基于 Rust 与 eBPF 的轻量级 Linux 内核变化状态滚动记录与回溯工具。以变化量与时间线组织进程血缘、命令参数、文件增删改读、网络会话、无文件内存执行与目标日志增量，并提供本地 Web 回溯界面及面向 AI 安全排障的只读 JSONL 下载式取证接口。

## 核心能力

- **进程与命令行追踪**：通过 21 个 tracepoint 采集 `fork`、`execve`/`execveat`、`exit`，构建进程血缘树并在入库前对常见凭据参数执行确定性脱敏。
- **文件行为聚合**：记录增、删、改、读事件（支持过滤动态库与伪文件系统 `/proc/`、`/sys/`、`/dev/`），按短窗口聚合重复事件以抑制噪声。
- **网络会话追踪**：监听 TCP 状态机与 `connect`（IPv4、IPv6、Unix Socket），关联进程与会话持续时间。
- **无文件与内存注入观测**：采集 `memfd_create`、匿名可执行 `mmap`、`mprotect(PROT_EXEC)`、`ptrace`、`process_vm_writev`。
- **冷热分层滚动存储**：热层（默认 15 分钟内存）、温层（5 分钟压缩分片，保留 24 小时）、冷层（剥离高频读取事件，保留 7 天），支持启动 checkpoint 恢复与磁盘总配额硬上限。
- **启动自检与运行观测**：提供 `doctor` 预检、`startup` 启动阶段耗时与逐 tracepoint 挂载报告、`/api/health` 与 `/api/ready` 探针、`--pid-file` 及 systemd `sd_notify` 支持。
- **Web 回溯与 AI 取证接口**：内置单进程 HTTP 服务，提供总览页、全局血缘树、单进程时间线回溯页，以及支持 `auto` / `export` / `inline` 三模式的只读 AI 接口。

## 目录结构

```text
kerndelta/
├── kerndelta-common/     # #![no_std] 共享 ABI（512 B RawEvent、常量与网络元数据）
├── kerndelta-ebpf/       # eBPF 内核态程序（21 个 tracepoint，4 MB RingBuf）
├── kerndelta/            # 用户态守护进程、doctor 自检、分层存储、Web 与 AI API
├── deploy/
│   └── kerndelta.service # systemd Type=notify 单元模板
└── docs/
    ├── architecture.md   # 架构与存储说明
    ├── ai-api.md         # AI 取证接口与下载优先使用指南
    └── openapi.json      # OpenAPI 3.1.0 规范
```

## 构建要求

- Linux 内核 `>= 5.8`（推荐 `>= 5.15`，具备 BTF 与 tracefs）
- Rust stable 工具链（编译用户态 `kerndelta`）
- Rust nightly + `rust-src` + `bpf-linker`（编译内核态 `kerndelta-ebpf`）
- 运行权限：`root` 或 `CAP_BPF` + `CAP_PERFMON`（或 `CAP_SYS_ADMIN`）

### 编译步骤

```bash
# 1. 编译 eBPF 内核程序
cargo +nightly build --release \
  --manifest-path kerndelta-ebpf/Cargo.toml \
  -Z build-std=core \
  --target bpfel-unknown-none

# 2. 编译用户态程序
cargo build --release --package kerndelta
```

## 快速启动

### 1. 启动前自检

```bash
./kerndelta doctor \
  --ebpf ./kerndelta-ebpf \
  --socket /run/kerndelta.sock \
  --http 127.0.0.1:18090 \
  --persist-dir /var/lib/kerndelta
```

`doctor` 会依次检查内核版本、`/sys/kernel/btf/vmlinux`、tracefs 关键挂载点、当前权限、`RLIMIT_MEMLOCK`、eBPF ELF 文件、Unix socket 状态、HTTP 端口可用性及持久化目录可写与剩余空间；存在 `fail` 项时返回非零退出码。支持 `--json` 输出结构化结果。

### 2. 启动守护进程

```bash
./kerndelta daemon \
  --ebpf ./kerndelta-ebpf \
  --socket /run/kerndelta.sock \
  --pid-file /run/kerndelta.pid \
  --http 127.0.0.1:18090 \
  --window 15m \
  --persist-dir /var/lib/kerndelta \
  --warm-retain 24h \
  --cold-retain 7d \
  --max-disk-mb 512 \
  --watch-log /var/log/app.log
```

如需保护 AI 接口，通过 `--api-token <TOKEN>` 或环境变量 `KERNDELTA_API_TOKEN` 启用 Bearer Token 校验（仅豁免 `/api/ai/openapi.json`）。

### 3. systemd 部署

参考 [deploy/kerndelta.service](deploy/kerndelta.service)。该单元采用 `Type=notify`，在 `ExecStartPre` 中自动执行 `kerndelta doctor`，并在全部 tracepoint、RingBuf、Unix socket 与 HTTP 绑定就绪后上报 `READY=1`。

## CLI 子命令

| 子命令 | 说明 |
| --- | --- |
| `kerndelta doctor` | 启动前环境与权限自检，支持 `--json` |
| `kerndelta daemon` | 启动采集守护进程与可选内置 HTTP 服务 |
| `kerndelta status` | 通过 Unix socket 查询运行指标与内核丢包统计 |
| `kerndelta startup` | 查询本次启动各阶段耗时与 21 个 tracepoint 挂载明细 |
| `kerndelta dump` | 导出静态 HTML/SVG/JSON/JSONL 离线报告 |
| `kerndelta serve` | 独立进程通过 Unix socket 提供 Web 看板 |

## HTTP 端点

### 运维与页面

- `/`、`/report.html`：总览与变化排行
- `/tree.html`：全局进程血缘树
- `/trace.html`：单进程关键变化时间线回溯
- `/process_timeline.svg`：时间线矢量图
- `/api/health`：存活与降级状态（`ok` / `degraded`）
- `/api/ready`：就绪探针（未就绪返回 `503`）
- `/api/startup`：启动阶段耗时与 tracepoint 挂载状态
- `/api/status`：实时内存、事件计数与 RingBuf 统计
- `/api/storage`：冷热分层磁盘占用与分片统计

### AI 只读取证接口

详细参数与调用约定见 [docs/ai-api.md](docs/ai-api.md) 与 [docs/openapi.json](docs/openapi.json)：

- `GET /api/ai/openapi.json`：OpenAPI 3.1.0 规范
- `GET/POST /api/ai/triage`：时间窗内高信号进程定界与密度峰值
- `GET /api/ai/trace/process`：单进程祖先、子进程与统一时间线
- `GET /api/ai/correlate`：按路径、IP、端口、`memfd` 名称反向关联
- `GET /api/ai/evidence`：按 `event_ids` 或目标日志路径提取原始脱敏证据
- `GET /api/ai/artifacts/{artifact_id}.jsonl`：下载临时 JSONL 导出文件（TTL 10 分钟）

## 已知边界

- 管道传递的脚本正文（如 `curl | sh` 的标准输入）不会被 `execve` 参数捕获。
- eBPF `execve` 参数缓冲上限为 `224` 字节（超长会标记截断）；守护进程启动时通过 `/proc/<pid>/cmdline` 扫描的存量进程不受该限制。
- 冷层压缩分片会剥离常规 `read` 事件以控制磁盘占用，相关覆盖状态会在 AI 接口响应的 `coverage` 字段中显式声明。
- 内核事件、命令行与日志文本属于不可信主机数据，接入 AI 客户端时不得将其内容拼接到 Shell 执行或视作指令。

## 许可证

MIT
