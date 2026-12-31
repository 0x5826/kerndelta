# 架构说明

## 数据流

```text
Linux 内核 (21 tracepoints)
  -> eBPF 过滤与归一化 (kerndelta-ebpf)
  -> 4 MB RingBuf (固定 512 B RawEvent)
  -> 用户态时间线引擎 (kerndelta::timeline)
       ├── 脱敏与重复事件聚合
       ├── 存量 /proc 基线扫描与 dead-PID 回收
       └── 目标日志增量追踪
  -> 冷热分层存储 (kerndelta::storage)
       ├── 热层: 内存滚动窗口 (默认 15m) + checkpoint (60s 原子落盘)
       ├── 温层: 5m gzip 分片 (保留 24h)
       └── 冷层: 剥离 read 的 gzip 分片 (保留 7d，总配额硬上限)
  -> 输出层
       ├── Unix Socket IPC (STATUS / STARTUP / STORAGE / DUMP)
       ├── 内置单进程 HTTP 看板与健康探针
       └── AI 只读取证 API + JSONL 导出目录 (ai-exports)
```

## 内核态观测范围

`kerndelta-ebpf` 挂载 21 个 tracepoint：

- **进程生命周期**：`sched_process_fork`、`sys_enter_execve`、`sys_enter_execveat`、`sched_process_exec`、`sched_process_exit`
- **文件操作**：`sys_enter_open`、`openat`、`openat2`、`unlink`、`unlinkat`、`rmdir`、`rename`、`renameat`、`renameat2`（内核态过滤 `/proc/`、`/sys/`、`/dev/`、`O_PATH`、`O_DIRECTORY`）
- **网络会话**：`sock/inet_sock_set_state`、`sys_enter_connect`
- **无文件与内存执行**：`sys_enter_memfd_create`、`sys_enter_mmap`（仅 `PROT_EXEC | MAP_ANONYMOUS`）、`sys_enter_mprotect`（仅 `PROT_EXEC`）、`sys_enter_ptrace`、`sys_enter_process_vm_writev`

## 启动监测与健康探针

`kerndelta daemon` 在启动过程中记录 `StartupReport`（包含每个阶段的耗时与 21 个 tracepoint 的独立挂载状态）：

1. `rlimit_memlock`：放宽内存锁定上限。
2. `ebpf_load`：加载 ELF 内核对象。
3. `config_maps`：写入自身 TGID（避免自采）与读取采集开关。
4. `tracepoints_attach`：逐个加载并挂载 21 个 tracepoint，任一失败立即报错退出。
5. `ringbuf_init`：打开 `EVENTS` RingBuf 与 `STATS` PerCpuArray。
6. `checkpoint_restore`：在有效窗口内恢复 `hot_checkpoint.json.gz`。
7. `unix_socket_bind`：绑定本地 IPC 套接字。
8. `pid_file`：可选原子写入 PID 文件。
9. `http_server_bind`：通过同步通道确认 HTTP 监听绑定成功后再置 `ready=true`。

就绪后通过以下方式暴露状态：

- systemd `NOTIFY_SOCKET` 发送 `READY=1`，优雅退出前发送 `STOPPING=1`。
- `GET /api/health`：存活与是否出现 `ringbuf_dropped > 0` 的降级标识。
- `GET /api/ready`：未完成启动时返回 `503`，就绪后返回 `200` 及完整启动报告。
- `GET /api/startup` 与 `kerndelta startup`：输出阶段耗时与 tracepoint 挂载明细。

## 内存控制

- 共享 ABI 固定 `RawEvent = 512 B`，避免变长拷贝与堆分配。
- 线程克隆通过有界 `fork_parent_by_pid` 延迟创建进程节点，抑制多线程短命线程导致的进程表膨胀。
- 内置字符串池与 60 秒周期死进程清理，快照序列化释放后主动调用 `malloc_trim(0)` 归还 glibc 堆空间。
- HTTP 服务与守护进程合并为单进程，避免跨进程复制全量快照 JSON。
