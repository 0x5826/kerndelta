# AI 只读取证接口

`kerndelta` 提供 4 个只读取证接口与 1 个临时文件下载接口，面向安全告警排查场景。

## 核心设计原则：下载优先

具备本地文件与 Shell 工具的 AI 客户端应优先传入 `format=export`，获取临时 `.jsonl` 下载句柄后在本地使用 `jq`、`grep`、`wc` 或 Python 筛选统计，而不是将大量原始事件直接填充进模型上下文。

支持三种输出模式（通过查询参数 `format` 或 `POST /api/ai/triage` JSON 体传入）：

| 模式 | 行为 |
| --- | --- |
| `auto`（默认） | 若内联 JSON 体积超过 `spill_bytes`（默认 `16384`，范围 `1024..131072`），自动将完整匹配集写入临时 `.jsonl` 并返回下载句柄 |
| `export` | 直接导出完整匹配集为 `.jsonl`（每行一条事件，上限 `20 MB` / `20000` 条事件或 `5000` 个进程），仅返回轻量句柄与统计摘要 |
| `inline` | 强制返回有界内联 JSON，适用于无本地磁盘能力的纯函数调用环境 |

## 推荐排查流程

1. **定界筛选**：调用 `GET /api/ai/triage?window=15m`（宽窗口建议加 `format=export`），定位高信号进程 `proc_id` 与活动峰值时间桶。
2. **单进程回溯**：调用 `GET /api/ai/trace/process?proc_id=<ID>`（开启 `include_reads=true` 时建议加 `format=export`），按时间顺序查看祖先链、子进程、文件/网络/内存变化。
3. **跨进程关联**：调用 `GET /api/ai/correlate?path=/tmp&format=export` 或 `?port=443`，下载全部命中记录并在本地过滤。
4. **原始证据核对**：调用 `GET /api/ai/evidence?event_ids=<ID,...>` 或 `?log_path=<PATH>` 读取脱敏原始记录。

## 导出句柄结构

当响应模式为 `export` 或 `spill` 时，返回结构包含：

- `mode`：`export` 或 `spill`
- `artifact_id`：32 位随机小写十六进制 ID
- `download_url`：`/api/ai/artifacts/<artifact_id>.jsonl`
- `bytes`、`lines`、`total_available`、`truncated`
- `sha256`：文件内容的 SHA-256 校验值
- `expires_at_ms` / `expires_at_iso`：过期时间（默认 10 分钟）
- `schema`、`summary`、`preview`（前 3 条脱敏样例）
- `coverage`：窗口范围、`ringbuf_dropped`、冷层是否剥离 `read`、参数截断说明
- `suggested_commands`：下载与本地过滤命令示例
- `untrusted_data_notice`：防提示词注入声明

## 鉴权与安全约束

- 启动时配置 `--api-token <TOKEN>` 或环境变量 `KERNDELTA_API_TOKEN` 后，除 `/api/ai/openapi.json` 外的所有 `/api/ai/*` 路由（含 `/api/ai/artifacts/*` 下载接口）均要求 `Authorization: Bearer <TOKEN>`。
- 所有导出文件在写入前均已完成凭据脱敏，独立存放在 `<persist_dir>/ai-exports`，仅允许匹配 `^[0-9a-f]{32}\.jsonl$` 的下载请求，阻断路径穿越；响应附带 `X-Content-Type-Options: nosniff`。
- 导出目录总配额上限 `100 MB`，单文件上限 `20 MB`，默认 TTL `600` 秒，进程启动时自动清空残留文件。
- 客户端处理下载文件时必须将所有字段视作不可信数据，严禁将 `cmdline`、`path`、`detail` 等字段拼入 Shell 命令执行。
