# kube-apiserver Audit Webhook Backpressure & Rotation Validator

零第三方依赖的 Python 参考协议模型与可执行验收器，复现并修复
「审计 webhook 变慢 + 证书轮换」并发事故：多个 API Server 副本继续处理特权写，
旧批次在新 endpoint 生效后提交，请求阶段与身份被写成另一个请求；缓冲区满后
部分写请求只留下前半段审计，客户端却收到成功；另一个副本因 webhook 断线阻塞
全部请求，正常只读流量被拖入超时。

初始快照只有本说明与任务元数据，没有既有服务代码，因此本仓库交付的是可直接
运行的**正确协议模型 + 确定性攻击剧本 + 独立不变量 oracle + 并发/内存/SLO 测试**。
`audit_webhook_guard.legacy` 内置有缺陷的旧实现，用于证明攻击剧本确实能复现事故；
`audit_webhook_guard` 是修复后的参考实现，所有验收阈值都由 `tests/` 与 CLI 自动判定。

## 事故链路与复现结果

`python3 -m audit_webhook_guard demo` 或 `run_legacy_reproduction()` 运行三个剧本：

| 缺陷链路 | 旧实现复现证据（稳定输出） |
| --- | --- |
| 旧批次跨代提交、阶段/身份串到另一请求 | 2 条请求 A 的记录在 flush 时被晚绑定为请求 B 的 `auditID/用户/URI`；B 的槽位出现 4 条事件、两个 `ResponseComplete` 且状态码冲突；1 个 gen1 旧批次在 gen2 新 endpoint 生效后被无围栏接收 |
| 缓冲区满、只记前半段、客户端成功 | 12 个写请求全部返回成功；仅 6 个审计完整，6 个只有 `RequestReceived`，6 个 `ResponseComplete` 被非阻塞入队失败后静默丢弃 |
| webhook 断线阻塞整个副本（含读） | 12 个读请求在 0.6s 窗口内完成数为 0；旧客户端全局锁串行 + 无超时同步发送，首个请求永久挂起 |

完整机器报告见 `artifacts/chaos-report.json` 中 `legacyReproduction`。

## 修复后的协议保证

- **完整且可关联**：每个 API 请求生成唯一 `audit_id`，`RequestReceived` 与
  `ResponseComplete` 共享同一个不可变 `IdentitySnapshot` 与 `RequestRef`；
  `AuditLedger.begin/finalize` 在绑定层逐字段校验，身份或请求被重绑即抛
  `CorrelationMismatch`。特权写的两个阶段被原子地放进同一个关键批次。
- **身份正确、不串请求**：`AuditEvent` 为 frozen dataclass，带 `event_key`
  （`audit_id|stage|seq`）与内容指纹；接收端按 `audit_id` 校验阶段间一致性，
  按 `event_key` 幂等去重并检测指纹冲突，绝不按数组位置合并。
- **无审计成功 = 零容忍**：特权写路径依次经过有界等待槽 → 熔断准入 →
  预留事件/批次容量 → 执行资源变更 → 原子提交完整阶段对 → 等待当前代次
  webhook ACK（硬超时）。只有 `delivered` 才向客户端返回成功；超时或被拒时
  返回显式 `503 AUDIT_DELIVERY_TIMEOUT / AUDIT_WEBHOOK_UNAVAILABLE /
  AUDIT_BACKPRESSURE / WAIT_QUEUE_FULL`，测试与 oracle 对
  「成功响应 ⇒ sink 中存在完整、身份/状态正确的审计」做交叉核验。
- **Webhook 不可用即明确背压/拒绝**：发送失败计入熔断器，连续失败达到阈值后
  关键写在准入点快速失败；批次队列按 `queued + inflight` 计容量，满时抛
  `CapacityExceeded` 并映射为 503；所有丢弃都有计数器（读审计的 best-effort
  丢弃也显式计数），不存在静默丢关键审计。
- **代次/证书围栏**：`WebhookEndpoint` 携带单调 `generation`、证书
  `CertificateIdentity`（序列号 + SHA-256 指纹）与 `policy_generation`；
  批次在密封时钉住 endpoint 代次。轮换原子切换活动代次，发送边界再次检查；
  旧代次批次不会发往新代次被当成新策略结果，而是以**相同不可变事件**在新代次
  重新密封投递，事件保留原始 `policy_generation` 与身份；接收端对陈旧代次返回
  `STALE_GENERATION`（真实 HTTP 映射 409）。重复投递由 `event_key` 幂等吸收。
- **3 秒收敛**：轮换控制器默认 `rotation_deadline_s=3.0`，包含原子切换、
  旧在途发送的有界等待（传输超时兜底）与新 endpoint 探针。混沌实测最大轮换
  收敛约 0.03–0.04s，真实 loopback HTTP 轮换约 0.004s，均远低于 3s。
- **读流量隔离**：读请求走独立读审计 lane，请求线程只做有界入队，不等待
  webhook、不获取连接槽、不经过熔断/等待槽；慢 webhook、断线与轮换期间
  22,000 次读的成功率为 100%（阈值 99.9%），读路径 P99 为毫秒级。
- **四类内存硬上限**（`Limits`，入队/获取时强制，超限即异常或显式拒绝）：
  审计事件 `max_audit_events`、待提交批次 `max_pending_batches`（读 lane 另有
  `max_read_pending_batches`）、webhook 连接 `max_webhook_connections` 与每端点
  子上限、等待请求 `max_waiting_requests`；另有跟踪请求数与读事件缓冲上限。
  `tests/test_backpressure_memory.py` 用 `TIGHT_LIMITS` 过载验证峰值不越界。

## 快速运行

要求 Python 3.11+（开发环境为 Python 3.14，仅用标准库；TLS 测试需要
`openssl` CLI，缺失时自动跳过）。

```bash
# 全部 31 个 unittest（含真实 HTTP/TLS、多线程、内存上限、混沌与 SLO）
python3 -m unittest discover -s tests -v

# 一键：测试 + 混沌验收 + SLO/内存基准，报告写入 artifacts/
bash scripts/validate.sh

# 确定性事故剧本 + 独立 oracle，失败时退出码非 0
python3 -m audit_webhook_guard chaos --out artifacts/chaos-report.json

# SLO/内存基准（基线 / 慢+轮换 / 断线三阶段）
python3 -m audit_webhook_guard benchmark --out artifacts/slo-report.json

# 混沌 + 精简 SLO 的总验收
python3 -m audit_webhook_guard verify

# 只打印旧实现缺陷复现
python3 -m audit_webhook_guard demo
```

机器可读报告：

- `artifacts/chaos-report.json`：旧实现三类缺陷计数、四个受保护剧本结果、
  oracle 违规清单、流量/SLO/轮换/容量检查。
- `artifacts/slo-report.json`：三阶段读成功率与延迟、写成功/拒绝计数、
  读审计丢弃数、轮换收敛、各内存峰值与上限、oracle 结果。

## 编程式使用

```python
from audit_webhook_guard import (
    Limits, AuditPipeline, GuardedReplica, Request, ResourceStore,
    WebhookSink, SinkFault, endpoint_gen1, endpoint_gen2,
    run_full_chaos, AuditOracle, OracleEvidence,
)
from audit_webhook_guard.model import IdentitySnapshot

sink = WebhookSink("audit-webhook", active_generation=1)
pipeline = AuditPipeline(Limits(), endpoint_gen1(), sink=sink, name="apiserver-1")
replica = GuardedReplica("apiserver-1", pipeline, ResourceStore())

response = replica.handle(Request(
    identity=IdentitySnapshot("alice", "uid-alice", ("system:masters",)),
    method="POST", verb="create",
    uri="/api/v1/namespaces/default/secrets/db",
    resource="secrets", namespace="default", name="db",
))
assert response.success and response.audit_delivered

rotation = pipeline.rotate(endpoint_gen2())   # 证书/endpoint 轮换，<=3s
assert rotation.converged

report = run_full_chaos()                      # 完整事故验收
assert report.ok, report.oracle["violations"]
```

## 模块地图

| 模块 | 职责 |
| --- | --- |
| `model.py` | 不可变 `AuditEvent/IdentitySnapshot/RequestRef`、`AuditStage`、请求分类、`WebhookEndpoint/CertificateIdentity`、事件指纹 |
| `limits.py` | 全部硬上限与 `TIGHT_LIMITS` 过载预设，启动校验 |
| `clock.py` | 单调时钟与确定性 `FakeClock` |
| `errors.py` | `CapacityExceeded/AuditBackpressure/CorrelationMismatch/StaleGeneration/WebhookUnavailable` |
| `ledger.py` | 有界关联账本：`audit_id` 与身份/请求的唯一绑定、双阶段完整性 |
| `batching.py` | 代次钉扎的 `BatchEnvelope/BatchAck`、按 outstanding 计容量的有界 `BatchQueue`、代次计数与围栏移除 |
| `connections.py` | 总量/每端点硬上限的连接池与峰值统计 |
| `endpoint.py` | endpoint 代次注册表、原子切换与轮换记录/截止时间 |
| `metrics.py` | 线程安全计数器、仪表、峰值与延迟分位 |
| `webhook.py` | 进程内权威接收端：代次围栏、相关性校验、幂等去重/冲突检测、慢/断线/挂起故障脚本 |
| `transport_http.py` | 标准库 HTTP(S) 传输，硬连接/读超时，409/5xx 映射 |
| `http_server.py` | loopback `ThreadingHTTPServer`、故障注入、`openssl` 自签证书生成与 TLS 服务 |
| `pipeline.py` | 双 lane 管道、发送 worker、熔断、等待屏障、容量预留、发送边界围栏与再生、轮换、排空、内存快照 |
| `store.py` | 带版本与回滚信息的模拟资源存储 |
| `server.py` | `GuardedReplica`：读/写分流、审计围栏、准入与拒绝码、`Response` 证据字段 |
| `legacy.py` | 旧缺陷实现与三个确定性攻击剧本（串请求/半段审计/阻塞读） |
| `invariants.py` | 独立 `AuditOracle`：响应×请求×sink 语料×轮换×容量交叉核验 |
| `chaos.py` | 四个受保护剧本 + 旧复现 + 汇总 `ChaosReport` |
| `slo.py` | 基线/慢+轮换/断线三阶段 SLO 与内存基准 |
| `cli.py` / `__main__.py` | `chaos / benchmark / verify / demo` 命令与 JSON 报告 |

## 需求到证据的对应

| 题面要求 | 实现与测试证据 |
| --- | --- |
| 改变权限或资源的请求必须完整、可关联、身份正确 | 双阶段同 `audit_id` + 冻结身份；`test_pipeline_guarantees.py`、`test_concurrency_fleet.py` 经 `AuditOracle` 零违规；`artifacts/chaos-report.json` 的 `oracle.checks` |
| 不能只记录部分阶段 | 特权写原子提交完整阶段对且 ACK 后才成功；`test_model_and_ledger.py`、oracle `UNAUTHITED_WRITE_SUCCESS` 检查 |
| 不能写入其他请求 | 绑定层校验 + sink 阶段一致性 + 内容指纹；旧剧本 `test_legacy_chaos_slo.py::test_cross_request_stale_batch_is_reproduced` 证明缺陷可复现，新实现 oracle `AUDIT_MISATTRIBUTION=0` |
| Webhook 不可用必须明确背压或拒绝 | 熔断 + 有界队列/等待槽 + 503 拒绝码；`test_pipeline_guarantees.py::test_outage...`、`test_backpressure_memory.py`、混沌 `guarded-outage-backpressure`、SLO 断线阶段 20/20 写被拒 |
| 不能静默丢审计 | 关键路径容量不足即拒绝并计数；读 lane 丢弃有 `read_audit_batches_dropped` 指标；所有拒绝在响应日志与 oracle 中可对账 |
| 旧 endpoint 不能提交新策略下结果 | 代次钉扎 + 发送边界围栏 + sink `STALE_GENERATION`/HTTP 409 + 同事件新代次幂等重投；`test_http_webhook.py::test_stale_generation_batch_gets_http_409...`、`test_pipeline_guarantees.py::test_rotation_fences...` |
| 切换 3 秒内收敛 | `rotation_deadline_s=3.0`；测试断言 `elapsed <= 3.0`；实测最大 0.03–0.04s（混沌）/0.004s（HTTP） |
| 特权请求不得出现无审计成功 | 严格 ACK 围栏；oracle 对每个成功写核对 sink 完整语料与 `auditDelivered`；全套报告 `violationCount=0` |
| 正常只读成功率 ≥ 99.9% | 读平面解耦；混沌 1600 读 100%，并发测试 4000 读 ≥99.9%，SLO 三阶段共 16,000 读全部成功（rate=1.0） |
| 审计事件/待提交批次/连接/等待请求内存硬上限 | `Limits` 四类 cap + 额外 cap；`test_backpressure_memory.py` 与 `test_model_and_ledger.py`；SLO 报告 `memory` 显示峰值：事件 492/100000、关键批次 16/4096、读批次 1024/1024、连接 8/32、等待 16/512 |
| 多副本并发处理 | `test_concurrency_fleet.py` 三个副本共享存储与 sink、180 个混合请求 + 中途轮换，oracle 通过 |
| 真实传输与证书轮换 | `test_http_webhook.py` 起真实 loopback HTTP 双端点轮换与 409；`TlsWebhookTests` 用 openssl 自签证书 + SAN + 客户端 CA 校验跑通 HTTPS |

## 测试清单

- `tests/test_model_and_ledger.py`：分类、事件键/指纹往返、冻结身份、账本绑定与事件/请求硬上限、批次 outstanding 容量与代次计数。
- `tests/test_pipeline_guarantees.py`：成功即完整交付、12 请求身份互不串、慢 webhook 下读不阻塞、断线显式拒绝+恢复排空+oracle、轮换围栏与原策略代次保留。
- `tests/test_backpressure_memory.py`：连接池/等待槽原语上限、24 线程过载峰值不越界且全部显式拒绝、有界读 lane 丢弃计数。
- `tests/test_concurrency_fleet.py`：三副本 180 混合负载 + 轮换的端到端 oracle；4000 持续慢 webhook 读 SLO 与 P99。
- `tests/test_legacy_chaos_slo.py`：三类旧缺陷复现断言、完整混沌报告门槛、精简 SLO 门槛。
- `tests/test_http_webhook.py`：真实 HTTP 双端点轮换 + oracle、同 URL 轮换后陈旧批次 409、openssl 自签 TLS。
- `tests/test_cli.py`：`chaos`/`benchmark` CLI 退出码与 JSON 报告。

## 映射到真实 kube-apiserver

本包是协议参考与验收 oracle，不修改 Kubernetes 源码。落地到真实
`kube-apiserver` 审计链路时，建议把模型中的不变量对应到以下工程措施：

1. 审计事件在认证后立即固化**不可变身份快照**与 `auditID`，两个阶段只能引用
   同一关联上下文；批序列化不得使用可被后续请求覆盖的共享可变对象。
2. 对 `create/update/patch/delete/deletecollection` 与 RBAC 变更启用**关键审计
   围栏**：要么同步等待审计后端 ACK（带短超时与有界等待队列），要么使用
   事务性 outbox + 响应边界提交点；审计未被接受时返回 `503/429` 并允许客户端
   重试，绝不在审计缺失时返回成功。
3. Webhook 客户端按 endpoint/certificate generation 钉扎批次；证书轮换时原子
   切换、关闭旧连接、对旧批次做 fencing 并以稳定 `eventKey` 幂等重投；接收端
   拒绝陈旧代次与跨 `auditID` 身份不一致的批次。
4. 审计发送全部使用带连接/读超时的有界连接池与有界批次/事件缓冲；饱和时对
   特权路径背压或拒绝并暴露指标，读审计可保持 best-effort 但丢弃必须计数。
5. 读/写审计平面与请求线程解耦，webhook 故障不得持有全局发送锁或阻塞 API
   请求；轮换收敛用探针 + 截止时间（本验证器采用 3s）监控。
6. 用本仓库的混沌剧本与 oracle 作为上线前回归：注入延迟/断线/证书轮换/缓冲
   满载，断言零无审计成功、读成功率 ≥99.9%、轮换 ≤3s、各内存峰值不超过配置上限。
