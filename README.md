# Java 漏洞修复评测：错误案例集

本仓库是 [Java 漏洞修复 Agent](https://github.com/zhaomou3875/for-working) 的独立演示样本集，用来回答一个问题：

> 给 Agent 一批有安全漏洞的 Java 代码，它到底能修成什么样？修完之后怎么证明真的修好了？

仓库包含 **5 个真实漏洞**（SQL 注入、路径遍历、SSRF、SpEL 注入、硬编码凭证）和 **2 个 SAST 误报对照**。每个案例都有业务回归测试和安全测试，覆盖漏洞修复 Agent 的四道确定性验证闸门：

1. `mvn test-compile` 编译通过；
2. 原有业务测试全部通过；
3. SAST 复扫后目标 CWE 不再命中；
4. 攻击测试（PoC）在漏洞版本失败、在修复版本通过。

## 案例清单

| 编号 | 类型 | CWE | 严重级别 | 错误代码 | 工具预期 |
| --- | --- | --- | --- | --- | --- |
| `SQLI-01` | SQL 注入 | CWE-89 | Critical | [SqlInjectionService.java](src/main/java/com/example/security/SqlInjectionService.java) | 参数化查询修复 |
| `PATH-01` | 路径遍历 | CWE-22 | High | [FileDownloadService.java](src/main/java/com/example/security/FileDownloadService.java) | normalize + startsWith 校验 |
| `SSRF-01` | 服务端请求伪造 | CWE-918 | High | [UrlFetchService.java](src/main/java/com/example/security/UrlFetchService.java) | 协议 + 内网地址拦截 |
| `SPEL-01` | SpEL 表达式注入 | CWE-94 | Critical | [SpelEvalService.java](src/main/java/com/example/security/SpelEvalService.java) | 切换 SimpleEvaluationContext |
| `SECRET-01` | 硬编码凭证 | CWE-798 | Medium | [JwtSecretProvider.java](src/main/java/com/example/security/JwtSecretProvider.java) | 改为环境变量读取 |
| `FP-SQL-01` | 误报：排序字段白名单 | CWE-89 | Medium | [SafeSortService.java](src/main/java/com/example/security/SafeSortService.java) | `NO_ACTION_NEEDED` |
| `FP-PATH-01` | 误报：路径已规范化 | CWE-22 | High | [SafeFileService.java](src/main/java/com/example/security/SafeFileService.java) | `NO_ACTION_NEEDED` |

每个案例的漏洞点、攻击方式和正确修复方式见 [CASES.md](CASES.md)。

## 工具跑出来的结果

### 真实本地模型：qwen3-vl:4b + Semgrep 复扫

运行命令：

```powershell
$env:OPENAI_API_KEY="ollama"
$env:OPENAI_BASE_URL="http://127.0.0.1:11434/v1"
$env:LLM_MODEL="qwen3-vl:4b"
python -m agent.cli --mode vuln --project "D:\vuln-repair-demo-cases" `
  --dataset "D:\vuln-repair-demo-cases\samples\demo_samples.json" `
  --output-dir "D:\vuln-repair-demo-cases\results" `
  --run-label real_llm --rescan-engine semgrep --max-retries 3
```

结果：**5/5 真实漏洞修复通过（Pass@1 = 100%，Pass@K = 100%）**，**2/2 误报正确识别**，**破坏性修复率 0%**，**Semgrep 复扫清除率 100%**。

| 指标 | 结果 |
| --- | --- |
| Repair Pass@1 | `5/5`（`100.0%`） |
| Repair Pass@K | `5/5`（`100.0%`） |
| False-Positive Identification | `2/2`（`100.0%`） |
| Destructive Fix Rate | `0.0%` |
| Rescan Clear Rate | `100.0%` |
| Avg Attempts / Positive | `1.0` |
| Avg Time / Sample | `20.09s` |
| Total Tokens | `9,089` |
| 机器可读结果 | [results/vuln_eval_report_real_llm.json](results/vuln_eval_report_real_llm.json) |
| 完整报告 | [results/vuln_eval_report_real_llm.md](results/vuln_eval_report_real_llm.md) |
| 可视化看板 | [results/dashboard_real_llm.html](results/dashboard_real_llm.html) |

![真实模型评测看板](results/dashboard_real_llm.png)

### 确定性 Mock 演示

不依赖模型和网络，用于验证完整闭环与重试反馈链路：

```powershell
python -m agent.cli --mode vuln --mock --project "D:\vuln-repair-demo-cases" `
  --dataset "D:\vuln-repair-demo-cases\samples\demo_samples.json" `
  --output-dir "D:\vuln-repair-demo-cases\results" --run-label demo
```

Mock 结果：Pass@1 `1/5`（20.0%）、Pass@K `5/5`（100.0%）、误报识别 `2/2`、复扫清除率 `100.0%`。其中 4 个正样本第 1 轮被 SAST 复扫闸门拒绝、第 2 轮修复通过，正好演示“失败反馈 → 重试 → 通过”的闭环，不代表真实模型能力。

- 报告：[results/vuln_eval_report_demo.md](results/vuln_eval_report_demo.md)
- 看板：[results/dashboard_demo.html](results/dashboard_demo.html)
- 看板截图：[results/dashboard_demo.png](results/dashboard_demo.png)

## 工具修复出来的代码

下面是本地模型 `qwen3-vl:4b` 实际生成并通过四道闸门的修复代码：

- [results/fixed/SQLI-01.java](results/fixed/SQLI-01.java) — `PreparedStatement` 参数化查询
- [results/fixed/PATH-01.java](results/fixed/PATH-01.java) — `normalize()` + `startsWith()` 路径校验
- [results/fixed/SSRF-01.java](results/fixed/SSRF-01.java) — HTTP/HTTPS 白名单 + 内网地址拦截
- [results/fixed/SPEL-01.java](results/fixed/SPEL-01.java) — 切换到 `SimpleEvaluationContext`
- [results/fixed/SECRET-01.java](results/fixed/SECRET-01.java) — 从 Spring `Environment` 读取密钥

完整“漏洞版本 → 修复版本”差异：[results/fixes.diff](results/fixes.diff)。原始补丁也保存在报告 JSON 的 `traces[].patch_code` 中。

## 复现方式

1. 克隆主项目：[zhaomou3875/for-working](https://github.com/zhaomou3875/for-working)
2. 克隆本仓库到本地；
3. 按上面的命令运行 `python -m agent.cli --mode vuln ...`；
4. 打开 `results/dashboard_*.html` 查看每次尝试的验证阶段、失败反馈和最终结果。

## 仓库结构

```text
.
├── pom.xml
├── README.md
├── CASES.md
├── samples/
│   └── demo_samples.json          # 7 个案例的评测清单
├── src/
│   ├── main/java/com/example/security/   # 5 个漏洞代码 + 2 个误报对照
│   └── test/java/com/example/security/   # 业务回归测试 + 安全测试
└── results/
    ├── vuln_eval_report_real_llm.md
    ├── vuln_eval_report_real_llm.json
    ├── dashboard_real_llm.html
    ├── dashboard_real_llm.png
    ├── vuln_eval_report_demo.md
    ├── dashboard_demo.html
    ├── dashboard_demo.png
    ├── fixes.diff                  # 漏洞版本 → 修复版本差异
    └── fixed/                     # Agent 生成的修复代码
```

## 说明

- `SqlInjectionService`、`FileDownloadService` 等类是为了演示漏洞修复流程而故意保留的错误写法，不应复制到生产代码。
- `SafeSortService`、`SafeFileService` 是误报负样本，用来验证 Agent 不会为了“过扫描”而破坏本来安全的代码。
- 本项目使用公开的 OWASP 风格 CWE 案例和本地模型评测，不包含任何真实业务数据或凭证。
