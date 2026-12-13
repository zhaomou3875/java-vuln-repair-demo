# Vulnerability Repair Agent Evaluation Report

- **Generated At (UTC)**: `2026-12-13T07:42:50.665625+00:00`
- **LLM Backend**: `qwen3-vl:4b`
- **Samples**: `7` (positive `5` / false-positive `2`)
- **Repair Pass@1**: `5/5` (`100.0%`)
- **Repair Pass@K**: `5/5` (`100.0%`)
- **False-Positive Identification**: `2/2` (`100.0%`)
- **Destructive Fix Rate**: `0.0%`
- **Rescan Clear Rate**: `100.0%`
- **Adoption Rate**: `100.0%`
- **Manual Reviews / Adoptions**: `0` / `0` (`0.0%`)
- **Avg Attempts / Positive**: `1.0`
- **Total Tokens / Cost**: `9089` tokens (`$0.001760`)
- **Avg Time / Sample**: `20.09s`

## Per-Sample Summary

| Sample | CWE | Severity | Type | Pass@1 | Pass@K | Attempts | Final Stage | Business | PoC | Rescan | Destructive | Diff Lines |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| `SQLI-01` | `CWE-89` | `Critical` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 14 |
| `PATH-01` | `CWE-22` | `High` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 8 |
| `SSRF-01` | `CWE-918` | `High` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 22 |
| `SPEL-01` | `CWE-94` | `Critical` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 4 |
| `SECRET-01` | `CWE-798` | `Medium` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 17 |
| `FP-SQL-01` | `CWE-89` | `Medium` | false-positive | PASS | PASS | 1/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 |
| `FP-PATH-01` | `CWE-22` | `High` | false-positive | PASS | PASS | 1/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 |

## Repair Traces

### `SQLI-01` — SQL 注入：用户查询条件字符串拼接
- **Root Cause**: User-controlled input is concatenated into a SQL statement, changing the query structure.
- **Attempt 1**: PASSED, action=`patch_applied` (70893 ms, 1632 tokens, diff 14 lines)

### `PATH-01` — 路径遍历：文件下载接口直接拼接用户文件名
- **Root Cause**: A user-controlled file name is resolved against a base directory without canonicalization and prefix validation.
- **Attempt 1**: PASSED, action=`patch_applied` (16415 ms, 1301 tokens, diff 8 lines)

### `SSRF-01` — SSRF：服务端请求目标未校验内网地址
- **Root Cause**: A user-controlled URL is accepted without restricting scheme, host or resolved IP ranges.
- **Attempt 1**: PASSED, action=`patch_applied` (18543 ms, 1437 tokens, diff 22 lines)

### `SPEL-01` — SpEL 注入：StandardEvaluationContext 解析用户表达式
- **Root Cause**: User-controlled expression is evaluated with a StandardEvaluationContext, enabling type references and method invocation.
- **Attempt 1**: PASSED, action=`patch_applied` (16161 ms, 1144 tokens, diff 4 lines)

### `SECRET-01` — 硬编码凭证：JWT 密钥写死在源码中
- **Root Cause**: A secret is stored as a source-code literal, exposing it to every repository reader and build artifact.
- **Attempt 1**: PASSED, action=`patch_applied` (18065 ms, 1558 tokens, diff 17 lines)

### `FP-SQL-01` — 误报负样本：排序字段拼接前已做枚举白名单校验
- **Root Cause**: False positive: ORDER BY sortKey is constrained to an enum whitelist, so no user-controlled SQL fragment reaches the query.
- **Attempt 1**: PASSED, action=`no_action_needed` (275 ms, 976 tokens, diff 0 lines)

### `FP-PATH-01` — 误报负样本：文件路径已 normalize 且校验 baseDir 前缀
- **Root Cause**: False positive: the path is normalized and prefix-checked before Files.readString, so traversal candidates are rejected.
- **Attempt 1**: PASSED, action=`no_action_needed` (247 ms, 1041 tokens, diff 0 lines)
