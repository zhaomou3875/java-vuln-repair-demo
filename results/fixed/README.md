# Agent 生成的修复代码

这些文件由本地模型 `qwen3-vl:4b` 在 2026-12-13 的评测中生成，并通过以下四道闸门后落盘：

1. `mvn test-compile`
2. 业务回归测试
3. Semgrep 复扫（目标 CWE 规则清除）
4. 安全测试 / PoC

源文件位于 `src/main/java/com/example/security/`，对应的漏洞版本可在 Git 历史或 `CASES.md` 中查看。
