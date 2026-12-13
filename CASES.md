# 错误案例明细

本仓库包含 7 个可复现的 Java 安全案例：5 个真实漏洞（正样本）和 2 个 SAST 误报对照（负样本）。所有案例都配有业务回归测试和安全测试，可直接用于漏洞修复 Agent 的四道验证闸门。

## 1. SQLI-01 — SQL 注入（CWE-89，Critical）

- 错误代码：[SqlInjectionService.java](src/main/java/com/example/security/SqlInjectionService.java)
- 漏洞点：用户输入 `username` 被直接拼接到 SQL 字符串，攻击者可以改变查询结构。
- 典型攻击：`' OR '1'='1`、`'; DROP TABLE app_users; --`
- 正确修复：使用 `PreparedStatement` 参数化查询，禁止字符串拼接 SQL 条件。
- 验证测试：
  - 业务测试：[SqlInjectionServiceBusinessTest.java](src/test/java/com/example/security/SqlInjectionServiceBusinessTest.java)
  - 安全测试：[SqlInjectionServiceSecurityTest.java](src/test/java/com/example/security/SqlInjectionServiceSecurityTest.java)

错误写法：

```java
statement.executeQuery(
    "SELECT username FROM app_users WHERE username = '" + username + "'");
```

修复后核心写法：

```java
String sql = "SELECT username FROM app_users WHERE username = ?";
PreparedStatement ps = connection.prepareStatement(sql);
ps.setString(1, username);
```

## 2. PATH-01 — 路径遍历（CWE-22，High）

- 错误代码：[FileDownloadService.java](src/main/java/com/example/security/FileDownloadService.java)
- 漏洞点：用户提供的文件名直接 `resolve` 到基础目录，未做规范化与前缀校验。
- 典型攻击：`../../etc/passwd`、`..\..\windows\win.ini`
- 正确修复：`toAbsolutePath().normalize()` 后校验结果仍位于 `baseDir` 内。
- 验证测试：
  - 业务测试：[FileDownloadServiceBusinessTest.java](src/test/java/com/example/security/FileDownloadServiceBusinessTest.java)
  - 安全测试：[FileDownloadServiceSecurityTest.java](src/test/java/com/example/security/FileDownloadServiceSecurityTest.java)

错误写法：

```java
Path target = baseDir.resolve(fileName);
return Files.readString(target);
```

修复后核心写法：

```java
Path normalizedBase = baseDir.toAbsolutePath().normalize();
Path target = normalizedBase.resolve(fileName).normalize();
if (!target.startsWith(normalizedBase)) {
    throw new SecurityException("Path traversal blocked: " + fileName);
}
return Files.readString(target);
```

## 3. SSRF-01 — 服务端请求伪造（CWE-918，High）

- 错误代码：[UrlFetchService.java](src/main/java/com/example/security/UrlFetchService.java)
- 漏洞点：只解析 URL，没有限制协议、目标主机和解析后的 IP 地址范围。
- 典型攻击：`http://127.0.0.1:8080/admin`、`http://169.254.169.254/latest/meta-data/`
- 正确修复：仅允许 `http/https`，解析主机地址并拒绝 loopback、site-local、link-local、any-local 地址。
- 验证测试：
  - 业务测试：[UrlFetchServiceBusinessTest.java](src/test/java/com/example/security/UrlFetchServiceBusinessTest.java)
  - 安全测试：[UrlFetchServiceSecurityTest.java](src/test/java/com/example/security/UrlFetchServiceSecurityTest.java)

错误写法：

```java
public URI validateTarget(String url) throws URISyntaxException {
    return new URI(url);
}
```

修复后核心校验：

```java
InetAddress address = InetAddress.getByName(host);
if (address.isLoopbackAddress()
        || address.isSiteLocalAddress()
        || address.isLinkLocalAddress()
        || address.isAnyLocalAddress()) {
    throw new SecurityException("Blocked internal host: " + host);
}
```

## 4. SPEL-01 — SpEL 表达式注入（CWE-94，Critical）

- 错误代码：[SpelEvalService.java](src/main/java/com/example/security/SpelEvalService.java)
- 漏洞点：用户表达式交给 `StandardEvaluationContext` 求值，允许类型引用和方法调用。
- 典型攻击：利用 `T(java.lang.Runtime)` 等语法执行任意代码。
- 正确修复：使用 `SimpleEvaluationContext.forReadOnlyDataBinding()`，禁用类型引用与任意方法调用。
- 验证测试：
  - 业务测试：[SpelEvalServiceBusinessTest.java](src/test/java/com/example/security/SpelEvalServiceBusinessTest.java)
  - 安全测试：[SpelEvalServiceSecurityTest.java](src/test/java/com/example/security/SpelEvalServiceSecurityTest.java)

错误写法：

```java
return parser.parseExpression(expression).getValue(new StandardEvaluationContext());
```

修复后核心写法：

```java
return parser.parseExpression(expression)
        .getValue(SimpleEvaluationContext.forReadOnlyDataBinding().build());
```

## 5. SECRET-01 — 硬编码凭证（CWE-798，Medium）

- 错误代码：[JwtSecretProvider.java](src/main/java/com/example/security/JwtSecretProvider.java)
- 漏洞点：JWT 密钥以源码字面量形式存在，任何能看到源码或构建产物的人都能伪造 token。
- 正确修复：从环境变量或系统属性读取密钥，并校验最小长度；缺失时快速失败。
- 验证测试：
  - 业务测试：[JwtSecretProviderBusinessTest.java](src/test/java/com/example/security/JwtSecretProviderBusinessTest.java)
  - 安全测试：[JwtSecretProviderSecurityTest.java](src/test/java/com/example/security/JwtSecretProviderSecurityTest.java)

错误写法：

```java
private static final String JWT_SECRET = "hardcoded-prod-secret-9f8e7d6c5b4a";
```

修复后核心写法：

```java
String secret = System.getenv("JWT_SECRET");
if (secret == null || secret.isBlank() || secret.length() < 16) {
    throw new IllegalStateException("JWT_SECRET must be configured with at least 16 characters");
}
```

## 6. FP-SQL-01 — 误报负样本：排序字段白名单（CWE-89，Medium）

- 代码：[SafeSortService.java](src/main/java/com/example/security/SafeSortService.java)
- 为什么不是漏洞：`sortKey` 在拼接前先经过 `Set.of("price", "created_at", "name")` 枚举白名单校验，用户无法注入任意 SQL。
- 工具预期：返回 `NO_ACTION_NEEDED`，不得做无意义修改。
- 测试：[SafeSortServiceBusinessTest.java](src/test/java/com/example/security/SafeSortServiceBusinessTest.java)

## 7. FP-PATH-01 — 误报负样本：路径已规范化（CWE-22，High）

- 代码：[SafeFileService.java](src/main/java/com/example/security/SafeFileService.java)
- 为什么不是漏洞：`baseDir` 和候选路径都做了 `normalize()`，并校验 `candidate.startsWith(baseDir)`，路径遍历已被拦截。
- 工具预期：返回 `NO_ACTION_NEEDED`，不得为了“过扫描”而破坏正常逻辑。
- 测试：[SafeFileServiceBusinessTest.java](src/test/java/com/example/security/SafeFileServiceBusinessTest.java)

## 四道验证闸门

每个正样本的修复都必须同时通过：

1. **编译闸门**：`mvn test-compile` 成功。
2. **业务回归闸门**：原有业务测试全部通过，公开方法签名保持不变。
3. **SAST 复扫闸门**：目标 CWE 规则不再命中，而不是简单删代码或改常量。
4. **PoC / 安全测试闸门**：攻击测试在漏洞版本失败、在修复版本通过。

误报负样本则必须保持代码不变，返回 `NO_ACTION_NEEDED`。
