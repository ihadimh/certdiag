# 已知未修问题（KNOWN_ISSUES）

> 用途：**诚实清单**。已知、但还没修的问题。
> 不要把"没修"当成"不存在"——这份清单就是用来防止这件事的。

严重度：**P1** 会给出错误结论 · **P2** 特定场景下不准确 · **P3** 工程性

## P1

### 1. 「已吊销」结论没有公共 CA 真实样本验证
`revoked` 分支已经在本地合成 CA + CRL 上跑通（见 [REVOKED_TEST.md](REVOKED_TEST.md)）：
`category=revoked`、`invalid`、`high`、exit 1，`--revoke=off` 对照为 `valid_revocation_unchecked`。
但这仍不是公共 CA 的真实吊销样本，真实网络/CA 行为未验证。

**影响**：合成路径可信，但公共 CA 的 CRL/OCSP 组合仍可能暴露新问题。
**怎么补**：优先找**合法厂商的旧安装包**（证书后来被吊销），在隔离 VM 里只读验证；
或使用合成协议做回归；不要为了一个测试样本引入恶意软件。

### 2. `NotTimeValid` 不区分是哪一级证书的时间问题
现在只要链上有 `NotTimeValid` 或签名者证书 `NotAfter` 过期，就按"签名者证书过期"处理。

**影响**：中间 CA 过期、或本机时间超前（证书"尚未生效"）会被误述。
**怎么补**：保留 `ChainElementStatus` 的层级信息，按证书逐个判断（要改 collect→attrib 的数据流）。

### 3. WinVerifyTrust 没有超时保护
`online` 档可能卡住（同步 API，没有超时参数）。

**影响**：慢网络/CA 无响应时用户会以为程序挂了。
**怎么补**：放进独立子进程，父进程超时后杀掉。

### 10. 驱动安装上下文的 catalog 失败仍无法完全归因
`0x800F0242`（SPAPI_E_AUTHENTICODE_TRUST_NOT_ESTABLISHED）与 `0xE0000243` 发生在驱动安装时的
catalog 成员校验与发布者信任建立阶段。v2.7.0 已用 `WINTRUST_CATALOG_INFO` 校验成员语义；v2.7.2 起要求 `.cat` 签发者带
系统组件/信任列表 EKU；v2.9.0 起还要求根指纹在 Microsoft 白名单。仍不解析安装上下文里的发布者信任建立过程。

**影响**：能回答“文件是否真被 .cat 覆盖、签发者用途是否像系统组件”，不能回答
“安装时为什么这个发布者没被信任”。
**怎么补**：继续解析安装上下文错误码；根指纹白名单已完成。

## P2

### 4. `auto` 档用普通 HTTP 探测决定是否联网查
OCSP 只接受 POST，GET/HEAD 失败会被判为 `inconclusive`，`auto` 可能因此跳过真正的检查。

**影响**：本该查的场景没查（但会如实写"未检查"）。
**怎么补**：区分"预检结果"与"实际检查结果"，不要用前者决定后者。

### 5. GUI 没有 `--revoke` 选项，但默认已改为 cache
界面没有选择器；v2.7.1 起 UI 默认传 `cache`，与 CLI 一致，但用户仍不能选择 off/auto/online。报告里的"未检查"会在 cache 未命中时出现。

### 6. 代理只支持显式 HTTP/HTTPS
`ProxyOverride` 绕过列表、PAC 求值、SOCKS 都不完整。README 已写明限制。

### 7. TSA 吊销默认不查（`--tsa-revoke` 可选）
时间戳已验 messageImprint 绑定、TSA EKU，并以 genTime 构建链；默认链构建用
`RevocationMode=NoCheck`，所以 `expired_with_timestamp_signature_ok` 只能是 medium。
加 `--tsa-revoke` 会做在线吊销检查：通过则 high；TSA 明确 revoked 则归为
`timestamp_tsa_revoked`。代价是联网、变慢，仍建议 `signtool verify /pa /t` 做最终裁决。

### 11. 超大请求体返回连接重置而非 413
服务端按 Content-Length 拒绝，但客户端此时还在发送，看到的是连接中断而不是明确的状态码。

### 12. 批量扫描无并发
逐文件串行，大目录耗时线性增长。

### 13. 默认失败策略对门禁不友好
`--fail-on` 默认是 `invalid`，`unknown` 不会让退出码变 1。排障场景合理，门禁场景危险。
已加运行时提示，但**默认值仍是宽容的**——用作门禁请显式 `--fail-on unknown --strict`。

### 14. 旧式 PKCS#9 countersignature 未验证
部分老文件（如 DirectX 的 d3dx9_*.dll）用的是 `1.2.840.113549.1.9.6` countersignature，
不是 RFC3161 令牌。工具只记录"存在旧式 countersignature"，不验它的签名，
因此这类文件会显示 `expired_with_timestamp`（valid / medium）而不是"验签通过"。

## P3

### 8. 测试覆盖仍偏重归因函数
354 个用例里只有 5 个真调 Windows API（WinVerifyTrust / Catalog / 时间戳）。
网络探测、代理、批量 UI 仍无自动化测试。

### 9. 只在 Windows 11 22621 上验证过
没有在 Win10 / Server / 精简系统上跑过。

## 曾经的严重问题（已修，留档防止回归）

| 问题 | 修复版本 |
|---|---|
| HTTP chunked 分帧写成字面量 `\r\n`，批量流式输出从未可用 | v1.6.4 |
| 输入不存在/是目录仍触发 worker 回退（白等 300~500ms） | v1.6.4 |
| 客户端断开时服务端刷 traceback | v1.6.4 |
| 错误码 0x800B010D 当成吊销离线（实为 CERT_E_UNTRUSTEDTESTROOT） | v1.6.0 |
| `Revoked` 被「过期+时间戳」分支抢先判成 valid | v1.6.0 |
| 吊销复查采集失败仍报 checked_ok | v1.6.0 |
| 采集失败时 `--require-signature` 放过（退出 0） | v1.6.0 |
| worker 失败不真正回退一次性采集（README 说了没做） | v1.6.0 |
| 探测跟随 302，可绕过内网地址拦截 | v1.6.0 |
| `--json` 单条输出对象、多条输出数组（类型不稳） | v1.6.0 |
| 损坏/截断的 exe 被说成「这个类型没有签名」 | v1.6.0 |
| Markdown 表格里的竖线未转义 | v1.6.0 |
| 嵌套签名 OID `1.3.6.1.4.1.311.2.4.1` 被当成时间戳 | v1.5.0 |
| 证书内网地址可被探测（SSRF 面） | v1.5.0 |
| `--offline` 仍可能经 AIA 下载中间证书 | v1.5.0 |
| 目录签名只看"找到"不看"可信" | v1.5.0 |
| 空探测却写"吊销检查通过" | v1.3.0 |
| 时间戳过度自信（high → medium） | v1.3.0 |
| 确定失败被"网络问题"盖住（规则顺序） | v1.3.0 |
| 报告版本号硬编码 0.1.0 | v1.3.0 |
### 15. `TRUST_E_MALFORMED_SIGNATURE` 可能来自未公开的启发式检查
Windows 对某些"PE 标记不规范"的签名会返回 `0x80096011`，即使签名由标准工具签出。
相关机制（WDAC 的 relaxed PE marker check / `SpcRelaxedPEMarkerCheck`）没有公开文档。

**本工具的处理**：判 `malformed_signature` / **unknown** / medium，**不判 invalid**，
并建议用 `signtool verify /pa /v` 复核。不要仅凭这个码认定文件被篡改。

### 16. 双签名（嵌入式 + 目录）冲突时不选边
系统组件常常同时有嵌入式签名和目录签名。两者结论相反时（例如嵌入式签名不受信、
但文件哈希命中 Microsoft 的 .cat），本工具判 `catalog_covers_embedded_invalid` /
**unknown** / low，并把两条证据都列出来。

不自动"采信目录签名"的原因：目录签名是否可信取决于 .cat 的签发者，而 .cat 的
信任判断仍然依赖本机根证书库；把优先级写死会把另一类误判固化进代码。

### 17. 驱动策略与执行控制策略未覆盖
- 驱动：证书链有效 ≠ 满足内核签名策略（2026 年起交叉签名 CA 不再默认受信）。
  本工具不调用 `signtool verify /kp`，报告里会提示"签名有效不等于能加载"。
- WDAC / AppLocker：签名有效 ≠ 允许执行。本工具只提示查看 CodeIntegrity 事件日志。
- SBOM/VEX：属于提交前置条件，不在运行时诊断范围内。

### 18. PE 结构检查不是加载器验证
`pe.py` 会检查节表虚拟地址、SizeOfImage、可选头魔数等字段的自相矛盾，但**不模拟加载器**。
畸形 PE 可能被判 `suspect_pe_structure`（unknown），也可能系统 API 直接报签名错误；
本工具不能保证覆盖所有"Windows 解析器边缘行为"。

### 19. 批量扫描默认无资源上限
`--limit` / `--max-size` 是显式保护，默认关闭（避免静默漏文件）。
超大文件交给 WinVerifyTrust/目录哈希时，耗时不受本工具控制；需要硬上限时请显式传参。

### 20. 信任库被污染时无法独立发现
系统判定优先意味着：本机根证书库被污染时，工具会报告 `valid`。它只读诊断，不是信任库审计器；
需要独立结论时换机器或用已知根指纹核对。

### 21. Web 界面无认证（本机单用户假设）
`--ui` 只监听 127.0.0.1，不提供认证；同机进程可访问，且**不应**通过反向代理暴露到局域网。
详见 `SECURITY.md`。

### 22. 多签名只绑定一个时间戳
所有 `SignerInfo` 和嵌套签名都会列出并验签（`signatures[]`）；但时间戳仍只展示/绑定
主签名的一个 token 与 TSA，不能同时表达多个签名者各自的时间戳。

### 23. `--revoke=cache` 依赖本机缓存
同一台机器先跑 `auto` 再跑 `cache`，结论可能不同；CI runner 是全新环境时也可能不同。
需要可复现结论时用 `--revoke=off`（明确“未检查”）或 `--revoke=online`。

### 24. `verify-manifest` 只支持 JSON + minisign
Phase 1 不支持 cosign/GPG/`SHA256SUMS`、SARIF、Web UI；manifest 未签名时只能 `--unsigned`
（退出码 2），不能把哈希匹配当成“发布者可信”。旧 manifest 重放、有效期、TOCTOU 也尚未解决。

### 25. 时间戳存在但未被采集到，可能落到 `expired`
如果系统/API 没有返回 timestamper，而证书已过期，`expired` 分支可能给出 invalid。
这是残余风险；需要完整时间戳时用 `--timestamp`，并用 `signtool verify /pa /t` 复核。
