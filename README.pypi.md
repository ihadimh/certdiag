# certdiag

**Windows 代码签名与证书链诊断：把“签名无效”翻译成可操作的根因。**

`certdiag` 是一个**只读**诊断工具。它不修改信任库、不安装证书、不绕过签名校验，只回答：

- 这个文件是 `valid`、`invalid`，还是 `unknown`？
- 为什么？是文件被改、根证书缺失、证书过期、时间戳问题，还是吊销地址连不上？
- 下一步该看什么？

## 安装

```bash
pip install certdiag
```

要求：Windows + Python 3.10+。运行时无第三方依赖。

```powershell
certdiag C:\Windows\System32\cmd.exe
certdiag .\dist --fail-on invalid --json report.json
certdiag --ui
```

也可以直接：

```powershell
python -m certdiag <文件或目录>
```

## 它解决什么问题

Windows 经常只给一句“无法验证此文件的签名”。真实原因可能完全不同：

| 真实原因 | certdiag 的结论 |
|---|---|
| 文件内容被改 | `invalid` / hash 不匹配 |
| 根证书没装 | `invalid` / 不受信任的根 |
| 证书过期，但时间戳有效 | `valid` / `expired_with_timestamp_signature_ok` |
| 只是吊销服务器连不上 | `unknown` / `revocation_unreachable` |
| 文件没有嵌入签名，靠 `.cat` 目录签名 | `valid` / `catalog_only_trust` |
| PE 结构损坏，Windows 无法解析 | `unknown` / `suspected_pe_structure` |

**`unknown` 不是 `invalid`。** 这是这个工具最重要的设计原则。

## 主要能力

- **单文件归因**：嵌入式 Authenticode + 目录签名 + `WinVerifyTrust` 精确 HRESULT
- **证书链**：逐跳状态、过期、根信任、AIA 下载情况
- **吊销**：`off / cache / auto / online` 四档，查不到写“未检查”，不硬判无效
- **时间戳**：令牌验签、`messageImprint` 绑定、TSA 链/EKU；可选 `--tsa-revoke`
- **目录签名**：`.cat` 签名、`WINTRUST_CATALOG_INFO` 成员校验、签发者 EKU
- **PE 结构**：截断、异常节、可疑结构，区分“文件损坏”和“类型不支持”
- **批量/CI**：JSON、Markdown、SARIF、退出码 0/1/2/3、`--fail-on`
- **发布清单**：`verify-manifest` 验 minisign 签名 + 每文件 SHA256 + 现有归因
- **多签名/嵌套签名**：遍历所有证书表条目和 SignerInfo，`signatures[]` 逐个列出
- **本机 UI**：`certdiag --ui`，拖拽文件/目录，结果一屏展开

## 三个结论怎么读

| 结论 | 含义 |
|---|---|
| `valid` | 签名这一项没发现问题；**不等于软件安全** |
| `invalid` | 在当前机器/时间/信任库下签名不成立；**不直接等于恶意** |
| `unknown` | 没查到/查不了；**不等于文件坏了** |

置信度 `high / medium / low` 表示证据强度，不是“安全评分”。

## 典型用法

```powershell
# 单个文件
certdiag app.exe

# 批量，JSON 报告
certdiag .\dist --json report.json

# CI 门禁：invalid 失败
certdiag .\dist --fail-on invalid

# 更严格：unknown 也失败
certdiag .\dist --strict --fail-on unknown

# 时间戳 + TSA 吊销
certdiag app.exe --revoke=off --tsa-revoke

# 验发布清单
certdiag verify-manifest release\manifest.json --pubkey release.pub --root release
```

## 边界

- 不证明软件安全、没有漏洞
- 不修改信任库、不绕过签名校验
- 非 Windows 不能做 Authenticode 诊断；`verify-manifest --hash-only` 可在 Linux 上验哈希
- 目录签名的根指纹白名单、驱动安装上下文归因仍未完全闭环
- 默认不查 TSA 吊销；需要 `--tsa-revoke`

## 链接

- [GitHub 仓库](https://github.com/ihadimh/certdiag)
- [能力边界](https://github.com/ihadimh/certdiag/blob/main/docs/CAPABILITIES.md)
- [置信度与证据](https://github.com/ihadimh/certdiag/blob/main/docs/CONFIDENCE.md)
- [已知问题](https://github.com/ihadimh/certdiag/blob/main/docs/KNOWN_ISSUES.md)
- [发布清单](https://github.com/ihadimh/certdiag/blob/main/docs/MANIFEST.md)
- [安全模型](https://github.com/ihadimh/certdiag/blob/main/SECURITY.md)

## 截图

![certdiag UI](https://raw.githubusercontent.com/ihadimh/certdiag/main/docs/images/ui-result.png)

## License

MIT
