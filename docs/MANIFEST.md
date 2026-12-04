# 发布清单验证（verify-manifest）

> English: [MANIFEST](en/MANIFEST.md)


> 这不是文件签名的替代，是补上 **“发布集”** 这一层。
> Authenticode 回答“这个文件被谁签过”，manifest 回答“这个文件是不是这次发布的那一批”。

## 一、它解决什么问题

| 场景 | Authenticode | Manifest |
|---|---|---|
| 文件被改过 | ✅ | ✅ |
| 旧版本的已签名文件被混入 | ❌ 仍是 valid | ✅ 哈希/版本对不上 |
| 偷来的有效证书签了恶意文件 | ❌ 仍是 valid | ✅ 不在清单/清单签名不对 |
| 发布目录少了一个 DLL | ❌ 单文件都正常 | ✅ missing |
| 目录多了一个未授权 exe | ❌ 不知道 | ✅ extra（`--strict-extra` 才失败） |

## 二、Manifest 格式

```json
{
  "schema_version": 1,
  "product": "myapp",
  "version": "1.2.3",
  "created_at": "2026-11-30T12:00:00Z",
  "publisher": {
    "sha256": "AB12...（签名者证书指纹，可选）"
  },
  "files": [
    {
      "path": "bin/myapp.exe",
      "size": 123456,
      "sha256": "9f2c...（小写 hex，64 位）"
    }
  ]
}
```

规则：

- `schema_version` 必须为 1
- `path` 必须是相对路径；拒绝绝对路径、`..`、盘符、UNC、symlink/junction
- 大小写不敏感地检查重复路径（Windows 语义）
- `sha256` 只接受 64 位 hex
- `size` 可选；给了就同时校验
- `publisher.sha256` 可选；给了就要求每个 PE 的签名者证书指纹匹配
- manifest 上限 16 MB、10 万个文件

## 三、签名：minisign

Phase 1 用 **minisign**（Ed25519，离线，无网络依赖）：

```bash
minisign -Sm manifest.json          # 生成 manifest.json.minisig
minisign -Vm manifest.json -p release.pub   # 验证
```

`certdiag` 调用的是 `minisign -Vm ...`，**公钥必须由你自己 pin 住**。

```powershell
certdiag verify-manifest .\release\manifest.json `
  --pubkey .\release.pub `
  --root .\release `
  --json manifest-report.json
```

## 四、参数

| 参数 | 作用 |
|---|---|
| `--root` | 文件根目录，默认 manifest 所在目录 |
| `--pubkey` | minisign 公钥；默认必需（除非 `--unsigned`） |
| `--signature` | 签名文件，默认 `<manifest>.minisig` |
| `--minisign` | minisign 可执行文件路径 |
| `--unsigned` | 不验 manifest 签名，只验哈希；退出码 2 |
| `--hash-only` | 不跑单文件 Authenticode 诊断，只比哈希 |
| `--strict-extra` | 清单外文件也算失败（默认仅警告） |
| `--require-valid-signature` | 清单内 PE 的 Authenticode 必须 valid |
| `--ignore` | 扫描 extra 时忽略的 glob（可重复） |
| `--offline` / `--no-probe` / `--revoke` / `--catalog` / `--timestamp` | 透传给单文件诊断 |

不支持 `--only` / `--fail-on` / `--min-confidence` / `--limit` / `--sarif`（Phase 1 故意不做，避免语义混淆）。

## 五、退出码

| 码 | 含义 |
|---|---|
| 0 | manifest 签名 verified + 文件全部匹配 |
| 1 | hash mismatch / missing / signer mismatch / manifest 签名失败 / `--strict-extra` 有 extra / `--require-valid-signature` 不通过 |
| 2 | manifest 未签名（`--unsigned`）或签名文件缺失；文件哈希可能都对，但发布者**未认证** |
| 3 | 用法错误、manifest 读不了、minisign 找不到、路径越界 |

## 六、什么情况下会“否定”

### 会 fail（退出码 1）

1. **manifest 签名验证失败**：签名和公钥不匹配、manifest 被改过
2. **文件缺失**
3. **大小或 SHA256 不符**
4. **签名者证书指纹与 `publisher.sha256` 不符**（或文件无签名者）
5. **`--strict-extra`** 且目录里有清单外文件
6. **`--require-valid-signature`** 且清单内 PE 的结论不是 `valid`

### 会 unknown（退出码 2，不是“文件坏”）

1. **manifest 未签名**：`--unsigned`
2. **签名文件缺失**：如果指定了 `--pubkey`，这是失败（exit 1），不能和 `--unsigned` 混为一谈
3. 文件哈希都匹配，但发布者身份没有被认证

### 会 error（退出码 3，不是文件结论）

1. manifest JSON/schema/路径不合法
2. 公钥不存在
3. minisign 没安装
4. `--hash-only` 与需要签名的参数冲突

## 七、正常文件会不会被“否定”？

**会，但通常不是工具误判，而是发布流程/manifest 过期。**

| 情况 | 结果 | 是误判吗 |
|---|---|---|
| 重新编译后没重新生成 manifest | hash mismatch | 不是；manifest 过期了 |
| 先打包后签名（签名改变了文件） | hash mismatch | 不是；顺序错了 |
| CI 用错架构/版本的 manifest | hash mismatch | 不是；配错了 |
| 证书轮换，`publisher.sha256` 没更新 | signer mismatch | **是流程误报**；更新 pin 即可 |
| 发布目录带 PDB/文档，开了 `--strict-extra` | extra fail | 不是；策略太严，或应加 `--ignore` |
| manifest 未签名，但文件全对 | exit 2 | 不是“文件坏”，是“未认证” |
| `--require-valid-signature` + 离线/未知 | fail | 是策略选择，不是文件被篡改 |
| 文件被 AV 修改/隔离 | hash mismatch | 文件确实变了；需要重新获取 |

**关键区分**：

- `hash mismatch` 是**确定性**的：字节不一致，不是“工具觉得可疑”。
- `signer mismatch` 可能是**证书轮换**：需要更新 publisher pin，不代表恶意。
- `unsigned`/`missing signature` 是 **unknown**，不是 invalid。
- `extra` 默认只是 warning；`--strict-extra` 是显式选择。

## 八、它会误判“本来安全的软件”吗？

| 风险 | 说明 | 缓解 |
|---|---|---|
| Manifest 过期 | 安全软件被重新编译/签名，清单没更新 | 构建流程里最后一步生成 manifest |
| 证书轮换 | 签名者指纹变了，清单 pin 没更新 | 发布时更新 `publisher.sha256` |
| PDB/文档被算 extra | 默认 warning；`--strict-extra` 才失败 | 用 `--ignore` 或不要 strict |
| 旧 manifest 重放 | 旧版本仍是“匹配” | 调用方 pin `version`/哈希；后续加有效期 |
| 外部 minisign 被替换 | 工具本身可信度下降 | 固定 minisign 路径/哈希；CI 镜像 |
| TOCTOU | 校验后、诊断前文件被换 | 发布验证场景可接受；高安全场景需句柄锁定 |

## 九、和现有功能的关系

```
certdiag <file>                 单文件：签名是否被 Windows 信任
certdiag <dir>                  批量：每个文件各自归因
certdiag verify-manifest ...    发布集：这批文件是否是清单里那一批
```

Manifest 内部仍然调用 `diagnose_one()`，所以每个文件的 `category` / `verdict` / `confidence` / `evidence` 与现有报告一致；manifest 只额外加 `match/missing/hash_mismatch/signer_mismatch`。

## 十、Phase 1 不做

- SARIF
- Web UI 上传 manifest
- cosign / GPG / `SHA256SUMS` 适配
- manifest 版本/有效期/防重放
- Linux 原生（`--hash-only` 可以跨平台，签名诊断仍仅 Windows）

## 十一、现有功能会不会把“安全文件”判成 invalid？

certdiag 的设计原则是：

- 拿不准 → `unknown`，不判 `invalid`
- 系统说 Valid + S_OK → 不推翻
- 网络/离线/吊销不可达 → `unknown`，不判无效
- 损坏/非 PE → `unknown`，不判无效

会给出 `invalid` 的主要是：

| 分类 | 什么时候 |
|---|---|
| `hash_mismatch` | 文件字节确实和签名不符 |
| `untrusted_root` | 本机信任库确实没有该根 |
| `partial_chain` | 链确实缺中间证书 |
| `expired` | 证书确实过期，且没有可用时间戳 |
| `revoked` | 吊销状态确实查到已吊销 |
| `catalog_hash_mismatch` | `.cat` 自身签名确实不符 |
| `wrong_usage` / `key_usage` | 证书 EKU 确实不允许代码签名 |

仍存在的误判风险（已记录在 `KNOWN_ISSUES`）：

- 系统时间错误 → 可能误判 `expired`
- 企业根未部署 → 本机视角的 `untrusted_root`
- 时间戳存在但未被采集到 → 可能落到 `expired`（残余风险）
- 证书轮换/中间 CA 变化 → 需要更新信任库
- 目录签名完整 `WINTRUST_CATALOG_INFO` 语义未覆盖 → 可能“找到 .cat 但未真正覆盖”的假 valid
