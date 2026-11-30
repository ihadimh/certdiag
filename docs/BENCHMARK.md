# 基准报告（小语料 v0.1）

> 这不是"准确率"，是**小语料回归基准**：验证每类归因在特定输入上确实落在预期分类。
> 系统文件的行为会随 Windows 构建变化；对比结果时必须连同环境一起看。

## 环境

| 项 | 值 |
|---|---|
| certdiag | 2.4.1 |
| 系统 | Windows 11 22631 |
| PowerShell | 5.1.22621 |
| Python | 3.12.14 |
| 日期 | 2026-11-30 |
| 参数 | `--offline --no-probe --revoke=off` |

## 结果

```
样本 21，判对 21，判错 0
```

| 类别 | 样本数 | 判对 | 期望 verdict | 实际分类 |
|---|---|---|---|---|
| 目录签名 | 3 | 3 | valid | `catalog_only_trust`（high） |
| 无签名 PE | 3 | 3 | unknown | `no_signature`（high） |
| 畸形 PE | 6 | 6 | unknown | `suspect_pe_structure`（medium） |
| 非 PE | 3 | 3 | unknown | `not_pe_file`（medium） |
| 截断 PE | 3 | 3 | unknown | `corrupt_pe`（medium） |
| 已签名样本 | 1 | 1 | valid | `expired_with_timestamp_signature_ok`（medium） |
| 篡改样本 | 1 | 1 | invalid | `hresult:TRUST_E_BAD_DIGEST`（high） |
| 过期 + 时间戳 | 1 | 1 | valid | `expired_with_timestamp_signature_ok`（medium） |

混淆矩阵：

```
valid    → valid: 5
unknown  → unknown: 15
invalid  → invalid: 1
```

## 畸形 PE 覆盖了哪些字段

| 样本 | 触发的异常 |
|---|---|
| `va_beyond` | VirtualAddress ≥ SizeOfImage |
| `va_unaligned` | VirtualAddress 未按 SectionAlignment 对齐 |
| `size_image_zero` | SizeOfImage 为 0 |
| `va_beyond_small_image` | 虚拟地址超出很小的 SizeOfImage |
| `unknown_magic` | 可选头魔数未知 |
| `no_sections` | 节表为空 |

这 6 个都归到 `suspect_pe_structure`，而不是 `malformed_signature` / `unexplained_hresult`。

## 复现

```powershell
python tools/benchmark.py --json dist/benchmark.json --fail
```

- 语料在 `dist/benchmark-corpus/` 临时生成，默认跑完删除
- `--fail` 有判错时退出码 1
- `--json` 写结构化结果（含每个样本的 cause）
- `--keep` 保留语料目录，便于手工复核

## 已知局限

| 局限 | 影响 |
|---|---|
| 小语料（21 个，每类 1–6 个） | 不能当准确率；只能证明"这些输入上行为符合预期" |
| 目录签名样本是同一文件的副本 | 不构成独立样本 |
| 畸形 PE 是手工构造的字段矛盾 | 覆盖不了所有加载器边缘行为 |
| 没有真实吊销/部分链/污染信任库样本 | 这些分类未进入基准 |
| 系统文件随 Windows 构建变化 | 换机器/换版本后需重跑并更新本页 |
| 没有计时 | 性能以 README 的 300/600 文件基准为准 |

## 下一步

- 每类扩到 10+，并引入真实吊销、部分链、错误用途样本
- 把基准接入 CI（先只报告，不设阈值；避免系统差异导致红）
- 每次新增分类，必须同时加入语料与期望
