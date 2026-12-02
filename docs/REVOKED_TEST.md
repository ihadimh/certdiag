# 合成吊销测试协议（本地 CA + CRL）

> 目的：在没有恶意样本、没有公共 CA 吊销证书的情况下，用**本地测试 CA + 本地 CRL**
> 验证 certdiag 的 `revoked` 分支、退出码和 `--revoke=off` 对照。
>
> 这是**合成测试**，不是公共 CA 的真实吊销样本。它能证明代码路径，不证明真实网络/CA 行为。

## 0. 安全前提

- 在**隔离 Windows VM** 里做，开始前打快照
- 关闭共享文件夹、剪贴板、拖拽、USB 存储
- 不执行测试文件；只签名/读取
- 测试根证书、私钥、CRL 只放在临时目录，**不提交进仓库**
- 完成后回滚快照，或删除测试根证书/证书/CRL

## 1. 生成测试根 CA 和叶子证书

在宿主机用 OpenSSL（Git for Windows 自带即可）：

```powershell
$ca = "C:\temp\certdiag-revoked-test"
New-Item -ItemType Directory -Force "$ca\newcerts" | Out-Null
# 关键：index.txt 必须是 0 字节；写成换行会被 OpenSSL 拒绝
[IO.File]::WriteAllBytes("$ca\index.txt", @())
Set-Content "$ca\serial" -Value "1000" -NoNewline
Set-Content "$ca\crlnumber" -Value "1000" -NoNewline
Set-Content "$ca\index.txt.attr" -Value "unique_subject = no"
```

`openssl.cnf`：

```ini
[ ca ]
default_ca = CA_default

[ CA_default ]
dir = C:/temp/certdiag-revoked-test
database = $dir/index.txt
new_certs_dir = $dir/newcerts
certificate = $dir/root.crt
serial = $dir/serial
crlnumber = $dir/crlnumber
private_key = $dir/root.key
default_md = sha256
policy = policy_any
default_days = 365
default_crl_days = 30
unique_subject = no

[ policy_any ]
commonName = supplied

[ req ]
distinguished_name = req_dn
prompt = no
x509_extensions = v3_ca

[ req_dn ]
CN = Certdiag Test Root

[ v3_ca ]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash

[ v3_leaf ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = codeSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
crlDistributionPoints = URI:http://127.0.0.1:8000/cdp7f3a/root.crl
```

生成：

```powershell
$ossl = "C:\Program Files\Git\usr\bin\openssl.exe"
Push-Location $ca
& $ossl genrsa -out root.key 2048
& $ossl req -x509 -new -key root.key -sha256 -days 3650 `
  -subj "/CN=Certdiag Test Root" -out root.crt `
  -config openssl.cnf -extensions v3_ca
& $ossl genrsa -out leaf.key 2048
& $ossl req -new -key leaf.key -subj "/CN=Certdiag Test Signer" `
  -out leaf.csr -config openssl.cnf
& $ossl ca -batch -config openssl.cnf -in leaf.csr -out leaf.crt `
  -extensions v3_leaf -days 365
& $ossl pkcs12 -export -out leaf.pfx -inkey leaf.key -in leaf.crt `
  -certfile root.crt -passout pass:testpass
Pop-Location
```

检查 CDP：

```powershell
& $ossl x509 -in leaf.crt -noout -text |
  Select-String "CRL Distribution|URI:"
# 应看到 http://127.0.0.1:8000/cdp7f3a/root.crl
```

## 2. 在 VM 里安装根、签一个良性 PE

**先签，后吊销。** 证书一旦 revoked，`Set-AuthenticodeSignature` 可能拒绝签名。

把 `root.crt`、`leaf.pfx` 传到 VM 的 `C:\analysis`，然后：

```powershell
# 管理员 PowerShell
certutil -addstore -f Root C:\analysis\root.crt

$pw = ConvertTo-SecureString "testpass" -AsPlainText -Force
$cert = Import-PfxCertificate -FilePath C:\analysis\leaf.pfx `
  -CertStoreLocation Cert:\CurrentUser\My -Password $pw

# 不要用 cmd.exe/notepad.exe 做被测文件：
# 它们有 Catalog 签名，Get-AuthenticodeSignature 可能仍显示 Catalog/Microsoft。
# 用便携运行时里的非系统 PE 副本更干净：
Copy-Item C:\analysis\certdiag-portable-<版本>\runtime\python.exe `
  C:\analysis\samples\signed-python.exe -Force

Set-AuthenticodeSignature -FilePath C:\analysis\samples\signed-python.exe `
  -Certificate $cert -HashAlgorithm SHA256 -Force

Get-AuthenticodeSignature C:\analysis\samples\signed-python.exe |
  Format-List Status,SignatureType
# 期望 SignatureType = Authenticode，Signer = CN=Certdiag Test Signer
```

## 3. 吊销并发布 CRL

回到宿主机：

```powershell
Push-Location $ca
& $ossl ca -batch -config openssl.cnf -revoke leaf.crt
& $ossl ca -batch -config openssl.cnf -gencrl -out root.crl
& $ossl crl -in root.crl -noout -text |
  Select-String "Serial Number|Revocation Date"
Pop-Location
```

把 `root.crl` 放到 VM 的：

```text
C:\analysis\crl\cdp7f3a\root.crl
```

启动本地 CRL HTTP 服务：

```powershell
$py = "C:\analysis\certdiag-portable-<版本>\runtime\python.exe"
Start-Process $py -ArgumentList "-m","http.server","8000","-b","127.0.0.1",
  "-d","C:\analysis\crl"

Invoke-WebRequest http://127.0.0.1:8000/cdp7f3a/root.crl | Select-Object StatusCode
```

## 4. 运行 certdiag

```powershell
C:\analysis\certdiag-portable-<版本>\runtime\python.exe -m certdiag `
  C:\analysis\samples\signed-python.exe `
  --revoke=online --no-probe `
  --timeout 60 --revoke-timeout 60 `
  --json C:\analysis\samples\revoked-report.json
```

期望：

```text
分类：revoked
结论：无效
置信度：high
退出码：1
```

JSON 中重点字段：

```json
{
  "diagnosis": {"category": "revoked", "verdict": "invalid", "confidence": "high"},
  "chain": {"chain_status": [{"status": "Revoked"}]},
  "revocation_check": {"checked": true, "state": "revoked"}
}
```

注意：**`hresult` 可能是 `0 S_OK`**，因为吊销结论来自链状态，不是 WinVerifyTrust 的返回码。
`Get-AuthenticodeSignature` 也可能仍显示 `Valid`，因为它不查吊销；这是预期差异。

## 5. 对照实验

```powershell
... certdiag signed-python.exe --revoke=off --no-probe `
  --json C:\analysis\samples\off-report.json
```

期望：

```text
分类：valid_revocation_unchecked
结论：valid
置信度：medium
退出码：0
```

这证明 `revoked` 结论依赖吊销检查，而不是签名本身。

## 6. 独立交叉验证

```powershell
$s = Get-AuthenticodeSignature C:\analysis\samples\signed-python.exe
$s.SignerCertificate | Export-Certificate -FilePath C:\analysis\samples\signer.cer
certutil -verify -urlfetch C:\analysis\samples\signer.cer
```

期望看到：

```text
CERT_TRUST_IS_REVOKED (0x4)
CRYPT_E_REVOKED
```

## 7. 清理

```powershell
# 停 CRL 服务
$c = Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue |
     Select-Object -First 1
if ($c) { Stop-Process -Id $c.OwningProcess -Force }

# 删除测试根（可选，回滚快照更彻底）
certutil -delstore Root "Certdiag Test Root"
```

然后回滚 VM 快照。宿主机上的 `$ca` 目录（含私钥）应删除，不要提交。

## 8. 真实样本 / VPN 的边界

- **合成测试已覆盖代码路径**，但不等于公共 CA 的真实 CRL/OCSP 行为。
- 如果要真实样本，优先找**合法厂商的旧安装包**（证书后来被吊销），而不是恶意样本。
- 恶意样本只在**一次性隔离 VM**里处理：快照、无共享文件夹/剪贴板、不执行、只读诊断。
- **不要用“梯子”绕过 Cloudflare/平台封禁**：
  - 可能违反平台条款；
  - VPN 只改变网络路径，不提供恶意软件隔离；
  - VPN 客户端/驱动、DNS 泄漏、浏览器漏洞都会引入新的风险；
  - 对 certdiag 的 `revoked` 分支来说，合成测试已经足够，没必要为此绕过访问控制。
- 如果确实需要公共样本，向维护者/社区要一个**已授权的、可再分发的良性样本**，或在平台条款允许的范围内由本人在隔离 VM 下载。

## 9. 这份测试证明了什么

| 证明了 | 没有证明 |
|---|---|
| `revoked` 分支能由链状态触发 | 公共 CA 的真实 CRL 行为 |
| `--revoke=off` 不会误报 revoked | 真实恶意样本的签名行为 |
| 退出码 1 / high 置信度 | TSA 吊销（仍单独待办） |
| Windows API + 本地 CRL 的集成路径 | 生产环境所有网络/代理组合 |

## 10. 外部样本自动测试入口

拿到一个**已授权**的真实样本后，不需要改代码，设置两个环境变量即可：

```powershell
$env:CERTDIAG_REVOKED_SAMPLE = "C:\analysis\samples\sample.exe"
$env:CERTDIAG_REVOKED_SAMPLE_SHA256 = "<页面上的 64 位 hex>"
python -m unittest tests.test_revoked_external -v
```

规则：

- 两个变量都必须提供，否则测试默认 skip
- 测试先核对 SHA256，不一致直接失败，不进入诊断
- 只调用 `diagnose_one(..., revoke_mode="online")`，不执行样本
- 不下载、不联网获取样本；不把样本放进仓库/CI
- 验证通过后，把来源、SHA256、日期、期望分类补到
  `tests/fixtures/revoked_samples.json` 的 `samples` 数组（只写元数据）

这个入口用于公共 CA 真实样本；本地的合成 CA/CRL 流程（第 1–7 节）用于无样本时回归。
