"""ps_text.py — PowerShell 片段（唯一来源，避免两份脚本漂移）

timestamp.py 与 psworker.py 都从这里取：
    TS_SETUP     公共设置（错误处理、输出编码、加载 System.Security）
    TS_FUNCTION  Get-TsRecord 函数体
    TS_SCRIPT    一次性脚本（param + setup + function + 入口）
"""
from __future__ import annotations

TS_SETUP = r"""$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
"""

TS_FUNCTION = r"""function Read-DerTlv {
  param([byte[]]$B, [int]$P)
  $p = $P
  $tag = $B[$p]; $p++
  $l = $B[$p]; $p++
  if (($l -band 0x80) -ne 0) {
    $n = $l -band 0x7F; $l = 0
    for ($i = 0; $i -lt $n; $i++) { $l = ($l -shl 8) -bor $B[$p]; $p++ }
  }
  $start = $p
  $p += $l
  $val = New-Object byte[] $l
  [Array]::Copy($B, $start, $val, 0, $l)
  return @{ Tag = $tag; Value = $val; Pos = $p }
}

function Get-TsGenTime {
  param([byte[]]$Content)
  try {
    $seq = Read-DerTlv $Content 0
    if ($seq.Tag -ne 0x30) { return $null }
    $b = $seq.Value
    $q = 0
    $v = Read-DerTlv $b $q; $q = $v.Pos   # version
    $v = Read-DerTlv $b $q; $q = $v.Pos   # policy
    $v = Read-DerTlv $b $q; $q = $v.Pos   # messageImprint
    $v = Read-DerTlv $b $q; $q = $v.Pos   # serialNumber
    $gt = Read-DerTlv $b $q
    if ($gt.Tag -ne 0x18) { return $null }
    $s = [Text.Encoding]::ASCII.GetString($gt.Value)
    if ($s.Length -lt 14) { return $null }
    return [DateTime]::ParseExact($s.Substring(0, 14), 'yyyyMMddHHmmss',
      [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal)
  } catch { return $null }
}

function Get-TsRecord {
  param([string]$Path, [switch]$CheckRevocation)
  $out = [ordered]@{
    path = $Path; has_signature = $false; signature_ok = $false
    signer_count = 0; signer_signatures_ok = $false
    has_token = $false; token_ok = $false; token_oid = $null
    token_count = 0; token_signer_index = $null
    has_legacy_countersignature = $false; has_nested_signature = $false
    tsa_subject = $null; tsa_not_before = $null; tsa_not_after = $null
    file_signature_b64 = $null; token_content_b64 = $null; ts_gen_time = $null
    tsa_eku = @(); tsa_eku_ok = $false; tsa_chain_ok = $false
    tsa_chain_status = $null; tsa_chain_root = $null
    tsa_revocation_checked = $false; tsa_revocation_ok = $false
    tsa_revocation_status = $null
    error = $null
  }
  try {
    # 只读 PE 头和证书表：以前对整个文件 ReadAllBytes，1MB 的 DLL 要 400~600ms
    $fs = [System.IO.File]::OpenRead($Path)
    try {
      $size = $fs.Length
      if ($size -lt 0x40) { throw "不是 PE 文件" }
      $head = New-Object byte[] 0x40
      [void]$fs.Read($head, 0, 0x40)
      if ($head[0] -ne 0x4D -or $head[1] -ne 0x5A) { throw "不是 PE 文件" }
      $pe = [System.BitConverter]::ToInt32($head, 0x3C)
      if ($pe -le 0 -or ($pe + 24 + 128) -gt $size) { throw "PE 头偏移越界" }

      $fs.Position = $pe
      $nh = New-Object byte[] (4 + 20 + 256)
      [void]$fs.Read($nh, 0, $nh.Length)
      if ($nh[0] -ne 0x50 -or $nh[1] -ne 0x45) { throw "缺少 PE 签名" }   # 'PE'
      $magic = [System.BitConverter]::ToUInt16($nh, 4 + 20)
      if ($magic -eq 0x20B) { $dd = 4 + 20 + 112 + 4 * 8 }
      elseif ($magic -eq 0x10B) { $dd = 4 + 20 + 96 + 4 * 8 }
      else { throw "未知的 PE 格式" }

      $certOff = [System.BitConverter]::ToUInt32($nh, $dd)
      $certSize = [System.BitConverter]::ToUInt32($nh, $dd + 4)
      if ($certOff -eq 0 -or $certSize -eq 0) { throw "没有嵌入式签名" }

      # 不可信输入：所有偏移都对着文件长度核对
      if ($certSize -lt 8) { throw "签名目录长度非法" }
      if (($certOff + $certSize) -gt $size) { throw "签名目录长度越界" }

      $fs.Position = $certOff
      $raw = New-Object byte[] $certSize
      $got = 0
      while ($got -lt $certSize) {
        $n = $fs.Read($raw, $got, $certSize - $got)
        if ($n -le 0) { break }
        $got += $n
      }
      if ($got -lt 8) { throw "签名目录读取不完整" }
    } finally { $fs.Dispose() }

    $len = [System.BitConverter]::ToUInt32($raw, 0)
    if ($len -lt 8) { throw "WIN_CERTIFICATE 长度非法" }
    if ($len -gt $certSize) { throw "WIN_CERTIFICATE 长度超过签名目录声明的大小" }
    $out.has_signature = $true

    $p7 = New-Object byte[] ($len - 8)
    [Array]::Copy($raw, 8, $p7, 0, $len - 8)
    $raw = $null

    $cms = New-Object System.Security.Cryptography.Pkcs.SignedCms
    $cms.Decode($p7)
    $out.signer_count = $cms.SignerInfos.Count
    $out.signer_signatures_ok = $true
    foreach ($si in $cms.SignerInfos) {
      try { $si.CheckSignature($true) }
      catch {
        $out.signer_signatures_ok = $false
        if (-not $out.error) { $out.error = "签名校验失败：$($_.Exception.Message)" }
      }
    }
    $out.signature_ok = $out.signer_signatures_ok

    # 遍历所有签名者，不只第一个；多签名/双重签名不再漏验
    $si_index = 0
    foreach ($si in $cms.SignerInfos) {
      foreach ($ua in $si.UnsignedAttributes) {
        if ($ua.Oid.Value -eq '1.2.840.113549.1.9.6') {
          $out.has_legacy_countersignature = $true
          continue
        }
        if ($ua.Oid.Value -eq '1.3.6.1.4.1.311.2.4.1') {
          $out.has_nested_signature = $true
          continue
        }
        if ($ua.Oid.Value -eq '1.3.6.1.4.1.311.3.3.1') {
          $out.has_token = $true
          $out.token_oid = $ua.Oid.Value
          $out.token_count = [int]$out.token_count + 1
          $out.token_signer_index = $si_index
          $ts = New-Object System.Security.Cryptography.Pkcs.SignedCms
          $ts.Decode($ua.Values[0].RawData)
          try { $ts.CheckSignature($true); $out.token_ok = $true }
          catch { $out.error = "时间戳令牌校验失败：$($_.Exception.Message)" }
          $tsa = $ts.SignerInfos[0].Certificate
          $out.file_signature_b64 = [Convert]::ToBase64String($si.GetSignature())
          $out.token_content_b64 = [Convert]::ToBase64String($ts.ContentInfo.Content)
          $gt = Get-TsGenTime $ts.ContentInfo.Content
          if ($gt) { $out.ts_gen_time = $gt.ToString('yyyy-MM-ddTHH:mm:ssZ') }
          if ($tsa) {
            $out.tsa_subject = $tsa.Subject
            $out.tsa_not_before = $tsa.NotBefore.ToString('yyyy-MM-ddTHH:mm:ss')
            $out.tsa_not_after = $tsa.NotAfter.ToString('yyyy-MM-ddTHH:mm:ss')
            $ekus = @()
            foreach ($ext in $tsa.Extensions) {
              if ($ext.Oid.Value -eq '2.5.29.37') {
                foreach ($o in $ext.EnhancedKeyUsages) { $ekus += $o.Value }
              }
            }
            $out.tsa_eku = $ekus
            $out.tsa_eku_ok = (($ekus -contains '1.3.6.1.5.5.7.3.8') -or
                               ($ekus -contains '1.3.6.1.4.1.311.10.3.2'))
            $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
            if ($CheckRevocation) {
              $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online
              $chain.ChainPolicy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
              $chain.ChainPolicy.UrlRetrievalTimeout = [TimeSpan]::FromSeconds(15)
            } else {
              $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
            }
            if ($gt) { $chain.ChainPolicy.VerificationTime = $gt }
            $out.tsa_revocation_checked = [bool]$CheckRevocation
            $out.tsa_chain_ok = $chain.Build($tsa)
            $out.tsa_chain_status = (($chain.ChainStatus | ForEach-Object { $_.StatusInformation.Trim() }) -join '; ')
            $out.tsa_revocation_status = (($chain.ChainStatus | ForEach-Object { $_.Status.ToString() + ':' + $_.StatusInformation.Trim() }) -join '; ')
            if ($CheckRevocation) {
              $revoked = @($chain.ChainStatus | Where-Object { $_.Status -eq 'Revoked' })
              $out.tsa_revocation_ok = ($out.tsa_chain_ok -and $revoked.Count -eq 0)
            }
            if ($chain.ChainElements.Count -gt 0) {
              $out.tsa_chain_root = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate.Subject
            }
          }
          break
        }
      }
      $si_index++
    }
  }
  catch { $out.error = $_.Exception.Message }
  return $out
}
"""

TS_SCRIPT = ("param([string]$Path, [switch]$CheckRevocation)\r\n" + TS_SETUP + TS_FUNCTION +
             "\r\n$r = Get-TsRecord -Path $Path -CheckRevocation:$CheckRevocation\r\n$r | ConvertTo-Json -Compress\r\n")
