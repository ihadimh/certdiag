"""rules.py — 归因规则的机器可读版本

为什么单独抽出来：
    `attrib.py` 里的判断是代码，人和 agent 都读不了"有哪些结论、各自意味着什么"。
    把规则整理成结构化数据后：
      - 可以导出 rules.json 给文档/工具/agent 消费
      - 配套测试保证「代码里出现的分类」都在这张表里，防止两处漂移

注意：这里**不重复实现判断逻辑**（那会和 attrib 打架），只描述每个结论的含义。
"""
from __future__ import annotations

import json

# 每条规则：id / verdict / title / when / action
RULES: list[dict] = [
    {"id": "valid", "verdict": "valid", "title": "签名与证书链均正常",
     "when": "签名有效、链完整、吊销检查通过",
     "action": "无需处理"},
    {"id": "valid_revocation_checked_ok", "verdict": "valid", "title": "签名、链与吊销均已检查通过",
     "when": "--revoke 为 cache/auto/online 且吊销检查成功",
     "action": "无需处理"},
    {"id": "valid_revocation_unchecked", "verdict": "valid", "title": "签名有效，但未检查吊销",
     "when": "--revoke=off（默认），或 auto 档因地址不可达而放弃",
     "action": "需要吊销结论时加 --revoke=cache 或 --revoke=auto；未检查不等于通过"},
    {"id": "revoked", "verdict": "invalid", "title": "证书已被吊销",
     "when": "吊销检查成功且链上有证书出现在 CRL/OCSP 中",
     "action": "不要运行；从官方渠道重新获取，或联系签发机构核实"},
    {"id": "valid_offline", "verdict": "valid", "title": "签名有效（离线，未查吊销）",
     "when": "离线模式：签名与链有效，但没有做吊销检查",
     "action": "需要完整结论时联网重跑；离线结论不能证明「未被吊销」"},
    {"id": "catalog_only_trust", "verdict": "valid", "title": "信任来自目录签名",
     "when": "文件自身没有嵌入式签名，但被有效的 .cat 覆盖",
     "action": "系统组件的正常形态，无需处理"},
    {"id": "catalog_signed", "verdict": "valid", "title": "由目录签名覆盖",
     "when": "无嵌入式签名，但找到覆盖它的有效目录文件",
     "action": "无需处理；可查看 .cat 路径核对"},
    {"id": "catalog_root_unverified", "verdict": "unknown",
     "title": "目录根不在白名单",
     "when": "成员/签发者通过，但 .cat 链根不是已知 Microsoft 根",
     "action": "核实根指纹；企业自定义 catalog 需要显式信任策略"},
    {"id": "catalog_signer_unverified", "verdict": "unknown",
     "title": "目录签发者用途不符",
     "when": "成员校验通过，但 .cat 签发者没有系统组件/信任列表 EKU",
     "action": "核实 .cat 签发者；企业自定义 catalog 需要显式信任策略"},
    {"id": "catalog_member_unverified", "verdict": "unknown",
     "title": "目录成员校验未通过",
     "when": "哈希命中 .cat 且 .cat 签名有效，但 WinVerifyTrust 的目录成员语义不成立",
     "action": "用 signtool verify /pa <目录文件> 复核；不要把“找到 .cat”当成覆盖"},
    {"id": "catalog_unverified", "verdict": "unknown", "title": "目录签名无法验证",
     "when": "找到 .cat，但该 .cat 自身的签名状态不是 Valid（可能是 NotTrusted / UnknownError）",
     "action": "用 signtool verify /pa <cat> 复核，检查根证书"},
    {"id": "catalog_hash_mismatch", "verdict": "invalid", "title": "目录签名无效",
     "when": "找到 .cat，但它自身的签名校验失败（HashMismatch，可能被改过或损坏）",
     "action": "用 sfc /scannow 修复系统文件；确认 .cat 来源"},
    {"id": "wrong_usage", "verdict": "invalid", "title": "证书用途不符",
     "when": "WinVerifyTrust 返回 CERT_E_WRONG_USAGE（常见于交叉根只带时间戳 EKU）",
     "action": "核对链上根的 EKU 是否包含代码签名；换用正确的签发链"},
    {"id": "malformed_signature", "verdict": "unknown", "title": "签名结构不被系统接受",
     "when": "WinVerifyTrust 返回 TRUST_E_MALFORMED_SIGNATURE，但 PowerShell 状态为 Valid",
     "action": "用 signtool verify /pa /v 复核；有公开案例显示合法签名也会被报此码，不要据此判定被篡改"},
    {"id": "unexplained_hresult", "verdict": "unknown", "title": "系统状态与 WinVerifyTrust 矛盾",
     "when": "状态 Valid 但 WinVerifyTrust 返回未收录/未解释的错误码",
     "action": "以 signtool 复核为准；把文件与错误码反馈给维护者补充映射"},
    {"id": "not_pe_file", "verdict": "unknown", "title": "内容不是有效的 PE 文件",
     "when": "扩展名是 exe/dll/sys 等，但内容没有 MZ 头或 PE 签名",
     "action": "重新获取文件；确认是不是改了扩展名或文件已损坏"},
    {"id": "corrupt_pe", "verdict": "unknown", "title": "PE 结构不完整（疑似截断）",
     "when": "有 PE 头，但证书表或数据目录超出文件末尾",
     "action": "重新下载/复制；对不上发布哈希时优先怀疑传输损坏"},
    {"id": "no_signature", "verdict": "unknown", "title": "无嵌入式签名且无目录签名",
     "when": "两种签名形态都不存在",
     "action": "不等于被篡改；确认是否为自编译/内部程序"},
    {"id": "not_applicable", "verdict": "unknown", "title": "该文件类型没有签名概念",
     "when": "文本/图片/压缩包等非 PE 文件",
     "action": "只对 PE、脚本、安装包做签名检查"},
    {"id": "hash_mismatch", "verdict": "invalid", "title": "内容与签名不匹配",
     "when": "文件哈希与签名中记录的不一致",
     "action": "高度可疑：重新获取文件，不要运行"},
    {"id": "expired", "verdict": "invalid", "title": "证书已过期且无时间戳",
     "when": "签名者证书不在有效期内，且没有时间戳",
     "action": "先核对系统时间；确实过期需重新签名"},
    {"id": "expired_with_timestamp", "verdict": "valid", "title": "证书过期但带时间戳（未校验）",
     "when": "签名者证书过期，存在时间戳但未验证令牌",
     "action": "用 --timestamp 或 signtool verify /pa /t 核实"},
    {"id": "expired_with_timestamp_signature_ok", "verdict": "valid", "title": "证书过期，时间戳令牌签名有效",
     "when": "签名者证书过期，时间戳令牌自身的签名校验通过（未校验 TSA 信任链与用途）",
     "action": "再跑 signtool verify /pa /t 才能确认时间戳可信"},
    {"id": "expired_with_broken_timestamp", "verdict": "unknown", "title": "证书过期且时间戳无效",
     "when": "有时间戳令牌，但令牌本身签名校验失败",
     "action": "时间戳可能被篡改，从官方渠道重新获取文件"},
    {"id": "revocation_unreachable", "verdict": "unknown", "title": "吊销查询地址不可达",
     "when": "系统报 OfflineRevocation 且 CRL/OCSP 访问失败",
     "action": "网络问题：换网络/配代理；不要删除证书"},
    {"id": "revocation_unknown", "verdict": "unknown", "title": "吊销状态未知",
     "when": "吊销查询没有返回有效结果",
     "action": "换环境重试；查不到 ≠ 证书无效"},
    {"id": "revocation_unverified", "verdict": "unknown", "title": "吊销状态未能验证（探测受限）",
     "when": "CRL 可达但 OCSP 端点无法用 GET 判定（正常现象）",
     "action": "以系统实际验证结果为准，不要据此判无效"},
    {"id": "revocation_not_checked", "verdict": "unknown", "title": "离线模式，未查吊销",
     "when": "显式使用 --offline",
     "action": "需要吊销结论时联网重跑"},
    {"id": "untrusted_root", "verdict": "invalid", "title": "根证书不受信任",
     "when": "证书链的根不在本机受信根列表里",
     "action": "企业环境部署根证书；个人用户确认来源"},
    {"id": "partial_chain", "verdict": "invalid", "title": "证书链不完整",
     "when": "缺少中间证书，无法构建完整链",
     "action": "安装对应中间证书（通常随软件提供）"},
    {"id": "key_usage", "verdict": "invalid", "title": "证书用途不匹配",
     "when": "证书的 EKU 不含代码签名",
     "action": "确认签名使用的是代码签名证书"},
    {"id": "unknown", "verdict": "unknown", "title": "无法归因",
     "when": "现有信息不足以判断",
     "action": "带 --json 报告和 verify.py --report 提 issue"},
    {"id": "timestamp_tsa_revoked", "verdict": "unknown",
     "title": "时间戳 TSA 证书已被吊销",
     "when": "TSA 证书的吊销状态明确为 Revoked",
     "action": "不要依赖该时间戳；用 signtool verify /pa /t 复核"},
    {"id": "timestamp_binding_mismatch", "verdict": "unknown",
     "title": "时间戳令牌与文件签名不匹配",
     "when": "时间戳令牌的 messageImprint 与文件签名值不一致（令牌可能被替换/损坏）",
     "action": "不要依赖该时间戳；用 signtool verify /pa /t 复核，并从官方渠道重新获取文件"},
    {"id": "suspect_pe_structure", "verdict": "unknown",
     "title": "PE 结构不合理，签名结论不可靠",
     "when": "节表虚拟地址 / SizeOfImage / 可选头魔数等字段自相矛盾",
     "action": "先核对完整性与来源；用 dumpbin /headers 或 PE-bear 交叉检查；不要直接判篡改"},
    {"id": "collect_failed", "verdict": "unknown", "title": "文件读取失败，无法判断签名",
     "when": "采集阶段读不到文件（被占用、权限不足、网络盘断开）",
     "action": "先解决占用/权限问题，再重新诊断"},
    {"id": "catalog_covers_embedded_invalid", "verdict": "unknown",
     "title": "嵌入式签名无效，但目录签名覆盖该文件",
     "when": "同一文件同时有嵌入式签名与目录签名，两者结论相反",
     "action": "不选边；用 sigcheck -a 与 signtool verify /pa 分别复核，确认文件是否被改动"},
]

# 动态分类：hresult:NAME（由 WinVerifyTrust 错误码直接定性）
DYNAMIC_PREFIXES = ("hresult:",)

RED_LINES = [
    "不建议关闭签名校验 / 关闭杀软 / 加入白名单",
    "不建议删除或替换系统根证书",
    "不建议使用破解、去校验一类工具",
    "不把「查不到吊销状态」说成「证书无效」",
]


def as_json() -> str:
    return json.dumps({
        "tool": "certdiag",
        "version": 1,
        "verdicts": ["valid", "invalid", "unknown"],
        "rules": RULES,
        "dynamic_prefixes": list(DYNAMIC_PREFIXES),
        "red_lines": RED_LINES,
    }, ensure_ascii=False, indent=2) + "\n"


def ids() -> set[str]:
    return {r["id"] for r in RULES}
