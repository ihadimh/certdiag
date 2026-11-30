"""errors.py — 可捕获的错误类型

库调用方不应该靠匹配中文异常字符串来判断失败原因；这里给出稳定类型：

    from certdiag.errors import UnsupportedPlatformError, DependencyError
"""
from __future__ import annotations


class CertdiagError(Exception):
    """certdiag 的基类。"""


class UnsupportedPlatformError(CertdiagError):
    """当前平台不支持该操作（certdiag 的采集层仅支持 Windows）。"""


class DependencyError(CertdiagError):
    """缺少运行依赖（例如找不到 PowerShell）。"""


class ManifestError(CertdiagError):
    """manifest 格式/路径/签名等校验失败。"""
