"""winverify.py — 直接调用 WinVerifyTrust，拿到精确 HRESULT

为什么需要它：
    Get-AuthenticodeSignature 只给出 `Valid / NotTrusted / HashMismatch` 这类粗粒度状态，
    而系统底层返回的是 HRESULT，能区分"证书被吊销""显式不信任""哈希不符"等具体原因。
    例如 0x800B010D（CRYPT_E_REVOCATION_OFFLINE）在 PowerShell 里常常只表现为
    `NotTrusted` + 一个模糊的 StatusMessage。

参数选择（与系统默认行为有意不同）：
    - WTD_UI_NONE            不弹任何对话框
    - WTD_REVOKE_NONE        不在本函数内做吊销检查——吊销由 probe.py 单独做，
                             避免一次调用卡在网络上几十秒
    - WTD_CACHE_ONLY_URL_RETRIEVAL（离线模式）只查本地缓存，不发网络请求

只读：不修改信任库，不写任何文件。
"""
from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes

from .errors import UnsupportedPlatformError

_wintrust = None


def _load():
    global _wintrust
    if _wintrust is not None:
        return
    if sys.platform != "win32":
        raise UnsupportedPlatformError("WinVerifyTrust 仅支持 Windows")
    _wintrust = ctypes.WinDLL("wintrust", use_last_error=True)
    _wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(GUID), ctypes.c_void_p]
    _wintrust.WinVerifyTrust.restype = wintypes.LONG

WTD_UI_NONE = 2
WTD_REVOKE_NONE = 0
WTD_REVOKE_WHOLECHAIN = 1
WTD_CHOICE_FILE = 1
WTD_CHOICE_CATALOG = 2
WTD_STATEACTION_VERIFY = 1
WTD_STATEACTION_CLOSE = 2
WTD_REVOCATION_CHECK_NONE = 0x00000010
WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT = 0x00000080
WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD),
                ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8)]


WINTRUST_ACTION_GENERIC_VERIFY_V2 = GUID(
    0x00AAC56B, 0xCD44, 0x11D0,
    (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))


class WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD),
                ("pcwszFilePath", wintypes.LPCWSTR),
                ("hFile", wintypes.HANDLE),
                ("pgKnownSubject", ctypes.POINTER(GUID))]


class WINTRUST_CATALOG_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("dwCatalogVersion", wintypes.DWORD),
        ("pcwszCatalogFilePath", wintypes.LPCWSTR),
        ("pcwszMemberTag", wintypes.LPCWSTR),
        ("pcwszMemberFilePath", wintypes.LPCWSTR),
        ("hMemberFile", wintypes.HANDLE),
        ("pbCalculatedFileHash", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbCalculatedFileHash", wintypes.DWORD),
        ("pcCatalogContext", ctypes.c_void_p),
        ("hCatAdmin", wintypes.HANDLE),
    ]


class WINTRUST_DATA(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD),
                ("pPolicyCallbackData", ctypes.c_void_p),
                ("pSIPClientData", ctypes.c_void_p),
                ("dwUIChoice", wintypes.DWORD),
                ("fdwRevocationChecks", wintypes.DWORD),
                ("dwUnionChoice", wintypes.DWORD),
                ("pUnion", ctypes.c_void_p),
                ("dwStateAction", wintypes.DWORD),
                ("hWVTStateData", wintypes.HANDLE),
                ("pwszURLReference", wintypes.LPWSTR),
                ("dwProvFlags", wintypes.DWORD),
                ("dwUIContext", wintypes.DWORD),
                ("pSignatureSettings", ctypes.c_void_p)]


# Windows 上保持原来的导入即加载；非 Windows 只延迟到调用时报类型化错误
if sys.platform == "win32":
    _load()


# HRESULT → (短名, 中文说明)
CODES: dict[int, tuple[str, str]] = {
    0x00000000: ("S_OK", "签名有效"),
    0x800B0100: ("TRUST_E_NOSIGNATURE", "文件没有签名（或签名格式不受支持）"),
    0x800B0001: ("TRUST_E_PROVIDER_UNKNOWN", "未知的信任提供程序"),
    0x800B0003: ("TRUST_E_SUBJECT_FORM_UNKNOWN", "签名主体格式未知"),
    0x800B0004: ("TRUST_E_SUBJECT_NOT_TRUSTED", "签名主体不被信任"),
    0x800B0101: ("CERT_E_EXPIRED", "证书已过期"),
    0x800B0107: ("CERT_E_ISSUERCHAINING", "颁发者链构建失败"),
    0x800B0109: ("CERT_E_UNTRUSTEDROOT", "根证书不受信任"),
    0x800B010A: ("CERT_E_CHAINING", "无法构建证书链"),
    0x800B010C: ("CERT_E_REVOKED", "证书已被吊销"),
    0x800B010D: ("CERT_E_UNTRUSTEDTESTROOT", "证书链终止于“测试根”，该根不在生产信任范围"),
    0x80092013: ("CRYPT_E_REVOCATION_OFFLINE", "吊销状态无法获取（离线或不可达）"),
    0x800B010E: ("CERT_E_REVOCATION_FAILURE", "吊销检查失败"),
    0x800B0111: ("TRUST_E_EXPLICIT_DISTRUST", "该证书被显式标记为不信任"),
    0x80096011: ("TRUST_E_MALFORMED_SIGNATURE", "签名结构不被 WinVerifyTrust 接受"),
    0x800B0110: ("CERT_E_WRONG_USAGE", "证书用途不符（例如链上根只带时间戳 EKU）"),
    0x800F0242: ("SPAPI_E_AUTHENTICODE_TRUST_NOT_ESTABLISHED", "安装驱动时未能建立发布者信任"),
    0x80096010: ("TRUST_E_BAD_DIGEST", "文件内容与签名不匹配"),
    0x800B010B: ("TRUST_E_FAIL", "通用验证失败"),
}


class VerifyResult(dict):
    @property
    def ok(self) -> bool:
        return self.get("hresult") == 0


def verify_catalog(path: str, catalog_path: str, member_tag: str) -> VerifyResult:
    """用 WINTRUST_CATALOG_INFO 校验文件确实是该 .cat 的成员。

    注意：不要把 pbCalculatedFileHash 填进去。Windows 对 catalog 的
    member hash 有自己的计算/编码语义；传自定义 hash 会得到
    TRUST_E_NOSIGNATURE。留空让 WinVerifyTrust 自己算。
    不联网、不查吊销；只回答“目录成员语义是否成立”。
    """
    _load()
    result = VerifyResult(hresult=None, hex=None, name=None, desc=None, error=None)
    cat = WINTRUST_CATALOG_INFO()
    cat.cbStruct = ctypes.sizeof(WINTRUST_CATALOG_INFO)
    cat.dwCatalogVersion = 0
    cat.pcwszCatalogFilePath = str(catalog_path)
    cat.pcwszMemberTag = str(member_tag)
    cat.pcwszMemberFilePath = str(path)
    cat.hMemberFile = None
    cat.pbCalculatedFileHash = None
    cat.cbCalculatedFileHash = 0
    cat.pcCatalogContext = None
    cat.hCatAdmin = None

    data = WINTRUST_DATA()
    data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
    data.dwUIChoice = WTD_UI_NONE
    data.fdwRevocationChecks = WTD_REVOKE_NONE
    data.dwUnionChoice = WTD_CHOICE_CATALOG
    data.pUnion = ctypes.cast(ctypes.pointer(cat), ctypes.c_void_p)
    data.dwStateAction = WTD_STATEACTION_VERIFY
    data.dwProvFlags = WTD_REVOCATION_CHECK_NONE
    try:
        ret = _wintrust.WinVerifyTrust(
            None, ctypes.byref(WINTRUST_ACTION_GENERIC_VERIFY_V2), ctypes.byref(data))
        hresult = int(ret) & 0xFFFFFFFF
        name, desc = CODES.get(hresult, ("UNKNOWN", "本工具未收录该错误码"))
        result.update(hresult=hresult, hex=f"0x{hresult:08X}",
                      name=name, desc=desc)
    except Exception as e:  # noqa: BLE001
        result["error"] = f"{type(e).__name__}: {e}"
    finally:
        try:
            data.dwStateAction = WTD_STATEACTION_CLOSE
            _wintrust.WinVerifyTrust(
                None, ctypes.byref(WINTRUST_ACTION_GENERIC_VERIFY_V2), ctypes.byref(data))
        except Exception:  # noqa: BLE001
            pass
    return result


def verify_catalog_timed(path: str, catalog_path: str, member_tag: str,
                         timeout: float = 5.0) -> VerifyResult:
    """Bounded wrapper for catalog member validation.

    A timeout means "not verified", never "not a member" or a signature failure.
    """
    if timeout <= 0:
        return verify_catalog(path, catalog_path, member_tag)
    import queue
    import threading

    q: queue.Queue = queue.Queue(maxsize=1)

    def run():
        try:
            q.put(verify_catalog(path, catalog_path, member_tag))
        except Exception as e:  # noqa: BLE001
            q.put(VerifyResult(hresult=None, hex=None, name=None, desc=None,
                               error=f"{type(e).__name__}: {e}"))

    threading.Thread(target=run, daemon=True).start()
    try:
        return q.get(timeout=timeout)
    except queue.Empty:
        return VerifyResult(hresult=None, hex=None, name=None, desc=None,
                            error=f"目录成员校验超时（{timeout:g}s）")


def verify(path: str, offline: bool = False, revoke: str = "off") -> VerifyResult:
    """返回 {hresult, hex, name, desc, error?}；调用失败时 error 有原因。"""
    _load()
    result = VerifyResult(hresult=None, hex=None, name=None, desc=None, error=None)
    info = WINTRUST_FILE_INFO()
    info.cbStruct = ctypes.sizeof(WINTRUST_FILE_INFO)
    info.pcwszFilePath = str(path)
    info.hFile = None
    info.pgKnownSubject = None

    data = WINTRUST_DATA()
    data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
    data.dwUIChoice = WTD_UI_NONE
    # revoke: off / cache / online（auto 由调用方先降级成 off 或 online）
    data.fdwRevocationChecks = WTD_REVOKE_NONE if revoke == "off" else WTD_REVOKE_WHOLECHAIN
    data.dwUnionChoice = WTD_CHOICE_FILE
    data.pUnion = ctypes.cast(ctypes.pointer(info), ctypes.c_void_p)
    data.dwStateAction = WTD_STATEACTION_VERIFY
    if revoke == "off":
        data.dwProvFlags = WTD_REVOCATION_CHECK_NONE
    else:
        data.dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
    if offline or revoke == "cache":
        # cache 档：只查本地缓存，不发网络请求
        data.dwProvFlags |= WTD_CACHE_ONLY_URL_RETRIEVAL

    try:
        ret = _wintrust.WinVerifyTrust(None, ctypes.byref(WINTRUST_ACTION_GENERIC_VERIFY_V2),
                                       ctypes.byref(data))
        hr = ret & 0xFFFFFFFF
        name, desc = CODES.get(hr, ("UNKNOWN", f"未收录的 HRESULT（0x{hr:08X}）"))
        result.update(hresult=hr, hex=f"0x{hr:08X}", name=name, desc=desc)
    except OSError as e:
        result["error"] = str(e)
    finally:
        # 释放状态数据
        data.dwStateAction = WTD_STATEACTION_CLOSE
        try:
            _wintrust.WinVerifyTrust(None, ctypes.byref(WINTRUST_ACTION_GENERIC_VERIFY_V2),
                                     ctypes.byref(data))
        except OSError:
            pass
    return result


def verify_timed(path: str, offline: bool = False, revoke: str = "off",
                 timeout: float = 5.0) -> VerifyResult:
    """Run verify() in a daemon thread and bound the wait.

    WinVerifyTrust can block on revocation/network work. A timeout is reported
    as an error, never as a signature failure.
    """
    if timeout <= 0:
        return verify(path, offline=offline, revoke=revoke)
    import queue
    import threading

    q: queue.Queue = queue.Queue(maxsize=1)

    def run():
        try:
            q.put(verify(path, offline=offline, revoke=revoke))
        except Exception as e:  # noqa: BLE001
            q.put(VerifyResult(hresult=None, hex=None, name=None, desc=None,
                               error=f"{type(e).__name__}: {e}"))

    threading.Thread(target=run, daemon=True).start()
    try:
        return q.get(timeout=timeout)
    except queue.Empty:
        return VerifyResult(hresult=None, hex=None, name=None, desc=None,
                            error=f"WinVerifyTrust 超时（{timeout:g}s）")


def explain(hresult: int | None) -> str:
    if hresult is None:
        return ""
    name, desc = CODES.get(hresult, ("UNKNOWN", "未收录"))
    return f"0x{hresult:08X} {name}：{desc}"
