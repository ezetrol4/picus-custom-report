"""Uzun rapor sürerken Windows'un boşta uykuya geçmesini engeller."""
import contextlib
import ctypes
import sys


class _Reason(ctypes.Structure):
    _fields_ = [("version", ctypes.c_ulong), ("flags", ctypes.c_ulong),
                ("reason", ctypes.c_wchar_p)]


@contextlib.contextmanager
def keep_awake():
    if sys.platform != "win32":
        yield
        return
    k32 = ctypes.WinDLL("kernel32")
    k32.PowerCreateRequest.restype = ctypes.c_void_p
    reason = _Reason(0, 1, "Picus raporu hazırlanıyor")
    handle = ctypes.c_void_p(k32.PowerCreateRequest(ctypes.byref(reason)))
    for kind in (1, 3):                    # SystemRequired, ExecutionRequired (Modern Standby)
        k32.PowerSetRequest(handle, kind)
    try:
        yield
    finally:
        k32.CloseHandle(handle)            # istekleri de kaldırır
