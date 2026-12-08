"""Windows user-bound DPAPI storage; no plaintext vault fallback."""
import ctypes
import json
import os
import re
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path


class Blob(ctypes.Structure):
    _fields_ = [("length", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]


def protect(data: bytes, decrypt: bool = False) -> bytes:
    if os.name != "nt":
        raise OSError("Encrypted sessions require Windows DPAPI. No plaintext fallback is available.")
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    source = Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte)))
    target = Blob()
    name = "CryptUnprotectData" if decrypt else "CryptProtectData"
    function = getattr(crypt, name)
    function.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    function.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    if not function(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(target)):
        raise OSError("Windows could not unlock this session for the current user." if decrypt else "Windows could not encrypt this session.")
    try:
        return ctypes.string_at(target.data, target.length)
    finally:
        kernel.LocalFree(target.data)


class Vault:
    def __init__(self, root: Path | None = None):
        self.root = root or Path(os.environ["LOCALAPPDATA"]) / "SentinelScrub" / "vault"
        self.root.mkdir(parents=True, exist_ok=True)

    def path(self, session_id: str) -> Path:
        if not re.fullmatch(r"[A-F0-9]{8}", session_id):
            raise ValueError("Invalid session ID.")
        return self.root / (session_id + ".vault")

    def save(self, result, is_demo=False):
        record = {"version": 1, "session_id": result.session_id,
                  "created": datetime.now(timezone.utc).isoformat(),
                  "mapping": result.mapping, "counts": result.counts,
                  "extension": result.extension, "sanitized": result.text,
                  "is_demo": bool(is_demo)}
        encrypted = protect(json.dumps(record, ensure_ascii=False).encode("utf-8"))
        with self.path(result.session_id).open("xb") as stream:
            stream.write(encrypted)
        return record

    def load(self, session_id: str):
        return json.loads(protect(self.path(session_id).read_bytes(), decrypt=True))

    def sessions(self):
        return sorted((p.stem for p in self.root.glob("*.vault") if re.fullmatch(r"[A-F0-9]{8}", p.stem)),
                      key=lambda s: self.path(s).stat().st_mtime, reverse=True)

    def delete(self, session_id: str):
        self.path(session_id).unlink()
