import ctypes
import json
import os
import shutil
import subprocess
import time
from ctypes import wintypes
from pathlib import Path

APP = "gg.scala.astra"
SESSION_CHANGE = 0x02B1
SESSION_LOCK = 7
UNICODE_TEXT = 13
CAPTURE = """
Add-Type -AssemblyName System.Drawing
$image = New-Object System.Drawing.Bitmap {w}, {h}
$graphics = [System.Drawing.Graphics]::FromImage($image)
$graphics.CopyFromScreen({x}, {y}, 0, 0, $image.Size)
$image.Save('{target}')
"""

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
user32.GetClipboardData.restype = wintypes.HANDLE
user32.FindWindowW.restype = wintypes.HWND
user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
kernel32.GlobalLock.restype = ctypes.c_void_p
kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]


def data_dir():
    return Path(os.environ["LOCALAPPDATA"]) / APP


def config_dir():
    return Path(os.environ["APPDATA"]) / APP


def prepare(cert, theme):
    if data_dir().exists() or config_dir().exists():
        raise SystemExit("Astra already has data in this Windows account; run this in a throwaway account")
    subprocess.run(["certutil", "-addstore", "-f", "Root", str(cert)], check=True, stdout=subprocess.DEVNULL)
    config_dir().mkdir(parents=True)
    (config_dir() / "settings.json").write_text(json.dumps({"theme": theme, "lockAfter": 300, "clearAfter": 30}))


def clean():
    for directory in (data_dir(), config_dir()):
        deadline = time.time() + 30
        while directory.exists():
            shutil.rmtree(directory, ignore_errors=time.time() < deadline)
            time.sleep(0.5)


def clipboard():
    if not user32.OpenClipboard(None):
        return {"text": "clipboard busy"}
    try:
        handle = user32.GetClipboardData(UNICODE_TEXT)
        if not handle:
            return {}
        text = ctypes.wstring_at(kernel32.GlobalLock(handle))
        kernel32.GlobalUnlock(handle)
        excluded = user32.RegisterClipboardFormatW("ExcludeClipboardContentFromMonitorProcessing")
        return {"text": text, "hint": "secret" if user32.IsClipboardFormatAvailable(excluded) else ""}
    finally:
        user32.CloseClipboard()


def capture(target, x, y, w, h):
    subprocess.run(["powershell", "-NoProfile", "-Command", CAPTURE.format(target=target, x=x, y=y, w=w, h=h)], check=True)


def window_exists(title):
    return bool(user32.FindWindowW(None, title))


def lock_signal():
    window = user32.FindWindowW(f"{APP}.session-lock", None)
    if window:
        user32.SendMessageW(window, SESSION_CHANGE, SESSION_LOCK, 0)
    return bool(window)
