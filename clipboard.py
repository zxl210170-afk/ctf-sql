"""Read the desktop clipboard for the ``!clip`` marker-input shortcut."""

from __future__ import annotations

import shutil
import subprocess
import sys


class ClipboardError(RuntimeError):
    pass


def _read_windows_clipboard() -> str:
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    cf_unicodetext = 13

    user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
    user32.IsClipboardFormatAvailable.restype = wintypes.BOOL
    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.GetClipboardData.argtypes = [wintypes.UINT]
    user32.GetClipboardData.restype = wintypes.HANDLE
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = wintypes.BOOL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalUnlock.restype = wintypes.BOOL

    if not user32.IsClipboardFormatAvailable(cf_unicodetext):
        raise ClipboardError("剪贴板里没有文本内容")
    if not user32.OpenClipboard(None):
        raise ClipboardError("无法打开剪贴板（可能被其他程序占用，请稍后重试）")
    try:
        handle = user32.GetClipboardData(cf_unicodetext)
        if not handle:
            raise ClipboardError("剪贴板中没有 Unicode 文本")
        pointer = kernel32.GlobalLock(handle)
        if not pointer:
            raise ClipboardError("无法锁定剪贴板内存")
        try:
            return ctypes.wstring_at(pointer)
        finally:
            kernel32.GlobalUnlock(handle)
    finally:
        user32.CloseClipboard()


def read_clipboard_text() -> str:
    """Return Unicode clipboard text; raise ClipboardError when unavailable."""
    if sys.platform == "win32":
        try:
            return _read_windows_clipboard()
        except ClipboardError:
            raise
        except Exception as exc:  # pragma: no cover - platform/desktop dependent
            raise ClipboardError("读取剪贴板失败：%s" % exc) from exc
    commands = []
    if sys.platform == "darwin":
        commands = [["pbpaste"]]
    else:
        if shutil.which("wl-paste"):
            commands.append(["wl-paste", "--no-newline"])
        if shutil.which("xclip"):
            commands.append(["xclip", "-selection", "clipboard", "-out"])
    for command in commands:
        try:
            completed = subprocess.run(
                command, capture_output=True, timeout=3, check=False
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if completed.returncode == 0:
            return completed.stdout.decode("utf-8", errors="replace")
    raise ClipboardError("当前系统无法自动读取剪贴板；请直接粘贴，或用 @文件路径 读取响应文本")
