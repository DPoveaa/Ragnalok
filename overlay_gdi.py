"""Win32 GDI, camera projection, CanvasPool, and transparent overlay rendering."""

from __future__ import annotations

import atexit
import collections
from bisect import insort
import ctypes
from ctypes import wintypes
import ctypes as _ctypes_shim
import ctypes.wintypes as _wintypes_shim
import datetime
import faulthandler
import json
import math
import os
from pathlib import Path
import re
import sys
import tempfile
import threading
import time
import tkinter as tk
import traceback
import unicodedata

from item_db_catalog import classify_rarity, format_drop_rate, format_zeny, get_item_drop_catalog
from dataclasses import dataclass
from threading import Event, Lock, Thread

import psutil

from rathena_feed import World, is_kafra, read_ragexe_map_name
from rathena_terrain import (
    CELL_SIZE,
    Terrain,
    find_map_route,
    world_to_cell,
)
from win32_cam_reader import RagexeCameraReader, cell_to_world, world_to_cell, world_to_screen

# ── Registro da Última Sessão (session.log) ──
class _SessionLogTee:
    """Duplica streams de saída gravando no terminal e em session.log simultaneamente."""

    def __init__(self, original_stream, log_file, lock):
        self._orig = original_stream
        self._file = log_file
        self._lock = lock

    def write(self, data):
        with self._lock:
            try:
                self._orig.write(data)
                self._orig.flush()
            except Exception:
                pass
            try:
                self._file.write(data)
                self._file.flush()
            except Exception:
                pass

    def flush(self):
        with self._lock:
            try:
                self._orig.flush()
            except Exception:
                pass
            try:
                self._file.flush()
            except Exception:
                pass

    def isatty(self):
        return getattr(self._orig, "isatty", lambda: False)()

    def fileno(self):
        return self._orig.fileno()

    def __getattr__(self, name):
        return getattr(self._orig, name)


_SESSION_LOG_FILE = None
_SESSION_LOG_LOCK = Lock()
_EXCEPTION_LOG_TIMES = {}


def log_overlay_exception(source):
    exc_type, exc, tb = sys.exc_info()
    filename, lineno = traceback.extract_tb(tb)[-1][:2]
    signature = (exc_type, filename, lineno)
    now = time.monotonic()
    if now - _EXCEPTION_LOG_TIMES.get(signature, -math.inf) < 5.0:
        return
    _EXCEPTION_LOG_TIMES[signature] = now
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    message = f"\n[CRASH PREVENTED - {source}] {timestamp}\n"
    message += "".join(traceback.format_exception(exc_type, exc, tb))
    sys.stderr.write(message)
    sys.stderr.flush()
    if _SESSION_LOG_FILE and not isinstance(sys.stderr, _SessionLogTee):
        with _SESSION_LOG_LOCK:
            _SESSION_LOG_FILE.write(message)
            _SESSION_LOG_FILE.flush()


def init_session_logging(log_path="session.log"):
    """Inicia o log da sessão atual. Limpa o arquivo anterior e salva tudo até fechar."""
    global _SESSION_LOG_FILE
    if _SESSION_LOG_FILE is not None:
        return
    try:
        log_file = open(log_path, "w", buffering=1, encoding="utf-8", errors="backslashreplace")
        _SESSION_LOG_FILE = log_file
    except Exception as exc:
        print(f"[Aviso] Não foi possível criar '{log_path}': {exc}", flush=True)
        return

    if sys.platform != "win32" or os.environ.get("RAGNALOK_FAULTHANDLER") == "1":
        try:
            faulthandler.enable(log_file)
        except Exception:
            pass

    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    header = (
        "=" * 80 + "\n"
        f" Ragnalok Overlay — Log da Última Sessão\n"
        f" Início: {now_str} | PID: {os.getpid()} | Python: {sys.version.split()[0]} on {sys.platform}\n"
        f" Comando: {' '.join(sys.argv)}\n"
        + "=" * 80 + "\n\n"
    )
    log_file.write(header)
    log_file.flush()

    sys.stdout = _SessionLogTee(sys.stdout, log_file, _SESSION_LOG_LOCK)
    sys.stderr = _SessionLogTee(sys.stderr, log_file, _SESSION_LOG_LOCK)

    orig_excepthook = sys.excepthook

    def _unhandled_exception_hook(exc_type, exc_val, exc_tb):
        err = "".join(traceback.format_exception(exc_type, exc_val, exc_tb))
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        msg = f"\n[CRASH - MAIN THREAD] {ts}\n{err}\n"
        sys.stderr.write(msg)
        sys.stderr.flush()
        try:
            log_file.write(msg)
            log_file.flush()
        except Exception:
            pass
        if orig_excepthook:
            try:
                orig_excepthook(exc_type, exc_val, exc_tb)
            except Exception:
                pass

    sys.excepthook = _unhandled_exception_hook

    if hasattr(threading, "excepthook"):
        orig_thread_excepthook = threading.excepthook

        def _thread_exception_hook(args):
            err = "".join(traceback.format_exception(args.exc_type, args.exc_value, args.exc_traceback))
            ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            tname = getattr(args.thread, "name", str(args.thread))
            msg = f"\n[CRASH - THREAD: {tname}] {ts}\n{err}\n"
            sys.stderr.write(msg)
            sys.stderr.flush()
            try:
                log_file.write(msg)
                log_file.flush()
            except Exception:
                pass
            if orig_thread_excepthook:
                try:
                    orig_thread_excepthook(args)
                except Exception:
                    pass

        threading.excepthook = _thread_exception_hook

    def _session_exit():
        try:
            end_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            log_file.write(f"\n" + "=" * 80 + f"\n Sessão encerrada: {end_str}\n" + "=" * 80 + "\n")
            log_file.flush()
            log_file.close()
        except Exception:
            pass

    atexit.register(_session_exit)


u32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

ULONG_PTR = ctypes.c_uint64 if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_uint32
INPUT_MOUSE = 0
INPUT_KEYBOARD = 1
MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_RIGHTDOWN = 0x0008
MOUSEEVENTF_RIGHTUP = 0x0010
MOUSEEVENTF_ABSOLUTE = 0x8000


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", wintypes.DWORD),
        ("wParamL", wintypes.WORD),
        ("wParamH", wintypes.WORD),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT), ("hi", HARDWAREINPUT)]


class INPUT(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("union", _INPUT_UNION)]
    _anonymous_ = ("union",)


_HIDDEN_ORIG_EXSTYLE: dict[int, int] = {}


def set_window_hidden(hwnd: int | None, hidden: bool) -> bool:
    """Oculta/restaura a janela do jogo mantendo resolução e renderização ativas (sem SW_MINIMIZE)."""
    if not hwnd or not u32.IsWindow(hwnd):
        return False
    hwnd_int = int(hwnd)
    GWL_EXSTYLE = -20
    WS_EX_LAYERED = 0x00080000
    LWA_ALPHA = 0x00000002
    HWND_BOTTOM = wintypes.HWND(1)
    if hidden:
        ex_style = u32.GetWindowLongW(hwnd, GWL_EXSTYLE)
        if hwnd_int not in _HIDDEN_ORIG_EXSTYLE:
            _HIDDEN_ORIG_EXSTYLE[hwnd_int] = ex_style
        if not (ex_style & WS_EX_LAYERED):
            u32.SetWindowLongW(hwnd, GWL_EXSTYLE, ex_style | WS_EX_LAYERED)
        u32.SetLayeredWindowAttributes(hwnd, 0, 1, LWA_ALPHA)
        u32.SetWindowPos(hwnd, HWND_BOTTOM, 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0010)
        return True
    orig_style = _HIDDEN_ORIG_EXSTYLE.pop(hwnd_int, None)
    if orig_style is not None:
        u32.SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA)
        if not (orig_style & WS_EX_LAYERED):
            u32.SetWindowLongW(hwnd, GWL_EXSTYLE, orig_style)
    else:
        u32.SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA)
    return True


def ensure_input_desktop():
    """No-op in TCP mode."""


def ensure_touch_injection():
    return True, 0


class _POINTER_INFO(_ctypes_shim.Structure):
    _fields_ = [
        ("pointerType",    _wintypes_shim.DWORD),
        ("pointerId",      _wintypes_shim.DWORD),
        ("ptPixelLocation", _wintypes_shim.POINT),
        ("pointerFlags",   _wintypes_shim.DWORD),
    ]


class POINTER_TOUCH_INFO(_ctypes_shim.Structure):
    _fields_ = [
        ("pointerInfo",  _POINTER_INFO),
        ("touchFlags",   _wintypes_shim.DWORD),
        ("touchMask",    _wintypes_shim.DWORD),
        ("rcContact",    _wintypes_shim.RECT),
        ("rcContactRaw", _wintypes_shim.RECT),
        ("orientation",  _wintypes_shim.DWORD),
        ("pressure",     _wintypes_shim.DWORD),
    ]


PT_TOUCH = 2
# ─────────────────────────────────────────────────────────────────────────────


def _get_base_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def get_app_dir() -> Path:
    """Retorna o diretório do executável (frozen) ou do script (desenvolvimento).

    Use para localizar/salvar arquivos de configuração (*.json) e cache (.gat_cache/)
    independentemente de como o programa foi iniciado.
    - Frozen (PyInstaller): os.path.dirname(sys.executable)
    - Dev: os.path.dirname(os.path.abspath(__file__))
    """
    return _get_base_dir()


def _get_bundle_dir() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS).resolve()
    return Path(__file__).resolve().parent


def _resolve_resource(filename: str | Path) -> Path:
    p_name = Path(filename)
    cand1 = _get_base_dir() / p_name
    if cand1.exists():
        return cand1
    cand2 = _get_bundle_dir() / p_name
    if cand2.exists():
        return cand2
    return cand1


SURVIVAL_NUMBERS = (
    ("survival_hp_pct", "HP Fugir %", 30, 1, 100),
    ("survival_resume_pct", "HP Voltar %", 80, 1, 100),
)
SURVIVAL_RETREAT = "fleeing"
SURVIVAL_RECOVER = "recovering"
SURVIVAL_RETURN = "returning"


def normalize_dialog_option(text: str) -> str:
    """Normaliza texto de opção de menu: minúsculas, sem acentos, sem «», sem preços (ex: 120z) e sem códigos de cores."""
    if not text:
        return ""
    nfkd = unicodedata.normalize("NFKD", text)
    t = "".join(c for c in nfkd if not unicodedata.combining(c)).lower()
    t = t.replace("«", "").replace("»", "")
    t = re.sub(r"\d+[\d.,]*\s*z\b", "", t)
    t = re.sub(r"\^[0-9a-f]{6}", "", t)
    t = re.sub(r"[^\w\s]", " ", t)
    return " ".join(t.split())


def log_click_file(msg: str):
    """Grava log de diagnóstico imediato em click_debug.log e no terminal."""
    try:
        with open("click_debug.log", "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%H:%M:%S')}] {msg}\n")
    except Exception:
        pass
    print(f"[ClickDebug] {msg}", flush=True)


def find_process_window(pid: int):
    """Encontra a janela principal visível pertencente ao PID especificado."""
    ensure_input_desktop()
    windows = []

    def enum_cb(hwnd, lparam):
        if u32.IsWindowVisible(hwnd):
            p_id = wintypes.DWORD()
            u32.GetWindowThreadProcessId(hwnd, ctypes.byref(p_id))
            if p_id.value == pid:
                length = u32.GetWindowTextLengthW(hwnd)
                if length > 0:
                    buf = ctypes.create_unicode_buffer(length + 1)
                    u32.GetWindowTextW(hwnd, buf, len(buf))
                    rect = wintypes.RECT()
                    u32.GetClientRect(hwnd, ctypes.byref(rect))
                    w = rect.right - rect.left
                    h = rect.bottom - rect.top
                    if (w > 50 and h > 50) or u32.IsIconic(hwnd):
                        windows.append((hwnd, buf.value))
        return True

    cb = WNDENUMPROC(enum_cb)
    u32.EnumWindows(cb, 0)
    return windows[0] if windows else (None, None)


def find_ragnarok_window(pid=None):
    """Localiza a janela do Ragnarok ('Ragexe.exe' ou janela com título 'Ragnarok') em tempo real."""
    if pid:
        try:
            p = psutil.Process(pid)
            if not p.is_running() or (p.name() and p.name().lower() != "ragexe.exe"):
                pid = None
        except Exception:
            pid = None

    if not pid:
        for p in psutil.process_iter(["pid", "name"]):
            try:
                if p.info["name"] and p.info["name"].lower() == "ragexe.exe":
                    pid = p.info["pid"]
                    break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

    if pid:
        hwnd, title = find_process_window(pid)
        if hwnd and u32.IsWindow(hwnd):
            return hwnd, pid, title

    windows = []

    def enum_cb(h, lparam):
        if u32.IsWindowVisible(h):
            length = u32.GetWindowTextLengthW(h)
            if length > 0:
                buf = ctypes.create_unicode_buffer(length + 1)
                u32.GetWindowTextW(h, buf, len(buf))
                title_val = buf.value
                if "ragnarok" in title_val.lower():
                    rect = wintypes.RECT()
                    u32.GetClientRect(h, ctypes.byref(rect))
                    w = rect.right - rect.left
                    h_dim = rect.bottom - rect.top
                    if w > 50 and h_dim > 50:
                        p_id = wintypes.DWORD()
                        u32.GetWindowThreadProcessId(h, ctypes.byref(p_id))
                        windows.append((h, p_id.value, title_val))
        return True

    cb = WNDENUMPROC(enum_cb)
    u32.EnumWindows(cb, 0)
    if windows:
        return windows[0]

    return None, None, None


def npc_colors(job, name):
    normalized = normalize_dialog_option(name)
    if is_kafra(job, normalized):
        return "#f59e0b", "#3b82f6"
    if any(term in normalized for term in ("placa", "soldado")):
        return "#94a3b8", "#334155"
    if any(term in normalized for term in ("eden", "quadro", "boya", "instrutor")) or "ur" in normalized.split():
        return "#10b981", "#10b981"
    if any(term in normalized for term in ("curandeira", "teleportadora", "utilidades", "estilista", "loja", "vendedor", "mercador")):
        return "#8b5cf6", "#22d3ee"
    return "#94a3b8", "#334155"


BG_KEY = "#010101"
DEFAULT_CLICK_METHOD = "tcp_relay"
PIN_CLICK_METHOD = "SendMessageTimeoutW"
PIN_UIPI_MESSAGE = "[PIN] Erro 5 (UIPI): execute o overlay-eventos.py como Administrador (mesmo nível do Ragexe.exe)."
KAFRA_INTERACTION_RANGE = 6.0
LOOT_CLICK_RADIUS = 5
LOOT_CLICK_OFFSETS = ((0, -6), (-3, -4), (3, -4))
LOOT_MAX_ATTEMPTS = 2 * len(LOOT_CLICK_OFFSETS)
FARM_MAX_PATH_STEPS = 45
FARM_MAX_DETOUR_RATIO = 2.4
FARM_LAST_POSITION_TIMEOUT = 4.5
FARM_IGNORE_DURATION = 1.5
CLICK_RETRY_OFFSETS = (
    (5, 0), (4, 3), (0, 5), (-4, 3), (-5, 0), (-4, -3), (0, -5), (4, -3),
)
MAX_SNAPSHOT_BYTES = 256_000
MAX_OBJECTS = 200
SNAPSHOT_TTL = .75
DEFAULT_CATALOG = None  # autodetectado a partir do diretório do Ragexe.exe em execução
MOB_CATALOG = Path(__file__).with_name("monstros-pt-br.json")
ITEM_LABEL_DELIMITERS = re.compile(
    r"\[?(?P<equals>=+)[\[{](?P<name>.*?)[\]}](?P=equals)\]?"
)
OVERLAY_LABEL_GROUP_RADIUS = 32


@dataclass(frozen=True)
class ScreenObject:
    key: str
    kind: str
    catalog_id: int
    u: float  # Ponto de clique / centro do corpo do sprite
    v: float
    amount: int = 1
    ownership: str = "FREE"
    anchor_u: float = None  # Âncora no chão (sprite_z = 0.0) para base geométrica e A*
    anchor_v: float = None
    retry_after: float = 0.0
    name: str = None
    tag_uv: tuple[float, float] | None = None
    destination_uv: tuple[float, float] | None = None
    cell_x: float = 0.0
    cell_y: float = 0.0
    world_z: float = 0.0
    hp: int | None = None
    max_hp: int | None = None
    is_mvp: bool = False
    dest_map: str | None = None
    owner_other: bool = False
    source_mob_id: int | None = None

    def get_anchor(self):
        au = self.anchor_u if self.anchor_u is not None else self.u
        av = self.anchor_v if self.anchor_v is not None else self.v
        return au, av


@dataclass
class EntityOverlayLabel:
    x: float
    y: float
    text: str
    color: str
    amount: int
    fixed: bool = False
    outline: str | None = None
    bold_border: bool = False
    key: str = ""


@dataclass(frozen=True)
class Snapshot:
    viewport: tuple[int, int, int, int]
    objects: tuple[ScreenObject, ...]
    player: object = None
    weight_ratio: float = 0.0
    base_level: int = 1
    map: str = None
    last_attack_target_id: int | None = None
    last_attack_action: int | None = None
    last_attack_ts: float = 0.0
    last_move_ts: float = 0.0
    npc_dialog: dict | None = None
    frame_time: float = 0.0
    player_cell: tuple[float, float] | None = None
    last_warp_from: dict | None = None
    warp_context: tuple = ((), False)
    projector: object = None



def flat_height(x, y):
    return 0.0


# ============================================================================
# Win32 API Isolada (argtypes/restype explícitos para Python x64)
u32.GetClientRect.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.RECT))
u32.GetClientRect.restype = wintypes.BOOL

u32.GetWindowRect.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.RECT))
u32.GetWindowRect.restype = wintypes.BOOL

u32.ClientToScreen.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.POINT))
u32.ClientToScreen.restype = wintypes.BOOL

u32.ScreenToClient.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.POINT))
u32.ScreenToClient.restype = wintypes.BOOL

u32.GetWindowTextW.argtypes = (wintypes.HWND, wintypes.LPWSTR, ctypes.c_int)
u32.GetWindowTextW.restype = ctypes.c_int

u32.GetWindowTextLengthW.argtypes = (wintypes.HWND,)
u32.GetWindowTextLengthW.restype = ctypes.c_int

u32.IsWindowVisible.argtypes = (wintypes.HWND,)
u32.IsWindowVisible.restype = wintypes.BOOL

u32.IsWindow.argtypes = (wintypes.HWND,)
u32.IsWindow.restype = wintypes.BOOL

u32.IsIconic.argtypes = (wintypes.HWND,)
u32.IsIconic.restype = wintypes.BOOL

u32.GetWindowThreadProcessId.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.DWORD))
u32.GetWindowThreadProcessId.restype = wintypes.DWORD

u32.GetForegroundWindow.argtypes = ()
u32.GetForegroundWindow.restype = wintypes.HWND

u32.SetForegroundWindow.argtypes = (wintypes.HWND,)
u32.SetForegroundWindow.restype = wintypes.BOOL

u32.BringWindowToTop.argtypes = (wintypes.HWND,)
u32.BringWindowToTop.restype = wintypes.BOOL

u32.ShowWindow.argtypes = (wintypes.HWND, ctypes.c_int)
u32.ShowWindow.restype = wintypes.BOOL

u32.GetCursorPos.argtypes = (ctypes.POINTER(wintypes.POINT),)
u32.GetCursorPos.restype = wintypes.BOOL

u32.SetCursorPos.argtypes = (ctypes.c_int, ctypes.c_int)
u32.SetCursorPos.restype = wintypes.BOOL

u32.GetAsyncKeyState.argtypes = (ctypes.c_int,)
u32.GetAsyncKeyState.restype = ctypes.c_short

u32.PostMessageW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
u32.PostMessageW.restype = wintypes.BOOL

u32.SendInput.argtypes = (wintypes.UINT, ctypes.c_void_p, ctypes.c_int)
u32.SendInput.restype = wintypes.UINT

kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
kernel32.CloseHandle.restype = wintypes.BOOL

kernel32.GetModuleHandleW.argtypes = (wintypes.LPCWSTR,)
kernel32.GetModuleHandleW.restype = wintypes.HMODULE

kernel32.SetLastError.argtypes = (wintypes.DWORD,)
kernel32.SetLastError.restype = None

kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
kernel32.OpenProcess.restype = wintypes.HANDLE

kernel32.ReadProcessMemory.argtypes = (
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
)
kernel32.ReadProcessMemory.restype = wintypes.BOOL

kernel32.VirtualQueryEx.argtypes = (
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
)
kernel32.VirtualQueryEx.restype = ctypes.c_size_t


class _OVERLAY_MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("PartitionId", wintypes.WORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


def _is_remote_ptr_readable(handle: int | None, addr: int | None, size: int = 64) -> bool:
    """Valida via VirtualQueryEx se o ponteiro remoto está em região MEM_COMMIT legível."""
    if not handle or not addr or addr < 0x10000 or size <= 0 or (addr + size) > 0x7FFFFFFF:
        return False
    mbi = _OVERLAY_MEMORY_BASIC_INFORMATION()
    mbi_size = ctypes.sizeof(mbi)
    cur = int(addr)
    end = cur + int(size)
    while cur < end:
        try:
            res = kernel32.VirtualQueryEx(handle, ctypes.c_void_p(cur), ctypes.byref(mbi), mbi_size)
        except Exception:
            return False
        if res != mbi_size or int(mbi.State or 0) != 0x1000:  # MEM_COMMIT
            return False
        prot = int(mbi.Protect or 0)
        if (prot & 0x101) != 0 or (prot & 0xFF) not in (0x02, 0x04, 0x08, 0x20, 0x40, 0x80):
            return False
        base_addr = int(mbi.BaseAddress or 0)
        reg_size = int(mbi.RegionSize or 0)
        if reg_size <= 0 or base_addr + reg_size <= cur:
            return False
        cur = base_addr + reg_size
    return True

kernel32.GetConsoleWindow.argtypes = ()
kernel32.GetConsoleWindow.restype = wintypes.HWND

try:
    kernel32.QueryFullProcessImageNameW.argtypes = (
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    )
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
except AttributeError:
    pass

WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
u32.EnumWindows.argtypes = (WNDENUMPROC, wintypes.LPARAM)
u32.EnumWindows.restype = wintypes.BOOL
u32.EnumChildWindows.argtypes = (wintypes.HWND, WNDENUMPROC, wintypes.LPARAM)
u32.EnumChildWindows.restype = wintypes.BOOL

u32.GetAncestor.argtypes = (wintypes.HWND, wintypes.UINT)
u32.GetAncestor.restype = wintypes.HWND

u32.GetTopWindow.argtypes = (wintypes.HWND,)
u32.GetTopWindow.restype = wintypes.HWND
u32.GetWindow.argtypes = (wintypes.HWND, wintypes.UINT)
u32.GetWindow.restype = wintypes.HWND

u32.GetWindowLongW.argtypes = (wintypes.HWND, ctypes.c_int)
u32.GetWindowLongW.restype = ctypes.c_long

u32.SetWindowLongW.argtypes = (wintypes.HWND, ctypes.c_int, ctypes.c_long)
u32.SetWindowLongW.restype = ctypes.c_long

u32.SetLayeredWindowAttributes.argtypes = (
    wintypes.HWND, wintypes.COLORREF, wintypes.BYTE, wintypes.DWORD
)
u32.SetLayeredWindowAttributes.restype = wintypes.BOOL

u32.SetWindowPos.argtypes = (
    wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int,
    ctypes.c_int, ctypes.c_int, wintypes.UINT
)
u32.SetWindowPos.restype = wintypes.BOOL

LRESULT = ctypes.c_ssize_t


u32.MapVirtualKeyW.argtypes = [wintypes.UINT, wintypes.UINT]
u32.MapVirtualKeyW.restype = wintypes.UINT

VK_TO_SCANCODE = {
    0x24: (0x47, True),
    0x23: (0x4F, True),
    0x21: (0x49, True),
    0x22: (0x51, True),
}

_keyboard_api = ctypes.WinDLL("user32", use_last_error=True)
_keyboard_api.SendInput.argtypes = [wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int]
_keyboard_api.SendInput.restype = wintypes.UINT

u32.FindWindowW.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR)
u32.FindWindowW.restype = wintypes.HWND
u32.WindowFromPoint.argtypes = (wintypes.POINT,)
u32.WindowFromPoint.restype = wintypes.HWND
u32.RealChildWindowFromPoint.argtypes = (wintypes.HWND, wintypes.POINT)
u32.RealChildWindowFromPoint.restype = wintypes.HWND
u32.MapWindowPoints.argtypes = (wintypes.HWND, wintypes.HWND, ctypes.POINTER(wintypes.POINT), wintypes.UINT)
u32.MapWindowPoints.restype = ctypes.c_int


try:
    u32.SetWindowsHookExW.argtypes = (ctypes.c_int, ctypes.c_void_p, wintypes.HINSTANCE, wintypes.DWORD)
    u32.SetWindowsHookExW.restype = wintypes.HHOOK
    u32.UnhookWindowsHookEx.argtypes = (wintypes.HHOOK,)
    u32.UnhookWindowsHookEx.restype = wintypes.BOOL
    u32.CallNextHookEx.argtypes = (wintypes.HHOOK, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)
    u32.CallNextHookEx.restype = LRESULT
except Exception:
    pass



class GameViewport:
    """Read the foreground window's client rectangle through the window manager."""

    def __init__(self, title, handle=None):
        self.title = title.casefold() if title else ""
        self.handle = handle
        self.user = u32
        self._cached_viewport = None
        self._last_viewport_time = 0.0

    def __call__(self, force=False):
        now = time.monotonic()
        # Atualiza game_viewport no ciclo de 120ms (desacoplado do draw 60 FPS)
        if not force and self._cached_viewport is not None and (now - self._last_viewport_time < 0.120):
            return self._cached_viewport

        # Se o handle estiver ausente ou foi fechado, tenta redetectar a janela do jogo
        if not self.handle or not self.user.IsWindow(self.handle):
            if now - getattr(self, "_last_redetect_time", 0.0) >= 1.0:
                self._last_redetect_time = now
                self.handle = None
                new_h, _, _ = find_ragnarok_window()
                if new_h:
                    self.handle = new_h

        target = self.handle
        foreground = self.user.GetForegroundWindow()
        if foreground:
            caption = ctypes.create_unicode_buffer(512)
            if self.user.GetWindowTextW(foreground, caption, len(caption)):
                if self.handle and int(foreground) == int(self.handle):
                    target = foreground
                elif self.title and self.title in caption.value.casefold():
                    target = foreground

        if not target or not self.user.IsWindow(target) or self.user.IsIconic(target):
            self._cached_viewport = None
            self._last_viewport_time = now
            return None

        bounds = wintypes.RECT()
        origin = wintypes.POINT(0, 0)
        if (self.user.GetClientRect(target, ctypes.byref(bounds))
                and self.user.ClientToScreen(target, ctypes.byref(origin))
                and bounds.right > 0 and bounds.bottom > 0):
            res = (origin.x, origin.y, bounds.right, bounds.bottom)
            self._cached_viewport = res
            self._last_viewport_time = now
            return res
        self._cached_viewport = None
        self._last_viewport_time = now
        return None


class CameraTracker:
    """Fornece projeção 3D exclusivamente via matriz real lida da memória do Ragexe.exe."""

    def __init__(self, target_hwnd=None, pid=None, world=None, terrain=None, **_kwargs):
        self.target_hwnd = target_hwnd
        self.pid = pid
        self.world = world
        self.terrain = terrain
        self.current_map = None
        self.using_ram_matrix = False
        self.alignment_active = False
        self._viewport_provider = None
        self._game_has_focus = None
        self._is_ui_point = None
        self._pending_map = None
        self._mouse_click_events = collections.deque(maxlen=32)
        self._wheel_hook = None
        self._wheel_hook_proc = None
        self.on_lbutton_down_callback = None
        self.on_physical_click = None

        self._win32_cam = None
        self._cam_reader_stop = None
        self._cached_cam_state = None
        self._last_logged_ram_mode = None
        self._relock_enabled_fn = None
        self.on_map_change(getattr(world, "map", None))
        if self.world is not None:
            self.world.on_map_change_callback = self._queue_map_change
            self.world.on_camera_relock_callback = self._on_world_camera_relock
        self.attach_win32_camera(self.pid)

    def _on_world_camera_relock(self, reason: str, delay_s: float = 0.45):
        # Only actual map-transfer opcodes should invalidate pointers; never pause during walking/0x007D.
        if reason not in ("0x0091", "0x0092", "0x0AC7"):
            return
        if callable(self._relock_enabled_fn) and not self._relock_enabled_fn():
            return
        cam = getattr(self, "_win32_cam", None)
        if cam is not None and hasattr(cam, "schedule_relock"):
            cam.schedule_relock(delay_s=min(float(delay_s), 0.25), invalidate=True)
        self._cached_cam_state = None
        self.using_ram_matrix = False

    def _queue_map_change(self, map_base, map_gat=None):
        self._pending_map = map_base or map_gat or ""

    def on_map_change(self, map_base):
        name = str(map_base or "").lower().removesuffix(".gat").removesuffix(".rsw")
        if name != self.current_map:
            self.current_map = name

    def _current_map_size(self) -> tuple[int, int] | None:
        map_name = self.current_map or getattr(self.world, "map", None)
        if self.terrain is None or not map_name:
            return None
        name = str(map_name).lower().removesuffix(".gat").removesuffix(".rsw")
        try:
            gat = self.terrain.for_map(name)
            if gat is not None:
                return (gat.width, gat.height)
        except Exception:
            pass
        return None

    def attach_win32_camera(self, pid: int | None = None):
        """Anexa RagexeCameraReader (OpenProcess + ReadProcessMemory 64B) em background."""
        self.close_win32_camera()
        target_pid = pid or self.pid
        cam_reader = RagexeCameraReader(pid=target_pid)
        self._win32_cam = cam_reader
        stop_ev = Event()
        self._cam_reader_stop = stop_ev
        world = self.world

        def map_ready(map_name):
            return bool(
                map_name
                and world is not None
                and map_name == world.map == self.current_map
                and self._pending_map is None
                and not getattr(self, "_map_loading", False)
                and not world.is_map_loading
            )

        def _cam_reader_loop():
            try:
                _k32_local = ctypes.WinDLL("kernel32", use_last_error=True)
                _k32_local.GetCurrentThread.argtypes = []
                _k32_local.GetCurrentThread.restype = wintypes.HANDLE
                _k32_local.SetThreadPriority.argtypes = [wintypes.HANDLE, ctypes.c_int]
                _k32_local.SetThreadPriority.restype = wintypes.BOOL
                _k32_local.SetThreadPriority(_k32_local.GetCurrentThread(), -1)  # THREAD_PRIORITY_BELOW_NORMAL
            except Exception:
                pass
            was_locked = False
            while not stop_ev.is_set():
                if self._win32_cam is not cam_reader:
                    break
                if not map_ready(self.current_map):
                    self._cached_cam_state = None
                    self.using_ram_matrix = False
                    stop_ev.wait(0.10)
                    continue
                ram_locked = bool(getattr(cam_reader, "is_locked", False))
                try:
                    relock_allowed = True if not callable(self._relock_enabled_fn) else bool(self._relock_enabled_fn())
                except Exception:
                    relock_allowed = False
                if not ram_locked and not relock_allowed:
                    self._cached_cam_state = None
                    self.using_ram_matrix = False
                    stop_ev.wait(0.25)
                    continue
                if ram_locked:
                    h_proc = getattr(cam_reader, "_handle", None)
                    vm_va = getattr(cam_reader, "_view_matrix_va", None)
                    if not _is_remote_ptr_readable(h_proc, vm_va, 64):
                        try:
                            cam_reader._reset_pointers()
                        except Exception:
                            pass
                        self._cached_cam_state = None
                        self.using_ram_matrix = False
                        stop_ev.wait(0.10)
                        continue
                try:
                    viewport = self._viewport_provider() if self._viewport_provider else None
                except Exception:
                    viewport = None
                map_name = None
                p_cell = None
                m_cells: list[tuple[float, float]] = []
                if world is not None:
                    try:
                        map_name, pl, ents = world.snapshot()
                        if pl is not None:
                            p_cell = pl.cell(time.perf_counter())
                            if p_cell is not None and all(math.isfinite(v) for v in p_cell):
                                now_pc = time.perf_counter()
                                for (k, _eid), ent in ents:
                                    if k == "mob":
                                        mc = ent.track.cell(now_pc)
                                        if mc is not None and math.hypot(mc[0] - p_cell[0], mc[1] - p_cell[1]) <= 20.0:
                                            m_cells.append(mc)
                    except Exception:
                        pass
                map_sz = self._current_map_size()
                state = None
                if (
                    viewport is not None and p_cell is not None and all(math.isfinite(v) for v in p_cell)
                    and not stop_ev.is_set() and self._win32_cam is cam_reader and map_ready(map_name)
                ):
                    try:
                        state = cam_reader.read_camera_state(
                            viewport=viewport,
                            player_cell=p_cell,
                            nearby_mob_cells=m_cells,
                            map_size=map_sz,
                        )
                    except Exception:
                        state = None
                if stop_ev.is_set() or self._win32_cam is not cam_reader:
                    break
                if not map_ready(map_name):
                    state = None
                if isinstance(state, dict) and state.get("view_proj") is not None:
                    self._cached_cam_state = state
                    self.using_ram_matrix = True
                    if not was_locked:
                        was_locked = True
                        print(
                            f"[Camera] Matriz RAM 3D travada: view={state.get('view_matrix_va')}",
                            flush=True,
                        )
                    stop_ev.wait(0.016)
                else:
                    if was_locked:
                        was_locked = False
                        print("[Camera] Leitura RAM pausada (aguardando Ragexe.exe/mapa).", flush=True)
                    self._cached_cam_state = None
                    self.using_ram_matrix = False
                    stop_ev.wait(0.10)

        t = Thread(target=_cam_reader_loop, name="camera-win32-reader", daemon=True)
        self._cam_reader_thread = t
        t.start()

    def close_win32_camera(self):
        prev_stop = getattr(self, "_cam_reader_stop", None)
        if prev_stop is not None:
            prev_stop.set()
        prev_thread = getattr(self, "_cam_reader_thread", None)
        if prev_thread is not None and prev_thread.is_alive():
            try:
                prev_thread.join(timeout=0.25)
            except Exception:
                pass
            self._cam_reader_thread = None
        cam_reader = getattr(self, "_win32_cam", None)
        if cam_reader is not None:
            try:
                cam_reader.close()
            except Exception:
                pass
            self._win32_cam = None
        self._cached_cam_state = None
        self.using_ram_matrix = False

    def projector(self, viewport, cam_pos=None, height_fn=None, *, raw=False):
        """Retorna projetor baseado exclusivamente na matriz ViewProjection da RAM, ou None."""
        if not viewport or len(viewport) < 4:
            self.using_ram_matrix = False
            return None
        vp_w, vp_h = float(viewport[2]), float(viewport[3])
        if vp_w <= 0.0 or vp_h <= 0.0:
            self.using_ram_matrix = False
            return None
        cam_state = self._cached_cam_state
        view_proj = cam_state.get("view_proj") if cam_state else None
        if view_proj is None:
            self.using_ram_matrix = False
            if self._last_logged_ram_mode is not False:
                self._last_logged_ram_mode = False
                print("[Camera] Modo de projeção: Pausado (sem matriz RAM)", flush=True)
            return None

        self.using_ram_matrix = True
        if self._last_logged_ram_mode is not True:
            self._last_logged_ram_mode = True
            print("[Camera] Modo de projeção ativo: RAM 3D (64B ViewProjection)", flush=True)

        map_size = self._current_map_size()
        inv_w = 1.0 / vp_w
        inv_h = 1.0 / vp_h
        h_fn = height_fn

        def project(fx, fy, sprite_z=0.0):
            try:
                gat_h = float(h_fn(fx, fy)) if h_fn is not None else 0.0
            except Exception:
                gat_h = 0.0
            wx, wy, wz = cell_to_world(fx, fy, -gat_h - float(sprite_z), map_size)
            pt = world_to_screen(wx, wy, wz, view_proj, vp_w, vp_h)
            if pt is None:
                return (float("nan"), float("nan"))
            return (pt[0] * inv_w, pt[1] * inv_h)

        def project_world(wx, wy, wz, sprite_z=0.0):
            pt = world_to_screen(float(wx), float(wy) - float(sprite_z), float(wz), view_proj, vp_w, vp_h)
            if pt is None:
                return (float("nan"), float("nan"))
            return (pt[0] * inv_w, pt[1] * inv_h)

        project.world = project_world
        project.using_view_proj = True
        project.zoom_scale = 1.0
        return project

    def get_player_cell_from_ram(self) -> tuple[float, float] | None:
        cam_state = self._cached_cam_state
        if not cam_state:
            return None
        pos = cam_state.get("player_world_pos")
        map_size = self._current_map_size()
        if pos is None or map_size is None:
            return None
        return world_to_cell(pos[0], pos[2], map_size)

    def get_actor_ram_pos(
        self, entity_id: int | None, gid: int | None = None
    ) -> tuple[tuple[float, float, float], tuple[float, float]] | None:
        """Return ((wx, wy, wz), (fx, fy)) from RAM CWorld::m_actorList if available."""
        cam_state = self._cached_cam_state
        if not cam_state:
            return None
        actors = cam_state.get("actor_world_positions")
        if not actors:
            return None
        pos = (actors.get(entity_id) if entity_id else None) or (actors.get(gid) if gid else None)
        if pos is None:
            return None
        map_size = self._current_map_size()
        if map_size is None:
            return None
        return pos, world_to_cell(pos[0], pos[2], map_size)

    def drain_mouse_events(self):
        if self._pending_map is not None:
            pending, self._pending_map = self._pending_map, None
            self.on_map_change(pending)
        game_focused = self._game_has_focus is not None and self._game_has_focus()
        while self._mouse_click_events:
            sx, sy, left_button, clicked_at, foreground, ctrl = self._mouse_click_events.popleft()
            if (left_button and game_focused and self._game_has_focus(foreground)
                    and self.on_lbutton_down_callback is not None
                    and self.on_lbutton_down_callback(sx, sy, ctrl)):
                continue
            if self.on_physical_click is not None:
                self.on_physical_click(sx, sy, left_button, clicked_at, foreground)

    def install_wheel_hook(self):
        """Captura cliques do mouse para interação com o HUD."""
        if self._wheel_hook is not None:
            return
        try:
            WH_MOUSE_LL = 14
            HOOKPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)

            class MSLLHOOKSTRUCT(ctypes.Structure):
                _fields_ = [
                    ("pt", wintypes.POINT),
                    ("mouseData", wintypes.DWORD),
                    ("flags", wintypes.DWORD),
                    ("time", wintypes.DWORD),
                    ("dwExtraInfo", ctypes.c_size_t),
                ]

            my_pid = os.getpid()
            try:
                console_hwnd = kernel32.GetConsoleWindow()
            except Exception:
                console_hwnd = 0

            def _is_game_or_hud_foreground(fg_hwnd) -> bool:
                if not fg_hwnd or (console_hwnd and fg_hwnd == console_hwnd):
                    return False
                if self.target_hwnd and fg_hwnd == self.target_hwnd:
                    return True
                try:
                    fg_pid = wintypes.DWORD(0)
                    u32.GetWindowThreadProcessId(fg_hwnd, ctypes.byref(fg_pid))
                    if fg_pid.value and (fg_pid.value == my_pid or (self.pid and fg_pid.value == self.pid)):
                        return True
                except Exception:
                    pass
                if callable(self._game_has_focus):
                    try:
                        return bool(self._game_has_focus())
                    except Exception:
                        pass
                return False

            def _wheel_proc(nCode, wParam, lParam):
                if nCode >= 0 and lParam:
                    try:
                        fg = u32.GetForegroundWindow()
                        if not _is_game_or_hud_foreground(fg):
                            return u32.CallNextHookEx(self._wheel_hook, nCode, wParam, lParam)
                        ms = ctypes.cast(lParam, ctypes.POINTER(MSLLHOOKSTRUCT)).contents
                        if not ms.flags & 0x01 and wParam in (0x0201, 0x0204, 0x0207, 0x020B):
                            self._mouse_click_events.append((
                                ms.pt.x, ms.pt.y, wParam == 0x0201,
                                time.monotonic(), fg,
                                bool(u32.GetAsyncKeyState(0x11) & 0x8000),
                            ))
                    except Exception:
                        pass
                return u32.CallNextHookEx(self._wheel_hook, nCode, wParam, lParam)

            self._wheel_hook_proc = HOOKPROC(_wheel_proc)
            h_mod = kernel32.GetModuleHandleW(None)
            self._wheel_hook = u32.SetWindowsHookExW(WH_MOUSE_LL, self._wheel_hook_proc, h_mod, 0)
            if not self._wheel_hook:
                self._wheel_hook = u32.SetWindowsHookExW(WH_MOUSE_LL, self._wheel_hook_proc, 0, 0)
        except Exception:
            self._wheel_hook = None

    def uninstall_wheel_hook(self):
        if self._wheel_hook:
            try:
                u32.UnhookWindowsHookEx(self._wheel_hook)
            except Exception:
                pass
            self._wheel_hook = None
            self._mouse_click_events.clear()

    def start_tracking(self, root, viewport_provider, *, game_has_focus, is_ui_point):
        self._viewport_provider = viewport_provider
        self._game_has_focus = game_has_focus
        self._is_ui_point = is_ui_point
        self.install_wheel_hook()

        def stop_tracking(event):
            if event.widget is root:
                self.uninstall_wheel_hook()
                self.close_win32_camera()

        root.bind("<Destroy>", stop_tracking, add="+")


def screen_api():
    return u32


class _POINTF(ctypes.Structure):
    _fields_ = [("x", ctypes.c_float), ("y", ctypes.c_float)]


class _RECTF(ctypes.Structure):
    _fields_ = [
        ("x", ctypes.c_float),
        ("y", ctypes.c_float),
        ("width", ctypes.c_float),
        ("height", ctypes.c_float),
    ]


class _SIZE(ctypes.Structure):
    _fields_ = [("cx", ctypes.c_long), ("cy", ctypes.c_long)]


class _BLENDFUNCTION(ctypes.Structure):
    _fields_ = [
        ("BlendOp", ctypes.c_ubyte),
        ("BlendFlags", ctypes.c_ubyte),
        ("SourceConstantAlpha", ctypes.c_ubyte),
        ("AlphaFormat", ctypes.c_ubyte),
    ]


class _BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wintypes.DWORD),
        ("biWidth", wintypes.LONG),
        ("biHeight", wintypes.LONG),
        ("biPlanes", wintypes.WORD),
        ("biBitCount", wintypes.WORD),
        ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD),
        ("biXPelsPerMeter", wintypes.LONG),
        ("biYPelsPerMeter", wintypes.LONG),
        ("biClrUsed", wintypes.DWORD),
        ("biClrImportant", wintypes.DWORD),
    ]


class _BITMAPINFO(ctypes.Structure):
    _fields_ = [
        ("bmiHeader", _BITMAPINFOHEADER),
        ("bmiColors", wintypes.DWORD * 3),
    ]


class _GdiplusStartupInput(ctypes.Structure):
    _fields_ = [
        ("GdiplusVersion", ctypes.c_uint32),
        ("DebugEventCallback", ctypes.c_void_p),
        ("SuppressBackgroundThread", wintypes.BOOL),
        ("SuppressExternalCodecs", wintypes.BOOL),
    ]


class _WNDCLASSEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", ctypes.c_uint),
        ("style", ctypes.c_uint),
        ("lpfnWndProc", ctypes.c_void_p),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HICON),
        ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
        ("hIconSm", wintypes.HICON),
    ]


_GDIP_DLL = None
_GDI32_DLL = None
_GDIP_TOKEN = None


def _init_gdiplus():
    global _GDIP_DLL, _GDI32_DLL, _GDIP_TOKEN
    if _GDIP_DLL is not None and _GDIP_TOKEN is not None:
        return _GDI32_DLL, _GDIP_DLL

    gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
    gdi32.CreateCompatibleDC.argtypes = (wintypes.HDC,)
    gdi32.CreateCompatibleDC.restype = wintypes.HDC
    gdi32.DeleteDC.argtypes = (wintypes.HDC,)
    gdi32.DeleteDC.restype = wintypes.BOOL
    gdi32.SelectObject.argtypes = (wintypes.HDC, wintypes.HGDIOBJ)
    gdi32.SelectObject.restype = wintypes.HGDIOBJ
    gdi32.DeleteObject.argtypes = (wintypes.HGDIOBJ,)
    gdi32.DeleteObject.restype = wintypes.BOOL
    gdi32.CreateDIBSection.argtypes = (
        wintypes.HDC, ctypes.POINTER(_BITMAPINFO), wintypes.UINT,
        ctypes.POINTER(ctypes.c_void_p), wintypes.HANDLE, wintypes.DWORD,
    )
    gdi32.CreateDIBSection.restype = wintypes.HBITMAP
    gdi32.BitBlt.argtypes = (
        wintypes.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HDC, ctypes.c_int, ctypes.c_int, wintypes.DWORD,
    )
    gdi32.BitBlt.restype = wintypes.BOOL

    u32.GetDC.argtypes = (wintypes.HWND,)
    u32.GetDC.restype = wintypes.HDC
    u32.ReleaseDC.argtypes = (wintypes.HWND, wintypes.HDC)
    u32.ReleaseDC.restype = ctypes.c_int
    u32.UpdateLayeredWindow.argtypes = (
        wintypes.HWND, wintypes.HDC, ctypes.POINTER(wintypes.POINT), ctypes.POINTER(_SIZE),
        wintypes.HDC, ctypes.POINTER(wintypes.POINT), wintypes.COLORREF,
        ctypes.POINTER(_BLENDFUNCTION), wintypes.DWORD,
    )
    u32.UpdateLayeredWindow.restype = wintypes.BOOL

    gdip = ctypes.WinDLL("gdiplus", use_last_error=True)
    gdip.GdiplusStartup.argtypes = (ctypes.POINTER(ULONG_PTR), ctypes.POINTER(_GdiplusStartupInput), ctypes.c_void_p)
    gdip.GdiplusStartup.restype = ctypes.c_int
    gdip.GdiplusShutdown.argtypes = (ULONG_PTR,)
    gdip.GdiplusShutdown.restype = None
    gdip.GdipCreateFromHDC.argtypes = (wintypes.HDC, ctypes.POINTER(ctypes.c_void_p))
    gdip.GdipCreateFromHDC.restype = ctypes.c_int
    gdip.GdipDeleteGraphics.argtypes = (ctypes.c_void_p,)
    gdip.GdipDeleteGraphics.restype = ctypes.c_int
    gdip.GdipSetSmoothingMode.argtypes = (ctypes.c_void_p, ctypes.c_int)
    gdip.GdipSetSmoothingMode.restype = ctypes.c_int
    gdip.GdipSetTextRenderingHint.argtypes = (ctypes.c_void_p, ctypes.c_int)
    gdip.GdipSetTextRenderingHint.restype = ctypes.c_int
    gdip.GdipSetCompositingMode.argtypes = (ctypes.c_void_p, ctypes.c_int)
    gdip.GdipSetCompositingMode.restype = ctypes.c_int
    gdip.GdipCreatePen1.argtypes = (ctypes.c_uint32, ctypes.c_float, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p))
    gdip.GdipCreatePen1.restype = ctypes.c_int
    gdip.GdipSetPenDashStyle.argtypes = (ctypes.c_void_p, ctypes.c_int)
    gdip.GdipSetPenDashStyle.restype = ctypes.c_int
    gdip.GdipDeletePen.argtypes = (ctypes.c_void_p,)
    gdip.GdipDeletePen.restype = ctypes.c_int
    gdip.GdipCreateSolidFill.argtypes = (ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p))
    gdip.GdipCreateSolidFill.restype = ctypes.c_int
    gdip.GdipDeleteBrush.argtypes = (ctypes.c_void_p,)
    gdip.GdipDeleteBrush.restype = ctypes.c_int
    gdip.GdipCreateFontFamilyFromName.argtypes = (wintypes.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))
    gdip.GdipCreateFontFamilyFromName.restype = ctypes.c_int
    gdip.GdipDeleteFontFamily.argtypes = (ctypes.c_void_p,)
    gdip.GdipDeleteFontFamily.restype = ctypes.c_int
    gdip.GdipCreateFont.argtypes = (ctypes.c_void_p, ctypes.c_float, ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p))
    gdip.GdipCreateFont.restype = ctypes.c_int
    gdip.GdipDeleteFont.argtypes = (ctypes.c_void_p,)
    gdip.GdipDeleteFont.restype = ctypes.c_int
    gdip.GdipCreateStringFormat.argtypes = (ctypes.c_int, ctypes.c_ushort, ctypes.POINTER(ctypes.c_void_p))
    gdip.GdipCreateStringFormat.restype = ctypes.c_int
    gdip.GdipSetStringFormatAlign.argtypes = (ctypes.c_void_p, ctypes.c_int)
    gdip.GdipSetStringFormatAlign.restype = ctypes.c_int
    gdip.GdipSetStringFormatLineAlign.argtypes = (ctypes.c_void_p, ctypes.c_int)
    gdip.GdipSetStringFormatLineAlign.restype = ctypes.c_int
    gdip.GdipDeleteStringFormat.argtypes = (ctypes.c_void_p,)
    gdip.GdipDeleteStringFormat.restype = ctypes.c_int
    gdip.GdipDrawLine.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_float, ctypes.c_float, ctypes.c_float, ctypes.c_float)
    gdip.GdipDrawLine.restype = ctypes.c_int
    gdip.GdipDrawLines.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(_POINTF), ctypes.c_int)
    gdip.GdipDrawLines.restype = ctypes.c_int
    gdip.GdipDrawPolygon.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(_POINTF), ctypes.c_int)
    gdip.GdipDrawPolygon.restype = ctypes.c_int
    gdip.GdipFillPolygon.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(_POINTF), ctypes.c_int, ctypes.c_int)
    gdip.GdipFillPolygon.restype = ctypes.c_int
    gdip.GdipDrawRectangle.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_float, ctypes.c_float, ctypes.c_float, ctypes.c_float)
    gdip.GdipDrawRectangle.restype = ctypes.c_int
    gdip.GdipFillRectangle.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_float, ctypes.c_float, ctypes.c_float, ctypes.c_float)
    gdip.GdipFillRectangle.restype = ctypes.c_int
    gdip.GdipDrawEllipse.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_float, ctypes.c_float, ctypes.c_float, ctypes.c_float)
    gdip.GdipDrawEllipse.restype = ctypes.c_int
    gdip.GdipFillEllipse.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_float, ctypes.c_float, ctypes.c_float, ctypes.c_float)
    gdip.GdipFillEllipse.restype = ctypes.c_int
    gdip.GdipDrawString.argtypes = (
        ctypes.c_void_p, wintypes.LPCWSTR, ctypes.c_int, ctypes.c_void_p,
        ctypes.POINTER(_RECTF), ctypes.c_void_p, ctypes.c_void_p,
    )
    gdip.GdipDrawString.restype = ctypes.c_int
    gdip.GdipMeasureString.argtypes = (
        ctypes.c_void_p, wintypes.LPCWSTR, ctypes.c_int, ctypes.c_void_p,
        ctypes.POINTER(_RECTF), ctypes.c_void_p, ctypes.POINTER(_RECTF),
        ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
    )
    gdip.GdipMeasureString.restype = ctypes.c_int

    token = ULONG_PTR(0)
    si = _GdiplusStartupInput(1, None, False, False)
    if gdip.GdiplusStartup(ctypes.byref(token), ctypes.byref(si), None) != 0:
        raise RuntimeError("Falha ao inicializar GdiplusStartup.")
    _GDI32_DLL = gdi32
    _GDIP_DLL = gdip
    _GDIP_TOKEN = token
    atexit.register(lambda: gdip.GdiplusShutdown(token))
    return gdi32, gdip


def _parse_argb(color: str | int, alpha_override: int | None = None) -> int:
    if isinstance(color, int):
        argb = color & 0xFFFFFFFF
    else:
        s = str(color or "#FFFFFF").strip().lstrip("#")
        if len(s) == 6:
            argb = 0xFF000000 | int(s, 16)
        elif len(s) == 8:
            argb = int(s, 16)
        else:
            argb = 0xFFFFFFFF
    if alpha_override is not None:
        argb = ((alpha_override & 0xFF) << 24) | (argb & 0x00FFFFFF)
    return argb


_LAYERED_WNDPROC = None
_LAYERED_CLASS_REGISTERED = False


_DPI_AWARE_SET = False


def _ensure_dpi_awareness():
    """Garante alinhamento 1:1 de pixels físicos entre GetClientRect/ClientToScreen e UpdateLayeredWindow."""
    global _DPI_AWARE_SET
    if _DPI_AWARE_SET:
        return
    _DPI_AWARE_SET = True
    try:
        u32.SetProcessDpiAwarenessContext.argtypes = (ctypes.c_void_p,)
        u32.SetProcessDpiAwarenessContext.restype = wintypes.BOOL
        if u32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):  # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
            return
    except Exception:
        pass
    try:
        u32.SetProcessDPIAware.argtypes = ()
        u32.SetProcessDPIAware.restype = wintypes.BOOL
        u32.SetProcessDPIAware()
    except Exception:
        pass


def create_layered_overlay_window() -> int:
    """Cria janela Win32 nativa WS_EX_LAYERED|TRANSPARENT|TOPMOST|NOACTIVATE para UpdateLayeredWindow."""
    global _LAYERED_WNDPROC, _LAYERED_CLASS_REGISTERED
    _ensure_dpi_awareness()
    hinst = kernel32.GetModuleHandleW(None)
    cls_name = "RagnalokGdiPlusOverlayWnd"
    if not _LAYERED_CLASS_REGISTERED:
        WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_longlong, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
        u32.DefWindowProcW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
        u32.DefWindowProcW.restype = ctypes.c_longlong

        def _wndproc(hwnd, msg, wparam, lparam):
            if msg == 0x0010:  # WM_CLOSE
                from graceful_shutdown import request_graceful_shutdown
                request_graceful_shutdown("WM_CLOSE")
                return 0
            if msg == 0x0011:  # WM_QUERYENDSESSION
                from graceful_shutdown import request_graceful_shutdown
                request_graceful_shutdown("WM_QUERYENDSESSION")
                return 0
            if msg == 0x0014:  # WM_ERASEBKGND
                return 1
            return u32.DefWindowProcW(hwnd, msg, wparam, lparam)

        _LAYERED_WNDPROC = WNDPROC(_wndproc)
        wc = _WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(_WNDCLASSEXW)
        wc.style = 0
        wc.lpfnWndProc = ctypes.cast(_LAYERED_WNDPROC, ctypes.c_void_p).value
        wc.hInstance = hinst
        wc.lpszClassName = cls_name
        u32.RegisterClassExW.argtypes = (ctypes.POINTER(_WNDCLASSEXW),)
        u32.RegisterClassExW.restype = wintypes.ATOM
        u32.RegisterClassExW(ctypes.byref(wc))
        _LAYERED_CLASS_REGISTERED = True

    u32.CreateWindowExW.argtypes = (
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
    )
    u32.CreateWindowExW.restype = wintypes.HWND
    # WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW
    ex_style = 0x080800A8
    # WS_POPUP | WS_VISIBLE | WS_DISABLED
    style = 0x98000000
    hwnd = u32.CreateWindowExW(ex_style, cls_name, "RagnalokOverlay", style, 0, 0, 1, 1, None, None, hinst, None)
    if not hwnd:
        raise ctypes.WinError(ctypes.get_last_error())
    u32.ShowWindow(hwnd, 8)  # SW_SHOWNA
    return hwnd


class GdiPlusLayeredSurface:
    """Backbuffer 32-bit ARGB double-buffered em GDI+ com envio atômico via UpdateLayeredWindow."""

    def __init__(self, hwnd: int):
        self.hwnd = int(hwnd)
        self.gdi32, self.gdip = _init_gdiplus()
        self.width = 0
        self.height = 0
        self.vp_x = 0
        self.vp_y = 0
        self._hdc_screen = u32.GetDC(None)
        self._hdc_mem = self.gdi32.CreateCompatibleDC(self._hdc_screen)
        self._hbmp = None
        self._old_bmp = None
        self._bits = ctypes.c_void_p()
        self._graphics = None
        self._pens: dict[tuple, int] = {}
        self._brushes: dict[int, int] = {}
        self._fonts: dict[tuple, int] = {}
        self._families: dict[str, int] = {}
        self._formats: dict[int, int] = {}
        self._blend = _BLENDFUNCTION(0, 0, 255, 1)  # AC_SRC_OVER, AC_SRC_ALPHA
        self._last_ulw_err_ts = 0.0

    def _ensure_surface(self, width: int, height: int):
        w = max(1, int(width))
        h = max(1, int(height))
        if w == self.width and h == self.height and self._hbmp is not None:
            return
        if self._graphics is not None:
            self.gdip.GdipDeleteGraphics(self._graphics)
            self._graphics = None
        if self._hbmp is not None:
            if self._old_bmp is not None:
                self.gdi32.SelectObject(self._hdc_mem, self._old_bmp)
                self._old_bmp = None
            self.gdi32.DeleteObject(self._hbmp)
            self._hbmp = None

        bmi = _BITMAPINFO()
        bmi.bmiHeader.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
        bmi.bmiHeader.biWidth = w
        bmi.bmiHeader.biHeight = -h  # top-down DIB
        bmi.bmiHeader.biPlanes = 1
        bmi.bmiHeader.biBitCount = 32
        bmi.bmiHeader.biCompression = 0  # BI_RGB
        bits = ctypes.c_void_p()
        hbmp = self.gdi32.CreateDIBSection(self._hdc_mem, ctypes.byref(bmi), 0, ctypes.byref(bits), None, 0)
        if not hbmp:
            raise ctypes.WinError(ctypes.get_last_error())
        self._hbmp = hbmp
        self._bits = bits
        self._old_bmp = self.gdi32.SelectObject(self._hdc_mem, hbmp)
        self.width = w
        self.height = h

        gfx = ctypes.c_void_p()
        self.gdip.GdipCreateFromHDC(self._hdc_mem, ctypes.byref(gfx))
        self.gdip.GdipSetSmoothingMode(gfx, 4)        # SmoothingModeAntiAlias
        self.gdip.GdipSetTextRenderingHint(gfx, 4)    # TextRenderingHintAntiAliasGridFit
        self.gdip.GdipSetCompositingMode(gfx, 0)      # CompositingModeSourceOver
        self._graphics = gfx.value

    def begin_frame(self, vp_x: int = 0, vp_y: int = 0, width: int | None = None, height: int | None = None):
        self.vp_x = int(vp_x)
        self.vp_y = int(vp_y)
        if width is not None and height is not None:
            self._ensure_surface(width, height)
        if self._bits and self.width > 0 and self.height > 0:
            ctypes.memset(self._bits, 0, self.width * self.height * 4)

    def end_frame(self):
        if not self._graphics or self.width <= 0 or self.height <= 0:
            return
        pt_dst = wintypes.POINT(self.vp_x, self.vp_y)
        size = _SIZE(self.width, self.height)
        pt_src = wintypes.POINT(0, 0)
        ok = u32.UpdateLayeredWindow(
            self.hwnd, self._hdc_screen, ctypes.byref(pt_dst), ctypes.byref(size),
            self._hdc_mem, ctypes.byref(pt_src), 0, ctypes.byref(self._blend), 2,  # ULW_ALPHA
        )
        if not ok:
            now = time.monotonic()
            if now - self._last_ulw_err_ts >= 5.0:
                self._last_ulw_err_ts = now
                err = ctypes.get_last_error()
                print(
                    f"[OverlayGDI] UpdateLayeredWindow falhou err={err} hwnd={self.hwnd} "
                    f"pos=({self.vp_x},{self.vp_y}) size=({self.width}x{self.height})",
                    flush=True,
                )

    def hide_all(self):
        if self._bits and self.width > 0 and self.height > 0:
            ctypes.memset(self._bits, 0, self.width * self.height * 4)
            self.end_frame()

    def _get_pen(self, argb: int, width: float = 1.5, dashed: bool = False):
        key = (argb, round(float(width), 2), bool(dashed))
        pen = self._pens.get(key)
        if pen is None:
            p = ctypes.c_void_p()
            self.gdip.GdipCreatePen1(argb, float(width), 2, ctypes.byref(p))
            if dashed:
                self.gdip.GdipSetPenDashStyle(p.value, 1)
            pen = p.value
            self._pens[key] = pen
        return pen

    def _get_brush(self, argb: int):
        brush = self._brushes.get(argb)
        if brush is None:
            b = ctypes.c_void_p()
            self.gdip.GdipCreateSolidFill(argb, ctypes.byref(b))
            brush = b.value
            self._brushes[argb] = brush
        return brush

    def _get_font(self, family_name: str = "Segoe UI", size_px: float = 11.0, bold: bool = True):
        key = (family_name, round(float(size_px), 1), bool(bold))
        font = self._fonts.get(key)
        if font is None:
            fam = self._families.get(family_name)
            if fam is None:
                f = ctypes.c_void_p()
                if self.gdip.GdipCreateFontFamilyFromName(family_name, None, ctypes.byref(f)) != 0:
                    self.gdip.GdipCreateFontFamilyFromName("Arial", None, ctypes.byref(f))
                fam = f.value
                self._families[family_name] = fam
            fnt = ctypes.c_void_p()
            self.gdip.GdipCreateFont(fam, float(size_px), 1 if bold else 0, 2, ctypes.byref(fnt))
            font = fnt.value
            self._fonts[key] = font
        return font

    def _get_format(self, align: int = 1):
        fmt = self._formats.get(align)
        if fmt is None:
            sf = ctypes.c_void_p()
            self.gdip.GdipCreateStringFormat(0, 0, ctypes.byref(sf))
            self.gdip.GdipSetStringFormatAlign(sf.value, align)
            self.gdip.GdipSetStringFormatLineAlign(sf.value, 1)
            fmt = sf.value
            self._formats[align] = fmt
        return fmt

    def draw_line(self, points, color: str | int, width: float = 1.5, dashed: bool = False):
        if not self._graphics or len(points) < 2:
            return
        pen = self._get_pen(_parse_argb(color), width, dashed)
        if len(points) == 2:
            (x1, y1), (x2, y2) = points
            self.gdip.GdipDrawLine(self._graphics, pen, float(x1), float(y1), float(x2), float(y2))
            return
        arr = (_POINTF * len(points))(*(_POINTF(float(x), float(y)) for x, y in points))
        self.gdip.GdipDrawLines(self._graphics, pen, arr, len(points))

    def draw_polygon(self, points, outline=None, fill=None, width: float = 1.5, dashed: bool = False):
        if not self._graphics or len(points) < 3:
            return
        arr = (_POINTF * len(points))(*(_POINTF(float(x), float(y)) for x, y in points))
        if fill:
            self.gdip.GdipFillPolygon(self._graphics, self._get_brush(_parse_argb(fill)), arr, len(points), 0)
        if outline:
            self.gdip.GdipDrawPolygon(self._graphics, self._get_pen(_parse_argb(outline), width, dashed), arr, len(points))

    def draw_rect(self, x1: float, y1: float, x2: float, y2: float, outline=None, fill=None, width: float = 1.0, dashed: bool = False):
        if not self._graphics:
            return
        rx, ry = min(x1, x2), min(y1, y2)
        rw, rh = max(1.0, abs(x2 - x1)), max(1.0, abs(y2 - y1))
        if fill:
            self.gdip.GdipFillRectangle(self._graphics, self._get_brush(_parse_argb(fill)), float(rx), float(ry), float(rw), float(rh))
        if outline:
            self.gdip.GdipDrawRectangle(self._graphics, self._get_pen(_parse_argb(outline), width, dashed), float(rx), float(ry), float(rw), float(rh))

    def draw_oval(self, x1: float, y1: float, x2: float, y2: float, outline=None, fill=None, width: float = 1.5, dashed: bool = False):
        if not self._graphics:
            return
        rx, ry = min(x1, x2), min(y1, y2)
        rw, rh = max(1.0, abs(x2 - x1)), max(1.0, abs(y2 - y1))
        if fill:
            self.gdip.GdipFillEllipse(self._graphics, self._get_brush(_parse_argb(fill)), float(rx), float(ry), float(rw), float(rh))
        if outline:
            self.gdip.GdipDrawEllipse(self._graphics, self._get_pen(_parse_argb(outline), width, dashed), float(rx), float(ry), float(rw), float(rh))

    def measure_text(self, text: str, font_size: float = 11.0, bold: bool = True) -> tuple[float, float]:
        if not self._graphics or not text:
            return (0.0, 0.0)
        font = self._get_font("Segoe UI", font_size, bold)
        fmt = self._get_format(0)
        layout = _RECTF(0.0, 0.0, float(max(400, self.width)), float(max(200, self.height)))
        bbox = _RECTF()
        self.gdip.GdipMeasureString(self._graphics, text, len(text), font, ctypes.byref(layout), fmt, ctypes.byref(bbox), None, None)
        return max(4.0, bbox.width), max(10.0, bbox.height)

    def draw_text(self, x: float, y: float, text: str, color: str | int, *,
                  font_size: float = 11.0, bold: bool = True, align: str = "center", shadow: bool = True):
        if not self._graphics or not text:
            return
        font = self._get_font("Segoe UI", font_size, bold)
        align_code = {"nw": 0, "w": 0, "left": 0, "center": 1, "e": 2, "right": 2}.get(align, 1)
        fmt = self._get_format(align_code)
        tw, th = self.measure_text(text, font_size, bold)
        if align_code == 0:
            rx = float(x)
        elif align_code == 2:
            rx = float(x) - tw - 4.0
        else:
            rx = float(x) - (tw + 8.0) * 0.5
        ry = float(y) - th * 0.5 if align in ("center", "w", "e") else float(y)
        rect = _RECTF(rx, ry, tw + 8.0, th + 4.0)
        if shadow:
            shadow_brush = self._get_brush(0xE6050810)
            for ox, oy in ((-1.0, 0.0), (1.0, 0.0), (0.0, -1.0), (0.0, 1.0), (1.0, 1.0)):
                srect = _RECTF(rx + ox, ry + oy, tw + 8.0, th + 4.0)
                self.gdip.GdipDrawString(self._graphics, text, len(text), font, ctypes.byref(srect), fmt, shadow_brush)
        fg_brush = self._get_brush(_parse_argb(color))
        self.gdip.GdipDrawString(self._graphics, text, len(text), font, ctypes.byref(rect), fmt, fg_brush)

    def close(self):
        try:
            for p in self._pens.values():
                self.gdip.GdipDeletePen(p)
            for b in self._brushes.values():
                self.gdip.GdipDeleteBrush(b)
            for f in self._fonts.values():
                self.gdip.GdipDeleteFont(f)
            for fam in self._families.values():
                self.gdip.GdipDeleteFontFamily(fam)
            for fmt in self._formats.values():
                self.gdip.GdipDeleteStringFormat(fmt)
            self._pens.clear()
            self._brushes.clear()
            self._fonts.clear()
            self._families.clear()
            self._formats.clear()
            if self._graphics is not None:
                self.gdip.GdipDeleteGraphics(self._graphics)
                self._graphics = None
            if self._hbmp is not None:
                if self._old_bmp is not None:
                    self.gdi32.SelectObject(self._hdc_mem, self._old_bmp)
                    self._old_bmp = None
                self.gdi32.DeleteObject(self._hbmp)
                self._hbmp = None
            if self._hdc_mem:
                self.gdi32.DeleteDC(self._hdc_mem)
                self._hdc_mem = None
            if self._hdc_screen:
                u32.ReleaseDC(None, self._hdc_screen)
                self._hdc_screen = None
        except Exception:
            pass


class CanvasPool:
    """Wrapper compatível sobre GdiPlusLayeredSurface para renderização 60Hz sem tk.Canvas."""

    def __init__(self, surface: GdiPlusLayeredSurface):
        self.surface = surface
        self._vp = (0, 0, 1, 1)

    def set_viewport(self, viewport):
        if viewport:
            self._vp = tuple(int(v) for v in viewport)

    def begin_frame(self):
        self.surface.begin_frame(*self._vp)

    def end_frame(self):
        self.surface.end_frame()

    def hide_all(self):
        self.surface.hide_all()

    def get_rect(self, x1, y1, x2, y2, **kwargs):
        self.surface.draw_rect(
            x1, y1, x2, y2,
            outline=kwargs.get("outline") or None,
            fill=kwargs.get("fill") or None,
            width=kwargs.get("width", 1.0),
            dashed=bool(kwargs.get("dash")),
        )

    def get_oval(self, x1, y1, x2, y2, **kwargs):
        self.surface.draw_oval(
            x1, y1, x2, y2,
            outline=kwargs.get("outline") or None,
            fill=kwargs.get("fill") or None,
            width=kwargs.get("width", 1.5),
            dashed=bool(kwargs.get("dash")),
        )

    def get_line(self, *coords, **kwargs):
        pts = [(coords[i], coords[i + 1]) for i in range(0, len(coords) - 1, 2)]
        self.surface.draw_line(
            pts,
            kwargs.get("fill") or "#FFFFFF",
            width=kwargs.get("width", 1.5),
            dashed=bool(kwargs.get("dash")),
        )

    def get_polygon(self, points, **kwargs):
        self.surface.draw_polygon(
            points,
            outline=kwargs.get("outline") or None,
            fill=kwargs.get("fill") or None,
            width=kwargs.get("width", 1.5),
            dashed=bool(kwargs.get("dash")),
        )

    def get_text(self, x, y, **kwargs):
        text = str(kwargs.get("text", ""))
        font_spec = kwargs.get("font", ("Segoe UI", 9, "bold"))
        fsize = abs(int(font_spec[1])) * 1.25 if len(font_spec) > 1 else 11.0
        bold = "bold" in str(font_spec[2]).lower() if len(font_spec) > 2 else True
        self.surface.draw_text(
            x, y, text, kwargs.get("fill") or "#FFFFFF",
            font_size=fsize, bold=bold, align=kwargs.get("anchor", "center"),
        )



class OverlayGdiMixin:
    """Mixin com projeção de câmera e rotinas de renderização GDI/Canvas."""

    def _position_render_window(self, viewport):
        if viewport is not None and getattr(self, "_pin_render_suspended", False):
            return False
        previous = self._render_layout
        if viewport is None:
            self._pin_debug_drawn = None
            if previous[4]:
                # SWP_HIDEWINDOW | SWP_NOACTIVATE | SWP_NOZORDER | SWP_NOMOVE | SWP_NOSIZE
                if not self.user32.SetWindowPos(self.handle, None, 0, 0, 0, 0, 0x0097):
                    return False
                self._render_layout = (*previous[:4], False)
                self.canvas_pool.hide_all()
            return True

        if int(viewport[2]) <= 0 or int(viewport[3]) <= 0:
            return False
        layout = (*viewport, True)
        now = time.monotonic()
        check_topmost = now >= getattr(self, "_render_topmost_check_at", 0.0)
        if check_topmost:
            self._render_topmost_check_at = now + 0.4
        restack = (self._hud_restack_render or not previous[4]
                   or (check_topmost and not u32.GetWindowLongW(self.handle, -20) & 0x0008))  # WS_EX_TOPMOST
        if layout == previous and not restack:
            return True
        flags = 0x0010 if restack else 0x0014  # SWP_NOACTIVATE, opcionalmente SWP_NOZORDER
        if not previous[4]:
            flags |= 0x0040  # SWP_SHOWWINDOW
        if layout[:4] == previous[:4]:
            flags |= 0x0003  # SWP_NOMOVE | SWP_NOSIZE
        insert_after = wintypes.HWND(-1) if restack else None
        if not self.user32.SetWindowPos(self.handle, insert_after, *viewport, flags):
            return False
        if not previous[4]:
            self.user32.ShowWindow(self.handle, 8)  # SW_SHOWNA
        self._render_layout = layout
        self._hud_restack_render = False
        if restack:
            self._hud_panel._hud_restack = True
            self._hud_drawer._hud_restack = True
        return True

    def _overlay_active_target(self, snapshot, player_cell, now):
        if not (self._hud_can_run() or self._kafra_cycle):
            return None
        if self._survival_state == SURVIVAL_RETREAT:
            return self._last_retreat_target or (self.active_nav_path[-1] if self.active_nav_path else None)
        objects = {item.key: item for item in snapshot.objects}
        cycle = self._kafra_cycle
        if cycle and cycle["phase"] in ("store", "closing"):
            return None
        if cycle and cycle["phase"] in ("approach", "dialog", "opening") and cycle["city"] == snapshot.map:
            goal = self.nav_goal
            return (objects.get(f"npc:{cycle.get('npc')}")
                    or (goal[1:3] if goal and goal[0] == snapshot.map else cycle["position"]))

        selection = self._pending_hud_interaction
        if selection:
            (kind, aid), _, target_map, _ = selection
            target_key = f"{kind}:{aid}"
        elif self._hud_npc_line_target and now < self._hud_npc_line_target[2]:
            target_key, target_map, _ = self._hud_npc_line_target
        else:
            target_map = None
        if target_map is not None and target_map == snapshot.map:
            if item := objects.get(target_key):
                return item

        route = self.patrol_target_route
        if (route and route[0].lower().removesuffix(".gat").removesuffix(".rsw") == snapshot.map
                and isinstance(route[3], int)):
            if item := (objects.get(f"npc:{route[3]}") or objects.get(f"warp:{route[3]}")):
                return item

        travelling = self._has_hud_travel() or bool(cycle)
        if not travelling and getattr(self, "_net_farm_controller", None) is not None:
            try:
                nf = self._net_farm_controller.get_status()
            except Exception:
                nf = None
            if nf and nf.get("target_id") is not None:
                nf_tid = nf["target_id"]
                nf_st = nf.get("state")
                if nf_st == "COMBAT" and (item := objects.get(f"mob:{nf_tid}")):
                    return item
                if nf_st == "LOOT" and (item := objects.get(f"drop:{nf_tid}")):
                    return item
        if not travelling and (self.auto_farm or self.auto_loot):
            world = getattr(self.feed, "world", None)
            combat_gid = getattr(world, "locked_combat_mob_gid", None) or self.locked_combat_mob_gid
            focused = (self._engage_state["kind"], self._engage_state["gid"]) if self._engage_state else (self._engagement["key"] if self._engagement else None)
            for key in (focused, ("drop", self._locked_drop_gid), ("mob", combat_gid), ("mob", self._locked_mob_gid)):
                if key:
                    item = objects.get(f"{key[0]}:{key[1]}")
                    if item and item.ownership != "LOCKED":
                        return item
            if world and world.map == snapshot.map and any(item.kind == "drop" for item in snapshot.objects):
                with world.lock:
                    entities = tuple(world.entity_items())
                for _, _, gid, _ in self._eligible_drops(snapshot, player_cell, entities, now):
                    if item := objects.get(f"drop:{gid}"):
                        return item

        if not travelling and not self.auto_patrol:
            return None
        if getattr(self, "_current_patrol_sub_step", None) and self.auto_patrol:
            return self._current_patrol_sub_step
        if self._last_patrol_click_target and (self.current_patrol_path or travelling):
            return self._last_patrol_click_target[3:5]
        if self.current_patrol_path and getattr(snapshot.player, "is_moving", False):
            return snapshot.player.target
        for goal in (self.nav_goal, route):
            if goal and goal[0].lower().removesuffix(".gat").removesuffix(".rsw") == snapshot.map:
                return goal[1:3]
        if self.current_waypoint:
            return self.current_waypoint
        if self.travel_plan:
            steps = self.travel_plan["steps"]
            index = self.travel_plan["step_idx"]
            if index < len(steps):
                step = steps[index]
                if step.get("from_map") == snapshot.map:
                    return step["wx"], step["wy"]
                if step.get("from_city") == snapshot.map:
                    return step["kafra_pos"]
        return None

    def _player_overlay_status(self, player):
        world = getattr(self.feed, "world", None)
        if getattr(world, "player_is_dead", False):
            return ("Ressuscitando" if self._respawn_started else "Derrotado"), "#f87171"
        if cycle := self._kafra_cycle:
            if cycle["phase"] == "return":
                return "Voltando da Kafra", "#fbbf24"
            if cycle["phase"] in ("travel", "approach"):
                return "Indo à Kafra", "#fbbf24"
            return "Guardando itens", "#fbbf24"
        if self._hud_can_run():
            if self._survival_state == SURVIVAL_RETREAT:
                return "Fugindo", "#f87171"
            if self._survival_state == SURVIVAL_RECOVER:
                return "Recuperando HP", "#4ade80"
            if self._survival_state == SURVIVAL_RETURN:
                return "Voltando ao farm", "#4ade80"
            if self.travel_plan:
                return f"Viagem: {self.travel_plan['target_map']}", "#a78bfa"
            if self._has_hud_travel():
                return "Em deslocamento", "#a78bfa"
            if self._pending_hud_interaction or self._hud_npc_line_target:
                target = self._hud_npc_line_target
                if self._pending_hud_interaction or time.monotonic() < target[2]:
                    return "Interagindo", "#a78bfa"
            if getattr(self, "_net_farm_controller", None) is not None:
                try:
                    nf = self._net_farm_controller.get_status()
                except Exception:
                    nf = {}
                nf_mode = nf.get("mode")
                nf_sub = nf.get("substate") or nf.get("state")
                nf_state = nf.get("state")
                if nf_mode == "GOTO" or nf_state in ("NAV", "NAVIGATING"):
                    tc = nf.get("goto_target") or nf.get("target_cell")
                    if tc and len(tc) >= 2:
                        return f"GOTO ({tc[0]}, {tc[1]})", "#fbbf24"
                    return "GOTO", "#fbbf24"
                if nf_mode == "RETURNING" or nf_state in ("RETURN_MAP", "RETURNING"):
                    rmap = nf.get("return_map")
                    return (f"Retornando para {rmap}" if rmap else "Retornando"), "#4ade80"
                if nf_state == "KAFRA_STORAGE" or nf_mode == "KAFRA":
                    return f"KAFRA ({nf_sub or 'KAFRA'})", "#38bdf8"
                if nf_state == "DEAD":
                    return "DEAD", "#f87171"
                if nf_state == "FLEE":
                    return "FLEE", "#facc15"
                if nf_state == "REST":
                    return "REST", "#a78bfa"
                if nf_mode == "FARM" or nf_state in ("COMBAT", "LOOT", "PATROL", "EXPLORE"):
                    return f"FARM ({nf_sub or 'WALKING'})", "#4ade80"
                if nf_mode in ("IDLE", "PAUSED") or nf_state in ("IDLE", "PAUSED"):
                    return "IDLE", "#94a3b8"
            if engagement := self._engagement:
                kind = engagement["key"][0]
                phase = engagement["phase"]
                if phase == "reposition":
                    return "Reposicionando", "#fbbf24"
                if phase == "approach":
                    return ("Indo ao item" if kind == "drop" else "Aproximando do monstro"), "#fbbf24"
                if kind == "drop":
                    return "Coletando", "#fbbf24"
                return "Lutando", "#fb923c"
            if self.auto_patrol and (self.current_patrol_path or self._last_patrol_click_target):
                return "Patrulhando", "#38bdf8"
        if player.is_moving:
            return "Caminhando", "#cbd5e1"
        return None

    def _draw_overlay_routes(self, snapshot, width, height):
        camera = getattr(self.feed, "camera", None)
        player = snapshot.player
        if camera is None or player is None or not snapshot.map:
            return

        moment = snapshot.frame_time or time.perf_counter()
        player_cell = snapshot.player_cell or player.cell(moment)
        if not all(value is not None and math.isfinite(value) for value in player_cell):
            return

        height_fn = flat_height
        gat = None
        terrain = getattr(self.feed, "terrain", None)
        if terrain:
            try:
                gat = terrain.for_map(snapshot.map)
            except (OSError, ValueError):
                gat = None
            if gat:
                height_fn = gat.get_elevation
        cam_pos = getattr(self.feed, "_cam", None) or player_cell
        project = getattr(snapshot, "projector", None) or camera.projector(snapshot.viewport, cam_pos, height_fn)
        if not callable(project):
            return None

        def pixels(cell, z=0.0):
            if not callable(project):
                return None
            result = project(*cell, z)
            if result is None or not all(math.isfinite(value) for value in result):
                return None
            u, v = result
            return u * width, v * height

        if self._show_warps.get():
            allowed = self._travel_allowed_portal or self._patrol_portal_goal(snapshot.map)
            now_mono = time.monotonic()
            cache = getattr(self, "_portal_boxes_draw_cache", None)
            if cache and cache[0] == (snapshot.map, allowed) and now_mono < cache[1]:
                boxes_iter = cache[2]
            else:
                portals = self._visible_portal_cells(snapshot.map) | self._registered_portal_cells(snapshot.map)
                boxes_iter = tuple(self._portal_boxes(snapshot.map, gat, portals, allowed).values())
                self._portal_boxes_draw_cache = ((snapshot.map, allowed), now_mono + 0.25, boxes_iter)
            for left, bottom, right, top in boxes_iter:
                if not (left - 28 <= player_cell[0] <= right + 28 and bottom - 28 <= player_cell[1] <= top + 28):
                    continue
                if gat:
                    left, bottom = max(left, 0), max(bottom, 0)
                    right, top = min(right, gat.width - 1), min(top, gat.height - 1)
                if left > right or bottom > top:
                    continue
                corners = [(left - .5, bottom - .5), (right + .5, bottom - .5),
                           (right + .5, top + .5), (left - .5, top + .5)]
                outline = [pixels(cell, 0.5) for cell in corners + corners[:1]]
                if all(outline):
                    self.canvas_pool.get_line(*(value for point in outline for value in point),
                                              fill="#ff6347", width=2, dash=(5, 4))

        if self._show_routes.get():
            retreating = self._survival_state == SURVIVAL_RETREAT
            running = self._hud_can_run() or bool(self._kafra_cycle)
            same_map = not self.last or self.last.map == snapshot.map
            nf_state = None
            nf_path = None
            if running and same_map and getattr(self, "_net_farm_controller", None) is not None:
                try:
                    nf_status = self._net_farm_controller.get_status()
                    nf_state = nf_status.get("state")
                    nf_path = nf_status.get("path") or None
                except Exception:
                    nf_state = None
                    nf_path = None
            path = (nf_path or self.active_nav_path or self.current_patrol_path) if running and same_map else None
            nf_colors = {
                "KAFRA_STORAGE": "#38bdf8",
                "FLEE": "#facc15",
                "REST": "#a78bfa",
                "COMBAT": "#fb923c",
                "LOOT": "#4ade80",
                "PATROL": "#38bdf8",
                "EXPLORE": "#38bdf8",
                "NAVIGATING": "#a78bfa",
                "RETURNING": "#4ade80",
                "RETURN_MAP": "#4ade80",
                "IDLE": "#94a3b8",
                "DEAD": "#f87171",
            }
            if retreating:
                color = "#f87171"
            elif nf_state in nf_colors:
                color = nf_colors[nf_state]
            else:
                color = self.active_nav_color if path else "#38bdf8"
            if path:
                closest = min(range(len(path)), key=lambda index: math.dist(player_cell, path[index]))
                distance = math.dist(player_cell, path[closest])
                if distance <= 2.5:
                    path = path[closest + (distance <= 0.35):]
                else:
                    path = None
            if not path and player.is_moving:
                path = [cell for _, end, _, cell in player.segments if end > moment] or [player.target]
            target = self._overlay_active_target(snapshot, player_cell, time.monotonic())
            self._draw_player_route(path, target, player_cell, pixels, width, height, color,
                                    preserve_color=(nf_state in nf_colors))

        if (self._locked_farm_target_id is not None
                and self._active_splash_gid == self._locked_farm_target_id
                and time.monotonic() < self._active_splash_until):
            splash_mob = getattr(self.feed, "world", None)
            splash_mob = splash_mob.entity("mob", self._locked_farm_target_id) if splash_mob else None
            if splash_mob is not None:
                tx, ty = splash_mob.track.cell(moment)
                corners = [(tx - 1.5, ty - 1.5), (tx + 1.5, ty - 1.5),
                           (tx + 1.5, ty + 1.5), (tx - 1.5, ty + 1.5)]
                outline = [pixels(cell, 0.5) for cell in corners + corners[:1]]
                if all(outline):
                    self.canvas_pool.get_line(*(value for point in outline for value in point),
                                              fill="#f59e0b", width=2, dash=(4, 3))

        if status := self._player_overlay_status(player):
            label, color = status
            point = pixels(player_cell, 15.0)
            if point and 0 <= point[0] < width and 0 <= point[1] < height:
                return float(point[0]), max(12.0, float(point[1]) - 10.0), label, color

    def _draw_player_route(self, path, target, player_cell, pixels, width, height, color, *, preserve_color=False):
        if path:
            coords = []
            for cell in (player_cell, *path):
                point = pixels(cell)
                if point is None:
                    break
                x, y = point
                coords.extend((max(-2 * width, min(3 * width, x)),
                               max(-2 * height, min(3 * height, y))))
            if len(coords) >= 4:
                self.canvas_pool.get_line(*coords, fill=color, width=2,
                                          dash=(6, 4) if self._minimap_goal else ())
        if isinstance(target, ScreenObject):
            end = target.u * width, target.v * height
            if not preserve_color:
                color = {"mob": "#fb923c", "drop": "#fbbf24"}.get(target.kind, color)
        else:
            end = pixels(target or path[-1]) if target or path else None
        if end is None or not all(math.isfinite(value) for value in end):
            return
        x, y = end
        if not path and 0 <= x < width and 0 <= y < height:
            if start := pixels(player_cell):
                self.canvas_pool.get_line(*start, x, y, fill=color, width=2, dash=())
        if 0 <= x < width and 0 <= y < height:
            if not isinstance(target, ScreenObject):
                self.canvas_pool.get_oval(x - 7, y - 7, x + 7, y + 7, outline=color, width=2, fill="", dash=())
                if self._minimap_goal:
                    gx, gy = self._minimap_goal[1], self._minimap_goal[2]
                    self.canvas_pool.get_oval(x - 11, y - 11, x + 11, y + 11, outline="#A78BFA", width=1, fill="", dash=(3, 2))
                    self.canvas_pool.get_text(x, y - 16, text=f"MiniMap ({gx}, {gy})", fill="#DDD6FE", font=("Segoe UI", 9, "bold"))

    def _project_ground_polygon(self, project, fx, fy, radius_cells, width, height, *, segments=12, z_off=0.05):
        """Projeta um polígono 3D plano no terreno (.gat) ao redor do pé da entidade."""
        if project is None or not (math.isfinite(fx) and math.isfinite(fy)):
            return None
        pts = []
        step = (2.0 * math.pi) / segments
        for i in range(segments):
            ang = i * step
            res = project(fx + math.cos(ang) * radius_cells, fy + math.sin(ang) * radius_cells, z_off)
            if res is None or not all(math.isfinite(v) for v in res):
                return None
            pts.append((res[0] * width, res[1] * height))
        return pts

    def _draw_neon_3d_box(
        self, surf, project, fx, fy, radius_cells, height_cells,
        outer_color, inner_color, width, height, *,
        segments=4, outer_width=4.0, inner_width=1.4, fill_color=None,
    ):
        """Renderiza um prisma/caixa 3D wireframe com efeito neon em dois passes (brilho externo + núcleo)."""
        base_pts = self._project_ground_polygon(
            project, fx, fy, radius_cells, width, height, segments=segments, z_off=0.05,
        )
        top_pts = self._project_ground_polygon(
            project, fx, fy, radius_cells, width, height, segments=segments, z_off=0.05 + height_cells,
        )
        if not base_pts:
            return False
        if fill_color:
            surf.draw_polygon(base_pts, outline=None, fill=fill_color)
        # Pass 1: brilho externo semi-transparente
        surf.draw_polygon(base_pts, outline=outer_color, width=outer_width)
        if top_pts and len(top_pts) == len(base_pts):
            surf.draw_polygon(top_pts, outline=outer_color, width=outer_width)
            for b_pt, t_pt in zip(base_pts, top_pts):
                surf.draw_line((b_pt, t_pt), outer_color, width=outer_width)
        # Pass 2: núcleo neon brilhante
        surf.draw_polygon(base_pts, outline=inner_color, width=inner_width)
        if top_pts and len(top_pts) == len(base_pts):
            surf.draw_polygon(top_pts, outline=inner_color, width=inner_width)
            for b_pt, t_pt in zip(base_pts, top_pts):
                surf.draw_line((b_pt, t_pt), inner_color, width=inner_width)
        return True

    def _build_frame_projector(self, snapshot):
        camera = getattr(self.feed, "camera", None)
        player = getattr(snapshot, "player", None)
        if camera is None or player is None or not getattr(snapshot, "map", None):
            return None, None
        moment = snapshot.frame_time or time.perf_counter()
        player_cell = snapshot.player_cell or player.cell(moment)
        if not all(v is not None and math.isfinite(v) for v in player_cell):
            return None, None
        if getattr(snapshot, "projector", None) is not None:
            return snapshot.projector, player_cell
        height_fn = flat_height
        terrain = getattr(self.feed, "terrain", None)
        if terrain:
            try:
                gat = terrain.for_map(snapshot.map)
                if gat:
                    height_fn = gat.get_elevation
            except (OSError, ValueError):
                pass
        cam_pos = getattr(self.feed, "_cam", None) or player_cell
        return camera.projector(snapshot.viewport, cam_pos, height_fn), player_cell

    def _draw_overlay_label(self, width, height, occupied, x, y, label, color, *,
                            font_size=8, padding=(4, 2), outline=None, fixed=False, border_width=1.0,
                            cache_key=None, seen_label_keys=None):
        margin, gap = 2, 3
        pad_x, pad_y = padding
        surf = getattr(self.canvas_pool, "surface", None)
        if surf is None:
            return
        fsize_px = max(9.0, float(font_size) * 1.25)
        tw, th = surf.measure_text(label, font_size=fsize_px, bold=True)
        box_width = tw + 2 * pad_x + 4
        box_height = th + 2 * pad_y
        max_left, max_top = width - margin - box_width, height - margin - box_height
        if max_left < margin or max_top < margin:
            return
        wanted_left = max(margin, min(x - box_width * 0.5, max_left))
        wanted_top = max(margin, min(y - box_height * 0.5, max_top))

        def nearest_free_top(left):
            first = margin
            candidates = []
            for top, bottom, other_left, other_right in occupied:
                if left + box_width + gap <= other_left or other_right + gap <= left:
                    continue
                last = top - gap - box_height
                if first <= last:
                    candidates.append(max(first, min(wanted_top, last)))
                first = max(first, bottom + gap)
            if first <= max_top:
                candidates.append(max(first, wanted_top))
            return min(candidates, key=lambda top: abs(top - wanted_top), default=None)

        if fixed:
            left, top = x - box_width * 0.5, y - box_height * 0.5
        else:
            left = wanted_left
            top = nearest_free_top(left)
            if top is None:
                side_positions = {margin, max_left}
                for _, _, other_left, other_right in occupied:
                    side_positions.add(other_left - gap - box_width)
                    side_positions.add(other_right + gap)
                for left in sorted(side_positions, key=lambda pos: (abs(pos - wanted_left), pos)):
                    if not margin <= left <= max_left:
                        continue
                    top = nearest_free_top(left)
                    if top is not None:
                        break
            if top is None:
                return

        if cache_key:
            cache = getattr(self, "_label_pos_cache", None)
            if cache is None:
                cache = {}
                self._label_pos_cache = cache
            if seen_label_keys is not None:
                seen_label_keys.add(cache_key)
            prev = cache.get(cache_key)
            if prev is not None and math.hypot(left - prev[0], top - prev[1]) <= 0.75:
                left, top = prev
            else:
                cache[cache_key] = (left, top)

        right, bottom = left + box_width, top + box_height
        insort(occupied, (top, bottom, left, right))
        surf.draw_rect(left, top, right, bottom, outline=outline or color, fill="#CC0B1120", width=border_width)
        surf.draw_text((left + right) * 0.5, (top + bottom) * 0.5, label, color,
                       font_size=fsize_px, bold=True, align="center", shadow=True)

    def _pin_debug_frame(self, viewport, now):
        if not viewport:
            return None
        cycle = self._kafra_cycle
        probe = getattr(self, "_pin_click_probe", None)
        opening = cycle and cycle["phase"] == "opening"
        probe_status = getattr(self, "_pin_probe_status", None)
        if probe and (seq := probe.get("pin_seq")) and seq["viewport"] == viewport:
            status = f"Teste de senha · {seq['step']}/{len(seq['pin'])}"
            return seq["rect"], seq["buttons"], seq["ok"], probe.get("pin_debug_aim"), status
        status = probe_status or ("Kafra aguardando a senha" if opening else "Só leitura")
        rect = None
        if opening and (seen := cycle.get("pin_debug_rect")):
            seen_viewport, seen_rect, seen_at = seen
            if seen_viewport == viewport and now - seen_at < 0.6:
                rect = seen_rect
                if seq := cycle.get("pin_seq"):
                    status = probe_status or f"Kafra · Campo Senha {seq['step']}/{len(seq['pin'])}"
                    active = getattr(self, "_pin_click_probe", None) or cycle
                    return rect, seq["buttons"], seq["ok"], active.get("pin_debug_aim"), status

        self._schedule_pin_overlay_check(viewport, now, debug=True)
        if scanned := getattr(self, "_pin_debug_scan", None):
            seen_viewport, seen_rect, buttons, ok = scanned
            if seen_viewport == viewport and (rect is None or rect == seen_rect):
                probe = getattr(self, "_pin_click_probe", None)
                return seen_rect, buttons, ok, probe.get("pin_debug_aim") if probe else None, status
        if rect is not None:
            return rect, {}, None, None, status
        return None

    def _draw_pin_debug(self, viewport, rect, buttons, ok, target, status):
        if not self._position_render_window(viewport):
            self._pin_debug_drawn = None
            self.canvas_pool.hide_all()
            return False

        vx, vy, _, _ = viewport
        x, y, width, height = rect
        ordered_buttons = tuple(sorted(buttons.items()))
        reading = (viewport, rect, ordered_buttons, ok)
        now = time.monotonic()
        stale_reading = False
        if len(buttons) == 10:
            self._pin_debug_last_complete = (viewport, rect, buttons.copy(), ok, now)
        elif previous := getattr(self, "_pin_debug_last_complete", None):
            last_viewport, last_rect, last_buttons, last_ok, last_seen_at = previous
            if (last_viewport == viewport and last_rect == rect and now - last_seen_at < 1.25
                    and all(digit in last_buttons and math.dist(last_buttons[digit], point) <= 2
                            for digit, point in buttons.items())):
                # Mantém as caixas no desenho durante uma perda breve da leitura.
                # O fluxo de cliques recebe somente a leitura atual.
                reading = (viewport, rect, tuple(sorted(last_buttons.items())), last_ok)
                stale_reading = True
            else:
                self._pin_debug_last_complete = None
        frame = (reading, target, status)
        if frame == getattr(self, "_pin_debug_drawn", None):
            return True
        if not stale_reading and reading != getattr(self, "_pin_debug_logged", None):
            screen_rect = (vx + x, vy + y, width, height)
            screen_ok = (vx + x + ok[0], vy + y + ok[1]) if ok is not None else None
            log_click_file(f"[PIN Debug] Janela (x, y, largura, altura) {screen_rect}, "
                           f"{len(ordered_buttons)} teclas reconhecidas, OK {screen_ok} (tela).")
            self._pin_debug_logged = reading

        pool = self.canvas_pool
        pool.set_viewport(viewport)
        pool.begin_frame()
        outline = "#14b8a6"
        pool.get_rect(x - 2, y - 2, x + width + 2, y + height + 2,
                      fill="", outline=outline, width=1, dash=())
        info = f"Grade: {len(reading[2])}/10 teclas"
        summary_txt = f"{info} · {status}"
        tw, th = pool.surface.measure_text(summary_txt, font_size=11.0, bold=True)
        pool.get_rect(x + 2, y - th - 10, x + 10 + tw, y - 4,
                      fill="#0f172a", outline=outline, width=1, dash=())
        pool.surface.draw_text(x + 6, y - th * 0.5 - 7, summary_txt, "#e0f2fe", font_size=11.0, bold=True, align="w")
        controls = [(digit, bx, by, 10) for digit, (bx, by) in reading[2]]
        if shown_ok := reading[3]:
            controls.append(("OK", shown_ok[0], shown_ok[1], 16))
        for label, bx, by, half_width in controls:
            cx, cy = x + bx, y + by
            pool.get_rect(cx - half_width - 2, cy - 12, cx + half_width + 2, cy + 12,
                          fill="", outline=outline, width=1, dash=())
            pool.surface.draw_text(cx, cy - 18, str(label), "#e0f2fe", font_size=9.5, bold=True, align="center")
        if target is not None:
            cx, cy = target[0] - vx, target[1] - vy
            dx = 17 if shown_ok and (cx, cy) == (x + shown_ok[0], y + shown_ok[1]) else 11
            for coords in ((cx - dx - 2, cy, cx - dx, cy), (cx + dx, cy, cx + dx + 2, cy),
                           (cx, cy - 13, cx, cy - 11), (cx, cy + 11, cx, cy + 13)):
                pool.get_line(*coords, fill="#fbbf24", width=1)
        pool.end_frame()
        self._pin_debug_drawn = frame
        return True

    def _on_server_disconnect_0bc7(self):
        """Toca alerta discreto e limpa o estado do bot ao receber 0x0BC7."""
        try:
            import winsound
            winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
        except Exception:
            pass
        try:
            if getattr(self, "_automation_running", False) and hasattr(self, "_set_hud_running"):
                self._set_hud_running(False)
        except Exception:
            pass
        self.auto_farm = False
        self.auto_loot = False
        self.auto_patrol = False
        self.nav_goal = None
        self.manual_nav_goal = None
        self.patrol_target_route = None
        self.travel_plan = None
        self._kafra_cycle = None
        self.locked_combat_mob_gid = None
        self._locked_drop_gid = None
        self.current_patrol_path = []
        world = getattr(getattr(self, "feed", None), "world", None)
        if world is not None and hasattr(world, "locked_combat_mob_gid"):
            world.locked_combat_mob_gid = None
        ctrl = getattr(self, "_net_farm_controller", None)
        if ctrl is not None:
            try:
                ctrl.stop()
            except Exception:
                pass
            self._net_farm_controller = None

    def draw(self, snapshot, stats=None):
        world = getattr(self.feed, "world", None)
        relay = getattr(self, "_packet_relay", None)
        if relay is not None and getattr(relay, "is_bot_suspended", False):
            if not getattr(self, "_disconnect_0bc7_handled", False):
                self._disconnect_0bc7_handled = True
                self._on_server_disconnect_0bc7()
        else:
            self._disconnect_0bc7_handled = False
        if not self._hud_render_foreground:
            self._position_render_window(None)
            return False
        live_dialog = world.npc_dialog if world is not None else None
        dialog = snapshot.npc_dialog or live_dialog
        now = time.monotonic()
        dialog_active = any(
            d and (d.get("open") or d.get("opcode") in (0x00B4, 0x00B5, 0x00B7))
            for d in (dialog, live_dialog)
        )
        pin_active = (
            getattr(self, "_pin_dialog_screen_rect", None) is not None
            and now < getattr(self, "_pin_hud_suppress_until", 0.0)
        )
        if not self._relay_active() and (self.filters_config["kafra_pin_debug"] or getattr(self, "_pin_click_probe", None) is not None):
            if frame := self._pin_debug_frame(snapshot.viewport, now):
                return self._draw_pin_debug(snapshot.viewport, *frame)
            pin_active = pin_active or bool(getattr(self, "_pin_overlay_visible_cache", False))
        elif not self._relay_active() and not dialog_active and not pin_active and not (world is not None and world.storage_open):
            pin_active = self._schedule_pin_overlay_check(snapshot.viewport, now)
        self._pin_debug_drawn = None
        self._pin_debug_logged = None
        self._pin_debug_last_complete = None
        if getattr(self, "_pin_click_probe", None) is None:
            self._pin_probe_status = None
        in_npc_dialog = bool(
            dialog_active
            or (world is not None and world.storage_open)
            or (self._kafra_cycle is not None and self._kafra_cycle.get("phase") in ("opening", "store"))
            or pin_active
        )
        no_active_map = (
            not getattr(snapshot, "map", None)
            or getattr(snapshot, "player", None) is None
            or (world is not None and (not getattr(world, "map", None) or self._is_map_loading()))
        )
        if not self._overlay_visible or in_npc_dialog or no_active_map or getattr(self, "_game_hidden", False):
            self._last_gdi_frame_sig = None
            if snapshot.viewport:
                self.canvas_pool.set_viewport(snapshot.viewport)
                self.canvas_pool.begin_frame()
                self.canvas_pool.end_frame()
            self._position_render_window(None)
            return True
        if not self._position_render_window(snapshot.viewport):
            self._last_gdi_frame_sig = None
            self.canvas_pool.hide_all()
            return False
        self.canvas_pool.set_viewport(snapshot.viewport)

        nf_status = None
        nf_ctrl = getattr(self, "_net_farm_controller", None)
        if nf_ctrl is not None:
            try:
                nf_status = nf_ctrl.get_status()
            except Exception:
                nf_status = None
        camera_obj = getattr(self.feed, "camera", None)
        cam_state = getattr(camera_obj, "_cached_cam_state", None) if camera_obj is not None else None
        cam_vp = cam_state.get("view_proj") if isinstance(cam_state, dict) else None
        cam_sig = tuple(round(v, 3) for v in cam_vp) if cam_vp else (
            round(float(getattr(camera_obj, "yaw", 0.0)), 3),
            round(float(getattr(camera_obj, "pitch", 0.0)), 3),
            round(float(getattr(camera_obj, "zoom", 0.0)), 3),
        )
        p_cell_raw = snapshot.player_cell
        p_sig = (round(float(p_cell_raw[0]), 2), round(float(p_cell_raw[1]), 2)) if p_cell_raw else None
        objs_sig = tuple(
            (
                item.key,
                round(float(getattr(item, "u", 0.0)), 4),
                round(float(getattr(item, "v", 0.0)), 4),
            )
            for item in (snapshot.objects or ())
        )
        nf_sig = (
            (nf_status.get("state"), nf_status.get("target_id"), nf_status.get("target_cell"), len(nf_status.get("path") or ()))
            if isinstance(nf_status, dict)
            else None
        )
        frame_sig = (snapshot.viewport, getattr(snapshot, "map", None), p_sig, cam_sig, objs_sig, nf_sig)
        now_pc = time.perf_counter()
        if (
            frame_sig == getattr(self, "_last_gdi_frame_sig", None)
            and (now_pc - getattr(self, "_last_gdi_draw_ts", 0.0)) < 0.25
        ):
            return True
        self._last_gdi_frame_sig = frame_sig
        self._last_gdi_draw_ts = now_pc

        _, _, width, height = snapshot.viewport
        self.canvas_pool.begin_frame()
        surf = getattr(self.canvas_pool, "surface", None)
        player_status = self._draw_overlay_routes(snapshot, width, height)
        frame_project, player_cell_proj = self._build_frame_projector(snapshot)
        labels = []
        drawn_count = 0
        groups = collections.defaultdict(list)
        wall_now = time.time()
        live_player_cell = (
            snapshot.player.cell(snapshot.frame_time or time.perf_counter())
            if snapshot.player
            else None
        )
        player_cell_draw = live_player_cell or snapshot.player_cell or player_cell_proj
        nf_target_id = None
        if getattr(self, "_net_farm_controller", None) is not None:
            try:
                nf_target_id = self._net_farm_controller.get_status().get("target_id")
            except Exception:
                nf_target_id = None
        drop_bl_set = {str(x).strip().lower() for x in getattr(self, "drop_blacklist", ()) if x}

        seen_entity_keys = set()
        for item in (snapshot.objects if frame_project is not None else ()):
            if item.key in seen_entity_keys:
                continue
            seen_entity_keys.add(item.key)
            if item.kind == "mob" and not (self._show_mobs.get() if hasattr(self, "_show_mobs") else True):
                continue
            if item.kind == "drop" and not (self._show_drops.get() if hasattr(self, "_show_drops") else True):
                continue
            if item.kind == "npc" and not (self._show_npcs.get() if hasattr(self, "_show_npcs") else True):
                continue
            if item.kind == "warp" and not (self._show_warps.get() if hasattr(self, "_show_warps") else True):
                continue
            if item.kind == "player" and not self._show_players.get():
                continue

            anchor_uv = item.get_anchor()
            if not (all(math.isfinite(v) for v in anchor_uv) and math.isfinite(item.u) and math.isfinite(item.v)):
                continue
            ax, ay = anchor_uv[0] * width, anchor_uv[1] * height
            cx, cy = item.u * width, item.v * height
            if 0 <= cx < width and 0 <= cy < height:
                drawn_count += 1
            elif 0 <= ax < width and 0 <= ay < height:
                drawn_count += 1

            label = item.name or self.names.get(item.kind, {}).get(item.catalog_id)
            if item.kind == "drop" and label and (wrapped := ITEM_LABEL_DELIMITERS.fullmatch(label)):
                label = wrapped["name"].strip()
            if not label:
                if item.kind == "drop":
                    prefix = "Item"
                elif item.kind == "warp":
                    prefix = item.dest_map or "Portal"
                elif item.kind == "npc":
                    prefix = "NPC"
                elif item.kind == "player":
                    prefix = "Player"
                elif item.kind == "mob":
                    prefix = "Monstro"
                else:
                    prefix = {"merc": "Mercenário", "homun": "Homúnculo", "elem": "Elemental"}.get(item.kind, "Entidade")
                label_id = item.key.partition(":")[2] if item.kind in ("npc", "player") else item.catalog_id
                label = item.dest_map if (item.kind == "warp" and item.dest_map) else f"{prefix} #{label_id or item.catalog_id}"

            has_cell = (item.cell_x != 0.0 or item.cell_y != 0.0) and frame_project is not None

            if item.kind == "drop":
                is_locked_drop = (self._locked_drop_gid is not None and item.key == f"drop:{self._locked_drop_gid}")
                tier = self.classify_item_tier(item.catalog_id, label)
                is_other_owner = bool(getattr(item, "owner_other", False) or item.ownership == "OTHER")
                retrying = item.retry_after > wall_now

                item_catalog = getattr(self, "_item_drop_catalog", None)
                if item_catalog is None:
                    item_catalog = get_item_drop_catalog()
                    self._item_drop_catalog = item_catalog
                cat_name, item_cat, zeny_sell, drop_rate = item_catalog.resolve_drop(
                    item.catalog_id, item.source_mob_id, fallback_name=label
                )
                tier_code, tier_label, rarity_color, is_emph = classify_rarity(item_cat, drop_rate)

                cfg = getattr(self, "filters_config", {})
                show_name = self._show_item_name.get() if hasattr(self, "_show_item_name") else bool(cfg.get("show_item_name", True))
                show_zeny = self._show_item_zeny.get() if hasattr(self, "_show_item_zeny") else bool(cfg.get("show_item_zeny", True))
                show_drop_rate = self._show_item_drop_rate.get() if hasattr(self, "_show_item_drop_rate") else bool(cfg.get("show_item_drop_rate", True))
                show_tier = self._show_item_tier.get() if hasattr(self, "_show_item_tier") else bool(cfg.get("show_item_tier", True))
                color_by_rarity = self._color_item_by_rarity.get() if hasattr(self, "_color_item_by_rarity") else bool(cfg.get("color_item_by_rarity", True))

                is_rare_or_card = (item_cat == "card") or is_emph or (tier == 1)
                parts = []
                if show_name:
                    parts.append(f"★ {cat_name}" if (is_rare_or_card and not is_other_owner) else cat_name)
                if show_zeny:
                    parts.append(format_zeny(zeny_sell))
                if show_drop_rate and drop_rate is not None:
                    parts.append(format_drop_rate(drop_rate))
                composed = " · ".join(parts) if parts else cat_name
                if show_tier:
                    tier_tag = f"[{tier_label}]" if item_cat in ("card", "equipment") else f"[{tier_label} • {tier_code}]"
                    composed = f"{composed} {tier_tag}"
                label = composed

                badge_outline = None
                bold_border = False
                if is_other_owner:
                    color = "#94A3B8"
                    badge_outline = "#64748B"
                    label = f"🔒 Outro Player · {label}"
                elif color_by_rarity and item_cat in ("card", "equipment"):
                    color = rarity_color
                    badge_outline = "#FFFFFF" if item_cat == "card" else rarity_color
                    bold_border = is_rare_or_card
                elif tier == 1:
                    color = "#FFD700"
                    badge_outline = "#FFD700"
                    bold_border = True
                elif tier == 3:
                    label = f"[T3] {label}"
                    color = "#CCFF00" if item.ownership == "MINE" else ("#F87171" if retrying else "#94A3B8")
                else:
                    if retrying:
                        color = "#F87171"
                    else:
                        color = "#CCFF00"

                poly = None
                if has_cell and surf is not None:
                    poly = self._project_ground_polygon(
                        frame_project, item.cell_x, item.cell_y, 0.45, width, height, segments=4, z_off=0.1,
                    )
                    if poly:
                        fill_c = "#2694A3B8" if is_other_owner else (f"#40{color.lstrip('#')}" if bold_border else f"#28{color.lstrip('#')}")
                        surf.draw_polygon(poly, outline=color, fill=fill_c, width=2.0 if (bold_border and not is_other_owner) else 1.5)
                if is_locked_drop and not is_other_owner:
                    label += " [VIGÍLIA]" if tier == 1 and retrying else " [COLETANDO]"
                    radius = LOOT_CLICK_RADIUS
                    self.canvas_pool.get_oval(cx - radius, cy - radius, cx + radius, cy + radius,
                                              outline="#4ADE80", width=3)
                elif not poly:
                    self.canvas_pool.get_oval(ax - 3, ay - 3, ax + 3, ay + 3, outline=color, fill=color, width=1)
            elif item.kind == "warp":
                color = "#D400FF"
                if has_cell and surf is not None:
                    poly = self._project_ground_polygon(
                        frame_project, item.cell_x, item.cell_y, 0.85, width, height, segments=14, z_off=0.1,
                    )
                    if poly:
                        surf.draw_polygon(poly, outline="#66D400FF", fill="#26D400FF", width=3.8)
                        surf.draw_polygon(poly, outline="#D400FF", fill=None, width=1.6)
                else:
                    self.canvas_pool.get_oval(ax - 9, ay - 9, ax + 9, ay + 9, outline="#D400FF", width=2, dash=(3, 3))
            elif item.kind == "npc":
                color = "#00FF88"
                if has_cell and surf is not None:
                    poly = self._project_ground_polygon(
                        frame_project, item.cell_x, item.cell_y, 0.55, width, height, segments=10, z_off=0.05,
                    )
                    if poly:
                        surf.draw_polygon(poly, outline="#6600FF88", fill="#2200FF88", width=3.4)
                        surf.draw_polygon(poly, outline="#00FF88", fill=None, width=1.4)
                else:
                    self.canvas_pool.get_oval(ax - 5, ay - 5, ax + 5, ay + 5, outline="#00FF88", width=1.5)
            elif item.kind == "player":
                color = "#00F0FF"
                if has_cell and surf is not None:
                    poly = self._project_ground_polygon(
                        frame_project, item.cell_x, item.cell_y, 0.50, width, height, segments=8, z_off=0.05,
                    )
                    if poly:
                        surf.draw_polygon(poly, outline="#6600F0FF", fill="#2200F0FF", width=3.4)
                        surf.draw_polygon(poly, outline="#00F0FF", fill=None, width=1.4)
                else:
                    self.canvas_pool.get_oval(ax - 5, ay - 5, ax + 5, ay + 5, outline="#00F0FF", width=1.5)
            else:
                active_mob_gid = self._locked_mob_gid if self._locked_mob_gid is not None else nf_target_id
                is_locked_mob = (active_mob_gid is not None and item.key == f"mob:{active_mob_gid}")
                if item.destination_uv is not None:
                    dx, dy = item.destination_uv[0] * width, item.destination_uv[1] * height
                    trail_color = "#FFD700" if item.is_mvp else ("#FFA500" if is_locked_mob else "#FF2A55")
                    self.canvas_pool.get_line(ax, ay, dx, dy, fill=trail_color, width=1)
                    if 0 <= dx < width and 0 <= dy < height:
                        self.canvas_pool.get_oval(dx - 2, dy - 2, dx + 2, dy + 2,
                                                  fill=trail_color, outline="", width=0, dash=())
                if item.is_mvp:
                    color = "#FFD700"
                    outer_glow = "#88FFB800"
                    fill_c = "#30FFD700"
                    label = f"[MVP] {label}"
                elif is_locked_mob:
                    color = "#FF2A55"
                    outer_glow = "#90FF6B00"
                    fill_c = "#30FF2A55"
                else:
                    color = "#FF2A55"
                    outer_glow = "#70FF2A55"
                    fill_c = "#1EFF2A55"
                if has_cell and surf is not None:
                    if item.is_mvp:
                        pulse = 0.72 + 0.12 * math.sin(wall_now * 6.0)
                        self._draw_neon_3d_box(
                            surf, frame_project, item.cell_x, item.cell_y,
                            pulse, 2.6, outer_glow, color, width, height,
                            segments=6, outer_width=5.0, inner_width=2.0, fill_color=fill_c,
                        )
                    else:
                        self._draw_neon_3d_box(
                            surf, frame_project, item.cell_x, item.cell_y,
                            0.55 if is_locked_mob else 0.45, 1.8, outer_glow, color, width, height,
                            segments=4, outer_width=4.0 if is_locked_mob else 3.4,
                            inner_width=1.6 if is_locked_mob else 1.2, fill_color=fill_c,
                        )
                else:
                    self.canvas_pool.get_rect(cx - 6, cy - 6, cx + 6, cy + 6, outline=color, width=2, fill="", dash=())
                if item.hp is not None and item.max_hp and item.max_hp > 0 and surf is not None:
                    ratio = max(0.0, min(1.0, item.hp / float(item.max_hp)))
                    bw, bh = 38.0, 4.0
                    bx1, by1 = ax - bw * 0.5, ay + 6.0
                    surf.draw_rect(bx1 - 1, by1 - 1, bx1 + bw + 1, by1 + bh + 1, outline="#0F172A", fill="#CC0F172A", width=1.0)
                    hp_col = "#4ADE80" if ratio > 0.5 else ("#FBBF24" if ratio > 0.25 else "#F87171")
                    if bw * ratio >= 1.0:
                        surf.draw_rect(bx1, by1, bx1 + bw * ratio, by1 + bh, fill=hp_col)

            if item.tag_uv is None:
                text_x, text_y = cx, cy - (24 if item.kind == "npc" else 16)
            else:
                text_x, text_y = item.tag_uv[0] * width, item.tag_uv[1] * height
            if not (0 <= text_x < width and 0 <= text_y < height):
                continue
            if item.kind == "drop":
                entry = EntityOverlayLabel(text_x, text_y, label, color, item.amount, fixed=False,
                                           outline=badge_outline, bold_border=bold_border, key=item.key)
                nearby = groups[item.catalog_id, label, item.ownership]
                for group_x, group_y, group in nearby:
                    if (ax - group_x) ** 2 + (ay - group_y) ** 2 <= OVERLAY_LABEL_GROUP_RADIUS ** 2:
                        group.amount += item.amount
                        break
                else:
                    nearby.append((ax, ay, entry))
                    labels.append(entry)
            else:
                entry = EntityOverlayLabel(text_x, text_y, label, color, item.amount,
                                           fixed=item.kind == "mob", key=item.key)
                labels.append(entry)

        occupied = []
        seen_label_keys = set()
        if player_status:
            self._draw_overlay_label(width, height, occupied, *player_status,
                                     font_size=9, padding=(5, 2), outline="#334155",
                                     cache_key="__player_status__", seen_label_keys=seen_label_keys)
        for entry in sorted(labels, key=lambda entry: not entry.fixed):
            label = f"{entry.amount}× {entry.text}" if entry.amount > 1 else entry.text
            self._draw_overlay_label(width, height, occupied, entry.x, entry.y, label, entry.color,
                                     outline=entry.outline, fixed=entry.fixed,
                                     border_width=2.0 if entry.bold_border else 1.0,
                                     cache_key=entry.key or None, seen_label_keys=seen_label_keys)
        label_cache = getattr(self, "_label_pos_cache", None)
        if label_cache:
            for stale_key in [k for k in label_cache if k not in seen_label_keys]:
                label_cache.pop(stale_key, None)
        if drawn_count == 0 and world is not None:
            try:
                _, _, world_ents = world.snapshot()
                ent_total = len(world_ents)
            except Exception:
                ent_total = len(snapshot.objects)
            if ent_total > 0:
                last_diag = getattr(self, "_overlay_zero_draw_diag_at", 0.0)
                debug_on = bool(getattr(self, "filters_config", {}).get("kafra_pin_debug", False))
                if last_diag == 0.0 or (debug_on and now - last_diag >= 10.0):
                    self._overlay_zero_draw_diag_at = now
                    camera = getattr(self.feed, "camera", None)
                    cam_info = (
                        f"ram_locked={getattr(camera, 'using_ram_matrix', False)}"
                        if isinstance(camera, CameraTracker)
                        else "cam=None"
                    )
                    print(
                        f"[OverlayDiag] world_entities={ent_total} snapshot_objects={len(snapshot.objects)} "
                        f"drawn=0 viewport={snapshot.viewport} player={player_cell_draw} {cam_info}",
                        flush=True,
                    )
        camera = getattr(getattr(self, "feed", None), "camera", None)
        if isinstance(camera, CameraTracker) and camera._relock_enabled_fn is None:
            camera._relock_enabled_fn = self.any_overlay_layer_enabled
        if self.any_overlay_layer_enabled() and len(snapshot.objects) > 0 and drawn_count == 0:
            zero_since = getattr(self, "_zero_draw_since", 0.0)
            if zero_since == 0.0:
                self._zero_draw_since = now
            elif (now - zero_since) >= 1.2 and (now - getattr(self, "_last_auto_relock_ts", 0.0)) >= 2.5:
                self._last_auto_relock_ts = now
                self._zero_draw_since = 0.0
                print(
                    f"[Camera] Watchdog: snapshot_objects={len(snapshot.objects)} com drawn=0; "
                    "re-travando matriz 3D automaticamente...",
                    flush=True,
                )
                recal = getattr(self, "_recalibrate_camera_ram", None)
                if callable(recal):
                    recal()
                elif isinstance(camera, CameraTracker):
                    camera.attach_win32_camera(getattr(camera, "pid", None))
        else:
            self._zero_draw_since = 0.0
        self.canvas_pool.end_frame()
        return True

    def any_overlay_layer_enabled(self) -> bool:
        """Retorna True se o overlay e ao menos uma camada visual estiverem habilitados."""
        if not getattr(self, "_overlay_visible", True):
            return False
        for attr in ("_show_mobs", "_show_drops", "_show_npcs", "_show_warps", "_show_players", "_show_routes"):
            var = getattr(self, attr, None)
            if var is not None:
                try:
                    if bool(var.get()):
                        return True
                except Exception:
                    return True
        return False

    def _draw_hud(self, stats):
        tcp_bytes = stats.get("tcp_bytes", 0)
        if tcp_bytes < 1024:
            bytes_str = f"{tcp_bytes} B"
        elif tcp_bytes < 1024 * 1024:
            bytes_str = f"{tcp_bytes / 1024:.1f} KB"
        else:
            bytes_str = f"{tcp_bytes / (1024 * 1024):.2f} MB"

        pkts_ok = stats.get("packets_ok", 0)
        map_name = stats.get("current_map") or stats.get("map") or "Aguardando mapa"
        pos = stats.get("pos")
        pos_str = f"({int(pos[0])}, {int(pos[1])})" if pos else "---"
        port = stats.get("port")
        port_str = f"Porta: {port}" if port else "Porta: ---"

        nf_status = {}
        ctrl = getattr(self, "_net_farm_controller", None)
        if ctrl is not None:
            try:
                nf_status = ctrl.get_status()
            except Exception:
                nf_status = {}
        mode_val = str(nf_status.get("mode") or ("KAFRA" if getattr(self, "_kafra_requested", False) else ("GOTO" if getattr(self, "_minimap_goal", None) is not None else "IDLE"))).upper()
        if mode_val not in ("IDLE", "FARM", "KAFRA", "GOTO"):
            mode_val = "IDLE"
        substate_val = str(nf_status.get("substate") or nf_status.get("state") or "IDLE").upper()
        status_msg = str(nf_status.get("last_status_msg") or "Aguardando comando")

        extra = ""
        kprog = nf_status.get("kafra_progress")
        gt = nf_status.get("goto_target") or nf_status.get("target_cell")
        if mode_val == "KAFRA" and kprog and kprog[1] > 0:
            extra = f" ({kprog[0]}/{kprog[1]})"
        elif mode_val == "GOTO" and gt and len(gt) >= 2:
            extra = f" ({gt[0]}, {gt[1]})"
        elif mode_val == "FARM" and nf_status.get("target_id"):
            extra = f" #{nf_status.get('target_id')}"

        mode_colors = {
            "IDLE": "#94A3B8",
            "FARM": "#4ADE80",
            "KAFRA": "#38BDF8",
            "GOTO": "#FBBF24",
        }
        mode_color = mode_colors.get(mode_val, "#94A3B8")

        line1 = f"MODO: {mode_val} | {substate_val}{extra}"
        line2 = f"Status: {status_msg}"
        cam_tag = "RAM 3D" if (hasattr(self.feed, "camera") and getattr(self.feed.camera, "using_ram_matrix", False)) else "Pausada"
        admin_tag = "" if self.is_admin else " (Sem Admin)"
        line3 = f"● TCP{admin_tag}: {bytes_str} | {port_str} | Pkts OK: {pkts_ok} | Mapa: {map_name} {pos_str} | Câmera: [{cam_tag}]"

        hud_x, hud_y = 10, 10
        surf = getattr(self.canvas_pool, "surface", None)
        if surf is None:
            return
        w1, _ = surf.measure_text(line1, font_size=11.5, bold=True)
        w2, _ = surf.measure_text(line2, font_size=11.0, bold=False)
        w3, _ = surf.measure_text(line3, font_size=10.5, bold=False)
        total_w = hud_x + max(w1, w2, w3) + 18
        total_h = hud_y + 56
        surf.draw_rect(hud_x, hud_y, total_w, total_h, outline="#334155", fill="#D90F172A", width=1.0)
        surf.draw_text(hud_x + 8, hud_y + 5, line1, mode_color, font_size=11.5, bold=True, align="nw")
        surf.draw_text(hud_x + 8, hud_y + 22, line2, "#E2E8F0", font_size=11.0, bold=False, align="nw")
        surf.draw_text(hud_x + 8, hud_y + 38, line3, "#94A3B8", font_size=10.5, bold=False, align="nw")
        try:
            from graceful_shutdown import get_shutdown_manager
            _sd_mgr = get_shutdown_manager()
            if _sd_mgr.shutting_down:
                banner_txt = _sd_mgr.status_text or "Encerrando com segurança... aguarde"
                bw, _ = surf.measure_text(banner_txt, font_size=12.0, bold=True)
                by = total_h + 6
                surf.draw_rect(hud_x, by, hud_x + bw + 20, by + 26, outline="#F59E0B", fill="#E67C2D12", width=1.5)
                surf.draw_text(hud_x + 10, by + 5, banner_txt, "#FEF3C7", font_size=12.0, bold=True, align="nw")
        except Exception:
            pass
