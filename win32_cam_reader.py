"""Zero-overhead ctypes ReadProcessMemory camera matrix reader for Ragexe.exe.

Reads ONLY the 64-byte View matrix block (CView::m_viewMatrix at CView + 0x98)
and combines it with CRenderer projection scales (m_xScale, m_yScale) into a
row-major 4x4 ViewProjection matrix, using static RVAs relative to Ragexe.exe.
Zero AOB scans at runtime, zero d3d9 hooks, zero trigonometric fallback.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import math
from pathlib import Path
import struct
import sys

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
STILL_ACTIVE = 259
TH32CS_SNAPPROCESS = 0x00000002
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

CELL_SIZE = 5.0

# Static RVAs verified from Ragexe.exe (ImageBase = 0x00400000)
DEFAULT_OFFSETS = {
    "process_name": "Ragexe.exe",
    "g_modeMgr_rva": 0x103B6F0,
    "g_renderer_rva": 0x108A7E0,
    "mode_mgr_cur_mode_offset": 0x04,
    "mode_mgr_active_offset": 0x58,
    "game_mode_view_offset": 0xD0,
    "view_matrix_offset": 0x98,
    "renderer_xscale_offset": 0x0C,
    "renderer_yscale_offset": 0x10,
    "world_scale": 5.0,
    "world_coord_mode": "centered_xz_ydown",
}


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class _MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("th32ModuleID", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("GlblcntUsage", wintypes.DWORD),
        ("ProccntUsage", wintypes.DWORD),
        ("modBaseAddr", ctypes.POINTER(ctypes.c_byte)),
        ("modBaseSize", wintypes.DWORD),
        ("hModule", wintypes.HMODULE),
        ("szModule", wintypes.WCHAR * 256),
        ("szExePath", wintypes.WCHAR * 260),
    ]


_kernel32 = ctypes.windll.kernel32
_OpenProcess = _kernel32.OpenProcess
_OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_OpenProcess.restype = wintypes.HANDLE

_CloseHandle = _kernel32.CloseHandle
_CloseHandle.argtypes = [wintypes.HANDLE]
_CloseHandle.restype = wintypes.BOOL

_ReadProcessMemory = _kernel32.ReadProcessMemory
_ReadProcessMemory.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
_ReadProcessMemory.restype = wintypes.BOOL

_GetExitCodeProcess = _kernel32.GetExitCodeProcess
_GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
_GetExitCodeProcess.restype = wintypes.BOOL

_CreateToolhelp32Snapshot = _kernel32.CreateToolhelp32Snapshot
_CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
_CreateToolhelp32Snapshot.restype = wintypes.HANDLE

_Process32FirstW = _kernel32.Process32FirstW
_Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
_Process32FirstW.restype = wintypes.BOOL

_Process32NextW = _kernel32.Process32NextW
_Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
_Process32NextW.restype = wintypes.BOOL

_Module32FirstW = _kernel32.Module32FirstW
_Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_MODULEENTRY32W)]
_Module32FirstW.restype = wintypes.BOOL

_Module32NextW = _kernel32.Module32NextW
_Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_MODULEENTRY32W)]
_Module32NextW.restype = wintypes.BOOL


def _parse_int(val, default: int) -> int:
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        return int(val, 0)
    return default


def load_camera_offsets() -> dict:
    """Load static camera offsets from camera_offsets.json if present."""
    cfg = dict(DEFAULT_OFFSETS)
    base_dir = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
    path = base_dir / "camera_offsets.json"
    if not path.exists():
        return cfg
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            for key in (
                "g_modeMgr_rva",
                "g_renderer_rva",
                "mode_mgr_cur_mode_offset",
                "mode_mgr_active_offset",
                "game_mode_view_offset",
                "view_matrix_offset",
                "renderer_xscale_offset",
                "renderer_yscale_offset",
            ):
                if key in raw:
                    cfg[key] = _parse_int(raw[key], cfg[key])
            if "process_name" in raw and isinstance(raw["process_name"], str):
                cfg["process_name"] = raw["process_name"]
            if "world_scale" in raw:
                cfg["world_scale"] = float(raw["world_scale"])
            if "world_coord_mode" in raw and isinstance(raw["world_coord_mode"], str):
                cfg["world_coord_mode"] = raw["world_coord_mode"]
    except (OSError, ValueError, TypeError):
        pass
    return cfg


def find_process_id(process_name: str = "Ragexe.exe") -> int | None:
    """Find PID of process_name using CreateToolhelp32Snapshot (zero psutil)."""
    target = process_name.lower()
    snap = _CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE_VALUE or not snap:
        return None
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        if not _Process32FirstW(snap, ctypes.byref(entry)):
            return None
        while True:
            if entry.szExeFile.lower() == target:
                return int(entry.th32ProcessID)
            if not _Process32NextW(snap, ctypes.byref(entry)):
                break
    finally:
        _CloseHandle(snap)
    return None


def get_module_base(pid: int, module_name: str = "Ragexe.exe") -> int | None:
    """Return base virtual address of module_name inside pid."""
    target = module_name.lower()
    snap = _CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    if snap == INVALID_HANDLE_VALUE or not snap:
        return None
    try:
        mod = _MODULEENTRY32W()
        mod.dwSize = ctypes.sizeof(_MODULEENTRY32W)
        if not _Module32FirstW(snap, ctypes.byref(mod)):
            return None
        while True:
            if mod.szModule.lower() == target:
                return ctypes.cast(mod.modBaseAddr, ctypes.c_void_p).value
            if not _Module32NextW(snap, ctypes.byref(mod)):
                break
    finally:
        _CloseHandle(snap)
    return None


def world_to_screen(
    world_x: float,
    world_y: float,
    world_z: float,
    view_proj_matrix: tuple[float, ...],
    screen_w: float,
    screen_h: float,
) -> tuple[float, float] | None:
    """Project 3D world coordinates to 2D screen pixels using a row-major 4x4 ViewProjection matrix."""
    if view_proj_matrix is None or screen_w <= 0 or screen_h <= 0:
        return None
    m = view_proj_matrix
    cw = world_x * m[3] + world_y * m[7] + world_z * m[11] + m[15]
    if cw <= 1e-4 or not math.isfinite(cw):
        return None
    cx = world_x * m[0] + world_y * m[4] + world_z * m[8] + m[12]
    cy = world_x * m[1] + world_y * m[5] + world_z * m[9] + m[13]
    inv_w = 1.0 / cw
    sx = (0.5 + 0.5 * cx * inv_w) * screen_w
    sy = (0.5 + 0.5 * cy * inv_w) * screen_h
    if not (math.isfinite(sx) and math.isfinite(sy)):
        return None
    return (sx, sy)


def cell_to_world(
    cell_x: float,
    cell_y: float,
    gat_height: float,
    map_size: tuple[int, int] | None,
    world_scale: float = CELL_SIZE,
) -> tuple[float, float, float]:
    """Convert Ragnarok map cell (x, y) and GAT elevation to Ragexe CView 3D world coordinates."""
    if map_size is not None and map_size[0] > 0 and map_size[1] > 0:
        mw, mh = float(map_size[0]), float(map_size[1])
        wx = (float(cell_x) - mw * 0.5 + 0.5) * world_scale
        wz = (float(cell_y) - mh * 0.5 + 0.5) * world_scale
    else:
        wx = float(cell_x) * world_scale
        wz = float(cell_y) * world_scale
    return (wx, float(gat_height), wz)


class RagexeCameraReader:
    """Reads CView::m_viewMatrix (64-byte block) and CRenderer projection scales via ctypes RPM."""

    def __init__(self, pid: int | None = None, offsets: dict | None = None):
        self._offsets = offsets or load_camera_offsets()
        self._pid: int | None = int(pid) if pid else None
        self._handle: int | None = None
        self._base_va: int | None = None
        self._view_matrix_va: int | None = None
        self._renderer_va: int | None = None
        self._cached_mode_ptr: int = 0
        self._cached_view_ptr: int = 0
        self._xscale: float = 0.0
        self._yscale: float = 0.0
        self._last_scale_check_vp: tuple[int, int] | None = None

        # Preallocated 64-byte buffer for zero-allocation ReadProcessMemory per frame
        self._buf64 = (ctypes.c_ubyte * 64)()
        self._buf4 = (ctypes.c_ubyte * 4)()
        self._buf8 = (ctypes.c_ubyte * 8)()
        self._bytes_read = ctypes.c_size_t(0)

    @property
    def is_locked(self) -> bool:
        return self._view_matrix_va is not None and self._xscale > 0.0 and self._yscale > 0.0

    @property
    def view_matrix_va(self) -> int | None:
        return self._view_matrix_va

    def close(self) -> None:
        if self._handle:
            try:
                _CloseHandle(self._handle)
            except Exception:
                pass
        self._handle = None
        self._base_va = None
        self._reset_pointers()

    def _reset_pointers(self) -> None:
        self._view_matrix_va = None
        self._renderer_va = None
        self._cached_mode_ptr = 0
        self._cached_view_ptr = 0
        self._xscale = 0.0
        self._yscale = 0.0
        self._last_scale_check_vp = None

    def _is_process_alive(self) -> bool:
        if not self._handle:
            return False
        code = wintypes.DWORD(0)
        if not _GetExitCodeProcess(self._handle, ctypes.byref(code)):
            return False
        return code.value == STILL_ACTIVE

    def _ensure_attached(self) -> bool:
        if self._handle and self._base_va and self._is_process_alive():
            return True
        self.close()
        proc_name = self._offsets.get("process_name", "Ragexe.exe")
        if not self._pid:
            self._pid = find_process_id(proc_name)
        if not self._pid:
            return False
        h = _OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, self._pid)
        if not h:
            self._pid = None
            return False
        base = get_module_base(self._pid, proc_name)
        if not base:
            _CloseHandle(h)
            self._pid = None
            return False
        self._handle = h
        self._base_va = base
        return True

    def _read_u32(self, va: int) -> int | None:
        if not _ReadProcessMemory(self._handle, ctypes.c_void_p(va), self._buf4, 4, ctypes.byref(self._bytes_read)):
            return None
        if self._bytes_read.value != 4:
            return None
        return struct.unpack_from("<I", self._buf4, 0)[0]

    def _read_2f(self, va: int) -> tuple[float, float] | None:
        if not _ReadProcessMemory(self._handle, ctypes.c_void_p(va), self._buf8, 8, ctypes.byref(self._bytes_read)):
            return None
        if self._bytes_read.value != 8:
            return None
        return struct.unpack_from("<2f", self._buf8, 0)

    def _read_64(self, va: int) -> tuple[float, ...] | None:
        if not _ReadProcessMemory(self._handle, ctypes.c_void_p(va), self._buf64, 64, ctypes.byref(self._bytes_read)):
            return None
        if self._bytes_read.value != 64:
            return None
        return struct.unpack_from("<16f", self._buf64, 0)

    def _resolve_pointers(self, vp_size: tuple[int, int] | None = None) -> bool:
        if not self._ensure_attached():
            return False
        off = self._offsets
        base = self._base_va

        # 1. Check CModeMgr active & CGameMode -> CView -> m_viewMatrix
        mode_mgr_va = base + off["g_modeMgr_rva"]
        active = self._read_u32(mode_mgr_va + off["mode_mgr_active_offset"])
        if active != 1:
            self._view_matrix_va = None
            return False

        mode_ptr = self._read_u32(mode_mgr_va + off["mode_mgr_cur_mode_offset"])
        if not mode_ptr or mode_ptr < 0x10000:
            self._view_matrix_va = None
            return False

        view_ptr = self._read_u32(mode_ptr + off["game_mode_view_offset"])
        if not view_ptr or view_ptr < 0x10000:
            self._view_matrix_va = None
            return False

        self._cached_mode_ptr = mode_ptr
        self._cached_view_ptr = view_ptr
        self._view_matrix_va = view_ptr + off["view_matrix_offset"]

        # 2. Resolve CRenderer projection scales (m_xScale, m_yScale)
        if not self._renderer_va:
            rend_ptr = self._read_u32(base + off["g_renderer_rva"])
            if not rend_ptr or rend_ptr < 0x10000:
                return False
            self._renderer_va = rend_ptr

        if self._xscale <= 0.0 or self._yscale <= 0.0 or vp_size != self._last_scale_check_vp:
            scales = self._read_2f(self._renderer_va + off["renderer_xscale_offset"])
            if scales is None:
                return False
            sx, sy = scales
            if not (0.1 < sx < 50.0 and 0.1 < sy < 50.0 and math.isfinite(sx) and math.isfinite(sy)):
                return False
            self._xscale = sx
            self._yscale = sy
            self._last_scale_check_vp = vp_size

        return True

    def read_view_projection_matrix(
        self, viewport: tuple[int, int, int, int] | None = None
    ) -> tuple[float, ...] | None:
        """Read ONLY 64 bytes of CView::m_viewMatrix per frame and return 4x4 row-major ViewProjection matrix."""
        vp_size = (int(viewport[2]), int(viewport[3])) if viewport and len(viewport) >= 4 else None

        if self._view_matrix_va is None or self._xscale <= 0.0 or vp_size != self._last_scale_check_vp:
            if not self._resolve_pointers(vp_size):
                return None

        raw16 = self._read_64(self._view_matrix_va)
        if raw16 is None:
            self._reset_pointers()
            return None

        # Validate orthonormal 3x3 rotation part of CView::m_viewMatrix (first 12 floats)
        r00, r01, r02 = raw16[0], raw16[1], raw16[2]
        r10, r11, r12 = raw16[3], raw16[4], raw16[5]
        r20, r21, r22 = raw16[6], raw16[7], raw16[8]
        tx, ty, tz = raw16[9], raw16[10], raw16[11]

        # Quick sanity check: if map changed and CView was reallocated, re-resolve pointers
        norm0 = r00 * r00 + r01 * r01 + r02 * r02
        norm1 = r10 * r10 + r11 * r11 + r12 * r12
        if not (0.95 <= norm0 <= 1.05 and 0.95 <= norm1 <= 1.05):
            self._reset_pointers()
            return None
        if not (math.isfinite(tx) and math.isfinite(ty) and math.isfinite(tz)):
            self._reset_pointers()
            return None

        sx = self._xscale
        sy = self._yscale
        # D3D9 LH Perspective constants (zNear=10.0, zFar=1500.0)
        m10 = 1500.0 / 1490.0
        m14 = -15000.0 / 1490.0

        # Row-major 4x4 ViewProjection = V(4x3) * P(4x4)
        return (
            r00 * sx, r01 * sy, r02 * m10, r02,
            r10 * sx, r11 * sy, r12 * m10, r12,
            r20 * sx, r21 * sy, r22 * m10, r22,
            tx * sx,  ty * sy,  tz * m10 + m14, tz,
        )

    def read_camera_state(
        self,
        *,
        viewport: tuple[int, int, int, int] | None = None,
        **_kwargs,
    ) -> dict | None:
        """Return camera state dict with the 4x4 ViewProjection matrix, or None if unavailable."""
        vp_mat = self.read_view_projection_matrix(viewport=viewport)
        if vp_mat is None:
            return None
        return {
            "view_proj": vp_mat,
            "view_matrix_va": hex(self._view_matrix_va) if self._view_matrix_va else None,
            "world_coord_mode": self._offsets.get("world_coord_mode", "centered_xz_ydown"),
        }


Win32CamReader = RagexeCameraReader
