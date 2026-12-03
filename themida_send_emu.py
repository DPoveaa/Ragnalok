#!/usr/bin/env python3
"""Emulador x86-32 sob demanda (Unicorn) para calcular o trailer de 1 byte C->S via VM do Themida.

Le paginas do Ragexe.exe exclusivamente em modo user-mode somente-leitura via ReadProcessMemory
(OpenProcess + ReadProcessMemory), nunca carrega drivers de kernel e executa
CRagConnection::SendPacket (0x004075A0) ate CStream::Send (0x00407460) em ambiente isolado
para extrair o pacote completo com o checksum de 1 byte.
"""

from __future__ import annotations

import argparse
from collections import deque
import ctypes
from ctypes import wintypes
import json
import os
os.environ.setdefault("UC_IGNORE_REG_BREAK", "1")
from pathlib import Path
import struct
import sys
import threading
import time

import psutil

_DLL_DIR_HANDLES: list[object] = []


def _configure_frozen_unicorn_dlls() -> None:
    """Garante que unicorn.dll e dependencias do bundle PyInstaller estejam no caminho de busca."""
    if not getattr(sys, "frozen", False):
        return
    meipass = getattr(sys, "_MEIPASS", None)
    exe_dir = Path(sys.executable).resolve().parent
    candidates: list[Path] = []
    if meipass:
        mp = Path(meipass)
        candidates.extend([mp, mp / "unicorn" / "lib"])
    candidates.extend([exe_dir / "_internal", exe_dir / "_internal" / "unicorn" / "lib"])
    if hasattr(os, "add_dll_directory"):
        for dll_dir in candidates:
            if dll_dir.is_dir():
                try:
                    _DLL_DIR_HANDLES.append(os.add_dll_directory(str(dll_dir)))
                except OSError:
                    pass
    if not os.environ.get("LIBUNICORN_PATH"):
        for dll_dir in candidates:
            if (dll_dir / "unicorn.dll").is_file():
                os.environ["LIBUNICORN_PATH"] = str(dll_dir)
                break


_configure_frozen_unicorn_dlls()

from unicorn import (
    UC_ARCH_X86,
    UC_ERR_FETCH_UNMAPPED,
    UC_ERR_READ_UNMAPPED,
    UC_ERR_WRITE_UNMAPPED,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ_UNMAPPED,
    UC_HOOK_MEM_UNMAPPED,
    UC_HOOK_MEM_WRITE,
    UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_HOOK_MEM_FETCH_UNMAPPED,
    UC_MODE_32,
    UC_PROT_ALL,
    Uc,
    UcError,
)
from unicorn.x86_const import (
    UC_X86_REG_CR0,
    UC_X86_REG_CR4,
    UC_X86_REG_EAX,
    UC_X86_REG_EBP,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDI,
    UC_X86_REG_EDX,
    UC_X86_REG_EFLAGS,
    UC_X86_REG_EIP,
    UC_X86_REG_ESI,
    UC_X86_REG_ESP,
    UC_X86_REG_MSR,
)

from ro_cmd_queue import (
    CRAG_OBF_SEED_OFFSET,
    CRAG_SENDPACKET_VA,
    RagnarokPacketCodec,
    S_INSTANCE_VA,
    TEXT_END_VA,
    TEXT_START_VA,
    pack_ro_coords,
)

CSTREAM_SEND_VA = 0x00407460
CRAG_SEND_SELECT_VA = 0x00408AE6
XOR_OBFUSCATE_VA = 0x004FD4C0
RAND_S_HELPER_VA = 0x00F42DB6

STACK_BASE_VA = 0x00180000
STACK_SIZE = 0x20000  # 128 KiB dedicados para pilha (0x00180000..0x001A0000)
STACK_INIT_ESP = 0x00190000
SCRATCH_BASE_VA = 0x0FFF0000
SCRATCH_SIZE = 0x10000  # 64 KiB para buffer de entrada e sentinela de retorno
PACKET_BUF_VA = 0x0FFF9000
STOP_SENTINEL_VA = 0x0FFFE000
HEAP_BASE_VA = 0x10000000
HEAP_SIZE = 0x00100000  # 1 MiB heap sintetico para stubs Win32/ntdll
TEB_VA = 0x0FFD0000
PEB_VA = 0x0FFD1000
WOW64_TRANSITION_VA = 0x7FFF0000
SYS_ADDR_MIN = 0x50000000
WOW64_ADDR_MIN = 0x77000000
RAGEXE_IMAGE_BASE = 0x00400000

PAGE_SIZE = 0x1000
DEFAULT_TIMEOUT_US = 500_000
DEFAULT_MAX_INSNS = 2_000_000
CALIBRATION_LOCK = threading.RLock()

STUBBED_WINAPI_NAMES: frozenset[str] = frozenset(
    {
        "rand_s",
        "gettickcount",
        "gettickcount64",
        "timegettime",
        "queryperformancecounter",
        "ntqueryperformancecounter",
        "queryperformancefrequency",
        "entercriticalsection",
        "leavecriticalsection",
        "initializecriticalsection",
        "deletecriticalsection",
        "rtlentercriticalsection",
        "rtlleavecriticalsection",
        "rtlinitializecriticalsection",
        "rtldeletecriticalsection",
        "tryentercriticalsection",
        "rtltryentercriticalsection",
        "initializecriticalsectionandspincount",
        "initializecriticalsectionex",
        "rtlallocateheap",
        "heapalloc",
        "rtlfreeheap",
        "heapfree",
        "rtlreallocateheap",
        "heaprealloc",
        "rtlsizeheap",
        "heapsize",
        "virtualalloc",
        "virtualfree",
        "virtualprotect",
        "localalloc",
        "globalalloc",
        "localfree",
        "globalfree",
        "waitforsingleobject",
        "waitformultipleobjects",
        "sleep",
        "getcurrentthreadid",
        "getcurrentprocessid",
        "getlasterror",
        "rtlgetlastwin32error",
        "setlasterror",
        "rtlsetlastwin32error",
        "tlsgetvalue",
        "tlssetvalue",
        "isdebuggerpresent",
        "checkremotedebuggerpresent",
        "getsystemtimeasfiletime",
        "closehandle",
        "ntclose",
        "outputdebugstringa",
        "outputdebugstringw",
        "getprocessheap",
        "getmodulehandlea",
        "getmodulehandlew",
    }
)


class PageFaultError(RuntimeError):
    """Falha ao ler pagina virtual via ReadProcessMemory ou dump offline."""


class ThemidaEmuError(RuntimeError):
    """Erro durante a emulacao Unicorn de CRagConnection::SendPacket."""


class _MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


def enable_se_debug_privilege() -> bool:
    """Habilita SeDebugPrivilege no token do processo atual (best-effort)."""
    try:
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        TOKEN_ADJUST_PRIVILEGES = 0x0020
        TOKEN_QUERY = 0x0008
        SE_PRIVILEGE_ENABLED = 0x00000002

        class LUID(ctypes.Structure):
            _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

        class LUID_AND_ATTRIBUTES(ctypes.Structure):
            _fields_ = [("Luid", LUID), ("Attributes", wintypes.DWORD)]

        class TOKEN_PRIVILEGES(ctypes.Structure):
            _fields_ = [("PrivilegeCount", wintypes.DWORD), ("Privileges", LUID_AND_ATTRIBUTES * 1)]

        k32.GetCurrentProcess.argtypes = []
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(LUID)]
        advapi32.LookupPrivilegeValueW.restype = wintypes.BOOL
        advapi32.AdjustTokenPrivileges.argtypes = [
            wintypes.HANDLE, wintypes.BOOL, ctypes.POINTER(TOKEN_PRIVILEGES),
            wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
        ]
        advapi32.AdjustTokenPrivileges.restype = wintypes.BOOL

        tok = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(k32.GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, ctypes.byref(tok)):
            return False
        try:
            luid = LUID()
            if not advapi32.LookupPrivilegeValueW(None, "SeDebugPrivilege", ctypes.byref(luid)):
                return False
            tp = TOKEN_PRIVILEGES()
            tp.PrivilegeCount = 1
            tp.Privileges[0].Luid = luid
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED
            advapi32.AdjustTokenPrivileges(tok, False, ctypes.byref(tp), 0, None, None)
            return ctypes.get_last_error() == 0
        finally:
            k32.CloseHandle(tok)
    except Exception:
        return False


class _PeSectionFallback:
    """Mapeia secoes (.text/.rdata/.data) do Ragexe.exe em disco rebased para live_base."""

    def __init__(self, exe_path: Path, live_base: int) -> None:
        self.exe_path = Path(exe_path)
        self.live_base = int(live_base) & 0xFFFFFFFF
        self._sections: list[tuple[int, int, bytes]] = []
        self._load()

    def _load(self) -> None:
        raw = self.exe_path.read_bytes()
        if len(raw) < 0x100 or raw[:2] != b"MZ":
            raise ThemidaEmuError(f"PE invalido: {self.exe_path}")
        e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
        if raw[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            raise ThemidaEmuError(f"Cabecalho PE ausente: {self.exe_path}")
        num_sec = struct.unpack_from("<H", raw, e_lfanew + 6)[0]
        opt_sz = struct.unpack_from("<H", raw, e_lfanew + 20)[0]
        sec_off = e_lfanew + 24 + opt_sz
        for i in range(num_sec):
            off = sec_off + i * 40
            if off + 40 > len(raw):
                break
            vsize, rva, raw_sz, raw_ptr = struct.unpack_from("<IIII", raw, off + 8)
            span = max(vsize, raw_sz)
            if span <= 0:
                continue
            sec_bytes = raw[raw_ptr : raw_ptr + raw_sz] if raw_ptr and raw_sz else b""
            if len(sec_bytes) < span:
                sec_bytes = sec_bytes + b"\x00" * (span - len(sec_bytes))
            start_va = (self.live_base + rva) & 0xFFFFFFFF
            self._sections.append((start_va, start_va + span, sec_bytes))

    def read_page(self, page_va: int) -> bytes | None:
        page_va &= 0xFFFFFFFF
        page_end = page_va + PAGE_SIZE
        out = bytearray(PAGE_SIZE)
        hit = False
        for sec_start, sec_end, sec_bytes in self._sections:
            ov_start = max(page_va, sec_start)
            ov_end = min(page_end, sec_end)
            if ov_start < ov_end:
                hit = True
                dst_off = ov_start - page_va
                src_off = ov_start - sec_start
                out[dst_off : dst_off + (ov_end - ov_start)] = sec_bytes[src_off : src_off + (ov_end - ov_start)]
        return bytes(out) if hit else None


class _Win32ProcessReader:
    """Leitor user-mode somente-leitura via OpenProcess + ReadProcessMemory."""

    PROCESS_VM_READ = 0x0010
    PROCESS_QUERY_INFORMATION = 0x0400
    MEM_COMMIT = 0x1000
    PAGE_NOACCESS = 0x01
    PAGE_GUARD = 0x100

    def __init__(self, process_name: str = "ragexe.exe", pid: int | None = None) -> None:
        self.process_name = process_name.lower()
        self._handle = None
        self.pid: int | None = int(pid) if pid else None
        self.base_va: int = RAGEXE_IMAGE_BASE
        self.exe_path: str | None = None
        self._k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        self._k32.OpenProcess.restype = wintypes.HANDLE
        self._k32.ReadProcessMemory.argtypes = [
            wintypes.HANDLE,
            wintypes.LPCVOID,
            wintypes.LPVOID,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self._k32.ReadProcessMemory.restype = wintypes.BOOL
        self._k32.VirtualQueryEx.argtypes = [
            wintypes.HANDLE,
            wintypes.LPCVOID,
            ctypes.POINTER(_MEMORY_BASIC_INFORMATION),
            ctypes.c_size_t,
        ]
        self._k32.VirtualQueryEx.restype = ctypes.c_size_t
        self._k32.CloseHandle.argtypes = [wintypes.HANDLE]
        self._k32.CloseHandle.restype = wintypes.BOOL

    _cached_pid: int | None = None

    def open(self) -> None:
        if self._handle:
            return
        pid = self.pid or _Win32ProcessReader._cached_pid
        if pid is not None:
            try:
                p = psutil.Process(pid)
                if not p.is_running() or (p.name() or "").lower() != self.process_name:
                    pid = None
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pid = None
        if pid is None:
            for proc in psutil.process_iter(["pid", "name"]):
                try:
                    if (proc.info.get("name") or "").lower() == self.process_name:
                        pid = int(proc.info["pid"])
                        break
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        if pid is None:
            raise ThemidaEmuError("Processo Ragexe.exe nao encontrado em execucao.")
        _Win32ProcessReader._cached_pid = pid
        enable_se_debug_privilege()
        h = self._k32.OpenProcess(self.PROCESS_VM_READ | self.PROCESS_QUERY_INFORMATION, False, pid)
        if not h:
            err = ctypes.get_last_error()
            raise ThemidaEmuError(f"OpenProcess(PID={pid}) falhou (WinError {err}).")
        self._handle = h
        self.pid = pid
        self._resolve_module_base(pid)

    def _resolve_module_base(self, pid: int) -> None:
        """Resolve lpBaseOfDll e exe_path reais do Ragexe.exe via Toolhelp32Snapshot."""
        try:
            class _MODENTRY32W(ctypes.Structure):
                _fields_ = [
                    ("dwSize", wintypes.DWORD),
                    ("th32ModuleID", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("GlblcntUsage", wintypes.DWORD),
                    ("ProccntUsage", wintypes.DWORD),
                    ("modBaseAddr", ctypes.POINTER(ctypes.c_ubyte)),
                    ("modBaseSize", wintypes.DWORD),
                    ("hModule", wintypes.HMODULE),
                    ("szModule", wintypes.WCHAR * 256),
                    ("szExePath", wintypes.WCHAR * 260),
                ]

            self._k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
            self._k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
            self._k32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_MODENTRY32W)]
            self._k32.Module32FirstW.restype = wintypes.BOOL
            self._k32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_MODENTRY32W)]
            self._k32.Module32NextW.restype = wintypes.BOOL
            snap = self._k32.CreateToolhelp32Snapshot(0x18, pid)
            if snap and snap != wintypes.HANDLE(-1).value:
                try:
                    me = _MODENTRY32W()
                    me.dwSize = ctypes.sizeof(_MODENTRY32W)
                    ok = self._k32.Module32FirstW(snap, ctypes.byref(me))
                    while ok:
                        if me.szModule.lower() == self.process_name:
                            base = ctypes.cast(me.modBaseAddr, ctypes.c_void_p).value or 0
                            if base:
                                self.base_va = int(base) & 0xFFFFFFFF
                            if me.szExePath:
                                self.exe_path = me.szExePath
                            break
                        ok = self._k32.Module32NextW(snap, ctypes.byref(me))
                finally:
                    self._k32.CloseHandle(snap)
        except Exception:
            pass
        if not self.exe_path:
            try:
                self.exe_path = psutil.Process(pid).exe()
            except Exception:
                pass

    def close(self) -> None:
        if self._handle:
            self._k32.CloseHandle(self._handle)
            self._handle = None

    def _is_readable(self, va: int, size: int) -> bool:
        if not self._handle or va < 0x10000 or va > 0x7FFFFFFF or size <= 0:
            return False
        mbi = _MEMORY_BASIC_INFORMATION()
        mbi_size = ctypes.sizeof(mbi)
        cur = va & 0xFFFFFFFF
        end = cur + size
        while cur < end:
            if self._k32.VirtualQueryEx(self._handle, ctypes.c_void_p(cur), ctypes.byref(mbi), mbi_size) != mbi_size:
                return False
            if mbi.State != self.MEM_COMMIT or (mbi.Protect & (self.PAGE_NOACCESS | self.PAGE_GUARD)) != 0:
                return False
            base_addr = int(mbi.BaseAddress or 0)
            reg_size = int(mbi.RegionSize or 0)
            if reg_size <= 0 or base_addr + reg_size <= cur:
                return False
            cur = base_addr + reg_size
        return True

    def read_va(self, va: int, size: int) -> bytes:
        if not self._handle:
            raise ThemidaEmuError("Win32ProcessReader nao aberto.")
        va &= 0xFFFFFFFF
        if not self._is_readable(va, size):
            raise PageFaultError(f"Regiao 0x{va:08X} ({size}B) protegida/nao mapeada (VirtualQueryEx)")
        buf = (ctypes.c_ubyte * size)()
        read_bytes = ctypes.c_size_t(0)
        ok = self._k32.ReadProcessMemory(
            self._handle,
            ctypes.c_void_p(va),
            buf,
            size,
            ctypes.byref(read_bytes),
        )
        if ok and read_bytes.value > 0:
            return bytes(buf[: read_bytes.value])
        err = ctypes.get_last_error()
        raise PageFaultError(f"ReadProcessMemory(0x{va:08X}, {size}) falhou (WinError {err})")

    def read_page_or_region(self, page_va: int, size: int = PAGE_SIZE) -> bytes:
        """Le uma pagina de 4 KiB via ReadProcessMemory com fallback VirtualQueryEx para sub-regioes."""
        if not self._handle:
            raise ThemidaEmuError("Win32ProcessReader nao aberto.")
        page_va &= 0xFFFFFFFF
        try:
            data = self.read_va(page_va, size)
            if len(data) == size:
                return data
        except PageFaultError:
            pass

        out = bytearray(size)
        any_read = False
        cur = page_va
        end = page_va + size
        mbi = _MEMORY_BASIC_INFORMATION()
        while cur < end:
            res = self._k32.VirtualQueryEx(
                self._handle,
                ctypes.c_void_p(cur),
                ctypes.byref(mbi),
                ctypes.sizeof(mbi),
            )
            if res == 0:
                break
            reg_base = int(mbi.BaseAddress or 0)
            reg_end = reg_base + int(mbi.RegionSize or 0)
            step_end = min(end, reg_end) if reg_end > cur else end
            chunk_len = step_end - cur
            if (
                chunk_len > 0
                and mbi.State == self.MEM_COMMIT
                and not (mbi.Protect & (self.PAGE_NOACCESS | self.PAGE_GUARD))
            ):
                try:
                    chunk = self.read_va(cur, chunk_len)
                    off = cur - page_va
                    out[off : off + len(chunk)] = chunk
                    any_read = True
                except PageFaultError:
                    pass
            cur = max(cur + 1, step_end)
        if not any_read:
            raise PageFaultError(f"Regiao 0x{page_va:08X} inacessivel via ReadProcessMemory/VirtualQueryEx")
        return bytes(out)

    def read_u32(self, va: int) -> int:
        return struct.unpack("<I", self.read_va(va, 4))[0]


class _OfflineUnpackedReader:
    """Leitor offline a partir de tools/unpacked/pefile.dll e sectionsd/ (.themida/.boot)."""

    SYNTH_INSTANCE_VA = 0x01800000

    def __init__(self, unpacked_dir: Path | None = None) -> None:
        self.unpacked_dir = unpacked_dir or (Path(__file__).resolve().parent / "tools" / "unpacked")
        self._pages: dict[int, bytes] = {}
        self._image_base: int = 0x00400000
        self._image_end: int = 0x03000000

    def open(self) -> None:
        import pefile

        pe_path = self.unpacked_dir / "pefile.dll"
        if not pe_path.exists():
            raise ThemidaEmuError(f"Dump offline nao encontrado: {pe_path}")
        pe = pefile.PE(str(pe_path), fast_load=True)
        base = pe.OPTIONAL_HEADER.ImageBase
        self._image_base = base
        self._image_end = base + pe.OPTIONAL_HEADER.SizeOfImage
        sec_dir = self.unpacked_dir / "sectionsd"
        for idx, sec in enumerate(pe.sections):
            name = sec.Name.decode("ascii", errors="ignore").rstrip("\x00 ") or f"sec_{idx}"
            va = base + sec.VirtualAddress
            data = sec.get_data()
            if len(data) == 0 and (sec_dir / name).exists():
                data = (sec_dir / name).read_bytes()
            if not data:
                continue
            for off in range(0, len(data), PAGE_SIZE):
                chunk = data[off : off + PAGE_SIZE]
                if len(chunk) < PAGE_SIZE:
                    chunk = chunk.ljust(PAGE_SIZE, b"\x00")
                self._pages[(va + off) & ~0xFFF] = chunk
        # Instancia sintetica zerada (m_obfKey_lo = 0, socket = 1)
        synth = bytearray(PAGE_SIZE)
        struct.pack_into("<I", synth, 4, 1)
        self._pages[self.SYNTH_INSTANCE_VA] = bytes(synth)

    def close(self) -> None:
        self._pages.clear()

    def read_va(self, va: int, size: int) -> bytes:
        page_va = va & ~0xFFF
        page = self._pages.get(page_va)
        if page is None:
            if self._image_base <= page_va < self._image_end:
                page = b"\x00" * PAGE_SIZE
            else:
                raise PageFaultError(f"Pagina ausente no dump offline: 0x{va:08X}")
        off = va & 0xFFF
        return page[off : off + size]

    def read_u32(self, va: int) -> int:
        if va == S_INSTANCE_VA:
            return self.SYNTH_INSTANCE_VA
        return struct.unpack("<I", self.read_va(va, 4))[0]


class ThemidaSendEmulator:
    """Emulador Unicorn x86-32 sob demanda conectado ao Ragexe.exe em modo somente-leitura."""

    def __init__(
        self,
        pid: int | None = None,
        s_instance_va: int = S_INSTANCE_VA,
        send_packet_va: int = CRAG_SENDPACKET_VA,
        cstream_send_va: int = CSTREAM_SEND_VA,
        timeout_us: int = DEFAULT_TIMEOUT_US,
        max_insns: int = DEFAULT_MAX_INSNS,
        debug_trace: bool = False,
    ) -> None:
        self._init_pid = int(pid) if pid else None
        self._base_s_instance_va = int(s_instance_va) & 0xFFFFFFFF
        self._base_send_packet_va = int(send_packet_va) & 0xFFFFFFFF
        self._base_cstream_send_va = int(cstream_send_va) & 0xFFFFFFFF
        self._image_base: int = RAGEXE_IMAGE_BASE
        self.s_instance_va = self._base_s_instance_va
        self.send_packet_va = self._base_send_packet_va
        self.cstream_send_va = self._base_cstream_send_va
        self._send_select_va: int = CRAG_SEND_SELECT_VA
        self._xor_obfuscate_va: int = XOR_OBFUSCATE_VA
        self._rand_s_helper_va: int = RAND_S_HELPER_VA
        self._text_start_va: int = TEXT_START_VA
        self._text_end_va: int = TEXT_END_VA
        self._pe_fallback: _PeSectionFallback | None = None
        self.timeout_us = int(timeout_us)
        self.max_insns = int(max_insns)
        self.debug_trace = bool(debug_trace)

        self._win32_reader: _Win32ProcessReader | None = None
        self._offline_reader: _OfflineUnpackedReader | None = None
        self._s_instance: int = 0
        self._page_cache: dict[int, bytes] = {}
        self._export_map: dict[int, tuple[str, str]] = {}
        self._parsed_dll_bases: set[int] = set()
        self._scanned_probes: set[int] = set()
        self._ws2_send_vas: set[int] = set()
        self._ws2_wsasend_vas: set[int] = set()
        self._ws2_select_vas: set[int] = set()
        self._ws2_dll_ranges: list[tuple[int, int]] = []
        self._iat_resolved: bool = False
        self._pid: int = 0x1234
        self._tid: int = 0x5678
        self._uc_lock = threading.RLock()
        self._dirty: bool = False
        self._uc: Uc | None = None
        self._base_ctx = None
        self._mapped_pages: set[int] = set()
        self._hooked_ws_vas: set[int] = set()
        self._hooked_stub_vas: set[int] = set()
        self._on_winapi_stub_cb = None
        self._out_buf_hook: int | None = None
        self._out_buf_hook_range: tuple[int, int] | None = None
        self._out_buf_watch: tuple[int, int, int] | None = None
        self._heap_state: dict = {}
        self._captured: dict[str, bytes | int | None] = {"packet": None, "fault_va": None}
        self._sys_crossings: deque[tuple[int, int, str, int]] = deque(maxlen=15)
        self._non_dll_trace: deque[tuple[int, int, int, int, int]] = deque(maxlen=20)
        self._exec_stats: dict[str, int] = {"insns": 0}
        self._active_payload: bytes = b""
        self._skip_xor_active: bool = False
        self._write_ptr_before: int | None = None
        self._last_unmapped_addr: int | None = None
        self._s_instance_stale: bool = False
        self._advanced_s_instance_diffs: dict[int, bytes] = {}
        self._send_counter: int = 0
        self._emu_backoff_until: float = 0.0

    @staticmethod
    def _detect_ragexe_pid_tid(pid_hint: int | None = None) -> tuple[int, int]:
        """Obtém (PID, main_TID) reais do Ragexe.exe via psutil para TEB/GetCurrentThreadId."""
        try:
            target_pid = pid_hint or _Win32ProcessReader._cached_pid
            if target_pid is not None:
                try:
                    proc = psutil.Process(int(target_pid))
                    if proc.is_running() and (proc.name() or "").lower() == "ragexe.exe":
                        threads = proc.threads()
                        tid = int(threads[0].id) if threads else 0x5678
                        return int(target_pid), tid
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            for proc in psutil.process_iter(["pid", "name"]):
                try:
                    pid = int(proc.info["pid"])
                    if pid_hint is not None:
                        if pid != pid_hint:
                            continue
                    elif (proc.info.get("name") or "").lower() != "ragexe.exe":
                        continue
                    _Win32ProcessReader._cached_pid = pid
                    threads = proc.threads()
                    tid = int(threads[0].id) if threads else 0x5678
                    return pid, tid
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception:
            pass
        return (pid_hint or 0x1234), 0x5678

    def _rebase_addresses(self, live_base: int) -> None:
        live = (int(live_base) & 0xFFFFFFFF) or RAGEXE_IMAGE_BASE
        self._image_base = live
        delta = live - RAGEXE_IMAGE_BASE
        self.s_instance_va = (self._base_s_instance_va + delta) & 0xFFFFFFFF
        self.send_packet_va = (self._base_send_packet_va + delta) & 0xFFFFFFFF
        self.cstream_send_va = (self._base_cstream_send_va + delta) & 0xFFFFFFFF
        self._send_select_va = (CRAG_SEND_SELECT_VA + delta) & 0xFFFFFFFF
        self._xor_obfuscate_va = (XOR_OBFUSCATE_VA + delta) & 0xFFFFFFFF
        self._rand_s_helper_va = (RAND_S_HELPER_VA + delta) & 0xFFFFFFFF
        self._text_start_va = (TEXT_START_VA + delta) & 0xFFFFFFFF
        self._text_end_va = (TEXT_END_VA + delta) & 0xFFFFFFFF

    def _init_pe_fallback(self, exe_path: str | None, live_base: int) -> None:
        candidates: list[Path] = []
        if exe_path:
            candidates.append(Path(exe_path))
        try:
            cfg_path = Path(__file__).resolve().parent / "filters_config.json"
            if cfg_path.is_file():
                cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
                grf = cfg.get("grf_path") or cfg.get("data_grf")
                if grf:
                    candidates.append(Path(grf).parent / "Ragexe.exe")
        except Exception:
            pass
        for cand in candidates:
            if cand.is_file():
                try:
                    self._pe_fallback = _PeSectionFallback(cand, live_base)
                    return
                except Exception:
                    continue

    def _resolve_s_instance(self, read_u32_fn) -> int:
        """Resolve o ponteiro `this` de CRagConnection suportando instancia inline em s_instance_va."""
        raw_val = read_u32_fn(self.s_instance_va)
        if raw_val == 0:
            raise ThemidaEmuError(f"s_instance nulo em 0x{self.s_instance_va:08X}")
        try:
            deref_val = read_u32_fn(raw_val)
            if self._text_start_va <= deref_val <= self._text_end_va:
                return self.s_instance_va
        except (PageFaultError, ThemidaEmuError):
            pass
        return raw_val

    def open(self, *, offline_dump: bool = False) -> None:
        """Abre leitor user-mode somente-leitura (OpenProcess + ReadProcessMemory -> dump offline)."""
        if self._win32_reader is not None or self._offline_reader is not None:
            return

        if offline_dump:
            off = _OfflineUnpackedReader()
            off.open()
            self._offline_reader = off
            self._s_instance = off.read_u32(self.s_instance_va)
            return

        w32 = _Win32ProcessReader(pid=self._init_pid)
        try:
            w32.open()
            self._rebase_addresses(w32.base_va)
            self._init_pe_fallback(w32.exe_path, w32.base_va)
            self._win32_reader = w32
            try:
                s_inst = self._resolve_s_instance(w32.read_u32)
            except PageFaultError:
                if self._pe_fallback is not None:
                    s_inst = self._resolve_s_instance(self._read_u32)
                else:
                    raise
            self._s_instance = s_inst
            self._pid, self._tid = self._detect_ragexe_pid_tid(w32.pid)
            return
        except Exception as w32_exc:
            self._win32_reader = None
            w32.close()
            raise ThemidaEmuError(
                f"Nao foi possivel ler memoria do Ragexe.exe via ReadProcessMemory: {w32_exc}."
            ) from w32_exc

    def mark_dirty(self) -> None:
        """Descarta diffs locais e marca s_instance para releitura via ReadProcessMemory."""
        with self._uc_lock:
            self._advanced_s_instance_diffs.clear()
            self._s_instance_stale = True
            self._send_counter = 0

    def clear_advanced_state(self) -> None:
        """Limpa o estado avancado de CStream (usado em troca de mapa 0x0AC7 ou nova conexao TCP)."""
        with self._uc_lock:
            self._advanced_s_instance_diffs.clear()
            self._s_instance_stale = True
            self._send_counter = 0

    def reset(self) -> None:
        """Reseta o estado avancado de CStream e marca s_instance para releitura rapida na proxima chamada."""
        with self._uc_lock:
            self._advanced_s_instance_diffs.clear()
            self._s_instance_stale = True
            self._send_counter = 0
            self._captured = {"packet": None, "fault_va": None}
            self._sys_crossings.clear()
            self._non_dll_trace.clear()
            self._exec_stats = {"insns": 0}
            self._active_payload = b""
            self._skip_xor_active = False

    def close(self) -> None:
        with self._uc_lock:
            self._uc = None
            self._base_ctx = None
            self._dirty = False
            self._mapped_pages.clear()
            self._hooked_ws_vas.clear()
            self._heap_state = {}
            self._captured = {"packet": None, "fault_va": None}
            self._sys_crossings.clear()
            self._non_dll_trace.clear()
            self._exec_stats = {"insns": 0}
            self._active_payload = b""
            self._skip_xor_active = False
            if self._win32_reader is not None:
                try:
                    self._win32_reader.close()
                finally:
                    self._win32_reader = None
            if self._offline_reader is not None:
                try:
                    self._offline_reader.close()
                finally:
                    self._offline_reader = None

    def __enter__(self) -> ThemidaSendEmulator:
        self.open()
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def _read_page_via_win32(self, page_va: int) -> bytes:
        """Le uma pagina de 4 KiB diretamente do processo Ragexe.exe via ReadProcessMemory/VirtualQueryEx."""
        if self._win32_reader is None:
            w32 = _Win32ProcessReader(pid=self._init_pid)
            w32.open()
            self._win32_reader = w32
        try:
            return self._win32_reader.read_page_or_region(page_va, PAGE_SIZE)
        except PageFaultError:
            if self._pe_fallback is not None:
                pe_page = self._pe_fallback.read_page(page_va)
                if pe_page is not None:
                    return pe_page
            # Se o processo foi reiniciado ou o handle ficou obsoleto, reabre uma vez
            self._win32_reader.close()
            self._win32_reader.open()
            self._rebase_addresses(self._win32_reader.base_va)
            try:
                return self._win32_reader.read_page_or_region(page_va, PAGE_SIZE)
            except PageFaultError:
                if self._pe_fallback is not None:
                    pe_page = self._pe_fallback.read_page(page_va)
                    if pe_page is not None:
                        return pe_page
                raise

    def _read_page(self, page_va: int) -> bytes:
        """Le uma pagina de 4 KiB do Ragexe.exe via ReadProcessMemory (com cache local)."""
        cached = self._page_cache.get(page_va)
        if cached is not None:
            return cached
        data: bytes | None = None
        if self._win32_reader is not None:
            data = self._read_page_via_win32(page_va)
        elif self._offline_reader is not None:
            data = self._offline_reader.read_va(page_va, PAGE_SIZE)
        else:
            raise ThemidaEmuError("Emulador nao inicializado (chame open() primeiro).")
        if len(data) != PAGE_SIZE:
            raise ThemidaEmuError(f"Leitura parcial em 0x{page_va:08X}: {len(data)} bytes")
        self._page_cache[page_va] = data
        return data

    def _read_bytes(self, va: int, size: int) -> bytes:
        """Le `size` bytes arbitrarios cruzando fronteiras de pagina."""
        va &= 0xFFFFFFFF
        out = bytearray()
        remaining = size
        cur = va
        while remaining > 0:
            page_va = cur & ~0xFFF
            off = cur & 0xFFF
            take = min(remaining, PAGE_SIZE - off)
            page = self._read_page(page_va)
            out.extend(page[off : off + take])
            cur += take
            remaining -= take
        return bytes(out)

    def _read_u16(self, va: int) -> int:
        return struct.unpack("<H", self._read_bytes(va, 2))[0]

    def _read_u32(self, va: int) -> int:
        return struct.unpack("<I", self._read_bytes(va, 4))[0]

    def _read_cstr(self, va: int, max_len: int = 128) -> str:
        try:
            raw = self._read_bytes(va, max_len)
        except (PageFaultError, ThemidaEmuError):
            return ""
        nul = raw.find(b"\x00")
        if nul >= 0:
            raw = raw[:nul]
        return raw.decode("ascii", errors="ignore")

    def _parse_pe_exports(self, dll_base: int, dll_name_hint: str | None = None) -> bool:
        """Analisa IMAGE_EXPORT_DIRECTORY de uma DLL carregada na memoria e registra exports."""
        dll_base &= 0xFFFFFFFF
        if dll_base in self._parsed_dll_bases:
            return True
        try:
            dos = self._read_bytes(dll_base, 0x40)
            if dos[:2] != b"MZ":
                return False
            e_lfanew = struct.unpack("<I", dos[0x3C:0x40])[0]
            if not (0x40 <= e_lfanew < 0x1000):
                return False
            pe_hdr = self._read_bytes(dll_base + e_lfanew, 0x80)
            if pe_hdr[:4] != b"PE\x00\x00":
                return False
            magic = struct.unpack("<H", pe_hdr[0x18:0x1A])[0]
            if magic != 0x010B:  # PE32
                return False
            self._parsed_dll_bases.add(dll_base)
            exp_rva, exp_size = struct.unpack("<II", pe_hdr[0x78:0x80])
            if exp_rva == 0 or exp_size == 0:
                return True
            exp_dir = self._read_bytes(dll_base + exp_rva, 40)
            (
                _chars,
                _ts,
                _maj,
                _min,
                name_rva,
                ord_base,
                num_funcs,
                num_names,
                addr_funcs_rva,
                addr_names_rva,
                addr_ords_rva,
            ) = struct.unpack("<IIHHIIIIIII", exp_dir)
            dll_name = (self._read_cstr(dll_base + name_rva) or dll_name_hint or f"dll_0x{dll_base:08x}").lower()
            if num_funcs == 0 or num_funcs > 0x10000 or num_names > 0x10000:
                return True
            funcs_raw = self._read_bytes(dll_base + addr_funcs_rva, num_funcs * 4)
            funcs = struct.unpack(f"<{num_funcs}I", funcs_raw)
            named_indices: set[int] = set()
            if num_names > 0 and addr_names_rva and addr_ords_rva:
                names_raw = self._read_bytes(dll_base + addr_names_rva, num_names * 4)
                ords_raw = self._read_bytes(dll_base + addr_ords_rva, num_names * 2)
                name_rvas = struct.unpack(f"<{num_names}I", names_raw)
                name_ords = struct.unpack(f"<{num_names}H", ords_raw)
                for n_rva, ord_idx in zip(name_rvas, name_ords):
                    if ord_idx >= num_funcs:
                        continue
                    rva = funcs[ord_idx]
                    if rva == 0 or (exp_rva <= rva < exp_rva + exp_size):
                        continue
                    func_name = self._read_cstr(dll_base + n_rva)
                    if not func_name:
                        continue
                    named_indices.add(ord_idx)
                    va = (dll_base + rva) & 0xFFFFFFFF
                    self._export_map[va] = (dll_name, func_name)
                    if dll_name in ("ws2_32.dll", "wsock32.dll"):
                        if func_name == "send":
                            self._ws2_send_vas.add(va)
                        elif func_name == "WSASend":
                            self._ws2_wsasend_vas.add(va)
                        elif func_name == "select":
                            self._ws2_select_vas.add(va)
            for idx, rva in enumerate(funcs):
                if idx in named_indices or rva == 0 or (exp_rva <= rva < exp_rva + exp_size):
                    continue
                va = (dll_base + rva) & 0xFFFFFFFF
                self._export_map.setdefault(va, (dll_name, f"ord_{ord_base + idx}"))
            return True
        except (PageFaultError, ThemidaEmuError, struct.error):
            return False

    def _ensure_dll_exports_for_addr(self, addr: int) -> tuple[str, str] | None:
        """Resolve o par (dll, export) para um endereco >= 0x70000000 via PE na memoria."""
        addr &= 0xFFFFFFFF
        hit = self._export_map.get(addr)
        if hit is not None:
            return hit
        if addr < SYS_ADDR_MIN:
            return None
        probe = addr & ~0xFFFF
        for _ in range(32):  # ate 2 MiB para tras
            if probe < SYS_ADDR_MIN:
                break
            if probe in self._parsed_dll_bases:
                break
            if probe not in self._scanned_probes:
                self._scanned_probes.add(probe)
                if self._parse_pe_exports(probe):
                    break
            probe -= 0x10000
        return self._export_map.get(addr)

    def _resolve_ragexe_iat(self) -> None:
        """Resolve imports da IAT do Ragexe.exe (0x00400000) para identificar ws2_32!send/WSASend e APIs."""
        if self._iat_resolved:
            return
        self._iat_resolved = True
        try:
            img_base = self._image_base
            dos = self._read_bytes(img_base, 0x40)
            if dos[:2] != b"MZ":
                return
            e_lfanew = struct.unpack("<I", dos[0x3C:0x40])[0]
            pe_hdr = self._read_bytes(img_base + e_lfanew, 0x88)
            if pe_hdr[:4] != b"PE\x00\x00" or struct.unpack("<H", pe_hdr[0x18:0x1A])[0] != 0x010B:
                return
            imp_rva, imp_size = struct.unpack("<II", pe_hdr[0x80:0x88])
            if imp_rva == 0 or imp_size == 0:
                return
            for desc_idx in range(256):
                desc = self._read_bytes(img_base + imp_rva + desc_idx * 20, 20)
                orig_thunk_rva, _ts, _fwd, name_rva, first_thunk_rva = struct.unpack("<IIIII", desc)
                if name_rva == 0 or first_thunk_rva == 0:
                    break
                dll_name = self._read_cstr(img_base + name_rva).lower()
                if not dll_name:
                    continue
                for idx in range(4096):
                    func_va = self._read_u32(img_base + first_thunk_rva + idx * 4)
                    if func_va == 0:
                        break
                    func_name = ""
                    if orig_thunk_rva:
                        thunk = self._read_u32(img_base + orig_thunk_rva + idx * 4)
                        if thunk & 0x80000000:
                            func_name = f"ord_{thunk & 0xFFFF}"
                        elif thunk:
                            func_name = self._read_cstr(img_base + thunk + 2)
                    if func_va >= 0x10000000:
                        if func_name:
                            self._export_map.setdefault(func_va, (dll_name, func_name))
                        if dll_name in ("ws2_32.dll", "wsock32.dll"):
                            if func_name in ("send", "ord_19"):
                                self._ws2_send_vas.add(func_va)
                            elif func_name == "WSASend":
                                self._ws2_wsasend_vas.add(func_va)
                            elif func_name in ("select", "ord_18"):
                                self._ws2_select_vas.add(func_va)
                        if dll_name in (
                            "ws2_32.dll",
                            "wsock32.dll",
                            "kernel32.dll",
                            "kernelbase.dll",
                            "ntdll.dll",
                            "ucrtbase.dll",
                            "winmm.dll",
                        ):
                            self._ensure_dll_exports_for_addr(func_va)
        except (PageFaultError, ThemidaEmuError, struct.error):
            return

    def _resolve_loaded_modules_win32(self) -> None:
        """Enumera modulos 32-bit no processo via Toolhelp32 (funciona tanto com PhysMem quanto Win32)."""
        target_pid = (
            self._win32_reader.pid
            if (self._win32_reader is not None and self._win32_reader.pid is not None)
            else self._pid
        )
        if not target_pid or target_pid == 0x1234:
            return
        try:
            TH32CS_SNAPMODULE = 0x00000008
            TH32CS_SNAPMODULE32 = 0x00000010

            class MODULEENTRY32W(ctypes.Structure):
                _fields_ = [
                    ("dwSize", wintypes.DWORD),
                    ("th32ModuleID", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("GlblcntUsage", wintypes.DWORD),
                    ("ProccntUsage", wintypes.DWORD),
                    ("modBaseAddr", ctypes.POINTER(ctypes.c_ubyte)),
                    ("modBaseSize", wintypes.DWORD),
                    ("hModule", wintypes.HMODULE),
                    ("szModule", wintypes.WCHAR * 256),
                    ("szExePath", wintypes.WCHAR * 260),
                ]

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
            k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
            k32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
            k32.Module32FirstW.restype = wintypes.BOOL
            k32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
            k32.Module32NextW.restype = wintypes.BOOL

            snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, int(target_pid))
            if not snap or snap == wintypes.HANDLE(-1).value:
                return
            try:
                me = MODULEENTRY32W()
                me.dwSize = ctypes.sizeof(MODULEENTRY32W)
                ok = k32.Module32FirstW(snap, ctypes.byref(me))
                while ok:
                    base = ctypes.cast(me.modBaseAddr, ctypes.c_void_p).value or 0
                    mod_size = int(me.modBaseSize or 0)
                    name = (me.szModule or "").lower()
                    if base >= 0x10000000 and name in ("ws2_32.dll", "wsock32.dll"):
                        if mod_size > 0:
                            rng = (base, base + mod_size - 1)
                            if rng not in self._ws2_dll_ranges:
                                self._ws2_dll_ranges.append(rng)
                    if base >= 0x10000000 and (
                        name in (
                            "ws2_32.dll",
                            "wsock32.dll",
                            "kernel32.dll",
                            "kernelbase.dll",
                            "ntdll.dll",
                            "ucrtbase.dll",
                            "winmm.dll",
                        )
                        or name.startswith(("msvcr", "vcruntime"))
                    ):
                        self._parse_pe_exports(base, name)
                    ok = k32.Module32NextW(snap, ctypes.byref(me))
            finally:
                k32.CloseHandle(snap)
        except Exception:
            return

    @staticmethod
    def _uc_read_u32(uc_inst: Uc, va: int) -> int:
        return struct.unpack("<I", uc_inst.mem_read(va, 4))[0]

    @staticmethod
    def _decode_unmapped_addr_from_eip(uc_inst: Uc, eip: int) -> int | None:
        """Decodifica instrucoes x86-32 em EIP (ex.: ff 25 <disp32>, ff 15 <disp32>, a1 <disp32>) para achar o VA lido."""
        try:
            code = bytes(uc_inst.mem_read(eip & 0xFFFFFFFF, 15))
        except Exception:
            return None
        if not code:
            return None
        idx = 0
        n = len(code)
        while idx < n and code[idx] in (0x66, 0x67, 0xF0, 0xF2, 0xF3, 0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65):
            idx += 1
        if idx >= n:
            return None
        op = code[idx]
        # jmp/call/push dword ptr [disp32]: ff 25 / ff 15 / ff 35
        if op == 0xFF and idx + 6 <= n and code[idx + 1] in (0x15, 0x25, 0x35):
            return struct.unpack_from("<I", code, idx + 2)[0]
        # mov al/eax, [disp32] ou mov [disp32], al/eax: a0..a3
        if op in (0xA0, 0xA1, 0xA2, 0xA3) and idx + 5 <= n:
            return struct.unpack_from("<I", code, idx + 1)[0]
        # Instrucoes comuns com ModR/M (incluindo 2-byte 0x0F xx)
        modrm_idx = -1
        if op == 0x0F and idx + 2 < n:
            modrm_idx = idx + 2
        elif op in (
            0x01, 0x03, 0x09, 0x0B, 0x21, 0x23, 0x29, 0x2B, 0x31, 0x33, 0x39, 0x3B,
            0x80, 0x81, 0x83, 0x84, 0x85, 0x88, 0x89, 0x8A, 0x8B, 0xC6, 0xC7, 0xF6, 0xF7, 0xFE, 0xFF,
        ) and idx + 1 < n:
            modrm_idx = idx + 1
        if modrm_idx >= 0 and modrm_idx < n:
            modrm = code[modrm_idx]
            mod = (modrm >> 6) & 3
            rm = modrm & 7
            if mod == 0 and rm == 5 and modrm_idx + 5 <= n:
                return struct.unpack_from("<I", code, modrm_idx + 1)[0]
            reg_map = (
                UC_X86_REG_EAX,
                UC_X86_REG_ECX,
                UC_X86_REG_EDX,
                UC_X86_REG_EBX,
                UC_X86_REG_ESP,
                UC_X86_REG_EBP,
                UC_X86_REG_ESI,
                UC_X86_REG_EDI,
            )
            if mod in (0, 1, 2) and rm != 4:
                base_val = uc_inst.reg_read(reg_map[rm]) & 0xFFFFFFFF
                if mod == 0:
                    return base_val
                if mod == 1 and modrm_idx + 2 <= n:
                    disp8 = struct.unpack_from("<b", code, modrm_idx + 1)[0]
                    return (base_val + disp8) & 0xFFFFFFFF
                if mod == 2 and modrm_idx + 5 <= n:
                    disp32 = struct.unpack_from("<i", code, modrm_idx + 1)[0]
                    return (base_val + disp32) & 0xFFFFFFFF
        return None

    @staticmethod
    def _uc_mem_map(uc_inst: Uc, address: int, size: int, perms: int = UC_PROT_ALL) -> None:
        """Valida handle Unicorn, alinhamento de pagina e tipos antes de chamar uc.mem_map."""
        uch = getattr(uc_inst, "_uch", None)
        if uch is None or not getattr(uch, "value", None):
            raise ThemidaEmuError("Handle Unicorn (_uch) nulo ao chamar mem_map.")
        addr = int(address)
        sz = int(size)
        prot = int(perms)
        if addr < 0 or (addr & 0xFFF) != 0:
            raise ThemidaEmuError(f"Endereco nao alinhado a pagina em mem_map: 0x{addr:X}")
        if sz <= 0 or (sz & 0xFFF) != 0:
            raise ThemidaEmuError(f"Tamanho invalido/nao alinhado em mem_map: 0x{sz:X}")
        fh = sys.modules.get("faulthandler")
        was_enabled = bool(fh is not None and getattr(fh, "is_enabled", lambda: False)())
        main_mod = sys.modules.get("__main__")
        log_file = getattr(main_mod, "_SESSION_LOG_FILE", None) if main_mod is not None else None
        if was_enabled:
            try:
                fh.disable()
            except Exception:
                was_enabled = False
        try:
            uc_inst.mem_map(addr, sz, prot)
        finally:
            if was_enabled:
                try:
                    if log_file is not None and not getattr(log_file, "closed", True):
                        fh.enable(log_file)
                    else:
                        fh.enable()
                except Exception:
                    pass

    def _map_page_if_needed(self, uc: Uc, page_va: int, mapped_pages: set[int]) -> bool:
        """Mapeia uma pagina de 4096 bytes do Ragexe.exe no Unicorn se ainda nao estiver mapeada."""
        page_va &= ~0xFFF
        if page_va < 0x10000 or page_va in mapped_pages:
            return False
        try:
            page_data = self._read_page(page_va)
        except (PageFaultError, ThemidaEmuError):
            return False
        try:
            self._uc_mem_map(uc, page_va, PAGE_SIZE, UC_PROT_ALL)
        except UcError:
            pass
        uc.mem_write(page_va, page_data)
        mapped_pages.add(page_va)
        return True

    def _pre_map_minimal_pages(self, uc: Uc, mapped_pages: set[int]) -> None:
        """Mapeia apenas paginas minimas: s_instance, cstream_send e ate 64 KB ao redor de entry_eip."""
        entry_page = self.send_packet_va & ~0xFFF
        start_page = max(0x10000, entry_page - 0x4000)
        end_page = start_page + 0x10000  # maximo 64 KB (16 paginas)
        pre_pages = set(range(start_page, end_page, PAGE_SIZE))
        pre_pages.add(entry_page)
        pre_pages.add((self.send_packet_va + 15) & ~0xFFF)
        pre_pages.add(self.cstream_send_va & ~0xFFF)
        if self._s_instance >= 0x10000:
            pre_pages.add(self._s_instance & ~0xFFF)
            pre_pages.add((self._s_instance + 0x3FF) & ~0xFFF)
        for p_va in sorted(pre_pages):
            self._map_page_if_needed(uc, p_va, mapped_pages)

    def _ensure_uc(self) -> Uc:
        """Inicializa (ou reutiliza) a instancia Unicorn persistente com paginas e hooks da sessao."""
        with self._uc_lock:
            if self._uc is not None:
                new_ws = (self._ws2_send_vas | self._ws2_wsasend_vas | self._ws2_select_vas) - self._hooked_ws_vas
                for ws_va in sorted(new_ws):
                    self._uc.hook_add(UC_HOOK_CODE, self._on_ws2_send_cb, begin=ws_va, end=ws_va + 1)
                    self._hooked_ws_vas.add(ws_va)
                if self._on_winapi_stub_cb is not None:
                    for stub_va, (_dll, fname) in list(self._export_map.items()):
                        if stub_va not in self._hooked_stub_vas and fname.lower() in STUBBED_WINAPI_NAMES:
                            self._uc.hook_add(UC_HOOK_CODE, self._on_winapi_stub_cb, begin=stub_va, end=stub_va + 1)
                            self._hooked_stub_vas.add(stub_va)
                return self._uc

            uc = Uc(UC_ARCH_X86, UC_MODE_32)
            uch = getattr(uc, "_uch", None)
            if uch is None or not getattr(uch, "value", None):
                raise ThemidaEmuError("Unicorn retornou handle nulo em Uc(UC_ARCH_X86, UC_MODE_32).")

            self._mapped_pages = set()
            self._hooked_ws_vas = set()
            self._hooked_stub_vas = set()
            self._out_buf_hook = None
            self._out_buf_hook_range = None
            self._captured = {"packet": None, "fault_va": None, "trailer_va_written": None}
            self._sys_crossings = deque(maxlen=15)
            self._non_dll_trace = deque(maxlen=20)
            self._exec_stats = {"insns": 0}
            self._heap_state = {
                "ptr": HEAP_BASE_VA,
                "sizes": {},
                "tls": {},
                "tick": 0x12345678,
                "qpc": 0x00001000_00000000,
                "last_err": 0,
            }

            mapped_pages = self._mapped_pages
            captured = self._captured
            sys_crossings = self._sys_crossings
            non_dll_trace = self._non_dll_trace
            exec_stats = self._exec_stats
            heap_state = self._heap_state

            # Regiao de pilha dedicada (0x00180000..0x001A0000) com ESP inicial em 0x00190000
            self._uc_mem_map(uc, STACK_BASE_VA, STACK_SIZE, UC_PROT_ALL)
            for off in range(0, STACK_SIZE, PAGE_SIZE):
                mapped_pages.add(STACK_BASE_VA + off)

            # Regiao scratch privada (buffer do pacote e sentinela de parada)
            self._uc_mem_map(uc, SCRATCH_BASE_VA, SCRATCH_SIZE, UC_PROT_ALL)
            for off in range(0, SCRATCH_SIZE, PAGE_SIZE):
                mapped_pages.add(SCRATCH_BASE_VA + off)

            # Heap sintetico para RtlAllocateHeap / HeapAlloc / VirtualAlloc
            self._uc_mem_map(uc, HEAP_BASE_VA, HEAP_SIZE, UC_PROT_ALL)
            for off in range(0, HEAP_SIZE, PAGE_SIZE):
                mapped_pages.add(HEAP_BASE_VA + off)

            # TEB32 / PEB32 sinteticos para acesso via FS:[0x00..0xC0] (SEH, Self=FS:[0x18], PEB=FS:[0x30], WOW64=FS:[0xC0])
            self._uc_mem_map(uc, TEB_VA, PAGE_SIZE * 2, UC_PROT_ALL)
            mapped_pages.add(TEB_VA)
            mapped_pages.add(PEB_VA)
            self._uc_mem_map(uc, WOW64_TRANSITION_VA, PAGE_SIZE, UC_PROT_ALL)
            mapped_pages.add(WOW64_TRANSITION_VA)
            uc.mem_write(WOW64_TRANSITION_VA, b"\xEA" + struct.pack("<I", WOW64_TRANSITION_VA + 9) + b"\x33\x00")
            uc.mem_write(TEB_VA + 0x00, struct.pack("<I", 0xFFFFFFFF))  # SEH chain end
            uc.mem_write(TEB_VA + 0x04, struct.pack("<I", STACK_INIT_ESP + 0x4000))  # StackBase
            uc.mem_write(TEB_VA + 0x08, struct.pack("<I", STACK_BASE_VA))  # StackLimit
            uc.mem_write(TEB_VA + 0x18, struct.pack("<I", TEB_VA))  # TEB Self
            uc.mem_write(TEB_VA + 0x20, struct.pack("<I", self._pid & 0xFFFFFFFF))  # UniqueProcess
            uc.mem_write(TEB_VA + 0x24, struct.pack("<I", self._tid & 0xFFFFFFFF))  # UniqueThread
            uc.mem_write(TEB_VA + 0x2C, struct.pack("<I", TEB_VA + 0x800))  # TLS array
            uc.mem_write(TEB_VA + 0x30, struct.pack("<I", PEB_VA))  # PEB pointer
            uc.mem_write(TEB_VA + 0xC0, struct.pack("<I", WOW64_TRANSITION_VA))  # WOW32Reserved
            uc.mem_write(PEB_VA + 0x08, struct.pack("<I", self._image_base))  # ImageBaseAddress
            uc.mem_write(PEB_VA + 0x18, struct.pack("<I", 0x00150000))  # ProcessHeap
            uc.reg_write(UC_X86_REG_MSR, (0xC0000100, TEB_VA))
            uc.mem_write(STOP_SENTINEL_VA, b"\xCC")
            # Habilita SSE/XMM (CR0: PE|MP|ET = 0x13, CR4: OSFXSR|OSXMMEXCPT = 0x600)
            uc.reg_write(UC_X86_REG_CR0, 0x13)
            uc.reg_write(UC_X86_REG_CR4, 0x600)

            # Pre-mapeia apenas paginas minimas (s_instance, cstream_send e ate 64 KB ao redor de entry_eip)
            self._pre_map_minimal_pages(uc, mapped_pages)
            uc.reg_write(UC_X86_REG_ESP, STACK_INIT_ESP)

            try:
                self._base_ctx = uc.context_save()
            except Exception:
                self._base_ctx = None

            self._uc = uc
            return uc

    def _refresh_s_instance_in_uc(self, uc: Uc, mapped_pages: set[int]) -> bytes:
        """Relê apenas as paginas de s_instance da RAM real e mescla o estado avancado em cache (se houver)."""
        if self._s_instance < 0x10000:
            self._s_instance = self.s_instance_va
        inst_pages = {
            self._s_instance & ~0xFFF,
            (self._s_instance + 0x3FF) & ~0xFFF,
        }
        for p_va in sorted(inst_pages):
            if p_va < 0x10000:
                continue
            self._page_cache.pop(p_va, None)
            try:
                p_data = self._read_page(p_va)
            except (PageFaultError, ThemidaEmuError):
                continue
            if p_va not in mapped_pages:
                try:
                    uc.mem_map(p_va, PAGE_SIZE, UC_PROT_ALL)
                except UcError:
                    pass
                mapped_pages.add(p_va)
            uc.mem_write(p_va, p_data)

        # Mescla campos mutaveis de estado/contador/hash/LFSR avancados por emulacoes anteriores
        if self._advanced_s_instance_diffs:
            for off, val in self._advanced_s_instance_diffs.items():
                try:
                    uc.mem_write(self._s_instance + off, val)
                except Exception:
                    pass
        try:
            return bytes(uc.mem_read(self._s_instance, 0x400))
        except Exception:
            return b""

    def _commit_s_instance_diffs(self, uc: Uc, before: bytes) -> None:
        """Extrai e acumula os campos mutaveis de s_instance (+0x34..+0x200) atualizados pela emulacao."""
        if not before:
            return
        try:
            after = bytes(uc.mem_read(self._s_instance, len(before)))
        except Exception:
            return
        # Preserva ponteiros de vtable/socket/out_buf (+0x00..+0x33) da RAM real;
        # acumula todos os campos de estado/contador/hash/LFSR/obf (+0x34..+0x200)
        for off in range(0x34, len(before), 4):
            chunk_after = after[off : off + 4]
            if chunk_after != before[off : off + 4]:
                self._advanced_s_instance_diffs[off] = chunk_after

    def sign_packet(
        self,
        payload: bytes,
        *,
        skip_xor: bool = False,
        commit_state: bool = True,
        force_refresh: bool = False,
    ) -> bytes:
        """Alias para build_packet(payload, skip_xor=skip_xor, commit_state=commit_state, force_refresh=force_refresh)."""
        return self.build_packet(
            payload, skip_xor=skip_xor, commit_state=commit_state, force_refresh=force_refresh
        )

    def calibrate_checksum_params(
        self,
        real_samples: list[tuple[bytes, int]] | None = None,
        *,
        save: bool = True,
        params_path: Path | str | None = None,
    ) -> dict | None:
        """Executa sondagem unica via Unicorn para calibrar e salvar tools/checksum_params.json."""
        with CALIBRATION_LOCK:
            probe_payloads: list[bytes] = [
                b"\x60\x03\x00\x00\x00\x00",
                b"\x60\x03\x01\x02\x03\x04",
                b"\x5f\x03\x20\x04\x10",
                b"\x5f\x03\x35\x18\x20",
                b"\x68\x03\x11\x22\x33\x44",
                b"\x68\x03\x55\x66\x77\x88",
                b"\x60\x03\xaa\xbb\xcc\xdd",
                b"\x5f\x03\x48\x2c\x30",
            ]
            samples: list[tuple[bytes, int]] = []
            if real_samples:
                for body, chk in real_samples:
                    if body:
                        samples.append((bytes(body), int(chk) & 0xFF))
            emu_samples: list[tuple[bytes, int]] = []
            for body in probe_payloads:
                out_pkt = self.build_packet(body, skip_xor=False)
                if isinstance(out_pkt, (bytes, bytearray)) and len(out_pkt) == len(body) + 1:
                    emu_samples.append((body, out_pkt[-1] & 0xFF))
            combined = samples + emu_samples
            if len(combined) < 3:
                return None

            params = _solve_checksum_params_from_samples(combined)
            if params is None and len(emu_samples) >= 3 and samples:
                params = _solve_checksum_params_from_samples(emu_samples)
            if params is None:
                return None

            params["calibrated_by"] = "themida_send_emu"
            params["verified_packets"] = len(combined)
            if save:
                save_checksum_params(params, params_path=params_path)
            return params

    def build_packet(
        self,
        payload: bytes,
        *,
        skip_xor: bool = False,
        commit_state: bool = True,
        force_refresh: bool = False,
    ) -> bytes:
        """Emula CRagConnection::SendPacket em VM Unicorn persistente sob RLock."""
        with self._uc_lock:
            return self._build_packet_locked(
                payload, skip_xor=skip_xor, commit_state=commit_state, force_refresh=force_refresh
            )

    def _build_packet_locked(
        self,
        payload: bytes,
        *,
        skip_xor: bool = False,
        commit_state: bool = True,
        force_refresh: bool = False,
    ) -> bytes:
        """Implementacao interna de build_packet (chamada sob self._uc_lock)."""
        if not payload:
            raise ValueError("payload nao pode ser vazio")
        if len(payload) > 0x4000:
            raise ValueError(f"payload muito grande para scratch buffer: {len(payload)} bytes")
        if time.monotonic() < self._emu_backoff_until:
            raise ThemidaEmuError("Emulacao em cooldown (120ms) apos falha de memoria nao mapeada")
        if self._win32_reader is None and self._offline_reader is None:
            self.open()

        need_resync = (self._uc is None) or self._dirty
        if need_resync or not self._iat_resolved:
            self._resolve_ragexe_iat()
            self._resolve_loaded_modules_win32()

        if need_resync:
            self._dirty = False
            self._uc = None
            self._base_ctx = None
            self._page_cache.clear()
            if self._win32_reader is not None:
                self._s_instance = self._resolve_s_instance(self._win32_reader.read_u32)
                self._pid, self._tid = self._detect_ragexe_pid_tid(self._win32_reader.pid)
        if self._s_instance < 0x10000:
            self._s_instance = self.s_instance_va
        hooks_needed = self._uc is None
        uc = self._ensure_uc()
        mapped_pages = self._mapped_pages
        if hooks_needed or need_resync:
            # Garante paginas minimas (entry_eip, cstream_send_va, s_instance) apenas na inicializacao/resync
            self._pre_map_minimal_pages(uc, mapped_pages)
        # Rele s_instance da RAM real quando marcado como stale, em force_refresh ou em sondagem (commit_state=False)
        if force_refresh:
            self._advanced_s_instance_diffs.clear()
            self._send_counter = 0
        if force_refresh or self._s_instance_stale or not commit_state:
            self._s_instance_stale = False
            s_inst_before_merge = self._refresh_s_instance_in_uc(uc, mapped_pages)
        else:
            try:
                s_inst_before_merge = bytes(uc.mem_read(self._s_instance, 0x400))
            except Exception:
                s_inst_before_merge = b""
        captured = self._captured
        sys_crossings = self._sys_crossings
        non_dll_trace = self._non_dll_trace
        exec_stats = self._exec_stats
        heap_state = self._heap_state

        self._active_payload = bytes(payload)
        self._skip_xor_active = bool(skip_xor)
        captured["packet"] = None
        captured["fault_va"] = None
        captured["trailer_va_written"] = None
        sys_crossings.clear()
        non_dll_trace.clear()
        exec_stats["insns"] = 0

        # Pre-ofusca com RagnarokPacketCodec (m_obfKey_lo em s_instance + 0x88) quando skip_xor=False,
        # pois CRagConnection::SendPacket (0x004075A0) chama XorObfuscate (0x004FD4C0) em 0x00407700
        # para desofuscar o buffer in-place antes de entrar na VM do Themida (0x0040771C).
        if skip_xor:
            wire_in = bytes(payload)
        else:
            obf_seed = self._uc_read_u32(uc, self._s_instance + CRAG_OBF_SEED_OFFSET)
            _, _, wire_in = RagnarokPacketCodec(obf_seed).encode(bytes(payload))

        # Escreve payload na memoria scratch (zerando bytes seguintes para detectar trailer de 1 byte)
        uc.mem_write(PACKET_BUF_VA, wire_in + b"\x00" * 16)

        s_inst_snapshot = s_inst_before_merge

        plen = len(payload)
        # Layout da pilha em 0x004075A0:
        #   [ESP+0x00] = ret_addr (STOP_SENTINEL_VA)
        #   [ESP+0x04] = size ([ebp+0x08])
        #   [ESP+0x08..0x24] = 4 pares (buf_ptr, size) para qualquer slot m_obfKey_lo & 3
        stack_frame = struct.pack(
            "<IIIIIIIIII",
            STOP_SENTINEL_VA,
            plen,
            PACKET_BUF_VA,
            plen,
            PACKET_BUF_VA,
            plen,
            PACKET_BUF_VA,
            plen,
            PACKET_BUF_VA,
            plen,
        )
        uc.mem_write(STACK_INIT_ESP, stack_frame)
        uc.reg_write(UC_X86_REG_ESP, STACK_INIT_ESP)
        uc.reg_write(UC_X86_REG_ECX, self._s_instance)

        def _uc_read_u32(uc_inst: Uc, va: int) -> int:
            return struct.unpack("<I", uc_inst.mem_read(va, 4))[0]

        def _alloc_heap(size_bytes: int, zero: bool = False, align: int = 16) -> int:
            sz = max(align, int(size_bytes))
            cur = (heap_state["ptr"] + (align - 1)) & ~(align - 1)
            if cur + sz > HEAP_BASE_VA + HEAP_SIZE:
                return 0
            heap_state["ptr"] = cur + sz
            heap_state["sizes"][cur] = size_bytes
            if zero:
                uc.mem_write(cur, b"\x00" * sz)
            return cur

        def _read_out_buffer_packet(uc_inst: Uc) -> bytes | None:
            wp_before = self._write_ptr_before
            if wp_before is None:
                return None
            expected_len = len(self._active_payload) + 1
            if expected_len <= 0 or expected_len > 0x10000:
                return None
            try:
                wp_after = _uc_read_u32(uc_inst, self._s_instance + 0x2C)
                buf_base = _uc_read_u32(uc_inst, self._s_instance + 0x24)
            except Exception:
                return None
            if wp_after == wp_before:
                return None
            try:
                if wp_after > wp_before:
                    if (wp_after - wp_before) != expected_len:
                        return None
                    read_va = wp_before if wp_before >= 0x10000 else (buf_base + wp_before)
                    if read_va < 0x10000:
                        return None
                    return bytes(uc_inst.mem_read(read_va, expected_len))
                # Wrap-around no ring buffer (wp_after < wp_before)
                if buf_base < 0x10000:
                    return None
                if wp_before >= 0x10000:
                    head_len = wp_after - buf_base
                    start_va = wp_before
                else:
                    head_len = wp_after
                    start_va = buf_base + wp_before
                if not (0 <= head_len < expected_len):
                    return None
                tail_len = expected_len - head_len
                part1 = bytes(uc_inst.mem_read(start_va, tail_len)) if tail_len > 0 else b""
                part2 = bytes(uc_inst.mem_read(buf_base, head_len)) if head_len > 0 else b""
                return part1 + part2
            except Exception:
                return None

        def _capture_buf(uc_inst: Uc, buf_ptr: int, out_len: int, source: str) -> bool:
            if out_len <= 0 or out_len > 0x10000 or buf_ptr < 0x10000:
                return False
            try:
                data = bytes(uc_inst.mem_read(buf_ptr, out_len))
            except Exception as exc:
                raise ThemidaEmuError(f"Falha ao ler buffer em {source} (0x{buf_ptr:08X}, {out_len}): {exc}") from exc
            captured["packet"] = data
            uc_inst.emu_stop()
            return True

        def _scan_stack_for_packet(uc_inst: Uc, esp: int) -> bytes | None:
            active_pl = self._active_payload
            expected_len = len(active_pl) + 1
            if expected_len < 6 or len(active_pl) < 2:
                return None
            opcode = active_pl[:2]
            fallback_match: bytes | None = None
            for off in range(0, 0x200, 4):
                try:
                    ptr = _uc_read_u32(uc_inst, esp + off)
                except Exception:
                    break
                if ptr < 0x10000 or ptr >= SYS_ADDR_MIN or ptr == PACKET_BUF_VA:
                    continue
                try:
                    cand = bytes(uc_inst.mem_read(ptr, expected_len))
                except Exception:
                    continue
                if cand[:2] == opcode:
                    if cand[:-1] == active_pl:
                        return cand
                    if fallback_match is None:
                        fallback_match = cand
            return fallback_match

        def _stub_return(uc_inst: Uc, esp: int, arg_bytes: int, eax_val: int, edx_val: int | None = None) -> None:
            ret_addr = _uc_read_u32(uc_inst, esp)
            uc_inst.reg_write(UC_X86_REG_EAX, eax_val & 0xFFFFFFFF)
            if edx_val is not None:
                uc_inst.reg_write(UC_X86_REG_EDX, edx_val & 0xFFFFFFFF)
            uc_inst.reg_write(UC_X86_REG_ESP, (esp + 4 + arg_bytes) & 0xFFFFFFFF)
            uc_inst.reg_write(UC_X86_REG_EIP, ret_addr)

        def _stub_rand_s(uc_inst: Uc, esp: int) -> None:
            out_ptr = _uc_read_u32(uc_inst, esp + 4)
            if out_ptr >= 0x10000:
                try:
                    uc_inst.mem_write(out_ptr, os.urandom(4))
                except Exception:
                    pass
            _stub_return(uc_inst, esp, 0, 0)

        def _try_stub_winapi(uc_inst: Uc, func_name: str, esp: int) -> bool:
            name = func_name.lower()
            if name == "rand_s":
                _stub_rand_s(uc_inst, esp)
                return True
            if name in ("gettickcount", "timegettime"):
                heap_state["tick"] = (heap_state["tick"] + 16) & 0xFFFFFFFF
                _stub_return(uc_inst, esp, 0, heap_state["tick"])
                return True
            if name == "gettickcount64":
                heap_state["tick"] = (heap_state["tick"] + 16) & 0xFFFFFFFF
                _stub_return(uc_inst, esp, 0, heap_state["tick"], 0)
                return True
            if name in ("queryperformancecounter", "ntqueryperformancecounter"):
                arg_bytes = 4 if name == "queryperformancecounter" else 8
                heap_state["qpc"] += 1000
                ptr = _uc_read_u32(uc_inst, esp + 4)
                if ptr >= 0x10000:
                    uc_inst.mem_write(ptr, struct.pack("<Q", heap_state["qpc"]))
                if arg_bytes == 8:
                    freq_ptr = _uc_read_u32(uc_inst, esp + 8)
                    if freq_ptr >= 0x10000:
                        uc_inst.mem_write(freq_ptr, struct.pack("<Q", 10_000_000))
                    _stub_return(uc_inst, esp, 8, 0)
                else:
                    _stub_return(uc_inst, esp, 4, 1)
                return True
            if name == "queryperformancefrequency":
                ptr = _uc_read_u32(uc_inst, esp + 4)
                if ptr >= 0x10000:
                    uc_inst.mem_write(ptr, struct.pack("<Q", 10_000_000))
                _stub_return(uc_inst, esp, 4, 1)
                return True
            if name in (
                "entercriticalsection",
                "leavecriticalsection",
                "initializecriticalsection",
                "deletecriticalsection",
                "rtlentercriticalsection",
                "rtlleavecriticalsection",
                "rtlinitializecriticalsection",
                "rtldeletecriticalsection",
            ):
                _stub_return(uc_inst, esp, 4, 0)
                return True
            if name in ("tryentercriticalsection", "rtltryentercriticalsection"):
                _stub_return(uc_inst, esp, 4, 1)
                return True
            if name in ("initializecriticalsectionandspincount", "initializecriticalsectionex"):
                _stub_return(uc_inst, esp, 8 if name.endswith("count") else 12, 1)
                return True
            if name in ("rtlallocateheap", "heapalloc"):
                flags = _uc_read_u32(uc_inst, esp + 8)
                sz = _uc_read_u32(uc_inst, esp + 12)
                ptr = _alloc_heap(sz, zero=bool(flags & 0x08))
                _stub_return(uc_inst, esp, 12, ptr)
                return True
            if name in ("rtlfreeheap", "heapfree"):
                _stub_return(uc_inst, esp, 12, 1)
                return True
            if name in ("rtlreallocateheap", "heaprealloc"):
                flags = _uc_read_u32(uc_inst, esp + 8)
                old_ptr = _uc_read_u32(uc_inst, esp + 12)
                sz = _uc_read_u32(uc_inst, esp + 16)
                new_ptr = _alloc_heap(sz, zero=bool(flags & 0x08))
                if new_ptr and old_ptr >= 0x10000:
                    old_sz = min(sz, heap_state["sizes"].get(old_ptr, sz))
                    if old_sz > 0:
                        uc_inst.mem_write(new_ptr, bytes(uc_inst.mem_read(old_ptr, old_sz)))
                _stub_return(uc_inst, esp, 16, new_ptr)
                return True
            if name in ("rtlsizeheap", "heapsize"):
                ptr = _uc_read_u32(uc_inst, esp + 12)
                _stub_return(uc_inst, esp, 12, heap_state["sizes"].get(ptr, 0))
                return True
            if name == "virtualalloc":
                sz = _uc_read_u32(uc_inst, esp + 8)
                ptr = _alloc_heap(sz, zero=True, align=PAGE_SIZE)
                _stub_return(uc_inst, esp, 16, ptr)
                return True
            if name == "virtualfree":
                _stub_return(uc_inst, esp, 12, 1)
                return True
            if name == "virtualprotect":
                old_prot_ptr = _uc_read_u32(uc_inst, esp + 16)
                if old_prot_ptr >= 0x10000:
                    uc_inst.mem_write(old_prot_ptr, struct.pack("<I", 0x40))
                _stub_return(uc_inst, esp, 16, 1)
                return True
            if name in ("localalloc", "globalalloc"):
                flags = _uc_read_u32(uc_inst, esp + 4)
                sz = _uc_read_u32(uc_inst, esp + 8)
                ptr = _alloc_heap(sz, zero=bool(flags & 0x40))
                _stub_return(uc_inst, esp, 8, ptr)
                return True
            if name in ("localfree", "globalfree"):
                _stub_return(uc_inst, esp, 4, 0)
                return True
            if name == "waitforsingleobject":
                _stub_return(uc_inst, esp, 8, 0)
                return True
            if name == "waitformultipleobjects":
                _stub_return(uc_inst, esp, 16, 0)
                return True
            if name == "sleep":
                _stub_return(uc_inst, esp, 4, 0)
                return True
            if name == "getcurrentthreadid":
                _stub_return(uc_inst, esp, 0, self._tid)
                return True
            if name == "getcurrentprocessid":
                _stub_return(uc_inst, esp, 0, self._pid)
                return True
            if name in ("getlasterror", "rtlgetlastwin32error"):
                _stub_return(uc_inst, esp, 0, heap_state["last_err"])
                return True
            if name in ("setlasterror", "rtlsetlastwin32error"):
                heap_state["last_err"] = _uc_read_u32(uc_inst, esp + 4)
                _stub_return(uc_inst, esp, 4, 0)
                return True
            if name == "tlsgetvalue":
                idx = _uc_read_u32(uc_inst, esp + 4)
                _stub_return(uc_inst, esp, 4, heap_state["tls"].get(idx, 0))
                return True
            if name == "tlssetvalue":
                idx = _uc_read_u32(uc_inst, esp + 4)
                val = _uc_read_u32(uc_inst, esp + 8)
                heap_state["tls"][idx] = val
                _stub_return(uc_inst, esp, 8, 1)
                return True
            if name == "isdebuggerpresent":
                _stub_return(uc_inst, esp, 0, 0)
                return True
            if name == "checkremotedebuggerpresent":
                out_ptr = _uc_read_u32(uc_inst, esp + 8)
                if out_ptr >= 0x10000:
                    uc_inst.mem_write(out_ptr, struct.pack("<I", 0))
                _stub_return(uc_inst, esp, 8, 1)
                return True
            if name == "getsystemtimeasfiletime":
                out_ptr = _uc_read_u32(uc_inst, esp + 4)
                if out_ptr >= 0x10000:
                    uc_inst.mem_write(out_ptr, struct.pack("<Q", 0x01DB000000000000))
                _stub_return(uc_inst, esp, 4, 0)
                return True
            if name == "closehandle":
                _stub_return(uc_inst, esp, 4, 1)
                return True
            if name == "ntclose":
                _stub_return(uc_inst, esp, 4, 0)
                return True
            if name in ("outputdebugstringa", "outputdebugstringw"):
                _stub_return(uc_inst, esp, 4, 0)
                return True
            if name == "getprocessheap":
                _stub_return(uc_inst, esp, 0, 0x00150000)
                return True
            if name in ("getmodulehandlea", "getmodulehandlew"):
                mod_ptr = _uc_read_u32(uc_inst, esp + 4)
                _stub_return(uc_inst, esp, 4, self._image_base if mod_ptr == 0 else 0)
                return True
            if name == "ntqueryinformationprocess":
                _stub_return(uc_inst, esp, 20, 0xC0000002)
                return True
            return False

        def _on_unmapped(uc_inst: Uc, _access: int, address: int, size: int, _value: int, _user_data) -> bool:
            self._last_unmapped_addr = address & 0xFFFFFFFF
            return False

        def _on_cstream_send(uc_inst: Uc, address: int, _size: int, _user_data) -> None:
            if address != self.cstream_send_va:
                return
            esp = uc_inst.reg_read(UC_X86_REG_ESP)
            buf_ptr, out_len = struct.unpack("<II", uc_inst.mem_read(esp + 4, 8))
            if not _capture_buf(uc_inst, buf_ptr, out_len, "CStream::Send"):
                raise ThemidaEmuError(f"Tamanho invalido em CStream::Send: {out_len}")

        def _on_send_select(uc_inst: Uc, address: int, _size: int, _user_data) -> None:
            if address != self._send_select_va:
                return
            pkt_out = _read_out_buffer_packet(uc_inst)
            if pkt_out is not None:
                captured["packet"] = pkt_out
                uc_inst.emu_stop()

        def _on_ws2_send(uc_inst: Uc, address: int, _size: int, _user_data) -> None:
            esp = uc_inst.reg_read(UC_X86_REG_ESP)
            if address in self._ws2_send_vas:
                buf_ptr, out_len = struct.unpack("<II", uc_inst.mem_read(esp + 8, 8))
                _capture_buf(uc_inst, buf_ptr, out_len, "ws2_32!send")
            elif address in self._ws2_wsasend_vas:
                lp_buffers, buf_count = struct.unpack("<II", uc_inst.mem_read(esp + 8, 8))
                if lp_buffers >= 0x10000 and 0 < buf_count <= 16:
                    assembled = bytearray()
                    for idx in range(buf_count):
                        b_len, b_ptr = struct.unpack("<II", uc_inst.mem_read(lp_buffers + idx * 8, 8))
                        if b_ptr >= 0x10000 and 0 < b_len <= 0x10000:
                            assembled.extend(uc_inst.mem_read(b_ptr, b_len))
                    if assembled:
                        captured["packet"] = bytes(assembled)
                        uc_inst.emu_stop()
            elif address in self._ws2_select_vas:
                pkt_out = _read_out_buffer_packet(uc_inst)
                if pkt_out is not None:
                    captured["packet"] = pkt_out
                    uc_inst.emu_stop()
            else:
                exp = self._export_map.get(address)
                if exp is not None and exp[0] in ("ws2_32.dll", "wsock32.dll"):
                    fname = exp[1].lower()
                    if fname in ("send", "ord_19"):
                        self._ws2_send_vas.add(address)
                        buf_ptr, out_len = struct.unpack("<II", uc_inst.mem_read(esp + 8, 8))
                        _capture_buf(uc_inst, buf_ptr, out_len, "ws2_32!send")
                    elif fname == "wsasend":
                        self._ws2_wsasend_vas.add(address)
                        lp_buffers, buf_count = struct.unpack("<II", uc_inst.mem_read(esp + 8, 8))
                        if lp_buffers >= 0x10000 and 0 < buf_count <= 16:
                            assembled = bytearray()
                            for idx in range(buf_count):
                                b_len, b_ptr = struct.unpack("<II", uc_inst.mem_read(lp_buffers + idx * 8, 8))
                                if b_ptr >= 0x10000 and 0 < b_len <= 0x10000:
                                    assembled.extend(uc_inst.mem_read(b_ptr, b_len))
                            if assembled:
                                captured["packet"] = bytes(assembled)
                                uc_inst.emu_stop()
                    elif fname in ("select", "ord_18"):
                        self._ws2_select_vas.add(address)
                        pkt_out = _read_out_buffer_packet(uc_inst)
                        if pkt_out is not None:
                            captured["packet"] = pkt_out
                            uc_inst.emu_stop()

        def _on_sys_code(uc_inst: Uc, address: int, _size: int, _user_data) -> None:
            exec_stats["insns"] += 1
            esp = uc_inst.reg_read(UC_X86_REG_ESP)
            eax = uc_inst.reg_read(UC_X86_REG_EAX)
            try:
                ret_addr = _uc_read_u32(uc_inst, esp)
            except Exception:
                ret_addr = None

            export_info = self._ensure_dll_exports_for_addr(address)
            label = f"{export_info[0]}!{export_info[1]}" if export_info else f"0x{address:08X}"

            if (
                ret_addr is not None
                and 0x00010000 <= ret_addr < SYS_ADDR_MIN
                and not (SCRATCH_BASE_VA <= ret_addr < SCRATCH_BASE_VA + SCRATCH_SIZE)
                and not (STACK_BASE_VA <= ret_addr < STACK_BASE_VA + STACK_SIZE)
                and (not sys_crossings or sys_crossings[-1][0] != ret_addr or export_info is not None)
            ):
                sys_crossings.append((ret_addr, address, label, eax))

            # 1) Ponto de envio em ws2_32!send / ws2_32!WSASend (mesmo se resolvido dinamicamente)
            if export_info and export_info[0] in ("ws2_32.dll", "wsock32.dll"):
                if export_info[1] in ("send", "ord_19"):
                    self._ws2_send_vas.add(address)
                    buf_ptr, out_len = struct.unpack("<II", uc_inst.mem_read(esp + 8, 8))
                    if _capture_buf(uc_inst, buf_ptr, out_len, label):
                        return
                elif export_info[1] == "WSASend":
                    self._ws2_wsasend_vas.add(address)
                    lp_buffers, buf_count = struct.unpack("<II", uc_inst.mem_read(esp + 8, 8))
                    if lp_buffers >= 0x10000 and 0 < buf_count <= 16:
                        assembled = bytearray()
                        for idx in range(buf_count):
                            b_len, b_ptr = struct.unpack("<II", uc_inst.mem_read(lp_buffers + idx * 8, 8))
                            if b_ptr >= 0x10000 and 0 < b_len <= 0x10000:
                                assembled.extend(uc_inst.mem_read(b_ptr, b_len))
                        if assembled:
                            captured["packet"] = bytes(assembled)
                            uc_inst.emu_stop()
                            return
                elif export_info[1] in ("select", "ord_18"):
                    self._ws2_select_vas.add(address)
                    pkt_out = _read_out_buffer_packet(uc_inst)
                    if pkt_out is not None:
                        captured["packet"] = pkt_out
                        uc_inst.emu_stop()
                        return

            # 2) Stub de APIs auxiliares Win32 / ntdll
            if export_info and _try_stub_winapi(uc_inst, export_info[1], esp):
                return

            # 3) Transicao WOW64 (jmp far 0x33:...) ou faixa >= 0x77000000
            try:
                insn = bytes(uc_inst.mem_read(address, 7))
            except Exception:
                insn = b""
            is_jmp_far_33 = len(insn) >= 7 and insn[0] == 0xEA and insn[5:7] == b"\x33\x00"
            if is_jmp_far_33 or address >= WOW64_ADDR_MIN:
                pkt = _scan_stack_for_packet(uc_inst, esp)
                if pkt is not None:
                    captured["packet"] = pkt
                    uc_inst.emu_stop()
                    return
                if is_jmp_far_33:
                    # Stub ntdll: `mov eax, id; call edx; ret N` -> [ESP] aponta para `ret N` (0xC2/0xC3)
                    use_esp = esp
                    chosen_ret = ret_addr
                    is_ntdll_ret = False
                    if ret_addr is not None and ret_addr >= 0x10000:
                        try:
                            ret_op = bytes(uc_inst.mem_read(ret_addr, 1))
                            is_ntdll_ret = ret_op in (b"\xc2", b"\xc3")
                        except Exception:
                            is_ntdll_ret = False
                    if not is_ntdll_ret:
                        try:
                            alt_ret = _uc_read_u32(uc_inst, esp + 4)
                            if 0x00010000 <= alt_ret < 0x7FFFFFFF:
                                use_esp = esp + 4
                                chosen_ret = alt_ret
                        except Exception:
                            pass
                    if chosen_ret is not None:
                        sys_crossings.append((chosen_ret, address, f"wow64_jmp_far_0x33(EAX=0x{eax:04X})", eax))
                        _stub_return(uc_inst, use_esp, 0, 0)
                        return

        def _on_skip_xor(uc_inst: Uc, address: int, _size: int, _user_data) -> None:
            if not self._skip_xor_active or address != self._xor_obfuscate_va:
                return
            esp = uc_inst.reg_read(UC_X86_REG_ESP)
            ret_addr = _uc_read_u32(uc_inst, esp)
            uc_inst.reg_write(UC_X86_REG_ESP, esp + 4)
            uc_inst.reg_write(UC_X86_REG_EAX, 0)
            uc_inst.reg_write(UC_X86_REG_EIP, ret_addr)

        def _on_non_dll_code(uc_inst: Uc, address: int, _size: int, _user_data) -> None:
            exec_stats["insns"] += 1
            if (
                SCRATCH_BASE_VA <= address < SCRATCH_BASE_VA + SCRATCH_SIZE
                or STACK_BASE_VA <= address < STACK_BASE_VA + STACK_SIZE
            ):
                return
            non_dll_trace.append(
                (
                    address,
                    uc_inst.reg_read(UC_X86_REG_EAX),
                    uc_inst.reg_read(UC_X86_REG_ECX),
                    uc_inst.reg_read(UC_X86_REG_EDX),
                    uc_inst.reg_read(UC_X86_REG_EFLAGS),
                )
            )

        def _on_offline_aullrem(uc_inst: Uc, address: int, _size: int, _user_data) -> None:
            if address != 0x00F44EF0:
                return
            esp = uc_inst.reg_read(UC_X86_REG_ESP)
            ret_addr, div_lo, div_hi, dvs_lo, dvs_hi = struct.unpack("<IIIII", uc_inst.mem_read(esp, 20))
            dividend = (div_hi << 32) | div_lo
            divisor = (dvs_hi << 32) | dvs_lo
            rem = (dividend % divisor) if divisor else 0
            uc_inst.reg_write(UC_X86_REG_EAX, rem & 0xFFFFFFFF)
            uc_inst.reg_write(UC_X86_REG_EDX, (rem >> 32) & 0xFFFFFFFF)
            uc_inst.reg_write(UC_X86_REG_ESP, (esp + 20) & 0xFFFFFFFF)
            uc_inst.reg_write(UC_X86_REG_EIP, ret_addr)

        def _on_rand_s_va(uc_inst: Uc, address: int, _size: int, _user_data) -> None:
            if address != self._rand_s_helper_va:
                return
            esp = uc_inst.reg_read(UC_X86_REG_ESP)
            _stub_rand_s(uc_inst, esp)

        def _on_winapi_stub(uc_inst: Uc, address: int, _size: int, _user_data) -> None:
            export_info = self._export_map.get(address)
            if export_info is None:
                return
            esp = uc_inst.reg_read(UC_X86_REG_ESP)
            _try_stub_winapi(uc_inst, export_info[1], esp)

        def _on_out_buf_write(uc_inst: Uc, _access: int, address: int, size: int, _value: int, _user_data) -> None:
            watch = self._out_buf_watch
            if watch is None:
                return
            start_va, trailer_va, _expected_len = watch
            if address <= trailer_va < address + size:
                captured["trailer_va_written"] = start_va
                uc_inst.emu_stop()

        if hooks_needed:
            self._on_ws2_send_cb = _on_ws2_send
            self._on_winapi_stub_cb = _on_winapi_stub
            uc.hook_add(
                UC_HOOK_MEM_UNMAPPED,
                _on_unmapped,
            )
            uc.hook_add(UC_HOOK_CODE, _on_cstream_send, begin=self.cstream_send_va, end=self.cstream_send_va + 1)
            uc.hook_add(UC_HOOK_CODE, _on_send_select, begin=self._send_select_va, end=self._send_select_va + 1)
            uc.hook_add(UC_HOOK_CODE, _on_rand_s_va, begin=self._rand_s_helper_va, end=self._rand_s_helper_va + 1)
            for ws_va in sorted(self._ws2_send_vas | self._ws2_wsasend_vas | self._ws2_select_vas):
                uc.hook_add(UC_HOOK_CODE, _on_ws2_send, begin=ws_va, end=ws_va + 1)
                self._hooked_ws_vas.add(ws_va)
            for ws_begin, ws_end in self._ws2_dll_ranges:
                uc.hook_add(UC_HOOK_CODE, _on_ws2_send, begin=ws_begin, end=ws_end)
            for stub_va, (_dll, fname) in list(self._export_map.items()):
                if stub_va not in self._hooked_stub_vas and fname.lower() in STUBBED_WINAPI_NAMES:
                    uc.hook_add(UC_HOOK_CODE, _on_winapi_stub, begin=stub_va, end=stub_va + 1)
                    self._hooked_stub_vas.add(stub_va)
            if self.debug_trace:
                uc.hook_add(UC_HOOK_CODE, _on_non_dll_code, begin=0x00010000, end=SYS_ADDR_MIN - 1)
                uc.hook_add(UC_HOOK_CODE, _on_sys_code, begin=SYS_ADDR_MIN, end=0x7FFFFFFF)
            uc.hook_add(UC_HOOK_CODE, _on_skip_xor, begin=self._xor_obfuscate_va, end=self._xor_obfuscate_va + 1)
            if self._offline_reader is not None and self._read_bytes(0x00F44EF0, 4) == b"\x00\x00\x00\x00":
                uc.hook_add(UC_HOOK_CODE, _on_offline_aullrem, begin=0x00F44EF0, end=0x00F44EF1)

        def _format_crossings() -> str:
            if not sys_crossings:
                return " | crossings=(nenhum)"
            items = [
                f"ret=0x{r:08X}->0x{t:08X}({lbl},EAX=0x{ax:X})"
                for r, t, lbl, ax in sys_crossings
            ]
            return " | crossings=[" + "; ".join(items) + "]"

        def _format_non_dll_tail(uc_inst: Uc) -> str:
            if not non_dll_trace:
                return " | tail_eip=(nenhum)"
            md = None
            try:
                from capstone import CS_ARCH_X86, CS_MODE_32, Cs

                md = Cs(CS_ARCH_X86, CS_MODE_32)
            except Exception:
                pass
            parts: list[str] = []
            for addr, eax_v, ecx_v, _edx_v, efl in non_dll_trace:
                zf = (efl >> 6) & 1
                mnem = ""
                try:
                    raw_code = bytes(uc_inst.mem_read(addr, 15))
                    if md is not None:
                        insns = list(md.disasm(raw_code, addr, count=1))
                        if insns:
                            mnem = f"{insns[0].mnemonic} {insns[0].op_str}".strip()
                    if not mnem:
                        mnem = raw_code[:6].hex()
                except Exception:
                    mnem = "?"
                parts.append(f"0x{addr:08X}({mnem};EAX=0x{eax_v:X},ECX=0x{ecx_v:X},ZF={zf})")
            return " | tail_eip=[" + " -> ".join(parts) + "]"

        def _inspect_buffers(uc_inst: Uc) -> str:
            notes: list[str] = []
            active_pl = self._active_payload
            try:
                buf_after = bytes(uc_inst.mem_read(PACKET_BUF_VA, len(active_pl) + 1))
                deobf_ok = buf_after[:-1] == active_pl
                notes.append(
                    f"pkt_buf={buf_after.hex()}(deobf_ok={deobf_ok},trailer=0x{buf_after[-1]:02X})"
                )
            except Exception:
                pass
            if s_inst_snapshot:
                try:
                    s_inst_after = bytes(uc_inst.mem_read(self._s_instance, len(s_inst_snapshot)))
                    diffs = [
                        f"+0x{off:02X}:{s_inst_after[off:off + 4].hex()}"
                        for off in range(0, len(s_inst_snapshot), 4)
                        if s_inst_after[off : off + 4] != s_inst_snapshot[off : off + 4]
                    ]
                    if diffs:
                        notes.append("s_inst_diffs=[" + ",".join(diffs[:12]) + "]")
                    pkt_hit = s_inst_after.find(active_pl)
                    if pkt_hit >= 0:
                        trail = s_inst_after[pkt_hit + len(active_pl)] if pkt_hit + len(active_pl) < len(s_inst_after) else None
                        notes.append(f"s_inst_pkt_at=+0x{pkt_hit:X}" + (f"(trailer=0x{trail:02X})" if trail is not None else ""))
                except Exception:
                    pass
            return (" | " + " ".join(notes)) if notes else ""

        # Restaura snapshot de contexto base (CR0, CR4, FS/TEB MSR, XMM) em ~2 us
        if self._base_ctx is not None:
            try:
                uc.context_restore(self._base_ctx)
            except Exception:
                self._base_ctx = None
        if self._base_ctx is None:
            if TEB_VA not in mapped_pages:
                self._uc_mem_map(uc, TEB_VA, PAGE_SIZE * 2, UC_PROT_ALL)
                mapped_pages.add(TEB_VA)
                mapped_pages.add(PEB_VA)
            uc.reg_write(UC_X86_REG_MSR, (0xC0000100, TEB_VA))

        try:
            self._write_ptr_before = self._uc_read_u32(uc, self._s_instance + 0x2C)
        except Exception:
            self._write_ptr_before = None

        try:
            out_buf_base = self._uc_read_u32(uc, self._s_instance + 0x24)
        except Exception:
            out_buf_base = 0
        if out_buf_base >= 0x10000 and self._write_ptr_before is not None:
            start_va = (
                self._write_ptr_before
                if self._write_ptr_before >= 0x10000
                else (out_buf_base + self._write_ptr_before)
            )
            trailer_va = start_va + len(self._active_payload)
            self._out_buf_watch = (start_va, trailer_va, len(self._active_payload) + 1)
            # Monitora apenas o byte exato do trailer (1B) em vez de 128 KB para evitar overhead de JIT
            watch_begin = trailer_va
            watch_end = trailer_va + 1
            if self._out_buf_hook_range != (watch_begin, watch_end):
                if self._out_buf_hook is not None:
                    try:
                        uc.hook_del(self._out_buf_hook)
                    except Exception:
                        pass
                self._out_buf_hook = uc.hook_add(
                    UC_HOOK_MEM_WRITE,
                    _on_out_buf_write,
                    begin=watch_begin,
                    end=watch_end,
                )
                self._out_buf_hook_range = (watch_begin, watch_end)
        else:
            self._out_buf_watch = None

        # Garante ESP = STACK_INIT_ESP e ECX = s_instance (this de CRagConnection/CStream) antes de iniciar SendPacket
        uc.reg_write(UC_X86_REG_ESP, STACK_INIT_ESP)
        uc.reg_write(UC_X86_REG_ECX, self._s_instance)

        t_start = time.monotonic()
        current_eip = self.send_packet_va
        last_exc: UcError | None = None
        unmapped_errnos = (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED, UC_ERR_FETCH_UNMAPPED)
        for _ in range(512):
            self._last_unmapped_addr = None
            elapsed_us = int((time.monotonic() - t_start) * 1_000_000)
            rem_timeout_us = max(1, self.timeout_us - elapsed_us) if self.timeout_us > 0 else 0
            try:
                uc.emu_start(
                    current_eip,
                    STOP_SENTINEL_VA,
                    timeout=rem_timeout_us,
                    count=self.max_insns,
                )
                last_exc = None
                break
            except UcError as exc:
                last_exc = exc
                if exc.errno not in unmapped_errnos:
                    break
                eip_now = uc.reg_read(UC_X86_REG_EIP) & 0xFFFFFFFF
                fault_addr = self._last_unmapped_addr
                if not fault_addr:
                    if exc.errno == UC_ERR_FETCH_UNMAPPED:
                        fault_addr = eip_now
                    else:
                        fault_addr = self._decode_unmapped_addr_from_eip(uc, eip_now)
                if fault_addr is None or fault_addr < 0x10000:
                    captured["fault_va"] = fault_addr
                    break
                page_va = fault_addr & ~0xFFF
                if page_va in mapped_pages and exc.errno == UC_ERR_FETCH_UNMAPPED:
                    next_code_page = (eip_now + 15) & ~0xFFF
                    if next_code_page >= 0x10000 and next_code_page not in mapped_pages:
                        page_va = next_code_page
                if page_va in mapped_pages:
                    captured["fault_va"] = fault_addr
                    break
                try:
                    page_bytes = self._read_page(page_va)
                except (PageFaultError, ThemidaEmuError):
                    captured["fault_va"] = fault_addr
                    break
                try:
                    uc.mem_map(page_va, PAGE_SIZE, UC_PROT_ALL)
                except UcError:
                    try:
                        uc.mem_protect(page_va, PAGE_SIZE, UC_PROT_ALL)
                    except UcError:
                        pass
                uc.mem_write(page_va, page_bytes)
                mapped_pages.add(page_va)
                # Se EIP for salto/chamada indireta IAT (ff 25 / ff 15), registra hook no alvo se for ws2_32/WinAPI
                try:
                    op2 = bytes(uc.mem_read(eip_now, 2))
                    if op2 in (b"\xFF\x25", b"\xFF\x15"):
                        target_va = struct.unpack("<I", uc.mem_read(fault_addr, 4))[0]
                        if target_va >= 0x10000000:
                            exp = self._ensure_dll_exports_for_addr(target_va)
                            if exp is not None:
                                dll_n, fn_n = exp[0].lower(), exp[1].lower()
                                if dll_n in ("ws2_32.dll", "wsock32.dll") and fn_n in ("send", "wsasend", "select", "ord_19", "ord_18"):
                                    if fn_n in ("send", "ord_19"):
                                        self._ws2_send_vas.add(target_va)
                                    elif fn_n == "wsasend":
                                        self._ws2_wsasend_vas.add(target_va)
                                    else:
                                        self._ws2_select_vas.add(target_va)
                                    if target_va not in self._hooked_ws_vas:
                                        uc.hook_add(UC_HOOK_CODE, _on_ws2_send, begin=target_va, end=target_va + 1)
                                        self._hooked_ws_vas.add(target_va)
                                elif fn_n in STUBBED_WINAPI_NAMES and target_va not in self._hooked_stub_vas:
                                    uc.hook_add(UC_HOOK_CODE, _on_winapi_stub, begin=target_va, end=target_va + 1)
                                    self._hooked_stub_vas.add(target_va)
                except Exception:
                    pass
                current_eip = eip_now

        def _finalize_state() -> None:
            if commit_state:
                self._commit_s_instance_diffs(uc, s_inst_before_merge)
                self._send_counter += 1
            elif s_inst_before_merge:
                try:
                    uc.mem_write(self._s_instance, s_inst_before_merge)
                except Exception:
                    pass

        if last_exc is not None:
            exc = last_exc
            elapsed_ms = (time.monotonic() - t_start) * 1000.0
            if captured["packet"] is None:
                pkt = _read_out_buffer_packet(uc)
                if pkt is not None:
                    _finalize_state()
                    return pkt
                trailer_start_va = captured.get("trailer_va_written")
                if isinstance(trailer_start_va, int):
                    try:
                        pkt = bytes(uc.mem_read(trailer_start_va, len(self._active_payload) + 1))
                        _finalize_state()
                        return pkt
                    except Exception:
                        pass
                esp = uc.reg_read(UC_X86_REG_ESP)
                pkt = _scan_stack_for_packet(uc, esp)
                if pkt is not None:
                    _finalize_state()
                    return pkt
                if exc.errno in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED):
                    self._page_cache.clear()
                    self._s_instance_stale = True
                    self._dirty = True
                    self._emu_backoff_until = time.monotonic() + 0.12
                eip = uc.reg_read(UC_X86_REG_EIP)
                eax = uc.reg_read(UC_X86_REG_EAX)
                ecx = uc.reg_read(UC_X86_REG_ECX)
                edx = uc.reg_read(UC_X86_REG_EDX)
                try:
                    code_hex = bytes(uc.mem_read(eip, 16)).hex()
                except Exception:
                    code_hex = "<unreadable>"
                fault = captured["fault_va"]
                fault_msg = f" (fault_va=0x{fault:08X})" if fault is not None else ""
                entry_diag = ""
                if exec_stats["insns"] == 0:
                    try:
                        entry_hex = bytes(uc.mem_read(self.send_packet_va, 16)).hex()
                    except Exception:
                        entry_hex = "<unreadable>"
                    entry_diag = f" entry_eip=0x{self.send_packet_va:08X} entry_bytes={entry_hex}"
                raise ThemidaEmuError(
                    f"Falha Unicorn em SendPacket: {exc}{fault_msg} | "
                    f"insns={exec_stats['insns']}/{self.max_insns} elapsed={elapsed_ms:.1f}ms/{self.timeout_us / 1000.0:.1f}ms | "
                    f"EIP=0x{eip:08X} bytes={code_hex}{entry_diag} ESP=0x{esp:08X} "
                    f"EAX=0x{eax:08X} ECX=0x{ecx:08X} EDX=0x{edx:08X}"
                    f"{_format_crossings()}{_format_non_dll_tail(uc)}{_inspect_buffers(uc)}"
                ) from exc

        elapsed_ms = (time.monotonic() - t_start) * 1000.0
        pkt = captured["packet"]
        if not isinstance(pkt, bytes) or not pkt:
            pkt = _read_out_buffer_packet(uc)
        if not isinstance(pkt, bytes) or not pkt:
            trailer_start_va = captured.get("trailer_va_written")
            if isinstance(trailer_start_va, int):
                try:
                    pkt = bytes(uc.mem_read(trailer_start_va, len(self._active_payload) + 1))
                except Exception:
                    pkt = None
        if not isinstance(pkt, bytes) or not pkt:
            esp = uc.reg_read(UC_X86_REG_ESP)
            pkt = _scan_stack_for_packet(uc, esp)
        if not isinstance(pkt, bytes) or not pkt:
            eax = uc.reg_read(UC_X86_REG_EAX)
            last_eip = uc.reg_read(UC_X86_REG_EIP)
            entry_diag = ""
            if exec_stats["insns"] == 0:
                try:
                    entry_hex = bytes(uc.mem_read(self.send_packet_va, 16)).hex()
                except Exception:
                    entry_hex = "<unreadable>"
                entry_diag = f", entry_eip=0x{self.send_packet_va:08X}, entry_bytes={entry_hex}"
            raise ThemidaEmuError(
                f"Emulacao encerrou sem atingir CStream::Send (0x00407460) ou ws2_32!send "
                f"(EAX=0x{eax:X}, last_eip=0x{last_eip:08X}, insns={exec_stats['insns']}/{self.max_insns}, "
                f"elapsed={elapsed_ms:.1f}ms/{self.timeout_us / 1000.0:.1f}ms{entry_diag}); "
                f"verifique se o Ragexe.exe esta conectado ao map-server."
                f"{_format_crossings()}{_format_non_dll_tail(uc)}{_inspect_buffers(uc)}"
            )
        _finalize_state()
        return pkt


def get_checksum_params_paths(params_path: Path | str | None = None) -> list[Path]:
    """Retorna caminhos candidatos para tools/checksum_params.json (raiz do projeto e pasta do executavel)."""
    raw_paths: list[Path] = []
    if params_path is not None:
        raw_paths.append(Path(params_path))
    raw_paths.append(Path(__file__).resolve().parent / "tools" / "checksum_params.json")
    raw_paths.append(Path(os.path.dirname(sys.executable)) / "tools" / "checksum_params.json")
    unique: list[Path] = []
    seen: set[str] = set()
    for p in raw_paths:
        key = os.path.normcase(os.path.abspath(str(p)))
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


def save_checksum_params(params: dict, params_path: Path | str | None = None) -> list[Path]:
    """Salva tools/checksum_params.json na raiz do projeto e ao lado de sys.executable."""
    payload = json.dumps(params, indent=2, ensure_ascii=False) + "\n"
    saved: list[Path] = []
    for target in get_checksum_params_paths(params_path):
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(payload, encoding="utf-8")
            saved.append(target)
        except OSError:
            continue
    return saved


def _solve_checksum_params_from_samples(samples: list[tuple[bytes, int]]) -> dict | None:
    """Ajusta parametros matematicos compativeis com JsonParamsChecksumEngine a partir de (payload, chk)."""
    if len(samples) < 3:
        return None
    supported_types = {
        "crc8_stateless",
        "crc8_rolling",
        "crc8_prev_chk",
        "prev_chk_chain",
        "counter_affine8",
        "lcg8_rolling",
        "lcg32_rolling",
        "lfsr8_rolling",
        "payload_dir_comb",
        "add_acc",
        "xor_acc",
    }

    # 1) Busca rapida por CRC-8 stateless (mix_index="none")
    def _reflect8(v: int) -> int:
        out = 0
        for bit in range(8):
            if v & (1 << bit):
                out |= 1 << (7 - bit)
        return out

    p0, c0 = samples[0]
    rest = samples[1:]
    for refin in (False, True):
        for poly in range(1, 256):
            table = [0] * 256
            if not refin:
                for i in range(256):
                    c = i
                    for _ in range(8):
                        c = ((c << 1) ^ poly) & 0xFF if (c & 0x80) else ((c << 1) & 0xFF)
                    table[i] = c
            else:
                rpoly = _reflect8(poly)
                for i in range(256):
                    c = i
                    for _ in range(8):
                        c = ((c >> 1) ^ rpoly) & 0xFF if (c & 0x01) else (c >> 1)
                    table[i] = c
            for init_val in range(256):
                c = init_val
                for b in p0:
                    c = table[c ^ b]
                xor_out = c ^ c0
                ok = True
                for px, cx in rest:
                    cv = init_val
                    for b in px:
                        cv = table[cv ^ b]
                    if (cv ^ xor_out) != cx:
                        ok = False
                        break
                if ok:
                    return {
                        "type": "crc8_stateless",
                        "poly": poly,
                        "refin": refin,
                        "init": init_val,
                        "xor_out": xor_out,
                        "mix_index": "none",
                        "formula": f"crc8(poly=0x{poly:02X}, refin={refin}, init=0x{init_val:02X}) ^ 0x{xor_out:02X}",
                    }

    # 2) Modelos simples (payload_dir_comb, add_acc, xor_acc)
    for agg_name in ("sum", "xor"):
        vals = [(sum(p) & 0xFF if agg_name == "sum" else _xor_bytes(p)) for p, _ in samples]
        for op in ("add", "xor"):
            k0 = ((samples[0][1] - vals[0]) & 0xFF) if op == "add" else (samples[0][1] ^ vals[0])
            ok = True
            for idx, ((_p, cx), av) in enumerate(zip(samples, vals)):
                i8 = idx & 0xFF
                pred = ((av + i8 + k0) & 0xFF) if op == "add" else ((av ^ i8 ^ k0) & 0xFF)
                if pred != cx:
                    ok = False
                    break
            if ok:
                return {
                    "type": "payload_dir_comb",
                    "agg": agg_name,
                    "op": op,
                    "k": k0,
                    "formula": f"({agg_name}(payload) {op} idx {op} 0x{k0:02X}) & 0xFF",
                }

    # 3) Fallback para resolvedor completo em tools/solve_cs_checksum.py (se disponivel)
    try:
        tools_dir = str(Path(__file__).resolve().parent / "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        import solve_cs_checksum as scs  # type: ignore

        c2s_list = [
            scs.C2SPacket(
                packet_index=i,
                dir_index=i,
                opcode=f"0x{struct.unpack_from('<H', p, 0)[0]:04X}" if len(p) >= 2 else "0x0000",
                payload=p,
                checksum=c,
            )
            for i, (p, c) in enumerate(samples)
        ]
        res = scs.solve_checksum(c2s_list, {})
        if isinstance(res, dict) and str(res.get("type", "")) in supported_types:
            return res
    except Exception:
        pass
    return None


def _xor_bytes(data: bytes) -> int:
    x = 0
    for b in data:
        x ^= b
    return x


def _verify_jsonl(emu: ThemidaSendEmulator, jsonl_path: Path, limit: int = 10, skip_xor: bool = True) -> int:
    if not jsonl_path.exists():
        print(f"[ERRO] Arquivo nao encontrado: {jsonl_path}", file=sys.stderr)
        return 1

    tested = 0
    matched = 0
    with jsonl_path.open("r", encoding="utf-8") as fp:
        for line in fp:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if str(rec.get("stream_role") or "map").lower() != "map":
                continue
            if rec.get("direction") != "C->S":
                continue
            wo_hex = rec.get("payload_without_checksum") or ""
            expected_chk = rec.get("checksum_byte")
            if not wo_hex or expected_chk is None:
                continue

            body = bytes.fromhex(wo_hex)
            expected_chk = int(expected_chk) & 0xFF
            out_pkt = emu.build_packet(body, skip_xor=skip_xor)
            got_chk = out_pkt[-1]
            ok = got_chk == expected_chk
            tested += 1
            if ok:
                matched += 1
            status = "OK" if ok else "DIFF"
            print(
                f"[{status}] dir_idx={rec.get('dir_index')} op={rec.get('opcode')} "
                f"len={len(body)} expected=0x{expected_chk:02X} got=0x{got_chk:02X} wire={out_pkt.hex()}"
            )
            if limit > 0 and tested >= limit:
                break

    print(f"[verify] Resultado: {matched}/{tested} trailers identicos.")
    return 0 if tested > 0 and matched == tested else 2


def main() -> int:
    parser = argparse.ArgumentParser(description="Emulador Unicorn x86-32 para trailer de checksum C->S.")
    parser.add_argument("--pid", type=int, default=None, help="PID do Ragexe.exe (opcional)")
    parser.add_argument("--verify-jsonl", type=Path, default=None, help="Valida trailers contra tools/session_handshake.jsonl")
    parser.add_argument("--limit", type=int, default=10, help="Maximo de pacotes C->S no --verify-jsonl (padrao: 10)")
    parser.add_argument("--with-xor", action="store_true", help="No --verify-jsonl, nao pula XorObfuscate (0x004FD4C0)")
    parser.add_argument("--offline-dump", action="store_true", help="Usa dump offline (tools/unpacked) em vez de memoria ao vivo")
    parser.add_argument("--test-walk", nargs=2, type=int, metavar=("X", "Y"), help="Emula walk(X, Y) (0x035F) e imprime os 6 bytes")
    parser.add_argument("--hex", default=None, help="Payload C->S em hex (sem trailer) para emular")
    parser.add_argument("--debug-trace", action="store_true", help="Ativa UC_HOOK_CODE amplo para rastreamento por instrucao")
    args = parser.parse_args()

    if args.verify_jsonl is None and args.test_walk is None and args.hex is None:
        parser.print_help()
        return 0

    emu = ThemidaSendEmulator(pid=args.pid, debug_trace=bool(args.debug_trace))
    emu.open(offline_dump=bool(args.offline_dump))
    try:
        if args.verify_jsonl is not None:
            return _verify_jsonl(emu, args.verify_jsonl, limit=args.limit, skip_xor=not args.with_xor)

        if args.test_walk is not None:
            x, y = args.test_walk
            body = struct.pack("<H", 0x035F) + pack_ro_coords(x, y, 0)
            out = emu.build_packet(body, skip_xor=False)
            print(f"[unicorn] walk({x}, {y}) in={body.hex()} out={out.hex()} (len={len(out)}, chk=0x{out[-1]:02X})")
            return 0

        body = bytes.fromhex(args.hex.strip())
        out = emu.build_packet(body, skip_xor=False)
        print(f"[unicorn] in={body.hex()} out={out.hex()} (len={len(out)}, chk=0x{out[-1]:02X})")
    finally:
        emu.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

