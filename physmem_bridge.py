#!/usr/bin/env python3
"""Cliente de I/O mapeado via \\\\.\\pmem e tradutor de paginacao x64 (4 niveis)."""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import json
import math
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import winreg


def _candidate_tool_dirs() -> list[Path]:
    """Retorna diretórios candidatos para a pasta `tools/` (PyInstaller _MEIPASS, exe dir, script dir, CWD)."""
    dirs: list[Path] = []
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            dirs.append(Path(meipass).resolve() / "tools")
        exe_dir = Path(sys.executable).resolve().parent
        dirs.append(exe_dir / "tools")
        dirs.append(exe_dir / "_internal" / "tools")
    dirs.append(Path(__file__).resolve().parent / "tools")
    dirs.append(Path.cwd() / "tools")
    # Remove duplicatas preservando ordem
    unique: list[Path] = []
    seen: set[str] = set()
    for d in dirs:
        key = str(d).lower()
        if key not in seen:
            seen.add(key)
            unique.append(d)
    return unique


def _resolve_tools_file(*parts: str) -> Path:
    for base in _candidate_tool_dirs():
        cand = base.joinpath(*parts)
        if cand.exists():
            return cand
    return Path(__file__).resolve().parent.joinpath("tools", *parts)


def _find_winpmem_exe() -> Path | None:
    """Procura `tools/winpmem_x64.exe` relativo ao bundle PyInstaller, executável ou script."""
    for base in _candidate_tool_dirs():
        cand = base / "winpmem_x64.exe"
        if cand.is_file():
            return cand
    return None


def _try_autoload_winpmem() -> bool:
    """Tenta carregar o driver winpmem silenciosamente (`winpmem_x64.exe -l`)."""
    exe = _find_winpmem_exe()
    if exe is None:
        print("[physmem] winpmem_x64.exe nao encontrado nos diretorios tools/ candidatos.", flush=True)
        return False
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        print(f"[physmem] Tentando auto-carregar driver via {exe} -l ...", flush=True)
        res = subprocess.run(
            [str(exe), "-l"],
            cwd=str(exe.parent),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=15,
            creationflags=creationflags,
        )
        if res.returncode == 0:
            print(f"[physmem] winpmem_x64.exe -l executado com sucesso.", flush=True)
        else:
            out_txt = (res.stderr or res.stdout or b"").decode("utf-8", errors="replace").strip()
            print(
                f"[physmem] winpmem_x64.exe -l retornou codigo {res.returncode}"
                + (f": {out_txt[:200]}" if out_txt else ""),
                flush=True,
            )
        return True
    except Exception as exc:
        print(f"[physmem] Falha ao executar {exe} -l: {exc}", flush=True)
        return False


DEFAULT_DEVICE_PATH = r"\\.\pmem"
DEFAULT_DTB_PATH = _resolve_tools_file("unpacked", "dtb.txt")
DEFAULT_OFFSETS_PATH = _resolve_tools_file("arch3_offsets.json")
S_INSTANCE_VA = 0x017FD1B0
TEXT_START_VA = 0x00401000
TEXT_END_VA = 0x01197FFF
RDATA_START_VA = 0x01198000
RDATA_END_VA = 0x01402FFF
SEND_PACKET_VA = 0x004075A0
XOR_OBFUSCATE_VA = 0x004FD4C0

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x00000080
FILE_BEGIN = 0
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

PAGE_SIZE_4K = 0x1000
PAGE_SIZE_2M = 0x200000
PAGE_SIZE_1G = 0x40000000
PADDR_MASK_4K = 0x000FFFFFFFFFF000
PADDR_MASK_2M = 0x000FFFFFFFE00000
PADDR_MASK_1G = 0x000FFFFFC0000000
SCAN_CHUNK_SIZE = 8 * 1024 * 1024
WINPMEM_IOCTL_GET_INFO = 0x0022040C  # CTL_CODE(0x22, 0x103, 0, 0)
WINPMEM_INFO_IOCTLS = (0x0022040C, 0x00220408, 0x00220410)
PE_MZ_MAGIC = 0x5A4D
DEFAULT_VERIFY_VA = 0x00400000
FLUSH_SEND_VA = 0x00408AC0
RECV_TICK_VA = 0x004095C3

EPROCESS_DTB_OFFSET = 0x28
EPROCESS_IMAGE_NAME_LEN = 15
# (ActiveProcessLinks_offset, ImageFileName_offset) por faixa de NtBuildNumber (x64)
_EPROCESS_OFFSETS_BY_BUILD: tuple[tuple[int, int, int, int], ...] = (
    (26000, 99999, 0x1D8, 0x338),  # Windows 11 24H2+
    (19041, 25999, 0x448, 0x5A8),  # Windows 10 2004..22H2 e Windows 11 21H2..23H2
    (18362, 19040, 0x2F0, 0x450),  # Windows 10 1903..1909
    (15063, 18361, 0x2E8, 0x450),  # Windows 10 1703..1809
)


class PHYSICAL_MEMORY_RANGE(ctypes.Structure):
    """Faixa de memoria fisica valida retornada pelo driver winpmem."""

    _fields_ = [
        ("start", ctypes.c_int64),
        ("length", ctypes.c_int64),
    ]


class WINPMEM_MEMORY_INFO(ctypes.Structure):
    """Estrutura WINPMEM_MEMORY_INFO retornada por WINPMEM_IOCTL_GET_INFO."""

    _fields_ = [
        ("CR3", ctypes.c_uint64),
        ("NtBuildNumber", ctypes.c_uint64),
        ("KernBase", ctypes.c_uint64),
        ("KDBG", ctypes.c_uint64),
        ("KPCR", ctypes.c_uint64 * 64),
        ("PfnDataBase", ctypes.c_uint64),
        ("PsLoadedModuleList", ctypes.c_uint64),
        ("PsActiveProcessHead", ctypes.c_uint64),
        ("NtBuildNumberAddr", ctypes.c_uint64),
        ("Padding", ctypes.c_uint64 * 0xFE),
        ("NumberOfRuns", ctypes.c_uint64),
        ("Run", PHYSICAL_MEMORY_RANGE * 100),
    ]


class PhysMemError(RuntimeError):
    """Erro de acesso ou traducao de memoria fisica."""


class PageFaultError(PhysMemError):
    """Pagina ausente durante a travessia das tabelas x64."""


def is_text_va(va: int) -> bool:
    """Retorna True se `va` estiver dentro da secao .text executavel (0x00401000..0x01197FFF)."""
    addr = int(va) & 0xFFFFFFFF
    return TEXT_START_VA <= addr <= TEXT_END_VA


def load_arch3_known_vas(offsets_path: Path | str = DEFAULT_OFFSETS_PATH) -> dict[str, int]:
    """Carrega enderecos conhecidos de tools/arch3_offsets.json com fallback seguro."""
    known = {
        "SendPacket": SEND_PACKET_VA,
        "XorObfuscate": XOR_OBFUSCATE_VA,
        "CStream::FlushSend": FLUSH_SEND_VA,
    }
    path = Path(offsets_path)
    if not path.exists():
        return known
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        vas = data.get("vas", {})
        mapping = (
            ("SendPacket", "CRagConnection_SendPacket"),
            ("XorObfuscate", "XorObfuscate"),
            ("CStream::FlushSend", "CStream_FlushSend"),
        )
        for label, key in mapping:
            raw = vas.get(key)
            if isinstance(raw, str):
                known[label] = int(raw, 16)
            elif isinstance(raw, int):
                known[label] = int(raw)
    except (OSError, ValueError, TypeError):
        pass
    return known


def load_dtb(dtb_path: Path | str = DEFAULT_DTB_PATH) -> int:
    """Carrega o valor hexadecimal de DTB (CR3) a partir de arquivo."""
    path = Path(dtb_path)
    if not path.exists():
        raise FileNotFoundError(f"Arquivo DTB nao encontrado: {path}")
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        raise ValueError(f"Arquivo DTB vazio: {path}")
    return int(raw.split()[0], 16)


def _configure_kernel32() -> ctypes.WinDLL:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)

    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    k32.CreateFileW.restype = wintypes.HANDLE

    k32.SetFilePointerEx.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int64,
        ctypes.POINTER(ctypes.c_int64),
        wintypes.DWORD,
    ]
    k32.SetFilePointerEx.restype = wintypes.BOOL

    k32.ReadFile.argtypes = [
        wintypes.HANDLE,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    ]
    k32.ReadFile.restype = wintypes.BOOL

    k32.WriteFile.argtypes = [
        wintypes.HANDLE,
        wintypes.LPCVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    ]
    k32.WriteFile.restype = wintypes.BOOL

    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    k32.DeviceIoControl.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    ]
    k32.DeviceIoControl.restype = wintypes.BOOL

    return k32


def _get_ntoskrnl_export_rva(symbol_name: str = "PsInitialSystemProcess") -> int:
    """Le a RVA de uma exportacao em C:\\Windows\\System32\\ntoskrnl.exe sem carregar o binario."""
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    nt_path = Path(sys_root) / "System32" / "ntoskrnl.exe"
    if not nt_path.exists():
        raise PhysMemError(f"ntoskrnl.exe nao encontrado em {nt_path}")

    data = nt_path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PhysMemError(f"Cabecalho DOS invalido em {nt_path}")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise PhysMemError(f"Cabecalho PE invalido em {nt_path}")

    num_sections = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt_off = e_lfanew + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        raise PhysMemError(f"ntoskrnl.exe nao e PE32+ (magic=0x{magic:X})")

    export_rva, _export_size = struct.unpack_from("<II", data, opt_off + 112)
    if export_rva == 0:
        raise PhysMemError("Diretorio de exportacoes ausente em ntoskrnl.exe")

    sec_table_off = opt_off + opt_size
    sections: list[tuple[int, int, int]] = []
    for i in range(num_sections):
        off = sec_table_off + i * 40
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        span = max(vsize, raw_size)
        if span > 0:
            sections.append((vaddr, vaddr + span, raw_ptr))

    def rva_to_off(rva: int) -> int:
        for start, end, raw_ptr in sections:
            if start <= rva < end:
                return raw_ptr + (rva - start)
        raise PhysMemError(f"RVA 0x{rva:X} fora das secoes de ntoskrnl.exe")

    exp_off = rva_to_off(export_rva)
    num_names = struct.unpack_from("<I", data, exp_off + 24)[0]
    addr_funcs_rva, addr_names_rva, addr_ords_rva = struct.unpack_from("<III", data, exp_off + 28)

    names_off = rva_to_off(addr_names_rva)
    ords_off = rva_to_off(addr_ords_rva)
    funcs_off = rva_to_off(addr_funcs_rva)
    target = symbol_name.encode("ascii")

    for idx in range(num_names):
        name_rva = struct.unpack_from("<I", data, names_off + idx * 4)[0]
        name_off = rva_to_off(name_rva)
        end = data.find(b"\x00", name_off)
        if end < 0:
            continue
        if data[name_off:end] == target:
            ordinal = struct.unpack_from("<H", data, ords_off + idx * 2)[0]
            return struct.unpack_from("<I", data, funcs_off + ordinal * 4)[0]

    raise PhysMemError(f"Exportacao {symbol_name} nao encontrada em ntoskrnl.exe")


def _get_registry_physical_runs() -> list[tuple[int, int]]:
    """Le os intervalos seguros de RAM fisica em HKLM\\HARDWARE\\RESOURCEMAP\\System Resources\\Physical Memory\\.Translated."""
    reg_path = r"HARDWARE\RESOURCEMAP\System Resources\Physical Memory"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path) as key:
            data, _reg_type = winreg.QueryValueEx(key, ".Translated")
    except OSError as exc:
        raise PhysMemError(f"Falha ao ler faixas de RAM no Registro ({reg_path}): {exc}") from exc

    if not isinstance(data, (bytes, bytearray)) or len(data) < 20:
        raise PhysMemError("Valor .Translated invalido ou truncado no Registro")

    full_count = struct.unpack_from("<I", data, 0)[0]
    offset = 4
    raw_runs: list[tuple[int, int]] = []

    for _ in range(full_count):
        if offset + 16 > len(data):
            break
        partial_count = struct.unpack_from("<I", data, offset + 12)[0]
        offset += 16
        for _ in range(partial_count):
            if offset + 20 > len(data):
                break
            rtype = data[offset]
            flags = struct.unpack_from("<H", data, offset + 2)[0]
            start = struct.unpack_from("<q", data, offset + 4)[0]
            raw_len = struct.unpack_from("<I", data, offset + 12)[0]
            offset += 20

            if rtype == 3:  # CmResourceTypeMemory
                length = raw_len
            elif rtype == 7:  # CmResourceTypeMemoryLarge
                if flags & 0x0200:
                    length = raw_len << 8
                elif flags & 0x0400:
                    length = raw_len << 16
                elif flags & 0x0800:
                    length = raw_len << 32
                else:
                    length = raw_len
            else:
                continue

            if start >= 0 and length > 0:
                raw_runs.append((start, start + length))

    if not raw_runs:
        raise PhysMemError("Nenhuma faixa de RAM (CmResourceTypeMemory) encontrada no Registro")

    raw_runs.sort()
    merged: list[tuple[int, int]] = []
    for run_start, run_end in raw_runs:
        if merged and run_start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], run_end))
        else:
            merged.append((run_start, run_end))
    return merged


class PhysMemBridge:
    """Leitor e gravador de memoria fisica via \\\\.\\pmem com traducao x64 VA->PA."""

    def __init__(
        self,
        device_path: str = DEFAULT_DEVICE_PATH,
        dtb: int | str | None = None,
        dtb_path: Path | str = DEFAULT_DTB_PATH,
        writable: bool = True,
    ) -> None:
        self.device_path = device_path
        self.dtb_path = Path(dtb_path)
        self.writable = bool(writable)
        self._k32 = _configure_kernel32()
        self._handle: int | None = None
        self._safe_runs: list[tuple[int, int]] | None = None
        self._winpmem_info: dict[str, int] | None = None

        if dtb is not None:
            self.dtb: int | None = int(dtb, 16) if isinstance(dtb, str) else int(dtb)
        else:
            self.dtb = None
            try:
                self.dtb = self.find_process_dtb()
            except Exception:
                self.close()
                raise

    def open(self) -> "PhysMemBridge":
        """Abre o handle do dispositivo fisico (ex.: \\\\.\\pmem), auto-carregando winpmem se WinError 2."""
        if self._handle is not None:
            return self
        access = GENERIC_READ | (GENERIC_WRITE if self.writable else 0)
        handle = self._k32.CreateFileW(
            self.device_path,
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        if handle == INVALID_HANDLE_VALUE or not handle:
            err = ctypes.get_last_error()
            if err == 2 and self.device_path.lower() == DEFAULT_DEVICE_PATH.lower():
                if _try_autoload_winpmem():
                    time.sleep(0.25)
                    handle = self._k32.CreateFileW(
                        self.device_path,
                        access,
                        FILE_SHARE_READ | FILE_SHARE_WRITE,
                        None,
                        OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL,
                        None,
                    )
                    if handle == INVALID_HANDLE_VALUE or not handle:
                        err = ctypes.get_last_error()
            if handle == INVALID_HANDLE_VALUE or not handle:
                raise PhysMemError(f"Falha ao abrir {self.device_path} (WinError {err})")
        self._handle = handle
        try:
            self._get_safe_physical_runs()
        except Exception:
            self.close()
            raise
        return self

    def close(self) -> None:
        """Fecha o handle do dispositivo fisico se estiver aberto."""
        if self._handle is not None:
            self._k32.CloseHandle(self._handle)
            self._handle = None
        self._safe_runs = None
        self._winpmem_info = None

    def __enter__(self) -> "PhysMemBridge":
        return self.open()

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def _ensure_handle(self) -> int:
        if self._handle is None:
            self.open()
        assert self._handle is not None
        return self._handle

    def _query_winpmem_ioctl(self, handle: int) -> tuple[dict[str, int] | None, list[tuple[int, int]]]:
        """Tenta consultar WINPMEM_IOCTL_GET_INFO (e variantes com buffer 4096B); tolera WinError 87."""
        attempts: list[tuple[int, int]] = [(WINPMEM_IOCTL_GET_INFO, ctypes.sizeof(WINPMEM_MEMORY_INFO))]
        for code in WINPMEM_INFO_IOCTLS:
            attempts.append((code, 4096))

        for ioctl_code, buf_size in attempts:
            buf = (ctypes.c_ubyte * buf_size)()
            bytes_returned = wintypes.DWORD(0)
            ok = self._k32.DeviceIoControl(
                handle,
                ioctl_code,
                None,
                0,
                ctypes.byref(buf),
                buf_size,
                ctypes.byref(bytes_returned),
                None,
            )
            if not ok or bytes_returned.value < 24:
                continue

            raw = ctypes.string_at(ctypes.byref(buf), bytes_returned.value)
            cr3, nt_build, kern_base = struct.unpack_from("<QQQ", raw, 0)

            runs: list[tuple[int, int]] = []
            if len(raw) >= ctypes.sizeof(WINPMEM_MEMORY_INFO):
                info = WINPMEM_MEMORY_INFO.from_buffer_copy(raw[: ctypes.sizeof(WINPMEM_MEMORY_INFO)])
                num_runs = min(int(info.NumberOfRuns), 100)
                for i in range(num_runs):
                    s, l = int(info.Run[i].start), int(info.Run[i].length)
                    if s >= 0 and l > 0:
                        runs.append((s, s + l))
            elif len(raw) >= 0xF78:
                num_runs = min(int(struct.unpack_from("<Q", raw, 0x930)[0]), 100)
                for i in range(num_runs):
                    s, l = struct.unpack_from("<qq", raw, 0x938 + i * 16)
                    if s >= 0 and l > 0:
                        runs.append((s, s + l))

            meta = None
            if cr3 != 0 and kern_base != 0:
                meta = {
                    "cr3": cr3,
                    "nt_build": nt_build & 0xFFFF,
                    "kern_base": kern_base,
                    "num_runs": len(runs),
                }
            if meta is not None or runs:
                return meta, sorted(runs)

        return None, []

    def _get_safe_physical_runs(self) -> list[tuple[int, int]]:
        """Retorna as faixas fisicas seguras (start, end) via IOCTL ou Registro do Windows."""
        if self._safe_runs is not None:
            return self._safe_runs

        handle = self._ensure_handle()
        meta, ioctl_runs = self._query_winpmem_ioctl(handle)
        self._winpmem_info = meta
        if ioctl_runs:
            self._safe_runs = ioctl_runs
            return ioctl_runs

        reg_runs = _get_registry_physical_runs()
        self._safe_runs = reg_runs
        if self._winpmem_info is not None:
            self._winpmem_info["num_runs"] = len(reg_runs)
        return reg_runs

    def _assert_safe_pa_range(self, pa: int, size: int) -> None:
        """Bloqueia qualquer acesso fisico fora das faixas de RAM reportadas pelo driver."""
        if pa < 0 or size < 0:
            raise PhysMemError(f"Intervalo fisico invalido: PA=0x{pa:X}, size={size}")
        if size == 0:
            return
        runs = self._get_safe_physical_runs()
        end = int(pa) + int(size)
        for run_start, run_end in runs:
            if run_start <= pa and end <= run_end:
                return
        raise PhysMemError(
            f"Acesso fisico bloqueado fora das faixas seguras de RAM: PA 0x{pa:X}..0x{end:X}"
        )

    def read_pa(self, pa: int, size: int) -> bytes:
        """Le `size` bytes a partir do endereco fisico `pa`."""
        if size < 0:
            raise ValueError("size deve ser >= 0")
        if size == 0:
            return b""
        self._assert_safe_pa_range(int(pa), int(size))
        handle = self._ensure_handle()
        new_pos = ctypes.c_int64(0)
        if not self._k32.SetFilePointerEx(handle, int(pa), ctypes.byref(new_pos), FILE_BEGIN):
            err = ctypes.get_last_error()
            raise PhysMemError(f"SetFilePointerEx falhou em PA 0x{pa:X} (WinError {err})")

        buf = (ctypes.c_char * size)()
        bytes_read = wintypes.DWORD(0)
        if not self._k32.ReadFile(handle, buf, size, ctypes.byref(bytes_read), None):
            err = ctypes.get_last_error()
            raise PhysMemError(f"ReadFile falhou em PA 0x{pa:X} (WinError {err})")
        return buf.raw[: bytes_read.value]

    def write_pa(self, pa: int, data: bytes) -> int:
        """Grava `data` no endereco fisico `pa` e retorna a quantidade gravada."""
        if not self.writable:
            raise PhysMemError("Bridge aberto em modo somente leitura")
        if not data:
            return 0
        self._assert_safe_pa_range(int(pa), len(data))
        handle = self._ensure_handle()
        new_pos = ctypes.c_int64(0)
        if not self._k32.SetFilePointerEx(handle, int(pa), ctypes.byref(new_pos), FILE_BEGIN):
            err = ctypes.get_last_error()
            raise PhysMemError(f"SetFilePointerEx falhou em PA 0x{pa:X} (WinError {err})")

        raw = bytes(data)
        buf = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
        bytes_written = wintypes.DWORD(0)
        if not self._k32.WriteFile(handle, buf, len(raw), ctypes.byref(bytes_written), None):
            err = ctypes.get_last_error()
            raise PhysMemError(f"WriteFile falhou em PA 0x{pa:X} (WinError {err})")
        return int(bytes_written.value)

    def _read_pa_u64(self, pa: int) -> int:
        raw = self.read_pa(pa, 8)
        if len(raw) != 8:
            raise PhysMemError(f"Leitura incompleta de QWORD em PA 0x{pa:X}: {len(raw)} bytes")
        return struct.unpack("<Q", raw)[0]

    def _validate_dtb_candidate(
        self,
        cand: int,
        verify_va: int = DEFAULT_VERIFY_VA,
        require_instance: bool = False,
        max_pa: int | None = None,
    ) -> bool:
        if cand <= 0 or (cand & 0x7FF0000000000000) != 0:
            return False
        cand_dtb = cand & PADDR_MASK_4K
        if cand_dtb <= 0:
            return False
        if max_pa is not None and cand_dtb >= max_pa:
            return False
        try:
            self._assert_safe_pa_range(cand_dtb, PAGE_SIZE_4K)
        except PhysMemError:
            return False

        try:
            mz = self.read_u32(verify_va, dtb=cand_dtb) & 0xFFFF
            if mz != PE_MZ_MAGIC:
                return False
            if require_instance and self.read_u32(S_INSTANCE_VA, dtb=cand_dtb) == 0:
                return False
            return True
        except PageFaultError:
            # 0x00400000 pode estar paginado (standby); valida via s_instance -> vtable
            try:
                inst = self.read_u32(S_INSTANCE_VA, dtb=cand_dtb)
                if 0x00400000 <= inst < 0x7FFF0000:
                    vtbl = self.read_u32(inst, dtb=cand_dtb)
                    return 0x00400000 <= vtbl < 0x7FFF0000
            except (PhysMemError, OSError):
                pass
            return False
        except (PhysMemError, OSError):
            return False

    def _has_s_instance(self, cand: int) -> bool:
        try:
            return self.read_u32(S_INSTANCE_VA, dtb=cand) != 0
        except (PhysMemError, OSError):
            return False

    @staticmethod
    def _find_pid_by_name(image_name: bytes | str) -> int | None:
        target = (image_name.decode("ascii", errors="ignore") if isinstance(image_name, bytes) else str(image_name)).strip().lower()
        if not target:
            return None
        try:
            import psutil

            for proc in psutil.process_iter(["pid", "name"]):
                try:
                    if (proc.info.get("name") or "").lower() == target:
                        return int(proc.info["pid"])
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception:
            pass
        return None

    @staticmethod
    def _pid_dtb_cache_path(pid: int) -> Path:
        temp_dir = Path(os.environ.get("TEMP") or tempfile.gettempdir())
        return temp_dir / f"ragnalok_dtb_{int(pid)}.json"

    def _save_dtb_cache(self, dtb: int, pid: int | None = None, image_name: bytes | str = b"Ragexe.exe") -> None:
        self.dtb_path.parent.mkdir(parents=True, exist_ok=True)
        self.dtb_path.write_text(f"0x{dtb:X}\n", encoding="utf-8")
        resolved_pid = pid if pid is not None else self._find_pid_by_name(image_name)
        if resolved_pid is not None:
            try:
                p = self._pid_dtb_cache_path(resolved_pid)
                payload = {
                    "pid": int(resolved_pid),
                    "image": image_name.decode("ascii", errors="ignore") if isinstance(image_name, bytes) else str(image_name),
                    "dtb": f"0x{dtb:X}",
                    "ts": time.time(),
                }
                p.write_text(json.dumps(payload), encoding="utf-8")
            except Exception:
                pass

    def _resolve_eprocess_offsets(
        self, system_eproc_va: int, system_dtb: int, nt_build: int
    ) -> tuple[int, int]:
        """Determina (ActiveProcessLinks_offset, ImageFileName_offset) para o build atual."""
        for min_b, max_b, links_off, img_off in _EPROCESS_OFFSETS_BY_BUILD:
            if min_b <= nt_build <= max_b:
                try:
                    sig = self.read_va(system_eproc_va + img_off, 7, dtb=system_dtb)
                    if sig == b"System\x00":
                        return links_off, img_off
                except PhysMemError:
                    pass

        probe = self.read_va(system_eproc_va, 0x800, dtb=system_dtb)
        img_off = probe.find(b"System\x00" + b"\x00" * 8)
        if img_off < 0:
            img_off = probe.find(b"System\x00")
        if img_off < 0:
            raise PhysMemError(
                f"Nao foi possivel localizar ImageFileName em System _EPROCESS (build={nt_build})"
            )

        pid_bytes = struct.pack("<Q", 4)
        for off in range(0x180, min(img_off, 0x700), 8):
            if probe[off : off + 8] == pid_bytes:
                links_off = off + 8
                return links_off, img_off

        raise PhysMemError(
            f"Nao foi possivel localizar ActiveProcessLinks em System _EPROCESS (build={nt_build})"
        )

    def _walk_active_process_links(
        self,
        head_links_va: int,
        start_links_va: int,
        system_dtb: int,
        links_off: int,
        img_off: int,
        target_name: bytes,
        verify_va: int,
        target_pid: int | None = None,
    ) -> int | None:
        """Percorre ActiveProcessLinks a partir de start_links_va usando system_dtb."""
        cur_links_va = start_links_va
        visited: set[int] = {head_links_va}
        fallback_cand: int | None = None

        for _ in range(4096):
            if cur_links_va == 0 or cur_links_va in visited:
                break
            visited.add(cur_links_va)
            eproc_va = cur_links_va - links_off

            try:
                matched = False
                if target_pid is not None:
                    proc_pid = self.read_u64(eproc_va + links_off - 8, dtb=system_dtb)
                    if proc_pid == target_pid:
                        matched = True
                if not matched:
                    raw_name = self.read_va(eproc_va + img_off, EPROCESS_IMAGE_NAME_LEN, dtb=system_dtb)
                    proc_name = raw_name.split(b"\x00", 1)[0].lower()
                    matched = proc_name == target_name

                if matched:
                    cand = self.read_u64(eproc_va + EPROCESS_DTB_OFFSET, dtb=system_dtb) & PADDR_MASK_4K
                    if self._validate_dtb_candidate(cand, verify_va=verify_va, require_instance=False):
                        if target_pid is not None or self._has_s_instance(cand):
                            return cand
                        if fallback_cand is None:
                            fallback_cand = cand
                cur_links_va = self.read_u64(cur_links_va, dtb=system_dtb)
            except PhysMemError:
                break

        return fallback_cand

    def _find_dtb_via_active_process_links(
        self,
        image_name: bytes,
        verify_va: int,
        winpmem_info: dict[str, int],
        target_pid: int | None = None,
    ) -> int | None:
        """Tenta resolver o DTB atravessando PsInitialSystemProcess -> ActiveProcessLinks."""
        system_dtb = winpmem_info["cr3"] & PADDR_MASK_4K
        kern_base = winpmem_info["kern_base"]
        nt_build = winpmem_info["nt_build"]
        if system_dtb == 0 or kern_base == 0:
            return None

        ps_initial_rva = _get_ntoskrnl_export_rva("PsInitialSystemProcess")
        system_eproc_va = self.read_u64(kern_base + ps_initial_rva, dtb=system_dtb)
        if system_eproc_va == 0:
            return None

        links_off, img_off = self._resolve_eprocess_offsets(system_eproc_va, system_dtb, nt_build)
        target_name = image_name.rstrip(b"\x00").lower()
        head_links_va = system_eproc_va + links_off
        start_links_va = self.read_u64(head_links_va, dtb=system_dtb)
        return self._walk_active_process_links(
            head_links_va=head_links_va,
            start_links_va=start_links_va,
            system_dtb=system_dtb,
            links_off=links_off,
            img_off=img_off,
            target_name=target_name,
            verify_va=verify_va,
            target_pid=target_pid,
        )

    def _find_kernel_info_via_lowstub(self) -> dict[str, int] | None:
        """Localiza CR3 e KernBase do kernel via PROCESSOR_START_BLOCK (LowStub) em 0x1000..0x100000."""
        runs = self._get_safe_physical_runs()
        low_end = 0x100000
        nt_build = sys.getwindowsversion().build

        for run_start, run_end in runs:
            if run_start >= low_end:
                break
            s_pa = max(0x1000, (run_start + 0xFFF) & ~0xFFF)
            e_pa = min(low_end, run_end) & ~0xFFF
            if e_pa - s_pa < PAGE_SIZE_4K:
                continue
            try:
                buf = self.read_pa(s_pa, e_pa - s_pa)
            except (PhysMemError, OSError):
                continue

            for off in range(0, len(buf) - 0xB0, PAGE_SIZE_4K):
                q0 = struct.unpack_from("<Q", buf, off)[0]
                is_stub = (q0 & 0xFFFFFFFFFFFF00FF) == 0x00000001000600E9 or (
                    buf[off] == 0xE9 and struct.unpack_from("<I", buf, off + 4)[0] == 1
                )
                if not is_stub:
                    continue

                lm_target = struct.unpack_from("<Q", buf, off + 0x70)[0]
                cr3 = struct.unpack_from("<Q", buf, off + 0xA0)[0]
                if cr3 <= 0 or (cr3 & 0xFFF) != 0 or (cr3 & 0x7FF0000000000000) != 0:
                    continue
                if not (0xFFFFF80000000000 <= lm_target <= 0xFFFFFFFFFFFFFFFF):
                    continue
                try:
                    self._assert_safe_pa_range(cr3, PAGE_SIZE_4K)
                    self.translate_va_to_pa(lm_target, dtb=cr3)
                except PhysMemError:
                    continue

                base_aligned = lm_target & ~0xFFFFF
                for step in range(32):
                    cand_base = base_aligned - step * 0x100000
                    try:
                        hdr = self.read_va(cand_base, 0x40, dtb=cr3)
                        if hdr[:2] != b"MZ":
                            continue
                        e_lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
                        if 0x40 <= e_lfanew < 0x400:
                            if self.read_va(cand_base + e_lfanew, 4, dtb=cr3) == b"PE\x00\x00":
                                return {
                                    "cr3": cr3,
                                    "kern_base": cand_base,
                                    "nt_build": nt_build,
                                }
                    except PhysMemError:
                        continue
        return None

    def _find_dtb_via_low_mem_system_eprocess(
        self,
        image_name: bytes,
        verify_va: int,
        runs: list[tuple[int, int]],
        target_pid: int | None = None,
    ) -> int | None:
        """Varre apenas paginas baixas (< 256 MB) para achar System EPROCESS (PID 4) e seguir ActiveProcessLinks."""
        low_limit = 256 * 1024 * 1024
        nt_build = sys.getwindowsversion().build
        ordered_offsets = [
            (links_off, img_off)
            for min_b, max_b, links_off, img_off in _EPROCESS_OFFSETS_BY_BUILD
            if min_b <= nt_build <= max_b
        ] + [
            (links_off, img_off)
            for min_b, max_b, links_off, img_off in _EPROCESS_OFFSETS_BY_BUILD
            if not (min_b <= nt_build <= max_b)
        ]
        sig = b"System\x00" + b"\x00" * 8
        target_name = image_name.rstrip(b"\x00").lower()

        for run_start, run_end in runs:
            if run_start >= low_limit:
                break
            cur = run_start
            end = min(run_end, low_limit)
            while cur < end:
                read_len = min(SCAN_CHUNK_SIZE, end - cur)
                try:
                    chunk = self.read_pa(cur, read_len)
                except (PhysMemError, OSError):
                    cur += read_len
                    continue

                start = 0
                while True:
                    idx = chunk.find(sig, start)
                    if idx < 0:
                        break
                    pos = cur + idx
                    for links_off, img_off in ordered_offsets:
                        eproc_pa = pos - img_off
                        if eproc_pa < 0 or (eproc_pa % 16) != 0:
                            continue
                        try:
                            pid_val = self._read_pa_u64(eproc_pa + links_off - 8)
                            if pid_val != 4:
                                continue
                            system_dtb = self._read_pa_u64(eproc_pa + EPROCESS_DTB_OFFSET) & PADDR_MASK_4K
                            if system_dtb == 0:
                                continue
                            self._assert_safe_pa_range(system_dtb, PAGE_SIZE_4K)
                            first_links_va = self._read_pa_u64(eproc_pa + links_off)
                            if not (0xFFFF800000000000 <= first_links_va <= 0xFFFFFFFFFFFFFFFF):
                                continue
                            self.translate_va_to_pa(first_links_va, dtb=system_dtb)
                        except (PhysMemError, OSError):
                            continue

                        cand = self._walk_active_process_links(
                            head_links_va=0,
                            start_links_va=first_links_va,
                            system_dtb=system_dtb,
                            links_off=links_off,
                            img_off=img_off,
                            target_name=target_name,
                            verify_va=verify_va,
                            target_pid=target_pid,
                        )
                        if cand is not None:
                            return cand
                    start = idx + 1
                cur += read_len
        return None

    def _find_dtb_via_safe_runs_scan(
        self,
        image_name: bytes,
        verify_va: int,
        runs: list[tuple[int, int]],
    ) -> int:
        """Percorre apenas os intervalos seguros de RAM (top-down, blocos de 8 MB) buscando o processo."""
        sig = image_name if image_name.endswith(b"\x00") else image_name + b"\x00"
        chunk_size = SCAN_CHUNK_SIZE
        total_ram = sum(end - start for start, end in runs)
        progress_step = 4 * 1024**3
        scanned = 0
        bytes_since_sleep = 0
        next_report = progress_step
        fallback_cand: int | None = None
        sig_hits = 0

        for run_start, run_end in reversed(runs):
            cur_end = run_end
            while cur_end > run_start:
                pa = max(run_start, cur_end - chunk_size)
                read_len = cur_end - pa
                cur_end = pa
                scanned += read_len
                bytes_since_sleep += read_len
                if bytes_since_sleep >= 64 * 1024 * 1024:
                    bytes_since_sleep = 0
                    time.sleep(0.002)

                if scanned >= next_report:
                    pct = (scanned / total_ram * 100.0) if total_ram > 0 else 0.0
                    print(
                        f"[physmem] Varredura DTB segura: {scanned // (1024**3)} GB "
                        f"({pct:.0f}%, PA=0x{pa:X})",
                        flush=True,
                    )
                    next_report += progress_step

                try:
                    chunk = self.read_pa(pa, read_len)
                except (PhysMemError, OSError):
                    continue

                if not chunk:
                    continue

                start = 0
                while True:
                    idx = chunk.find(sig, start)
                    if idx < 0:
                        break
                    sig_hits += 1
                    pos = pa + idx
                    for off in range(0x400, 0x780, 8):
                        if (pos - off) % 16 != 0:
                            continue
                        eproc_pa = pos - off
                        if eproc_pa < 0:
                            continue
                        dtb_off_in_chunk = idx - off + EPROCESS_DTB_OFFSET
                        try:
                            if 0 <= dtb_off_in_chunk and dtb_off_in_chunk + 8 <= len(chunk):
                                raw_cand = struct.unpack_from("<Q", chunk, dtb_off_in_chunk)[0]
                            else:
                                raw_cand = self._read_pa_u64(eproc_pa + EPROCESS_DTB_OFFSET)
                        except (PhysMemError, OSError):
                            continue

                        if raw_cand <= 0 or (raw_cand & 0x7FF0000000000000) != 0:
                            continue
                        cand = raw_cand & PADDR_MASK_4K
                        if not self._validate_dtb_candidate(
                            cand, verify_va=verify_va, require_instance=False
                        ):
                            continue

                        if self._has_s_instance(cand):
                            return cand

                        if fallback_cand is None:
                            fallback_cand = cand
                    start = idx + 1

                if fallback_cand is not None:
                    return fallback_cand

        raise PhysMemError(
            f"Nao foi possivel localizar DTB valido para {image_name!r} "
            f"nos {len(runs)} intervalos seguros de RAM (sig_hits={sig_hits})"
        )

    def find_process_dtb(
        self,
        image_name: bytes = b"Ragexe.exe",
        verify_va: int = DEFAULT_VERIFY_VA,
    ) -> int:
        """Resolve o DTB (CR3) do processo alvo dentro das faixas seguras de RAM."""
        if self.dtb is not None and self._validate_dtb_candidate(
            self.dtb, verify_va=verify_va, require_instance=False
        ):
            return self.dtb

        pid = self._find_pid_by_name(image_name)
        if pid is not None:
            pid_cache = self._pid_dtb_cache_path(pid)
            if pid_cache.exists():
                try:
                    data = json.loads(pid_cache.read_text(encoding="utf-8"))
                    cached_pid_dtb = int(str(data.get("dtb", "0")), 0)
                    if cached_pid_dtb and self._validate_dtb_candidate(
                        cached_pid_dtb, verify_va=verify_va, require_instance=True
                    ):
                        self.dtb = cached_pid_dtb
                        return cached_pid_dtb
                except Exception:
                    pass

        if self.dtb_path.exists():
            try:
                cached = load_dtb(self.dtb_path)
            except ValueError:
                cached = 0
            if self._validate_dtb_candidate(cached, verify_va=verify_va, require_instance=True):
                self.dtb = cached
                self._save_dtb_cache(cached, pid=pid, image_name=image_name)
                return cached

        runs = self._get_safe_physical_runs()
        if self._winpmem_info is not None:
            try:
                cand = self._find_dtb_via_active_process_links(
                    image_name, verify_va, self._winpmem_info, target_pid=pid
                )
                if cand is not None:
                    self.dtb = cand
                    self._save_dtb_cache(cand, pid=pid, image_name=image_name)
                    return cand
            except PhysMemError:
                pass

        try:
            lowstub_info = self._find_kernel_info_via_lowstub()
            if lowstub_info is not None:
                cand = self._find_dtb_via_active_process_links(
                    image_name, verify_va, lowstub_info, target_pid=pid
                )
                if cand is not None:
                    print(f"[physmem] DTB resolvido via LowStub + ActiveProcessLinks: 0x{cand:X}", flush=True)
                    self.dtb = cand
                    self._save_dtb_cache(cand, pid=pid, image_name=image_name)
                    return cand
        except PhysMemError:
            pass

        try:
            cand = self._find_dtb_via_low_mem_system_eprocess(
                image_name, verify_va, runs, target_pid=pid
            )
            if cand is not None:
                print(f"[physmem] DTB resolvido via System EPROCESS (<256 MB): 0x{cand:X}", flush=True)
                self.dtb = cand
                self._save_dtb_cache(cand, pid=pid, image_name=image_name)
                return cand
        except PhysMemError:
            pass

        cand = self._find_dtb_via_safe_runs_scan(image_name, verify_va, runs)
        self.dtb = cand
        self._save_dtb_cache(cand, pid=pid, image_name=image_name)
        return cand

    def translate_va_to_pa(self, va: int, dtb: int | None = None) -> int:
        """Traduz endereco virtual `va` para fisico via paginacao x64 de 4 niveis."""
        active_dtb = self.dtb if dtb is None else int(dtb)
        if active_dtb is None:
            active_dtb = self.find_process_dtb()

        vaddr = int(va) & 0xFFFFFFFFFFFFFFFF
        pml4_base = active_dtb & PADDR_MASK_4K

        pml4_idx = (vaddr >> 39) & 0x1FF
        pml4e = self._read_pa_u64(pml4_base + pml4_idx * 8)
        if (pml4e & 1) == 0:
            raise PageFaultError(f"PML4E ausente para VA 0x{vaddr:X} (idx={pml4_idx})")

        pdpt_base = pml4e & PADDR_MASK_4K
        pdpt_idx = (vaddr >> 30) & 0x1FF
        pdpte = self._read_pa_u64(pdpt_base + pdpt_idx * 8)
        if (pdpte & 1) == 0:
            raise PageFaultError(f"PDPTE ausente para VA 0x{vaddr:X} (idx={pdpt_idx})")
        if pdpte & 0x80:
            return (pdpte & PADDR_MASK_1G) | (vaddr & (PAGE_SIZE_1G - 1))

        pd_base = pdpte & PADDR_MASK_4K
        pd_idx = (vaddr >> 21) & 0x1FF
        pde = self._read_pa_u64(pd_base + pd_idx * 8)
        if (pde & 1) == 0:
            raise PageFaultError(f"PDE ausente para VA 0x{vaddr:X} (idx={pd_idx})")
        if pde & 0x80:
            return (pde & PADDR_MASK_2M) | (vaddr & (PAGE_SIZE_2M - 1))

        pt_base = pde & PADDR_MASK_4K
        pt_idx = (vaddr >> 12) & 0x1FF
        pte = self._read_pa_u64(pt_base + pt_idx * 8)
        if (pte & 1) == 0:
            raise PageFaultError(f"PTE ausente para VA 0x{vaddr:X} (idx={pt_idx})")

        return (pte & PADDR_MASK_4K) | (vaddr & (PAGE_SIZE_4K - 1))

    def translate_range_pages(
        self,
        va: int,
        size: int,
        dtb: int | None = None,
    ) -> list[tuple[int, int]]:
        """Traduz apenas as paginas exatas cobertas por [va, va + size) sem varredura ampla."""
        if size <= 0:
            raise ValueError("size deve ser > 0")
        active_dtb = self.dtb if dtb is None else int(dtb)
        if active_dtb is None:
            active_dtb = self.find_process_dtb()

        pages: list[tuple[int, int]] = []
        cur_va = int(va) & 0xFFFFFFFF
        remaining = int(size)
        while remaining > 0:
            page_rem = PAGE_SIZE_4K - (cur_va & (PAGE_SIZE_4K - 1))
            chunk_len = min(remaining, page_rem)
            try:
                pa = self.translate_va_to_pa(cur_va, dtb=active_dtb)
                self._assert_safe_pa_range(pa, chunk_len)
            except PhysMemError as exc:
                raise PhysMemError(
                    f"Pagina nao mapeada ou fora de RAM segura em VA=0x{cur_va:08X} "
                    f"(faixa 0x{int(va):08X}..0x{int(va) + int(size):08X}, DTB=0x{active_dtb:X}): {exc}"
                ) from exc
            pages.append((cur_va, pa))
            cur_va += chunk_len
            remaining -= chunk_len
        return pages

    def find_mapped_region(
        self,
        start_va: int = 0x00400000,
        end_va: int = 0x01850000,
        min_size: int = 0x400,
        dtb: int | None = None,
        require_zero: bool = False,
    ) -> int:
        """Varre [start_va, end_va) buscando uma regiao contigua >= min_size com PTE presente."""
        if min_size <= 0:
            raise ValueError("min_size deve ser > 0")
        active_dtb = self.dtb if dtb is None else int(dtb)
        if active_dtb is None:
            active_dtb = self.find_process_dtb()

        cur_page = int(start_va) & ~(PAGE_SIZE_4K - 1)
        limit = int(end_va) & 0xFFFFFFFF
        contig_start: int | None = None
        contig_size = 0

        while cur_page < limit:
            try:
                pa = self.translate_va_to_pa(cur_page, dtb=active_dtb)
                self._assert_safe_pa_range(pa, PAGE_SIZE_4K)
            except PhysMemError:
                contig_start = None
                contig_size = 0
                cur_page += PAGE_SIZE_4K
                continue

            if contig_start is None:
                contig_start = cur_page
                contig_size = PAGE_SIZE_4K
            else:
                contig_size += PAGE_SIZE_4K

            if contig_size >= min_size:
                if not require_zero:
                    return contig_start
                try:
                    data = self.read_va(contig_start, contig_size, dtb=active_dtb)
                    zero_idx = data.find(b"\x00" * min_size)
                    if zero_idx >= 0:
                        return (contig_start + zero_idx + 0xF) & ~0xF if (
                            zero_idx + min_size <= len(data) - (16 - (contig_start + zero_idx) % 16) % 16
                        ) else (contig_start + zero_idx)
                except PhysMemError:
                    contig_start = None
                    contig_size = 0

            cur_page += PAGE_SIZE_4K

        raise PageFaultError(
            f"Nenhuma regiao mapeada contigua de {min_size}B encontrada em "
            f"0x{start_va:08X}..0x{end_va:08X} (require_zero={require_zero})"
        )

    def read_va(self, va: int, size: int, dtb: int | None = None) -> bytes:
        """Le `size` bytes a partir do endereco virtual `va`, respeitando limites de pagina."""
        if size < 0:
            raise ValueError("size deve ser >= 0")
        out = bytearray()
        remaining = int(size)
        cur_va = int(va)
        while remaining > 0:
            page_rem = PAGE_SIZE_4K - (cur_va & (PAGE_SIZE_4K - 1))
            chunk_len = min(remaining, page_rem)
            pa = self.translate_va_to_pa(cur_va, dtb=dtb)
            chunk = self.read_pa(pa, chunk_len)
            if len(chunk) != chunk_len:
                raise PhysMemError(f"Leitura curta em VA 0x{cur_va:X}: {len(chunk)}/{chunk_len}")
            out.extend(chunk)
            cur_va += chunk_len
            remaining -= chunk_len
        return bytes(out)

    def write_va(self, va: int, data: bytes, dtb: int | None = None) -> int:
        """Grava `data` a partir do endereco virtual `va`, validando writable, DTB, PA e faixas seguras."""
        if not self.writable:
            raise PhysMemError("Bridge aberto em modo somente leitura")

        raw = bytes(data)
        if not raw:
            return 0

        active_dtb = self.dtb if dtb is None else int(dtb)
        if active_dtb is None:
            active_dtb = self.find_process_dtb()

        # Pre-validacao: traduz todas as paginas e confirma faixas fisicas seguras antes de gravar
        chunks: list[tuple[int, int, bytes]] = []
        offset = 0
        cur_va = int(va)
        while offset < len(raw):
            page_rem = PAGE_SIZE_4K - (cur_va & (PAGE_SIZE_4K - 1))
            chunk_len = min(len(raw) - offset, page_rem)
            pa = self.translate_va_to_pa(cur_va, dtb=active_dtb)
            self._assert_safe_pa_range(pa, chunk_len)
            chunks.append((cur_va, pa, raw[offset : offset + chunk_len]))
            offset += chunk_len
            cur_va += chunk_len

        total = 0
        for chunk_va, pa, chunk in chunks:
            print(
                f"[physmem] write_va: VA=0x{chunk_va:08X} -> PA=0x{pa:X} "
                f"({len(chunk)}B, DTB=0x{active_dtb:X})",
                flush=True,
            )
            written = self.write_pa(pa, chunk)
            if written != len(chunk):
                raise PhysMemError(f"Gravacao curta em VA 0x{chunk_va:X}: {written}/{len(chunk)}")
            total += written
        return total

    def read_u32(self, va: int, dtb: int | None = None) -> int:
        """Le uint32 little-endian em `va`."""
        return struct.unpack("<I", self.read_va(va, 4, dtb=dtb))[0]

    def read_u64(self, va: int, dtb: int | None = None) -> int:
        """Le uint64 little-endian em `va`."""
        return struct.unpack("<Q", self.read_va(va, 8, dtb=dtb))[0]

    @staticmethod
    def _is_valid_user_va(va: int) -> bool:
        """Valida se o endereco virtual pertence ao espaco de usuario x86-32 (64 KiB .. 2 GiB)."""
        return 0x10000 <= int(va) <= 0x7FFEFFFF

    def read_f32(self, va: int, dtb: int | None = None) -> float:
        """Le float32 little-endian em `va`."""
        if not self._is_valid_user_va(va):
            raise PhysMemError(f"Endereco virtual invalido para read_f32: 0x{int(va):X}")
        return struct.unpack("<f", self.read_va(va, 4, dtb=dtb))[0]

    def read_mat4(self, va: int, dtb: int | None = None) -> tuple[float, ...] | None:
        """Le matriz 4x4 (16 float32 = 64B) em `va`, validando valores finitos."""
        if not self._is_valid_user_va(va):
            return None
        raw = self.read_va(va, 64, dtb=dtb)
        if len(raw) != 64:
            return None
        mat = struct.unpack("<16f", raw)
        if not all(math.isfinite(x) for x in mat):
            return None
        if all(abs(x) < 1e-8 for x in mat):
            return None
        return mat

    def _resolve_offset_va(self, spec) -> int | None:
        """Resolve VA direto (int/hex) ou cadeia de ponteiros [base_va, '+0x10', ...]."""
        if not spec:
            return None
        if isinstance(spec, (int, str)):
            try:
                va = int(spec, 0) if isinstance(spec, str) else int(spec)
                return va if self._is_valid_user_va(va) else None
            except (ValueError, TypeError):
                return None
        if isinstance(spec, (list, tuple)) and spec:
            try:
                cur = int(spec[0], 0) if isinstance(spec[0], str) else int(spec[0])
                for step in spec[1:]:
                    if not self._is_valid_user_va(cur):
                        return None
                    ptr = self.read_u32(cur)
                    if not self._is_valid_user_va(ptr):
                        return None
                    off = int(step, 0) if isinstance(step, str) else int(step)
                    cur = ptr + off
                return cur if self._is_valid_user_va(cur) else None
            except Exception:
                return None
        return None

    def _read_vec3(self, spec) -> tuple[float, float, float] | None:
        va = self._resolve_offset_va(spec)
        if not va:
            return None
        raw = self.read_va(va, 12)
        if len(raw) != 12:
            return None
        x, y, z = struct.unpack("<3f", raw)
        if all(math.isfinite(v) for v in (x, y, z)):
            return (x, y, z)
        return None

    @staticmethod
    def _transpose_mat4(m: tuple[float, ...]) -> tuple[float, ...]:
        return (
            m[0], m[4], m[8], m[12],
            m[1], m[5], m[9], m[13],
            m[2], m[6], m[10], m[14],
            m[3], m[7], m[11], m[15],
        )

    @staticmethod
    def _mul_mat4(a: tuple[float, ...], b: tuple[float, ...]) -> tuple[float, ...]:
        out = [0.0] * 16
        for r in range(4):
            r4 = r * 4
            for c in range(4):
                out[r4 + c] = (
                    a[r4] * b[c]
                    + a[r4 + 1] * b[4 + c]
                    + a[r4 + 2] * b[8 + c]
                    + a[r4 + 3] * b[12 + c]
                )
        return tuple(out)

    def _load_camera_offsets(self) -> dict:
        offsets = getattr(self, "_camera_offsets", None)
        if offsets is None:
            loaded = {}
            try:
                if DEFAULT_OFFSETS_PATH and DEFAULT_OFFSETS_PATH.is_file():
                    loaded = json.loads(DEFAULT_OFFSETS_PATH.read_text(encoding="utf-8"))
            except Exception:
                loaded = {}
            offsets = loaded if isinstance(loaded, dict) else {}
            self._camera_offsets = offsets
        return offsets

    @staticmethod
    def _is_static_or_chain(spec) -> bool:
        if isinstance(spec, (list, tuple)) and spec:
            return True
        if isinstance(spec, (int, str)):
            try:
                va = int(spec, 0) if isinstance(spec, str) else int(spec)
                return 0x00400000 <= va <= 0x03FFFFFF
            except (ValueError, TypeError):
                return False
        return False

    def read_camera_state(self, pid: int | None = None, *, force_fresh: bool = False) -> dict | None:
        """Le parametros reais da camera (ViewProjection 4x4, View/Proj, vetores CRenderer, yaw, pitch, zoom, world_pos)."""
        now = time.monotonic()
        backoff_until = getattr(self, "_camera_read_backoff_until", 0.0)
        if now < backoff_until:
            return None
        cache = getattr(self, "_camera_state_cache", None)
        if not force_fresh and cache is not None and (now - cache[0]) < 0.008:
            return cache[1]
        offsets = self._load_camera_offsets()
        cam_cfg = offsets.get("camera") if isinstance(offsets.get("camera"), dict) else offsets

        vp_spec = cam_cfg.get("view_proj_va") or offsets.get("view_proj_va")
        view_spec = cam_cfg.get("view_matrix_va") or offsets.get("view_matrix_va")
        proj_spec = cam_cfg.get("proj_matrix_va") or offsets.get("proj_matrix_va")
        yaw_spec = cam_cfg.get("camera_yaw_va") or cam_cfg.get("yaw_va") or offsets.get("camera_yaw_va")
        pitch_spec = cam_cfg.get("camera_pitch_va") or cam_cfg.get("pitch_va") or offsets.get("camera_pitch_va")
        zoom_spec = cam_cfg.get("camera_zoom_va") or cam_cfg.get("zoom_va") or offsets.get("camera_zoom_va")
        pos_spec = cam_cfg.get("player_world_pos_va") or offsets.get("player_world_pos_va")
        eye_spec = cam_cfg.get("eye_va") or offsets.get("camera_eye_va")
        at_spec = cam_cfg.get("at_va") or offsets.get("camera_at_va")
        right_spec = cam_cfg.get("right_va")
        up_spec = cam_cfg.get("up_va")
        fwd_spec = cam_cfg.get("forward_va")

        if not any((vp_spec, view_spec, proj_spec, yaw_spec, pitch_spec, zoom_spec, pos_spec, eye_spec, at_spec)):
            return None

        saved_dtb = cam_cfg.get("dtb")
        if saved_dtb and self.dtb:
            try:
                if int(str(saved_dtb), 0) != int(self.dtb):
                    primary_specs = [s for s in (vp_spec, view_spec, proj_spec) if s]
                    if primary_specs and not all(self._is_static_or_chain(s) for s in primary_specs):
                        return None
            except (ValueError, TypeError):
                pass

        state: dict[str, object] = {}
        try:
            if vp_va := self._resolve_offset_va(vp_spec):
                mat = self.read_mat4(vp_va)
                if mat is not None:
                    state["view_proj"] = mat
            if "view_proj" not in state and view_spec and proj_spec:
                v_va = self._resolve_offset_va(view_spec)
                p_va = self._resolve_offset_va(proj_spec)
                if v_va and p_va:
                    v_mat = None
                    p_mat = None
                    if abs(p_va - v_va) <= 192:
                        lo = min(v_va, p_va)
                        span = max(v_va, p_va) + 64 - lo
                        raw_pair = self.read_va(lo, span)
                        if len(raw_pair) == span:
                            v_mat = struct.unpack_from("<16f", raw_pair, v_va - lo)
                            p_mat = struct.unpack_from("<16f", raw_pair, p_va - lo)
                    if v_mat is None or p_mat is None:
                        v_mat = self.read_mat4(v_va)
                        p_mat = self.read_mat4(p_va)
                    if v_mat is not None and p_mat is not None and all(math.isfinite(x) for x in v_mat + p_mat):
                        if cam_cfg.get("view_transposed"):
                            v_mat = self._transpose_mat4(v_mat)
                        if cam_cfg.get("proj_transposed"):
                            p_mat = self._transpose_mat4(p_mat)
                        if abs(v_mat[15] - 1.0) <= 1e-2 and abs(p_mat[15]) <= 1e-3:
                            state["view_matrix"] = v_mat
                            state["proj_matrix"] = p_mat
                            state["view_proj"] = self._mul_mat4(v_mat, p_mat)
            if yaw_va := self._resolve_offset_va(yaw_spec):
                y = self.read_f32(yaw_va)
                if math.isfinite(y) and -720.0 <= y <= 720.0:
                    state["yaw_deg"] = y
            if pitch_va := self._resolve_offset_va(pitch_spec):
                p = self.read_f32(pitch_va)
                if math.isfinite(p) and -90.0 <= p <= 90.0:
                    state["pitch_deg"] = p
            if zoom_va := self._resolve_offset_va(zoom_spec):
                z = self.read_f32(zoom_va)
                if math.isfinite(z) and 50.0 <= z <= 2500.0:
                    state["distance"] = z
            if pos := self._read_vec3(pos_spec):
                state["world_pos"] = pos
            if eye := self._read_vec3(eye_spec):
                state["eye"] = eye
            if at := self._read_vec3(at_spec):
                state["at"] = at
            if right := self._read_vec3(right_spec):
                state["right"] = right
            if up := self._read_vec3(up_spec):
                state["up"] = up
            if fwd := self._read_vec3(fwd_spec):
                state["forward"] = fwd
            coord_mode = cam_cfg.get("world_coord_mode") or offsets.get("world_coord_mode")
            if coord_mode:
                state["world_coord_mode"] = str(coord_mode)
        except Exception:
            self._camera_state_cache = None
            fails = getattr(self, "_camera_read_fail_count", 0) + 1
            self._camera_read_fail_count = fails
            self._camera_read_backoff_until = now + min(4.0, 0.25 * (2 ** min(fails - 1, 4)))
            return None
        if not state:
            fails = getattr(self, "_camera_read_fail_count", 0) + 1
            self._camera_read_fail_count = fails
            self._camera_read_backoff_until = now + min(2.0, 0.1 * (2 ** min(fails - 1, 4)))
            return None
        self._camera_read_fail_count = 0
        self._camera_read_backoff_until = 0.0
        self._camera_state_cache = (now, state)
        return state

    @staticmethod
    def cell_to_world_coords(
        fx: float,
        fy: float,
        elevation: float,
        map_w: int = 0,
        map_h: int = 0,
        mode: str = "origin0_xy_zup",
    ) -> tuple[float, float, float]:
        """Converte celula (.gat) para coordenadas 3D do Ragexe.exe conforme convencao calibrada."""
        c = 5.0
        if mode == "centered_xz_yup":
            return ((fx - map_w * 0.5 + 0.5) * c, elevation, (fy - map_h * 0.5 + 0.5) * c)
        if mode == "centered_xz_yup_0":
            return ((fx - map_w * 0.5) * c, elevation, (fy - map_h * 0.5) * c)
        if mode == "centered_xz_ydown":
            return ((fx - map_w * 0.5 + 0.5) * c, -elevation, (fy - map_h * 0.5 + 0.5) * c)
        if mode == "centered_x_negz_yup":
            return ((fx - map_w * 0.5 + 0.5) * c, elevation, -(fy - map_h * 0.5 + 0.5) * c)
        if mode == "origin0_xz_yup":
            return (fx * c, elevation, fy * c)
        if mode == "origin0_xz_ydown":
            return (fx * c, -elevation, fy * c)
        if mode == "origin0_x_negz_yup":
            return (fx * c, elevation, -fy * c)
        if mode == "centered_xy_zup":
            return ((fx - map_w * 0.5 + 0.5) * c, (fy - map_h * 0.5 + 0.5) * c, elevation)
        if mode == "centered_xy_zdown":
            return ((fx - map_w * 0.5 + 0.5) * c, (fy - map_h * 0.5 + 0.5) * c, -elevation)
        if mode == "origin0_xy_zdown":
            return (fx * c, fy * c, -elevation)
        return (fx * c, fy * c, elevation)

    def _iter_rw_user_pages(self, min_va: int = 0x00100000, max_va: int = 0x7FFF0000) -> list[tuple[int, int]]:
        """Lista paginas RW (P=1, R/W=1, U/S=1) do processo, priorizando .data/.bss (sec_2) e heap."""
        active_dtb = self.dtb
        if active_dtb is None:
            active_dtb = self.find_process_dtb()
        req_flags = 0x7  # P=1, R/W=1, U/S=1
        pml4_pa = active_dtb & PADDR_MASK_4K
        pml4e = struct.unpack_from("<Q", self.read_pa(pml4_pa, PAGE_SIZE_4K), 0)[0]
        if (pml4e & req_flags) != req_flags:
            return []
        pdpt_pa = pml4e & PADDR_MASK_4K
        pdptes = struct.unpack("<4Q", self.read_pa(pdpt_pa, 32))
        sec2_pages: list[tuple[int, int]] = []
        heap_pages: list[tuple[int, int]] = []
        for pdpt_idx, pdpte in enumerate(pdptes):
            if (pdpte & req_flags) != req_flags or (pdpte & 0x80):
                continue
            pd_pa = pdpte & PADDR_MASK_4K
            pdes = struct.unpack("<512Q", self.read_pa(pd_pa, PAGE_SIZE_4K))
            base_gb = pdpt_idx << 30
            for pd_idx, pde in enumerate(pdes):
                if (pde & req_flags) != req_flags:
                    continue
                pd_va = base_gb | (pd_idx << 21)
                if pd_va >= max_va:
                    break
                if pde & 0x80:
                    pa_base = pde & PADDR_MASK_2M
                    for pt_idx in range(512):
                        va = pd_va | (pt_idx << 12)
                        if va < min_va or va >= max_va:
                            continue
                        pair = (va, pa_base | (pt_idx << 12))
                        (sec2_pages if 0x00400000 <= va <= 0x03FFFFFF else heap_pages).append(pair)
                    continue
                pt_pa = pde & PADDR_MASK_4K
                try:
                    self._assert_safe_pa_range(pt_pa, PAGE_SIZE_4K)
                    ptes = struct.unpack("<512Q", self.read_pa(pt_pa, PAGE_SIZE_4K))
                except PhysMemError:
                    continue
                for pt_idx, pte in enumerate(ptes):
                    if (pte & req_flags) != req_flags:
                        continue
                    va = pd_va | (pt_idx << 12)
                    if va < min_va or va >= max_va:
                        continue
                    pair = (va, pte & PADDR_MASK_4K)
                    (sec2_pages if 0x00400000 <= va <= 0x03FFFFFF else heap_pages).append(pair)
        return sec2_pages + heap_pages

    @classmethod
    def _classify_view_matrix(cls, m: tuple[float, ...]) -> tuple[tuple[float, ...], bool] | None:
        """Valida matriz View 4x4 (row-major ou column-major/transposta) e retorna (row_major_mat, transposed)."""
        if not all(math.isfinite(x) for x in m):
            return None
        if abs(m[15] - 1.0) > 1e-3:
            return None
        if abs(m[3]) <= 1e-3 and abs(m[7]) <= 1e-3 and abs(m[11]) <= 1e-3:
            cand, transposed = m, False
        elif abs(m[12]) <= 1e-3 and abs(m[13]) <= 1e-3 and abs(m[14]) <= 1e-3:
            cand, transposed = cls._transpose_mat4(m), True
        else:
            return None
        t_sum = abs(cand[12]) + abs(cand[13]) + abs(cand[14])
        if t_sum < 5.0 or t_sum > 200000.0:
            return None
        n0 = cand[0] * cand[0] + cand[4] * cand[4] + cand[8] * cand[8]
        n1 = cand[1] * cand[1] + cand[5] * cand[5] + cand[9] * cand[9]
        n2 = cand[2] * cand[2] + cand[6] * cand[6] + cand[10] * cand[10]
        if not (0.95 <= n0 <= 1.05 and 0.95 <= n1 <= 1.05 and 0.95 <= n2 <= 1.05):
            return None
        d01 = abs(cand[0] * cand[1] + cand[4] * cand[5] + cand[8] * cand[9])
        d02 = abs(cand[0] * cand[2] + cand[4] * cand[6] + cand[8] * cand[10])
        d12 = abs(cand[1] * cand[2] + cand[5] * cand[6] + cand[9] * cand[10])
        if d01 >= 0.03 or d02 >= 0.03 or d12 >= 0.03:
            return None
        return cand, transposed

    @classmethod
    def _is_dx_view_matrix(cls, m) -> bool:
        return cls._classify_view_matrix(m) is not None

    @classmethod
    def _classify_proj_matrix(cls, m: tuple[float, ...], aspect: float) -> tuple[tuple[float, ...], bool] | None:
        """Valida matriz Projection 4x4 (LH/RH, row-major ou column-major/transposta) e retorna (row_major_mat, transposed)."""
        if not all(math.isfinite(x) for x in m):
            return None
        if abs(m[15]) > 1e-4:
            return None
        err_rm = abs(abs(m[11]) - 1.0)
        err_cm = abs(abs(m[14]) - 1.0)
        if err_rm <= 1e-3 and (err_cm > 1e-3 or err_rm <= err_cm):
            cand, transposed = m, False
        elif err_cm <= 1e-3 and abs(m[11]) >= 0.005:
            cand, transposed = cls._transpose_mat4(m), True
        else:
            return None
        if not (0.5 <= cand[0] <= 20.0 and 0.8 <= cand[5] <= 20.0):
            return None
        if any(abs(cand[k]) > 1e-3 for k in (1, 2, 3, 4, 6, 7, 8, 9, 12, 13)):
            return None
        if cand[11] > 0.0:  # Left-Handed (D3DXMatrixPerspectiveFovLH)
            if not (0.5 <= cand[10] <= 1.2 and -10000.0 <= cand[14] <= -0.005):
                return None
        else:  # Right-Handed (D3DXMatrixPerspectiveFovRH)
            if not (-1.2 <= cand[10] <= -0.5 and -10000.0 <= cand[14] <= -0.005):
                return None
        proj_aspect = cand[5] / cand[0]
        if abs(proj_aspect - aspect) > aspect * 0.35:
            return None
        return cand, transposed

    @classmethod
    def _is_dx_proj_matrix(cls, m, aspect: float) -> bool:
        return cls._classify_proj_matrix(m, aspect) is not None

    def discover_camera_matrices(
        self,
        player_cell: tuple[float, float],
        elevation: float,
        map_size: tuple[int, int],
        viewport_size: tuple[int, int],
        *,
        save: bool = True,
        max_pages: int = 262144,
    ) -> dict | None:
        """Varre paginas RW do Ragexe.exe localizando View/Projection 4x4 e CView, validando contra o player."""
        vp_w, vp_h = max(1, int(viewport_size[0])), max(1, int(viewport_size[1]))
        aspect = vp_w / float(vp_h)
        px, py = float(player_cell[0]), float(player_cell[1])
        map_w, map_h = int(map_size[0]), int(map_size[1])

        all_pages = self._iter_rw_user_pages()
        pages = all_pages[:max_pages] if max_pages > 0 else all_pages
        sec2_pages = [(va, pa) for va, pa in pages if 0x00400000 <= va <= 0x03FFFFFF]
        heap_pages = [(va, pa) for va, pa in pages if va > 0x03FFFFFF]
        view_cands: list[tuple[int, tuple[float, ...], bool]] = []
        proj_cands: list[tuple[int, tuple[float, ...], bool]] = []
        pages_scanned = 0

        def _scan_page_batch(batch):
            nonlocal pages_scanned
            for page_va, page_pa in batch:
                try:
                    self._assert_safe_pa_range(page_pa, PAGE_SIZE_4K)
                    raw = self.read_pa(page_pa, PAGE_SIZE_4K)
                except PhysMemError:
                    continue
                if len(raw) != PAGE_SIZE_4K:
                    continue
                pages_scanned += 1
                floats = memoryview(raw).cast("f")
                for idx in range(0, 1024 - 15):
                    f15 = floats[idx + 15]
                    if abs(f15 - 1.0) < 1e-3:
                        if (abs(floats[idx + 3]) < 1e-3 and abs(floats[idx + 7]) < 1e-3 and abs(floats[idx + 11]) < 1e-3) or (
                            abs(floats[idx + 12]) < 1e-3 and abs(floats[idx + 13]) < 1e-3 and abs(floats[idx + 14]) < 1e-3
                        ):
                            mat = tuple(floats[idx : idx + 16])
                            res_v = self._classify_view_matrix(mat)
                            if res_v is not None:
                                norm_v, v_trans = res_v
                                view_cands.append((page_va + idx * 4, norm_v, v_trans))
                    elif abs(f15) < 1e-4 and (abs(abs(floats[idx + 11]) - 1.0) < 1e-3 or abs(abs(floats[idx + 14]) - 1.0) < 1e-3):
                        if 0.5 <= floats[idx] <= 20.0 and 0.8 <= floats[idx + 5] <= 20.0:
                            mat = tuple(floats[idx : idx + 16])
                            res_p = self._classify_proj_matrix(mat, aspect)
                            if res_p is not None:
                                norm_p, p_trans = res_p
                                proj_cands.append((page_va + idx * 4, norm_p, p_trans))

        _scan_page_batch(sec2_pages)
        if not view_cands or not proj_cands:
            _scan_page_batch(heap_pages)

        if not view_cands or not proj_cands:
            self.last_camera_scan_stats = {
                "pages_total": len(all_pages),
                "pages_scanned": pages_scanned,
                "view_cands": len(view_cands),
                "proj_cands": len(proj_cands),
                "reason": "no_view_cands" if not view_cands else "no_proj_cands",
            }
            return None

        modes = (
            "centered_xz_yup",
            "centered_xz_yup_0",
            "centered_xz_ydown",
            "centered_x_negz_yup",
            "centered_xy_zup",
            "centered_xy_zdown",
            "origin0_xz_yup",
            "origin0_xz_ydown",
            "origin0_x_negz_yup",
            "origin0_xy_zup",
            "origin0_xy_zdown",
        )
        world_pts = {
            mode: (
                self.cell_to_world_coords(px, py, elevation, map_w, map_h, mode),
                self.cell_to_world_coords(px + 2.0, py, elevation, map_w, map_h, mode),
                self.cell_to_world_coords(px, py + 2.0, elevation, map_w, map_h, mode),
            )
            for mode in modes
        }

        def _proj_ndc(vp: tuple[float, ...], pt: tuple[float, float, float]) -> tuple[float, float, float] | None:
            wx, wy, wz = pt
            cx = wx * vp[0] + wy * vp[4] + wz * vp[8] + vp[12]
            cy = wx * vp[1] + wy * vp[5] + wz * vp[9] + vp[13]
            cw = wx * vp[3] + wy * vp[7] + wz * vp[11] + vp[15]
            if cw <= 10.0 or cw > 4000.0:
                return None
            return (cx / cw, cy / cw, cw)

        best = None
        for v_va, v_mat, v_trans in view_cands:
            v_static_bonus = 0.0 if 0x00400000 <= v_va <= 0x03FFFFFF else 0.10
            for p_va, p_mat, p_trans in proj_cands:
                vp = self._mul_mat4(v_mat, p_mat)
                prox_penalty = 0.0 if abs(v_va - p_va) <= 0x1000 else 0.25
                aspect_err = abs((p_mat[5] / p_mat[0]) - aspect) / max(0.1, aspect)
                for mode, (pt0, ptx, pty) in world_pts.items():
                    p0 = _proj_ndc(vp, pt0)
                    if p0 is None:
                        continue
                    ndc_x, ndc_y, cw = p0
                    if abs(ndc_x) > 0.25 or abs(ndc_y) > 0.35:
                        continue
                    px_off = _proj_ndc(vp, ptx)
                    py_off = _proj_ndc(vp, pty)
                    if px_off is None or py_off is None:
                        continue
                    dx_ndc = math.hypot(px_off[0] - ndc_x, px_off[1] - ndc_y)
                    dy_ndc = math.hypot(py_off[0] - ndc_x, py_off[1] - ndc_y)
                    if not (0.002 <= dx_ndc <= 0.5 and 0.002 <= dy_ndc <= 0.5):
                        continue
                    dist_penalty = 0.0 if 100.0 <= cw <= 1200.0 else 0.5
                    score = abs(ndc_x) * 3.0 + abs(ndc_y) + prox_penalty + v_static_bonus + aspect_err + dist_penalty
                    if best is None or score < best[0]:
                        best = (score, v_va, p_va, v_mat, p_mat, v_trans, p_trans, mode, pt0, cw)

        if best is None:
            self.last_camera_scan_stats = {
                "pages_total": len(all_pages),
                "pages_scanned": pages_scanned,
                "view_cands": len(view_cands),
                "proj_cands": len(proj_cands),
                "reason": "no_pair_matched_player",
            }
            return None

        self.last_camera_scan_stats = {
            "pages_total": len(all_pages),
            "pages_scanned": pages_scanned,
            "view_cands": len(view_cands),
            "proj_cands": len(proj_cands),
            "reason": "ok",
        }
        _, v_va, p_va, v_mat, p_mat, v_trans, p_trans, mode, (wx, wy, wz), cam_dist = best
        v_spec: object = f"0x{v_va:08X}"
        p_spec: object = f"0x{p_va:08X}"
        if (v_va > 0x03FFFFFF or p_va > 0x03FFFFFF) and sec2_pages:
            # Resolve ponteiro estático em .data/.bss para sobreviver a reinícios do Ragexe.exe
            best_ptr = None
            for s_va, s_pa in sec2_pages:
                try:
                    s_raw = self.read_pa(s_pa, PAGE_SIZE_4K)
                except PhysMemError:
                    continue
                if len(s_raw) != PAGE_SIZE_4K:
                    continue
                ptrs = memoryview(s_raw).cast("I")
                for i, ptr_val in enumerate(ptrs):
                    if 0 <= (v_va - ptr_val) < 0x2000 and 0 <= (p_va - ptr_val) < 0x2000:
                        best_ptr = (s_va + i * 4, v_va - ptr_val, p_va - ptr_val)
                        break
                if best_ptr is not None:
                    break
            if best_ptr is not None:
                ptr_va, v_off, p_off = best_ptr
                v_spec = [f"0x{ptr_va:08X}", f"0x{v_off:X}"]
                p_spec = [f"0x{ptr_va:08X}", f"0x{p_off:X}"]

        result: dict[str, object] = {
            "view_matrix_va": v_spec,
            "proj_matrix_va": p_spec,
            "view_transposed": bool(v_trans),
            "proj_transposed": bool(p_trans),
            "world_coord_mode": mode,
            "dtb": f"0x{self.dtb:X}" if self.dtb else None,
        }

        # Busca campos adjacentes de CView/CRenderer (yaw, pitch, zoom, at, eye) em +-0x200 bytes
        try:
            scan_start = max(0x1000, v_va - 0x200)
            block = self.read_va(scan_start, 0x400)
            bf = memoryview(block).cast("f")
            for i in range(len(bf) - 2):
                x, y, z = bf[i], bf[i + 1], bf[i + 2]
                if math.isfinite(x) and math.isfinite(y) and math.isfinite(z):
                    if abs(x - wx) < 10.0 and abs(y - wy) < 15.0 and abs(z - wz) < 10.0:
                        result["at_va"] = f"0x{scan_start + i * 4:08X}"
                        break
            for i, val in enumerate(bf):
                if math.isfinite(val) and abs(val - cam_dist) < 35.0 and 150.0 <= val <= 900.0:
                    result.setdefault("zoom_va", f"0x{scan_start + i * 4:08X}")
                    break
        except Exception:
            pass

        if save:
            try:
                offsets = self._load_camera_offsets()
                offsets["camera"] = {**(offsets.get("camera") or {}), **result}
                if DEFAULT_OFFSETS_PATH:
                    DEFAULT_OFFSETS_PATH.parent.mkdir(parents=True, exist_ok=True)
                    DEFAULT_OFFSETS_PATH.write_text(json.dumps(offsets, indent=2), encoding="utf-8")
                self._camera_offsets = offsets
                self._camera_state_cache = None
            except Exception:
                pass
        return result

    def read_actor_positions(self, max_actors: int = 256) -> dict[int, tuple[float, float, float]]:
        """Le posicoes 3D continuas (wx, wy, wz) dos atores (CWorld/CActor) em memoria do Ragexe.exe."""
        now = time.monotonic()
        cache = getattr(self, "_actor_pos_cache", None)
        if cache is not None and (now - cache[0]) < 0.012:
            return cache[1]
        offsets = self._load_camera_offsets()
        actor_cfg = offsets.get("actors") if isinstance(offsets.get("actors"), dict) else {}
        list_spec = actor_cfg.get("list_head_va") or offsets.get("actor_list_va")
        if not list_spec:
            return {}
        head_va = self._resolve_offset_va(list_spec)
        if not head_va:
            return {}
        gid_off = int(str(actor_cfg.get("gid_offset", "0x0C")), 0)
        pos_off = int(str(actor_cfg.get("pos_offset", "0x18")), 0)
        next_off = int(str(actor_cfg.get("next_offset", "0x00")), 0)
        val_off = int(str(actor_cfg.get("val_offset", "0x08")), 0)
        positions: dict[int, tuple[float, float, float]] = {}
        try:
            cur = self.read_u32(head_va)
            seen = {head_va}
            while cur and cur not in seen and len(positions) < max_actors:
                seen.add(cur)
                actor_ptr = self.read_u32(cur + val_off)
                if actor_ptr:
                    gid = self.read_u32(actor_ptr + gid_off)
                    raw_pos = self.read_va(actor_ptr + pos_off, 12)
                    if gid and len(raw_pos) == 12:
                        wx, wy, wz = struct.unpack("<3f", raw_pos)
                        if all(math.isfinite(v) for v in (wx, wy, wz)):
                            positions[gid] = (wx, wy, wz)
                cur = self.read_u32(cur + next_off)
        except Exception:
            pass
        self._actor_pos_cache = (now, positions)
        return positions

    @staticmethod
    def world_to_screen(
        wx: float,
        wy: float,
        wz: float,
        viewport_w: float,
        viewport_h: float,
        *,
        yaw_deg: float = 0.0,
        pitch_deg: float = 50.0,
        distance: float = 399.0,
        fov_deg: float = 15.0,
        cam_wx: float = 0.0,
        cam_wy: float = 0.0,
        cam_wz: float = 0.0,
        view_proj: tuple[float, ...] | list[float] | None = None,
    ) -> tuple[float, float, float] | None:
        """Projeta (wx, wy, wz) do mundo 3D para pixels (sx, sy, depth) via matriz 4x4 ViewProjection ou fallback analitico."""
        import math as _m
        if viewport_w <= 0 or viewport_h <= 0:
            return None
        if view_proj is not None and len(view_proj) == 16:
            m = view_proj
            # Testa row-major (DirectX v * M) e column-major (M * v), validando contra o centro do jogador
            for row_major in (True, False):
                if row_major:
                    pcx = cam_wx * m[0] + cam_wy * m[4] + cam_wz * m[8] + m[12]
                    pcy = cam_wx * m[1] + cam_wy * m[5] + cam_wz * m[9] + m[13]
                    pcw = cam_wx * m[3] + cam_wy * m[7] + cam_wz * m[11] + m[15]
                else:
                    pcx = cam_wx * m[0] + cam_wy * m[1] + cam_wz * m[2] + m[3]
                    pcy = cam_wx * m[4] + cam_wy * m[5] + cam_wz * m[6] + m[7]
                    pcw = cam_wx * m[12] + cam_wy * m[13] + cam_wz * m[14] + m[15]
                if pcw <= 1e-4:
                    continue
                if abs((pcx / pcw) * 0.5) > 0.25 or abs((pcy / pcw) * 0.5) > 0.25:
                    continue
                if row_major:
                    cx = wx * m[0] + wy * m[4] + wz * m[8] + m[12]
                    cy = wx * m[1] + wy * m[5] + wz * m[9] + m[13]
                    cw = wx * m[3] + wy * m[7] + wz * m[11] + m[15]
                else:
                    cx = wx * m[0] + wy * m[1] + wz * m[2] + m[3]
                    cy = wx * m[4] + wy * m[5] + wz * m[6] + m[7]
                    cw = wx * m[12] + wy * m[13] + wz * m[14] + m[15]
                if cw > 1e-4:
                    ndc_x = cx / cw
                    ndc_y = cy / cw
                    sx = (ndc_x * 0.5 + 0.5) * viewport_w
                    sy = (0.5 - ndc_y * 0.5) * viewport_h
                    return sx, sy, cw
                break
        dx = wx - cam_wx
        dy = wy - cam_wy
        dz = wz - cam_wz
        yaw_r = _m.radians(yaw_deg)
        cos_y, sin_y = _m.cos(yaw_r), _m.sin(yaw_r)
        rx = dx * cos_y - dy * sin_y
        ry = dx * sin_y + dy * cos_y
        pitch_r = _m.radians(pitch_deg)
        cos_p, sin_p = _m.cos(pitch_r), _m.sin(pitch_r)
        cam_x = rx
        cam_y = ry * sin_p + dz * cos_p
        depth = distance + ry * cos_p - dz * sin_p
        if depth < 1.0:
            depth = 1.0
        focal = (viewport_h * 0.5) / _m.tan(_m.radians(fov_deg * 0.5))
        sx = viewport_w * 0.5 + (cam_x * focal / depth)
        sy = viewport_h * 0.5 - (cam_y * focal / depth)
        return sx, sy, depth

    def scan_world_map_selected(
        self,
        known_maps: set[str],
        current_map: str | None = None,
        pid: int | None = None,
    ) -> str | None:
        """Detecta mapa selecionado na UI do Mapa-Múndi em memória do Ragexe.exe."""
        if not known_maps:
            return None
        cur_norm = str(current_map or "").lower().removesuffix(".gat").removesuffix(".rsw").strip()
        target_pid = pid or find_ragexe_pid()
        if not target_pid:
            return None
        # Leitura segura via ReadProcessMemory para varrer regiões de dados da UI
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.ReadProcessMemory.argtypes = (
                wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)
            )
            k32.ReadProcessMemory.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = (wintypes.HANDLE,)
            h = k32.OpenProcess(0x0010 | 0x0400, False, int(target_pid))
            if not h:
                return None

            class _MBI(ctypes.Structure):
                _fields_ = [
                    ("BaseAddress", ctypes.c_ulonglong),
                    ("AllocationBase", ctypes.c_ulonglong),
                    ("AllocationProtect", wintypes.DWORD),
                    ("PartitionId", wintypes.WORD),
                    ("RegionSize", ctypes.c_ulonglong),
                    ("State", wintypes.DWORD),
                    ("Protect", wintypes.DWORD),
                    ("Type", wintypes.DWORD),
                ]

            k32.VirtualQueryEx.argtypes = (wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(_MBI), ctypes.c_size_t)
            k32.VirtualQueryEx.restype = ctypes.c_size_t
            mbi = _MBI()
            addr = 0
            pat = re.compile(rb"(?:^|[\x00/\\])([a-z0-9_]{3,16})(?:\.rsw)?\x00")
            counts: dict[str, int] = {}
            try:
                while k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
                    if mbi.State == 0x1000 and mbi.Protect in (0x04, 0x02) and 0x1000 <= mbi.RegionSize <= 0x200000:
                        read_sz = min(mbi.RegionSize, 512 * 1024)
                        buf = (ctypes.c_ubyte * read_sz)()
                        nread = ctypes.c_size_t(0)
                        if k32.ReadProcessMemory(h, ctypes.c_void_p(mbi.BaseAddress), buf, read_sz, ctypes.byref(nread)) and nread.value > 0:
                            chunk = bytes(buf[: nread.value])
                            for m in pat.finditer(chunk):
                                cand = m.group(1).decode("ascii", errors="ignore").lower()
                                if cand != cur_norm and cand in known_maps:
                                    counts[cand] = counts.get(cand, 0) + 1
                    nxt = mbi.BaseAddress + mbi.RegionSize
                    if nxt <= addr:
                        break
                    addr = nxt
            finally:
                k32.CloseHandle(h)
            if counts:
                return max(counts.items(), key=lambda kv: kv[1])[0]
        except Exception:
            return None
        return None

    def write_u32(self, va: int, value: int, dtb: int | None = None) -> int:
        """Grava uint32 little-endian em `va`."""
        return self.write_va(va, struct.pack("<I", int(value) & 0xFFFFFFFF), dtb=dtb)

    def inspect_live_table(self, s_instance_va: int = S_INSTANCE_VA, count: int = 32) -> dict:
        """Le s_instance, detecta instancia inline vs ponteiro e le os primeiros `count` slots da vtable."""
        raw_val = self.read_u32(s_instance_va)
        if raw_val == 0:
            return {
                "s_instance_va": s_instance_va,
                "raw_s_instance_val": 0,
                "instance_ptr": 0,
                "vtable_ptr": 0,
                "inline_instance": False,
                "entries": [],
                "valid_text_slots": 0,
            }

        deref_val = self.read_u32(raw_val)
        if is_text_va(deref_val):
            # s_instance_va e a propria instancia inline cujo vptr (+0x00) aponta para raw_val (vtable)
            inline_instance = True
            instance_ptr = s_instance_va
            vtable_ptr = raw_val
        else:
            inline_instance = False
            instance_ptr = raw_val
            vtable_ptr = deref_val

        entries: list[int] = []
        if vtable_ptr != 0:
            raw = self.read_va(vtable_ptr, count * 4)
            entries = list(struct.unpack(f"<{count}I", raw))
        valid_text_slots = sum(1 for addr in entries if is_text_va(addr))
        return {
            "s_instance_va": s_instance_va,
            "raw_s_instance_val": raw_val,
            "instance_ptr": instance_ptr,
            "vtable_ptr": vtable_ptr,
            "inline_instance": inline_instance,
            "entries": entries,
            "valid_text_slots": valid_text_slots,
        }

    def _disassemble_probe(
        self, md, va: int, probe_bytes: int
    ) -> tuple[list[tuple[int, str, str]], str | None]:
        try:
            code = self.read_va(va, probe_bytes)
        except PhysMemError as exc:
            return [], str(exc)
        insns = [(insn.address, insn.mnemonic, insn.op_str) for insn in md.disasm(code, va)]
        return insns, None

    def _inspect_known_addresses(
        self,
        md,
        s_instance_va: int,
        raw_s_instance_val: int,
        probe_bytes: int = 32,
    ) -> dict:
        """Inspeciona s_instance_va, o conteudo apontado por s_instance e os VAs conhecidos."""
        s_inst_dwords: list[int] = []
        s_inst_fields: dict[str, int] = {}
        try:
            raw_inst = self.read_va(s_instance_va, 16 * 4)
            s_inst_dwords = list(struct.unpack("<16I", raw_inst))
            s_inst_fields = {
                "vptr": s_inst_dwords[0],
                "m_socket": s_inst_dwords[1],
                "m_sendStream": self.read_u32(s_instance_va + 0x54),
                "m_obfKey_lo": self.read_u32(s_instance_va + 0x88),
            }
        except PhysMemError:
            pass

        pointed_dwords: list[int] = []
        if raw_s_instance_val != 0:
            try:
                raw_pointed = self.read_va(raw_s_instance_val, 16 * 4)
                pointed_dwords = list(struct.unpack("<16I", raw_pointed))
            except PhysMemError:
                pass

        known_probes: dict[str, dict] = {}
        for label, va in load_arch3_known_vas().items():
            insns, err = self._disassemble_probe(md, va, probe_bytes)
            known_probes[label] = {
                "va": va,
                "in_text": is_text_va(va),
                "insns": insns,
                "error": err,
            }

        return {
            "s_instance_va": s_instance_va,
            "s_instance_dwords": s_inst_dwords,
            "s_instance_fields": s_inst_fields,
            "pointed_va": raw_s_instance_val,
            "pointed_dwords": pointed_dwords,
            "known_vas": known_probes,
        }

    def discover_vtable_tick_slot(
        self,
        s_instance_va: int = S_INSTANCE_VA,
        count: int = 32,
        probe_bytes: int = 64,
        tick_slot: int | None = None,
        hook_va: int | None = None,
    ) -> dict:
        """Desmonta os metodos da vtable, inspeciona layout real e permite selecionar --tick-slot ou --hook-va."""
        import capstone

        effective_count = max(count, tick_slot + 1) if tick_slot is not None else count
        info = self.inspect_live_table(s_instance_va=s_instance_va, count=effective_count)
        if info["instance_ptr"] == 0 or not info["entries"]:
            raise PhysMemError(f"s_instance (0x{s_instance_va:08X}) nulo ou vtable vazia")

        if tick_slot is not None and not (0 <= int(tick_slot) < len(info["entries"])):
            raise ValueError(
                f"tick_slot fora do intervalo [0, {len(info['entries']) - 1}]: {tick_slot}"
            )

        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        target_vas = {FLUSH_SEND_VA, RECV_TICK_VA}
        slots: list[dict] = []
        matching_slots: list[int] = []

        for idx, fn_va in enumerate(info["entries"]):
            insns: list[tuple[int, str, str]] = []
            hits: list[int] = []
            fn_in_text = is_text_va(fn_va)
            if fn_va != 0 and fn_in_text:
                insns, _err = self._disassemble_probe(md, fn_va, probe_bytes)
                for _addr, mnem, op in insns:
                    if mnem in ("call", "jmp") and op.startswith("0x"):
                        try:
                            target = int(op, 16)
                        except ValueError:
                            continue
                        if target in target_vas and target not in hits:
                            hits.append(target)

            if hits:
                matching_slots.append(idx)
            slots.append(
                {
                    "index": idx,
                    "addr": fn_va,
                    "in_text": fn_in_text,
                    "insns": insns,
                    "hits": hits,
                }
            )

        valid_vtable_slots = any(slot["in_text"] for slot in slots)
        diagnostics = None
        if not valid_vtable_slots or not matching_slots:
            diagnostics = self._inspect_known_addresses(
                md,
                s_instance_va=s_instance_va,
                raw_s_instance_val=info["raw_s_instance_val"],
                probe_bytes=min(probe_bytes, 32),
            )

        selected_slot: int | None = None
        selected_hook_va: int | None = None
        hook_probe: dict | None = None

        if tick_slot is not None:
            selected_slot = int(tick_slot)
            selected_hook_va = info["entries"][selected_slot]
        if hook_va is not None:
            selected_hook_va = int(hook_va) & 0xFFFFFFFF
            if selected_slot is None and selected_hook_va in info["entries"]:
                selected_slot = info["entries"].index(selected_hook_va)
            insns, err = self._disassemble_probe(md, selected_hook_va, probe_bytes)
            hook_probe = {
                "va": selected_hook_va,
                "in_text": is_text_va(selected_hook_va),
                "insns": insns,
                "error": err,
            }
        if tick_slot is None and hook_va is None:
            selected_slot = matching_slots[0] if matching_slots else None
            selected_hook_va = info["entries"][selected_slot] if selected_slot is not None else None

        return {
            "s_instance_va": info["s_instance_va"],
            "raw_s_instance_val": info["raw_s_instance_val"],
            "instance_ptr": info["instance_ptr"],
            "vtable_ptr": info["vtable_ptr"],
            "inline_instance": info["inline_instance"],
            "valid_vtable_slots": valid_vtable_slots,
            "valid_text_slots": info["valid_text_slots"],
            "tick_slot": selected_slot,
            "hook_va": selected_hook_va,
            "hook_probe": hook_probe,
            "matching_slots": matching_slots,
            "slots": slots,
            "diagnostics": diagnostics,
        }


def _find_zero_cave_in_rwx_pages(
    bridge: PhysMemBridge,
    rwx_pages: list[tuple[int, int]],
    min_size: int,
) -> int | None:
    """Procura uma sequencia contigua de >= min_size bytes zerados (alinhada a 16B) nas paginas RWX."""
    run_start_va: int | None = None
    run_end_va = 0
    zero_block = b"\x00"

    for page_va, page_pa in rwx_pages:
        if run_start_va is not None and page_va != run_end_va:
            run_start_va = None
            run_end_va = 0
        try:
            bridge._assert_safe_pa_range(page_pa, PAGE_SIZE_4K)
            data = bridge.read_pa(page_pa, PAGE_SIZE_4K)
        except PhysMemError:
            run_start_va = None
            run_end_va = 0
            continue

        if data == zero_block * PAGE_SIZE_4K:
            if run_start_va is None:
                run_start_va = page_va
                run_end_va = page_va + PAGE_SIZE_4K
            else:
                run_end_va += PAGE_SIZE_4K
            aligned = (run_start_va + 15) & ~15
            if run_end_va - aligned >= min_size:
                return aligned
            continue

        pos = 0
        while pos < PAGE_SIZE_4K:
            idx = data.find(b"\x00" * 16, pos)
            if idx == -1:
                run_start_va = None
                run_end_va = 0
                break
            end_idx = idx + 16
            while end_idx < PAGE_SIZE_4K and data[end_idx] == 0:
                end_idx += 1

            seg_start = page_va + idx
            seg_end = page_va + end_idx
            if run_start_va is not None and seg_start == run_end_va:
                run_end_va = seg_end
            else:
                run_start_va = seg_start
                run_end_va = seg_end

            aligned = (run_start_va + 15) & ~15
            if run_end_va - aligned >= min_size:
                return aligned
            pos = end_idx

        if run_end_va != page_va + PAGE_SIZE_4K:
            run_start_va = None
            run_end_va = 0

    return None


def find_rwx_cave_in_process_pt(
    bridge: PhysMemBridge,
    dtb: int | None = None,
    min_size: int = 0x460,
) -> int:
    """Percorre apenas entradas P=1 da PT do DTB do Ragexe (< 0x10000000) buscando cave RWX (R/W=1, NX=0)."""
    if min_size <= 0:
        raise ValueError("min_size deve ser > 0")
    active_dtb = bridge.dtb if dtb is None else int(dtb)
    if active_dtb is None:
        active_dtb = bridge.find_process_dtb()

    nx_bit = 1 << 63
    req_flags = 0x7  # P=1, R/W=1, U/S=1

    pml4_pa = active_dtb & PADDR_MASK_4K
    pml4e = struct.unpack_from("<Q", bridge.read_pa(pml4_pa, PAGE_SIZE_4K), 0)[0]
    if (pml4e & req_flags) != req_flags or (pml4e & nx_bit) != 0:
        raise PhysMemError(f"PML4E[0] sem permissao RWX de usuario em DTB=0x{active_dtb:X}")

    pdpt_pa = pml4e & PADDR_MASK_4K
    pdpte = struct.unpack_from("<Q", bridge.read_pa(pdpt_pa, PAGE_SIZE_4K), 0)[0]
    if (pdpte & req_flags) != req_flags or (pdpte & nx_bit) != 0:
        raise PhysMemError(f"PDPTE[0] sem permissao RWX de usuario em DTB=0x{active_dtb:X}")
    if pdpte & 0x80:
        raise PhysMemError(f"PDPTE[0] usa pagina de 1GB inesperada em DTB=0x{active_dtb:X}")

    pd_pa = pdpte & PADDR_MASK_4K
    pdes = struct.unpack("<512Q", bridge.read_pa(pd_pa, PAGE_SIZE_4K))

    themida_pages: list[tuple[int, int]] = []
    other_low_pages: list[tuple[int, int]] = []
    max_pd_idx = 128  # 128 * 2MB = 0x10000000

    for pd_idx in range(max_pd_idx):
        pde = pdes[pd_idx]
        if (pde & req_flags) != req_flags or (pde & nx_bit) != 0:
            continue
        pd_va = pd_idx << 21
        if pde & 0x80:
            pa_base = pde & PADDR_MASK_2M
            for pt_idx in range(512):
                va = pd_va | (pt_idx << 12)
                if va < 0x00100000:
                    continue
                pair = (va, pa_base | (pt_idx << 12))
                if 0x01967000 <= va <= 0x02E4CFFF:
                    themida_pages.append(pair)
                else:
                    other_low_pages.append(pair)
            continue

        pt_pa = pde & PADDR_MASK_4K
        try:
            bridge._assert_safe_pa_range(pt_pa, PAGE_SIZE_4K)
            ptes = struct.unpack("<512Q", bridge.read_pa(pt_pa, PAGE_SIZE_4K))
        except PhysMemError:
            continue

        for pt_idx in range(512):
            pte = ptes[pt_idx]
            if (pte & req_flags) != req_flags or (pte & nx_bit) != 0:
                continue
            va = pd_va | (pt_idx << 12)
            if va < 0x00100000:
                continue
            pair = (va, pte & PADDR_MASK_4K)
            if 0x01967000 <= va <= 0x02E4CFFF:
                themida_pages.append(pair)
            else:
                other_low_pages.append(pair)

    for candidate_list in (themida_pages, other_low_pages):
        found = _find_zero_cave_in_rwx_pages(bridge, candidate_list, min_size)
        if found is not None:
            return found

    raise PhysMemError(
        f"Nenhuma cave RWX (P=1, R/W=1, NX=0) com >= 0x{min_size:X} bytes zerados "
        f"encontrada na PT do DTB=0x{active_dtb:X} (< 0x10000000)"
    )


def _parse_optional_hex_int(value: str | None) -> int | None:
    if value is None:
        return None
    return int(value, 0)


def main() -> None:
    parser = argparse.ArgumentParser(description="Diagnostico ao vivo via \\\\.\\pmem")
    parser.add_argument("--device", default=DEFAULT_DEVICE_PATH, help="Caminho do dispositivo pmem")
    parser.add_argument("--dtb", default=None, help="DTB em hexadecimal (opcional)")
    parser.add_argument("--inspect", action="store_true", help="Inspeciona s_instance e vtable")
    parser.add_argument("--discover-tick", action="store_true", help="Identifica o slot de tick na vtable via capstone")
    parser.add_argument("--tick-slot", type=int, default=None, help="Seleciona explicitamente o indice de slot da vtable")
    parser.add_argument("--hook-va", default=None, help="Seleciona explicitamente o VA de disparo (hexadecimal)")
    args = parser.parse_args()

    hook_va = _parse_optional_hex_int(args.hook_va)
    run_discover = args.discover_tick or args.tick_slot is not None or hook_va is not None

    if args.inspect or run_discover:
        with PhysMemBridge(device_path=args.device, dtb=args.dtb, writable=False) as bridge:
            dtb = bridge.find_process_dtb()
            print(f"DTB -> 0x{dtb:X}")
            if run_discover:
                res = bridge.discover_vtable_tick_slot(tick_slot=args.tick_slot, hook_va=hook_va)
                mode = "inline" if res["inline_instance"] else "ptr"
                print(
                    f"s_instance (0x{res['s_instance_va']:08X}) -> 0x{res['raw_s_instance_val']:08X} "
                    f"[instance=0x{res['instance_ptr']:08X}, mode={mode}]"
                )
                print(
                    f"orig_vtable -> 0x{res['vtable_ptr']:08X} "
                    f"(text_slots={res['valid_text_slots']}/{len(res['slots'])})"
                )
                hook_str = f"0x{res['hook_va']:08X}" if res["hook_va"] is not None else "None"
                print(
                    f"tick_slot -> {res['tick_slot']} | hook_va -> {hook_str} "
                    f"(matches: {res['matching_slots']})"
                )
                for slot in res["slots"]:
                    tag = "TEXT" if slot["in_text"] else "NON-TEXT"
                    hit_str = ", ".join(f"0x{h:08X}" for h in slot["hits"])
                    preview = "; ".join(f"{m} {op}".strip() for _, m, op in slot["insns"][:4])
                    suffix = f" [MATCH: {hit_str}]" if hit_str else ""
                    print(f"  [{slot['index']:02d}] 0x{slot['addr']:08X} [{tag}]: {preview}{suffix}")

                if res["hook_probe"] is not None:
                    hp = res["hook_probe"]
                    preview = "; ".join(f"{m} {op}".strip() for _, m, op in hp["insns"][:6])
                    err_str = f" (erro: {hp['error']})" if hp["error"] else ""
                    print(f"hook_probe 0x{hp['va']:08X} [in_text={hp['in_text']}]: {preview}{err_str}")

                if res["diagnostics"] is not None:
                    diag = res["diagnostics"]
                    print("Diagnostico adicional (arch3_offsets.json / layout real):")
                    if diag["s_instance_fields"]:
                        fields = ", ".join(f"{k}=0x{v:08X}" for k, v in diag["s_instance_fields"].items())
                        print(f"  [0x{diag['s_instance_va']:08X}] {fields}")
                    if diag["pointed_dwords"]:
                        dwords_str = " ".join(f"0x{d:08X}" for d in diag["pointed_dwords"][:8])
                        print(f"  [0x{diag['pointed_va']:08X}] dwords[0..7]: {dwords_str}")
                    for label, probe in diag["known_vas"].items():
                        preview = "; ".join(f"{m} {op}".strip() for _, m, op in probe["insns"][:4])
                        err_str = f" (erro: {probe['error']})" if probe["error"] else ""
                        print(f"  {label} (0x{probe['va']:08X}) [in_text={probe['in_text']}]: {preview}{err_str}")
            else:
                info = bridge.inspect_live_table()
                print(
                    f"s_instance (0x{info['s_instance_va']:08X}) -> 0x{info['raw_s_instance_val']:08X} "
                    f"[instance=0x{info['instance_ptr']:08X}, inline={info['inline_instance']}]"
                )
                print(f"vtable_ptr -> 0x{info['vtable_ptr']:08X}")
                for idx, ptr in enumerate(info["entries"]):
                    tag = "TEXT" if is_text_va(ptr) else "NON-TEXT"
                    print(f"  [{idx:02d}] +0x{idx * 4:02X}: 0x{ptr:08X} [{tag}]")


if __name__ == "__main__":
    main()

