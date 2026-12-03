"""Relay TCP stateful via WinDivert (pydivert) para injeção e reescrita de pacotes C->S."""

from __future__ import annotations

import argparse
import contextlib
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import queue
import struct
import sys
import threading
import time
from typing import Callable

from ro_cmd_queue import CRAG_OBF_SEED_OFFSET, RagnarokPacketCodec, S_INSTANCE_VA

DEFAULT_KAFRA_PIN_HASH_HEX = "248f558972519a05265c7cf9c4e6a0dcec62e539bb6bbc811a60c06faccb7ec8"

try:
    import pydivert
except ImportError:
    pydivert = None

DEFAULT_CHECKSUM_PARAMS_PATH = Path(__file__).resolve().parent / "tools" / "checksum_params.json"
DEFAULT_SESSION_PATH = Path(__file__).resolve().parent / "tools" / "session_handshake.jsonl"
_GLOBAL_AUTOCALIB_LOCK = threading.RLock()


def pack_ro_coords(x: int, y: int, direction: int = 0) -> bytes:
    """Empacota coordenadas (x, y, dir) no formato padrão de 3 bytes do Ragnarok."""
    x = int(x) & 0x3FF
    y = int(y) & 0x3FF
    d = int(direction) & 0x0F
    b0 = (x >> 2) & 0xFF
    b1 = ((x & 0x03) << 6) | ((y >> 4) & 0x3F)
    b2 = ((y & 0x0F) << 4) | d
    return bytes((b0, b1, b2))


def unpack_ro_coords(raw: bytes) -> tuple[int, int, int]:
    """Desempacota coordenadas (x, y, dir) do formato padrão de 3 bytes do Ragnarok."""
    b0, b1, b2 = raw[0], raw[1], raw[2]
    x = (b0 << 2) | (b1 >> 6)
    y = ((b1 & 0x3F) << 4) | (b2 >> 4)
    d = b2 & 0x0F
    return (x, y, d)


assert unpack_ro_coords(pack_ro_coords(87, 130, 0)) == (87, 130, 0)
assert unpack_ro_coords(pack_ro_coords(276, 371, 0)) == (276, 371, 0)


class ChecksumEngine:
    """Interface plugável para cálculo do byte final de verificação C->S em pacotes injetados."""

    rewrite_existing: bool = False

    def is_calibrated(self) -> bool:
        return False

    def reset(self) -> None:
        pass

    def sync_passive(self) -> None:
        pass

    def compute_trailer(self, payload_without_trailer: bytes, context: dict | None = None) -> int:
        raise NotImplementedError

    def append_checksum(self, payload_without_trailer: bytes, context: dict | None = None) -> bytes:
        trailer = self.compute_trailer(payload_without_trailer, context) & 0xFF
        return payload_without_trailer + bytes((trailer,))

    def rewrite_client_packet(self, payload: bytes, context: dict | None = None) -> bytes:
        injected_cnt = int((context or {}).get("injected_packets_since_connect", 0))
        if len(payload) < 3:
            if injected_cnt > 0:
                print(
                    f"[PacketRelay] AVISO rewrite_client_packet: frame curto len={len(payload)} "
                    f"(injected={injected_cnt}).",
                    flush=True,
                )
            return payload
        if not self.is_calibrated():
            if injected_cnt > 0:
                native_cnt = int((context or {}).get("native_c2s_count", 0))
                stepped_idx = native_cnt + injected_cnt
                body = payload[:-1]
                chk_orig = payload[-1] & 0xFF
                stepped_chk = (sum(body) + stepped_idx) & 0xFF
                print(
                    f"[PacketRelay] AVISO rewrite_client_packet: engine não calibrado com "
                    f"injected={injected_cnt}; aplicando fallback rolling stepped_idx={stepped_idx} "
                    f"(chk=0x{chk_orig:02X}->0x{stepped_chk:02X}).",
                    flush=True,
                )
                return body + bytes((stepped_chk,))
            return payload
        body = payload[:-1]
        return self.append_checksum(body, context)


class NullChecksumEngine(ChecksumEngine):
    """Engine padrão inativa enquanto a fórmula de checksum C->S não estiver calibrada."""

    def is_calibrated(self) -> bool:
        return False

    def compute_trailer(self, payload_without_trailer: bytes, context: dict | None = None) -> int:
        return 0


class CallableChecksumEngine(ChecksumEngine):
    """Engine configurável via função externa calibrada a partir do dump do cliente."""

    def __init__(self, fn: Callable[[bytes, dict | None], int]):
        self._fn = fn

    def is_calibrated(self) -> bool:
        return self._fn is not None

    def compute_trailer(self, payload_without_trailer: bytes, context: dict | None = None) -> int:
        return int(self._fn(payload_without_trailer, context)) & 0xFF


def _build_crc8_table(poly: int, refin: bool = False) -> list[int]:
    table = [0] * 256
    if not refin:
        for i in range(256):
            c = i
            for _ in range(8):
                c = ((c << 1) ^ poly) & 0xFF if (c & 0x80) else ((c << 1) & 0xFF)
            table[i] = c
    else:
        rpoly = 0
        for bit in range(8):
            if poly & (1 << bit):
                rpoly |= 1 << (7 - bit)
        for i in range(256):
            c = i
            for _ in range(8):
                c = ((c >> 1) ^ rpoly) & 0xFF if (c & 0x01) else (c >> 1)
            table[i] = c
    return table


def _rol8(val: int, r: int) -> int:
    r &= 7
    val &= 0xFF
    if r == 0:
        return val
    return ((val << r) | (val >> (8 - r))) & 0xFF


_CRC8_STD_TABLE = _build_crc8_table(0x07, refin=False)


def _agg_bytes(data: bytes, mode: str) -> int:
    if mode == "sum":
        return sum(data) & 0xFF
    if mode == "xor":
        x = 0
        for b in data:
            x ^= b
        return x
    if mode == "crc8":
        c = 0
        for b in data:
            c = _CRC8_STD_TABLE[c ^ b]
        return c
    if mode == "len":
        return len(data) & 0xFF
    if mode == "first":
        return data[0] if data else 0
    if mode == "last":
        return data[-1] if data else 0
    return 0


class JsonParamsChecksumEngine(ChecksumEngine):
    """Engine stateful carregada a partir de tools/checksum_params.json."""

    def __init__(self, params: dict):
        self._params = dict(params)
        self._type = str(params.get("type", ""))
        self._table = (
            _build_crc8_table(int(params.get("poly", 7)), bool(params.get("refin", False)))
            if self._type in ("crc8_stateless", "crc8_rolling", "crc8_prev_chk")
            else []
        )
        self._state = 0
        self._idx = 0
        self.reset()

    def is_calibrated(self) -> bool:
        return self._type in (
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
        )

    def sync_passive(self) -> None:
        self._idx += 1

    @classmethod
    def calibrate_from_frame(
        cls,
        frame_with_trailer: bytes,
        native_idx: int = 0,
        *,
        agg: str = "sum",
        op: str = "add",
    ) -> "JsonParamsChecksumEngine":
        """Calibra um engine payload_dir_comb a partir de um frame real (ex.: 0x0360) no índice native_idx."""
        if len(frame_with_trailer) < 3:
            raise ValueError("frame_with_trailer deve ter ao menos 3 bytes")
        body = frame_with_trailer[:-1]
        chk = frame_with_trailer[-1] & 0xFF
        av = _agg_bytes(body, agg)
        i8 = int(native_idx) & 0xFF
        if op == "add":
            k = (chk - av - i8) & 0xFF
        elif op == "xor":
            k = (chk ^ av ^ i8) & 0xFF
        else:
            k = (chk - av - i8) & 0xFF
        eng = cls({"type": "payload_dir_comb", "agg": agg, "op": op, "k": k})
        eng._idx = int(native_idx) + 1
        return eng

    def reset(self) -> None:
        self._idx = 0
        if self._type in ("crc8_rolling", "crc8_prev_chk", "lcg8_rolling", "lcg32_rolling", "lfsr8_rolling"):
            self._state = int(self._params.get("init", 0))
        elif self._type == "prev_chk_chain":
            self._state = int(self._params.get("init_prev", 0)) & 0xFF
        elif self._type in ("add_acc", "xor_acc"):
            self._state = 0
        else:
            self._state = int(self._params.get("init", 0)) & 0xFF

    def compute_trailer(self, payload_without_trailer: bytes, context: dict | None = None) -> int:
        p = self._params
        t = self._type
        idx = self._idx
        self._idx += 1

        if t == "crc8_stateless":
            data = payload_without_trailer
            mix = p.get("mix_index", "none")
            if mix == "prefix_dir":
                data = bytes((idx & 0xFF,)) + data
            elif mix == "suffix_dir":
                data = data + bytes((idx & 0xFF,))
            c = int(p.get("init", 0)) & 0xFF
            for b in data:
                c = self._table[c ^ b]
            if mix == "xor_dir":
                c ^= idx & 0xFF
            elif mix == "add_dir":
                c = (c + idx) & 0xFF
            return (c ^ int(p.get("xor_out", 0))) & 0xFF

        if t == "crc8_rolling":
            c = self._state & 0xFF
            for b in payload_without_trailer:
                c = self._table[c ^ b]
            self._state = c
            out_const = int(p.get("out_const", 0)) & 0xFF
            if p.get("out_mode") == "state_add":
                return (c + out_const) & 0xFF
            return (c ^ out_const) & 0xFF

        if t == "crc8_prev_chk":
            c = self._state & 0xFF
            for b in payload_without_trailer:
                c = self._table[c ^ b]
            out_const = int(p.get("out_const", 0)) & 0xFF
            chk = ((c + out_const) & 0xFF) if p.get("out_mode") == "state_add" else ((c ^ out_const) & 0xFF)
            self._state = chk
            return chk

        if t == "prev_chk_chain":
            prev = self._state & 0xFF
            a = int(p.get("a", 1))
            b = int(p.get("b", 0))
            r = int(p.get("rot", 0))
            av = _agg_bytes(payload_without_trailer, str(p.get("agg", "none")))
            variant = p.get("variant", "rot_affine_xor")
            if variant == "rot_affine_xor":
                idx_part = (idx & 0xFF) if p.get("use_idx") else 0
                chk = (((a * _rol8(prev, r) + b) & 0xFF) ^ av ^ idx_part) & 0xFF
            elif variant == "affine_rot_xor":
                idx_part = (idx & 0xFF) if p.get("use_idx") else 0
                chk = (_rol8((a * prev + b) & 0xFF, r) ^ av ^ idx_part) & 0xFF
            else:
                d_agg = int(p.get("d_agg", 0))
                c_idx = int(p.get("c_idx", 0))
                chk = (a * _rol8(prev, r) + d_agg * av + c_idx * (idx & 0xFF) + b) & 0xFF
            self._state = chk
            return chk

        if t == "counter_affine8":
            st = (int(p.get("a", 0)) * idx + int(p.get("c", 0))) & 0xFF
            av = _agg_bytes(payload_without_trailer, str(p.get("agg", "none")))
            return (st ^ av) & 0xFF if p.get("combine") == "xor" else ((st + av) & 0xFF)

        if t == "lcg8_rolling":
            if idx == 0:
                st = int(p.get("init", 0)) & 0xFF
            else:
                st = (int(p.get("a", 1)) * self._state + int(p.get("c", 0))) & 0xFF
            self._state = st
            av = _agg_bytes(payload_without_trailer, str(p.get("agg", "none")))
            return (st ^ av) & 0xFF if p.get("combine") == "xor" else ((st + av) & 0xFF)

        if t == "lcg32_rolling":
            post_advance = bool(p.get("post_advance", False))
            st = self._state & 0xFFFFFFFF
            a = int(p.get("a", 1))
            c = int(p.get("c", 0))
            if not post_advance:
                st = (a * st + c) & 0xFFFFFFFF
            b = (st >> int(p.get("shift", 0))) & 0xFF
            if post_advance:
                st = (a * st + c) & 0xFFFFFFFF
            self._state = st
            av = _agg_bytes(payload_without_trailer, str(p.get("agg", "none")))
            return (b ^ av) & 0xFF if p.get("combine") == "xor" else ((b + av) & 0xFF)

        if t == "lfsr8_rolling":
            if idx == 0:
                st = int(p.get("init", 1)) & 0xFF
            else:
                poly = int(p.get("poly", 1)) & 0xFF
                cur = self._state & 0xFF
                if p.get("direction") == "left":
                    st = (((cur << 1) ^ poly) & 0xFF) if (cur & 0x80) else ((cur << 1) & 0xFF)
                else:
                    st = ((cur >> 1) ^ poly) if (cur & 1) else (cur >> 1)
            self._state = st
            av = _agg_bytes(payload_without_trailer, str(p.get("agg", "none")))
            return (st ^ av) & 0xFF if p.get("combine") == "xor" else ((st + av) & 0xFF)

        if t == "payload_dir_comb":
            av = _agg_bytes(payload_without_trailer, str(p.get("agg", "sum")))
            k = int(p.get("k", 0)) & 0xFF
            op = p.get("op", "add")
            i8 = idx & 0xFF
            if op == "add":
                return (av + i8 + k) & 0xFF
            if op == "xor":
                return (av ^ i8 ^ k) & 0xFF
            if op == "sum_xor_idx":
                return (av + (i8 ^ k)) & 0xFF
            return (av ^ ((i8 + k) & 0xFF)) & 0xFF

        if t == "add_acc":
            self._state = (self._state + sum(payload_without_trailer)) & 0xFF
            return (self._state + int(p.get("init", 0))) & 0xFF

        if t == "xor_acc":
            self._state ^= _agg_bytes(payload_without_trailer, "xor")
            return (self._state ^ int(p.get("init", 0))) & 0xFF

        return 0


class UnicornChecksumEngine(ChecksumEngine):
    """Engine que calcula o pacote C->S completo (incluindo trailer de 1B) via emulacao Unicorn."""

    rewrite_existing: bool = False

    def __init__(
        self,
        device_path: str | None = None,
        dtb: str | int | None = None,
        skip_xor: bool = False,
        rewrite_existing: bool = False,
    ) -> None:
        self._device_path = device_path
        self._dtb = dtb
        self._skip_xor = bool(skip_xor)
        self.rewrite_existing = bool(rewrite_existing)
        self._lock = threading.Lock()
        self._emu = None
        self._warming_up: bool = False
        self._send_counter: int = 0

    def is_calibrated(self) -> bool:
        try:
            import unicorn  # noqa: F401
            return True
        except ImportError:
            return False

    def is_ready(self) -> bool:
        return self._emu is not None

    def is_warming_up(self) -> bool:
        return self._warming_up

    def warmup(self) -> bool:
        """Abre e aquece o ThemidaSendEmulator + ReadProcessMemory em background."""
        self._warming_up = True
        try:
            with self._lock:
                self._get_emu()
            return True
        except Exception as exc:
            now = time.monotonic()
            last_log = getattr(self, "_last_warmup_err_log", 0.0)
            if (now - last_log) >= 15.0:
                self._last_warmup_err_log = now
                print(f"[Unicorn] Falha no pre-aquecimento em background: {exc}", flush=True)
            return False
        finally:
            self._warming_up = False

    def warmup_async(self) -> None:
        """Inicia thread daemon de pre-aquecimento se o emulador ainda nao estiver pronto."""
        if self._emu is not None or self._warming_up:
            return
        self._warming_up = True
        threading.Thread(
            target=self.warmup,
            name="UnicornWarmup",
            daemon=True,
        ).start()

    def _get_emu(self):
        if self._emu is None:
            from themida_send_emu import ThemidaSendEmulator

            emu = ThemidaSendEmulator()
            emu.open()
            self._emu = emu
        return self._emu

    def reset(self) -> None:
        with self._lock:
            self._send_counter = 0
            if self._emu is not None:
                reset_fn = getattr(self._emu, "reset", None)
                if callable(reset_fn):
                    reset_fn()
                else:
                    self._emu.clear_advanced_state()

    def sync_passive(self) -> None:
        self._send_counter = 0
        emu = self._emu
        if emu is not None:
            emu.mark_dirty()

    def close(self) -> None:
        with self._lock:
            self._send_counter = 0
            if self._emu is not None:
                self._emu.close()
                self._emu = None

    def append_checksum(self, payload_without_trailer: bytes, context: dict | None = None) -> bytes:
        skip_xor = self._skip_xor if not context else bool(context.get("skip_xor", self._skip_xor))
        commit_state = True if not context else bool(context.get("commit_state", True))
        force_refresh = False if not context else bool(context.get("force_refresh", False))
        with self._lock:
            if force_refresh:
                self._send_counter = 0
            out = self._get_emu().build_packet(
                bytes(payload_without_trailer),
                skip_xor=skip_xor,
                commit_state=commit_state,
                force_refresh=force_refresh,
            )
            if commit_state:
                self._send_counter += 1
            return out

    def sign_packet(self, payload_without_trailer: bytes, *, skip_xor: bool = False, commit_state: bool = True) -> bytes:
        with self._lock:
            out = self._get_emu().sign_packet(
                bytes(payload_without_trailer), skip_xor=skip_xor, commit_state=commit_state
            )
            if commit_state:
                self._send_counter += 1
            return out

    def rewrite_client_packet(self, frame_with_trailer: bytes, context: dict | None = None) -> bytes:
        injected_cnt = int((context or {}).get("injected_packets_since_connect", 0))
        native_cnt = int((context or {}).get("native_c2s_count", 0))
        if len(frame_with_trailer) < 3:
            if injected_cnt > 0:
                print(
                    f"[PacketRelay] AVISO Unicorn.rewrite_client_packet: frame curto len={len(frame_with_trailer)} "
                    f"(injected={injected_cnt}).",
                    flush=True,
                )
            return frame_with_trailer
        body = frame_with_trailer[:-1]
        chk_orig = frame_with_trailer[-1] & 0xFF
        rw_ctx = dict(context) if context else {}
        rw_ctx["commit_state"] = True
        rw_ctx["force_refresh"] = False
        try:
            signed = self.append_checksum(body, rw_ctx)
        except Exception as exc:
            if injected_cnt > 0:
                stepped_idx = native_cnt + injected_cnt
                stepped_chk = (sum(body) + stepped_idx) & 0xFF
                print(
                    f"[PacketRelay] ERRO Unicorn.rewrite_client_packet ({exc}) com injected={injected_cnt}; "
                    f"fallback rolling stepped_idx={stepped_idx} chk=0x{chk_orig:02X}->0x{stepped_chk:02X}.",
                    flush=True,
                )
                return body + bytes((stepped_chk,))
            raise
        chk_new = signed[-1] & 0xFF
        if injected_cnt > 0 and chk_new == chk_orig:
            emu = self._emu
            stale_flag = getattr(emu, "_s_instance_stale", None) if emu is not None else None
            dirty_flag = getattr(emu, "_dirty", None) if emu is not None else None
            emu_cnt = getattr(emu, "_send_counter", None) if emu is not None else None
            print(
                f"[PacketRelay] AVISO Unicorn.rewrite_client_packet: chk_new==chk_orig=0x{chk_orig:02X} "
                f"com injected={injected_cnt}, native={native_cnt}, send_counter={self._send_counter}, "
                f"emu_cnt={emu_cnt}, stale={stale_flag}, dirty={dirty_flag}.",
                flush=True,
            )
        return body + bytes((chk_new,))

    def compute_trailer(self, payload_without_trailer: bytes, context: dict | None = None) -> int:
        return self.append_checksum(payload_without_trailer, context)[-1]


def get_checksum_params_paths(params_path: Path | str | None = None) -> list[Path]:
    """Retorna caminhos candidatos para tools/checksum_params.json (raiz do projeto e pasta do executável)."""
    raw_paths: list[Path] = []
    if params_path is not None:
        raw_paths.append(Path(params_path))
    raw_paths.append(DEFAULT_CHECKSUM_PARAMS_PATH)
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
    """Grava tools/checksum_params.json na raiz do projeto e ao lado de sys.executable."""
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


def load_checksum_engine(
    params_path: Path | str | None = None,
    *,
    use_unicorn: bool | None = None,
    device_path: str | None = None,
    dtb: str | int | None = None,
) -> ChecksumEngine:
    """Prioriza tools/checksum_params.json (Python puro, sem RAM/Unicorn); faz fallback para Unicorn se ausente."""
    if use_unicorn is not True:
        for path in get_checksum_params_paths(params_path):
            if not path.exists():
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    eng = JsonParamsChecksumEngine(data)
                    if eng.is_calibrated():
                        return eng
            except Exception as exc:
                print(f"[PacketRelay] Falha ao carregar {path}: {exc}", flush=True)

    if use_unicorn is not False:
        eng_u = UnicornChecksumEngine(device_path=device_path, dtb=dtb)
        if eng_u.is_calibrated():
            return eng_u
    return NullChecksumEngine()


@dataclass
class TcpStreamState:
    src_addr: str
    src_port: int
    dst_addr: str
    dst_port: int
    interface: tuple[int, int]
    seq_delta: int = 0
    ack_delta: int = 0
    next_client_seq: int = 0
    next_server_seq: int = 0
    last_window: int = 65535
    packet_counter: int = 0
    injected_count: int = 0
    native_c2s_count: int = 0
    from_syn: bool = False
    updated_at: float = 0.0
    rewritten_by_seq: dict[int, bytes] = field(default_factory=dict)
    signed_cache: dict[tuple[int, bytes], bytes] = field(default_factory=dict)
    sent_seq_by_orig: dict[int, int] = field(default_factory=dict)
    c2s_partial_buf: bytearray = field(default_factory=bytearray)
    c2s_expected_rem: int = 0


def read_obf_seed_from_process(
    s_instance_va: int = S_INSTANCE_VA,
) -> int:
    """Le apenas m_obfKey_lo em modo user-mode somente-leitura via ReadProcessMemory."""
    from themida_send_emu import _Win32ProcessReader

    reader = _Win32ProcessReader()
    reader.open()
    try:
        inst_val = reader.read_u32(int(s_instance_va) & 0xFFFFFFFF)
        if inst_val == 0:
            raise RuntimeError(f"s_instance nulo em 0x{int(s_instance_va) & 0xFFFFFFFF:08X}")
        return reader.read_u32((int(s_instance_va) + CRAG_OBF_SEED_OFFSET) & 0xFFFFFFFF)
    finally:
        reader.close()


class PacketRelay:
    """Intercepta o fluxo TCP do map-server via WinDivert e mantém deltas de seq/ack."""

    def __init__(
        self,
        port: int = 22015,
        checksum_engine: ChecksumEngine | None = None,
        seed32: int | None = None,
        on_c2s_packet: Callable[[bytes], None] | None = None,
        on_packet: Callable[[str, bytes, bool], None] | None = None,
        use_unicorn: bool | None = None,
        device_path: str | None = None,
        dtb: str | int | None = None,
        server_ip: str | None = None,
        target_pid: int | None = None,
    ):
        self._port: int = int(port)
        self._server_ip: str | None = str(server_ip).strip() if server_ip else None
        self._active_filter_ip: str | None = None
        self._draining_ports: set[int] = set()
        self.player_aid: int = 0
        self._device_path: str | None = device_path
        self._dtb: str | int | None = dtb
        self._engine: ChecksumEngine = checksum_engine or load_checksum_engine(
            use_unicorn=use_unicorn, device_path=device_path, dtb=dtb
        )
        self._json_validated: bool = False
        self._json_validation_failures: int = 0
        self._observed_c2s_samples: list[tuple[int, bytes, int]] = []
        self._autocalib_lock = threading.Lock()
        self._autocalib_running: bool = False
        self._autocalib_attempted: bool = False
        self._injected_seq_offset: int = 0
        self._injected_offset: int = 0
        self.injected_packets_since_connect: int = 0
        self._last_09cf_at: float = 0.0
        self._awaiting_09d0: bool = False
        self._state_dirty: bool = False
        self._emulator_needs_resync: bool = False
        self._native_action_seq: int = 0
        self._abort_pending_inject: bool = False
        self._bot_paused: bool = False
        self._seed32: int | None = None if seed32 is None else (int(seed32) & 0xFFFFFFFF)
        self._on_c2s_packet: Callable[[bytes], None] | None = on_c2s_packet
        self._on_packet: Callable[[str, bytes, bool], None] | None = on_packet
        self.session_epoch: int = 0
        self._on_session_reset_callbacks: list[Callable[[str], None]] = []
        self._lock = threading.Lock()
        self._checksum_lock = threading.RLock()
        self._stop_event = threading.Event()
        self._reopen_event = threading.Event()
        self._stopping: bool = False
        self._passthrough_only: bool = False
        self._min_native_c2s_for_attach: int = 2
        self._thread: threading.Thread | None = None
        self._divert = None
        self._pending_reinject_pkt = None
        self._stream: TcpStreamState | None = None
        self._streams: dict[tuple[str, int, str, int], TcpStreamState] = {}
        self._running: bool = False
        self._map_loading: bool = False
        self._map_loading_started_at: float = 0.0
        self._last_map_transfer_at: float = 0.0
        self._map_ready_at: float = 0.0
        self._post_teleport_grace_until: float = 0.0
        self._teleport_pending_until: float = 0.0
        self._disconnected: bool = False
        self._walk_c2s_last_cell: tuple[int, int] | None = None
        self._walk_c2s_last_ts: float = 0.0
        self._seen_accept: bool = False
        self._seen_007d: bool = False
        self._last_007d_at: float = 0.0
        self._last_traffic_at: float = 0.0
        self._last_sc_at: float = 0.0
        self._ragexe_pid: int | None = int(target_pid) if target_pid else None
        self.target_pid: int | None = int(target_pid) if target_pid else None
        self.active_src_port: int | None = None
        self._port_owner_cache: dict[int, tuple[int, float]] = {}
        self._watchdog_thread: threading.Thread | None = None
        self._last_params_check: float = 0.0
        self._c2s_lengths: dict[int, int] | None = None
        self._rewrite_queue: queue.Queue = queue.Queue()
        self._rewrite_thread: threading.Thread | None = None
        self._inflight_cs_seqs: set[int] = set()
        self._inflight_cs_raw: set[bytes] = set()
        self._recent_signed_by_raw: dict[bytes, tuple[float, bytes]] = {}
        self._recent_rewritten_frames: dict[
            tuple[tuple[str, int, str, int] | None, bytes], tuple[bytes, float]
        ] = {}
        # dedup WALK (0x035F): nunca re-enviar mesma célula dentro de 2 s
        self._walk_last_cell: tuple[int, int] | None = None
        self._walk_last_ts: float = 0.0
        self._last_inject_ts: float = 0.0
        self._ip_id_counter: int = 1
        self._last_client_c2s_ts: float = 0.0
        self._client_input_seq: int = 0
        self._client_input_quiet_s: float = 0.350
        self._initialized_tcp_pairs: set[tuple[int, int]] = set()
        # suspensão de envios do bot após receber 0x0BC7 (kick do servidor)
        self._bot_suspended_until: float = 0.0
        self._kafra_pin: str = ""
        self._cached_storage_pin_32: bytes | None = bytes.fromhex(DEFAULT_KAFRA_PIN_HASH_HEX)
        self._pending_storage_pin_32: bytes | None = None
        self._on_storage_pin_cached: Callable[[str, str], None] | None = None

    def _get_c2s_lengths(self) -> dict[int, int]:
        if self._c2s_lengths is None:
            try:
                from rathena_feed import DEFAULT_LENGTHS, packet_lengths

                lengths = dict(packet_lengths(DEFAULT_LENGTHS))
            except Exception:
                lengths = {}
            # Carrega comprimentos exatos C->S do catálogo reverso LATAM (docs/latam_packets_catalog.csv)
            # para evitar drift de fronteira no fatiamento de checksum rolante.
            cat_candidates = [
                Path(__file__).resolve().parent / "docs" / "latam_packets_catalog.csv",
                Path(os.path.dirname(sys.executable)) / "docs" / "latam_packets_catalog.csv",
            ]
            for cat_path in cat_candidates:
                if not cat_path.is_file():
                    continue
                try:
                    import csv as _csv

                    with cat_path.open("r", encoding="utf-8", newline="") as fp:
                        for row in _csv.DictReader(fp):
                            if str(row.get("direcao", "")).strip() != "C->S":
                                continue
                            op_str = str(row.get("opcode_hex", "")).strip()
                            sz_str = str(row.get("tamanho_latam", "")).strip()
                            if op_str and sz_str:
                                lengths[int(op_str, 16)] = int(sz_str)
                    break
                except Exception:
                    pass
            # Overrides/fallbacks exatos LATAM (tamanhos de corpo sem trailer +1B no fio)
            latam_exact_c2s = {
                0x0085: 5,
                0x0089: 7,
                0x00A7: 8,   # CZ_USE_ITEM (LATAM: <HHI, 9B no fio)
                0x00BB: 5,
                0x0305: 14,  # CZ_CLIENT_VERSION
                0x035F: 5,   # CZ_REQUEST_MOVE2 (<H3s, 6B no fio)
                0x0360: 6,   # CZ_REQUEST_TIME2 (<HI, 7B no fio)
                0x0361: 5,
                0x0362: 6,   # CZ_ITEM_PICKUP2 (<HI, 7B no fio)
                0x0368: 6,
                0x0369: 6,
                0x0437: 7,   # CZ_REQUEST_ACT2 (<HIB, 8B no fio)
                0x0887: 2,   # CZ_... (3B no fio com 1B checksum)
                0x09D0: -1,  # CZ_GAMEGUARD_RES (var_len em [2:4])
                0x0AF4: 11,  # CZ_USE_SKILL_TOGROUND2 (LATAM: <HHHHHB, 12B no fio)
                0x0B1C: 2,
                0x0BAF: 16,  # CZ_LATAM_EXT_0x0BAF
                0x0C22: 12,  # CZ_LATAM_EXT_0x0C22
            }
            for op_k, op_len in latam_exact_c2s.items():
                lengths[op_k] = op_len
            self._c2s_lengths = lengths
        return self._c2s_lengths

    @property
    def port(self) -> int:
        return self._port

    @property
    def current_port(self) -> int:
        with self._lock:
            if self._stream is not None and self._stream.dst_port > 0:
                return int(self._stream.dst_port)
            return int(self._port)

    @property
    def current_server_ip(self) -> str | None:
        with self._lock:
            if self._stream is not None and self._stream.dst_addr:
                return self._stream.dst_addr
            return self._server_ip

    def is_connected(self) -> bool:
        """Retorna True quando o relay está rodando e há um stream TCP ativo."""
        if not self.is_running():
            return False
        with self._lock:
            return self._stream is not None

    @property
    def checksum_engine(self) -> ChecksumEngine:
        return self._engine

    def is_checksum_ready(self) -> bool:
        """Retorna True se o engine de checksum/Unicorn já estiver pronto sem bloquear."""
        ready_fn = getattr(self._engine, "is_ready", None)
        if callable(ready_fn):
            return bool(ready_fn())
        return True

    def is_checksum_warming_up(self) -> bool:
        """Retorna True enquanto o engine de checksum estiver pré-aquecendo em background."""
        warm_fn = getattr(self._engine, "is_warming_up", None)
        if callable(warm_fn):
            return bool(warm_fn())
        return False

    def warmup_checksum_async(self) -> None:
        """Dispara o pré-aquecimento não-bloqueante do engine de checksum, se suportado."""
        warm_fn = getattr(self._engine, "warmup_async", None)
        if callable(warm_fn):
            warm_fn()

    @property
    def seed32(self) -> int | None:
        return self._seed32

    def set_obf_seed(self, seed32: int | None) -> None:
        with self._lock:
            self._seed32 = None if seed32 is None else (int(seed32) & 0xFFFFFFFF)

    def has_stream(self) -> bool:
        with self._lock:
            return self._stream is not None

    @property
    def is_bot_suspended(self) -> bool:
        """True enquanto o bot estiver suspenso após receber 0x0BC7."""
        return time.monotonic() < self._bot_suspended_until

    def cancel_pending_injects(self) -> None:
        """Descarta imediatamente qualquer injeção pendente do bot e limpa dedup de movimento."""
        with self._lock:
            self._abort_pending_inject = True
            self._walk_last_cell = None
            self._walk_last_ts = 0.0
            self._walk_c2s_last_cell = None
            self._walk_c2s_last_ts = 0.0

    def set_bot_paused(self, paused: bool) -> None:
        """Pausa ou retoma injeções do bot, descartando qualquer envio pendente ao pausar."""
        flag = bool(paused)
        with self._lock:
            self._bot_paused = flag
            if flag:
                self._abort_pending_inject = True
                self._walk_last_cell = None
                self._walk_last_ts = 0.0
                self._walk_c2s_last_cell = None
                self._walk_c2s_last_ts = 0.0
            else:
                self._abort_pending_inject = False

    def set_on_packet(self, callback: Callable[[str, bytes, bool], None] | None) -> None:
        with self._lock:
            self._on_packet = callback

    def set_checksum_engine(self, engine: ChecksumEngine) -> None:
        old_eng = None
        with self._lock:
            if self._engine is not engine:
                old_eng = self._engine
            self._engine = engine or NullChecksumEngine()
        if old_eng is not None and isinstance(old_eng, UnicornChecksumEngine):
            try:
                old_eng.close()
            except Exception:
                pass

    def autocalibrate_checksum_once(self) -> bool:
        """Executa autocalibração única via Unicorn, grava tools/checksum_params.json e encerra Unicorn/PhysMem."""
        with _GLOBAL_AUTOCALIB_LOCK:
            with self._autocalib_lock:
                if self._autocalib_attempted or self._autocalib_running:
                    return isinstance(self._engine, JsonParamsChecksumEngine) and self._json_validated
                self._autocalib_running = True
                self._autocalib_attempted = True

            try:
                with self._lock:
                    real_samples = [(body, chk) for (_op, body, chk) in self._observed_c2s_samples]

                from themida_send_emu import ThemidaSendEmulator

                emu = ThemidaSendEmulator()
                try:
                    emu.open()
                    params = emu.calibrate_checksum_params(real_samples=real_samples or None, save=False)
                finally:
                    emu.close()

                if not isinstance(params, dict):
                    print(
                        "[PacketRelay] Autocalibração Unicorn concluída sem fórmula fechada; mantendo engine atual.",
                        flush=True,
                    )
                    return False

                new_eng = JsonParamsChecksumEngine(params)
                if not new_eng.is_calibrated():
                    return False

                saved_paths = save_checksum_params(params)
                self.set_checksum_engine(new_eng)
                with self._lock:
                    self._json_validated = True
                    self._json_validation_failures = 0
                paths_str = ", ".join(str(p) for p in saved_paths) if saved_paths else str(DEFAULT_CHECKSUM_PARAMS_PATH)
                print(
                    f"[PacketRelay] Autocalibração única concluída ({params.get('formula', params.get('type'))}). "
                    f"Salvo em: {paths_str}. Unicorn e PhysMemBridge encerrados; cálculo puro em Python ativo.",
                    flush=True,
                )
                return True
            except Exception as exc:
                print(f"[PacketRelay] Aviso na autocalibração única via Unicorn: {exc}", flush=True)
                return False
            finally:
                with self._autocalib_lock:
                    self._autocalib_running = False

    def autocalibrate_checksum_async(self) -> None:
        """Dispara autocalibração única via Unicorn em thread daemon sem bloquear o WinDivert."""
        with self._autocalib_lock:
            if self._autocalib_attempted or self._autocalib_running:
                return
        threading.Thread(
            target=self.autocalibrate_checksum_once,
            name="ChecksumAutoCalib",
            daemon=True,
        ).start()

    def _observe_c2s_for_checksum(self, payload: bytes) -> None:
        """Valida tools/checksum_params.json contra pacotes reais (0x0360/0x035F/0x0368) e dispara fallback único."""
        frames = _slice_ro_frames(payload, self._get_c2s_lengths(), is_c2s=True)
        for frame in frames:
            if len(frame) < 3:
                continue
            op = struct.unpack_from("<H", frame, 0)[0]
            body = frame[:-1]
            actual_chk = frame[-1] & 0xFF
            with self._lock:
                self._observed_c2s_samples.append((op, body, actual_chk))
                if len(self._observed_c2s_samples) > 16:
                    del self._observed_c2s_samples[:-16]
                eng = self._engine

            if isinstance(eng, JsonParamsChecksumEngine):
                try:
                    expected_chk = eng.compute_trailer(body) & 0xFF
                except Exception:
                    continue
                if op in (0x0360, 0x035F, 0x0368):
                    if expected_chk == actual_chk:
                        if not self._json_validated:
                            self._json_validated = True
                            self._json_validation_failures = 0
                            print(
                                f"[PacketRelay] tools/checksum_params.json validado em pacote real 0x{op:04X} "
                                f"(chk=0x{actual_chk:02X}); cálculo puro em Python ativo (sem RAM/Unicorn).",
                                flush=True,
                            )
                    else:
                        self._json_validation_failures += 1
                        if not self._autocalib_attempted:
                            print(
                                f"[PacketRelay] tools/checksum_params.json divergiu em 0x{op:04X} "
                                f"(esperado=0x{expected_chk:02X}, real=0x{actual_chk:02X}); "
                                f"iniciando autocalibração única via Unicorn...",
                                flush=True,
                            )
                            self.autocalibrate_checksum_async()
            else:
                try:
                    eng.sync_passive()
                except Exception:
                    pass
                if (
                    isinstance(eng, UnicornChecksumEngine)
                    and not self._autocalib_attempted
                    and op in (0x0360, 0x035F, 0x0368)
                ):
                    self.autocalibrate_checksum_async()

    def reload_checksum_params(self, params_path: Path | str | None = None) -> bool:
        eng = load_checksum_engine(params_path)
        if eng.is_calibrated():
            self.set_checksum_engine(eng)
            return True
        return False

    def ensure_params_loaded(self, interval_s: float = 2.0) -> bool:
        if self._engine.is_calibrated():
            return True
        now = time.monotonic()
        if now - self._last_params_check < interval_s:
            return False
        self._last_params_check = now
        return self.reload_checksum_params()

    def add_session_reset_callback(self, callback: Callable[[str], None]) -> None:
        """Registra callback chamado em nova conexão TCP, RST/EOF, 0x00B3, 0x0091 ou 0x0AC7."""
        if not callable(callback):
            return
        with self._lock:
            if callback not in self._on_session_reset_callbacks:
                self._on_session_reset_callbacks.append(callback)

    def _notify_session_reset(self, reason: str) -> None:
        with self._lock:
            callbacks = list(self._on_session_reset_callbacks)
        for cb in callbacks:
            try:
                cb(reason)
            except Exception as exc:
                print(f"[PacketRelay] Aviso em callback session_reset ({reason}): {exc}", flush=True)

    def _reset_active_session_locked(
        self, *, clear_non_draining: bool = False, reset_engine: bool = True
    ) -> None:
        """Reseta todo estado da sessão ativa (streams não-drenando, fila de reescrita e engine de checksum)."""
        self.session_epoch += 1
        if clear_non_draining:
            stale_keys = [
                k for k in self._streams
                if k[1] == self._port or k[3] == self._port
                or (k[1] not in self._draining_ports and k[3] not in self._draining_ports)
            ]
            for k in stale_keys:
                self._streams.pop(k, None)
        self._stream = None
        self.active_src_port = None
        self._injected_seq_offset = 0
        self._injected_offset = 0
        self.injected_packets_since_connect = 0
        self._last_09cf_at = 0.0
        self._awaiting_09d0 = False
        self._state_dirty = False
        self._emulator_needs_resync = False
        self._abort_pending_inject = False
        self._bot_suspended_until = 0.0
        self._seen_accept = False
        self._seen_007d = False
        self._disconnected = False
        self._walk_last_cell = None
        self._walk_c2s_last_cell = None
        self._inflight_cs_seqs.clear()
        self._inflight_cs_raw.clear()
        self._recent_signed_by_raw.clear()
        self._recent_rewritten_frames.clear()
        while not self._rewrite_queue.empty():
            try:
                self._rewrite_queue.get_nowait()
                self._rewrite_queue.task_done()
            except queue.Empty:
                break
        if reset_engine:
            try:
                self._engine.reset()
            except Exception:
                pass

    def set_target_port(
        self,
        port: int,
        server_ip: str | None = None,
        *,
        defer_reopen: bool = False,
        reset_engine: bool = True,
    ) -> bool:
        port = int(port)
        if port <= 0:
            return False
        if server_ip is not None:
            server_ip = str(server_ip).strip() or None
        need_reopen = False
        div = None
        with self._lock:
            same_port = (port == self._port)
            same_ip = (server_ip is None or server_ip == self._server_ip)
            if same_port and same_ip and (not self._running or self._active_filter_ip is not None):
                return False
            if same_port and self._server_ip is None and self._running and self._divert is not None:
                if server_ip:
                    self._server_ip = server_ip
                return False
            old_port = self._port
            self._port = port
            if server_ip:
                self._server_ip = server_ip
            if old_port > 0 and old_port != port and self._running:
                self._draining_ports.add(old_port)
            if old_port != port:
                self._initialized_tcp_pairs = {
                    pair for pair in self._initialized_tcp_pairs if pair[1] != port
                }
            # Preserva streams da porta antiga em drenagem até FIN/RST; reseta todo estado da nova porta.
            self._reset_active_session_locked(clear_non_draining=True, reset_engine=reset_engine)
            if not self._running:
                return False
            target_ip = self._server_ip
            need_reopen = (target_ip != self._active_filter_ip) or (
                target_ip is None and port != old_port
            )
            if need_reopen:
                self._reopen_event.set()
                div = self._divert
        if need_reopen and not defer_reopen and div is not None:
            try:
                div.close()
            except Exception:
                pass
        print(
            f"[PacketRelay] Atualizando alvo WinDivert: porta {old_port} -> {port}"
            + (f" ({server_ip})" if server_ip else "")
            + (" [mesmo handle IP]" if not need_reopen else " [reabrindo handle]"),
            flush=True,
        )
        return need_reopen

    _ACTIVE_WORLD_SC_OPCODES = frozenset({0x0283, 0x02EB, 0x0A18, 0x0073, 0x0086, 0x0087, 0x0088, 0x09FD, 0x09FE, 0x09FF})
    _DIALOG_C2S_DESCS = {
        0x0090: ("CZ_CONTACTNPC", "Interagir com NPC"),
        0x00B8: ("CZ_CHOOSE_MENU", "Selecionar opção de menu NPC"),
        0x00B9: ("CZ_REQ_NEXT_SCRIPT", "Avançar diálogo do NPC (Next)"),
        0x011B: ("CZ_SELECT_WARPPOINT", "Selecionar destino de teleporte (Warp)"),
        0x0146: ("CZ_CLOSE_DIALOG", "Fechar diálogo do NPC"),
    }
    _MAP_LOADING_TIMEOUT_S = 2.5
    _MAP_SETTLE_DELAY_S = 0.5

    def _is_map_loading_locked(self, now: float | None = None) -> bool:
        if now is None:
            now = time.monotonic()
        if self._map_loading:
            if (
                self._map_loading_started_at > 0.0
                and (now - self._map_loading_started_at) >= self._MAP_LOADING_TIMEOUT_S
            ):
                self._map_loading = False
                self._map_ready_at = 0.0
                print(
                    "[PacketRelay] Timeout de segurança (2.5s) em map_loading; liberando.",
                    flush=True,
                )
                return False
            return True
        return now < self._map_ready_at

    def is_map_loading(self) -> bool:
        with self._lock:
            return self._is_map_loading_locked()

    @property
    def map_loading(self) -> bool:
        return self.is_map_loading()

    def is_scan_paused(self, cooldown_s: float = 2.0) -> bool:
        """Retorna True durante map_loading ou dentro da janela pós-transferência (0x0AC7)."""
        now = time.monotonic()
        with self._lock:
            if self._is_map_loading_locked(now):
                return True
            if self._last_map_transfer_at > 0.0 and (now - self._last_map_transfer_at) < cooldown_s:
                return True
            return False

    def is_post_teleport_grace(self) -> bool:
        return time.monotonic() < self._post_teleport_grace_until

    def is_teleport_pending(self) -> bool:
        return time.monotonic() < self._teleport_pending_until

    def is_disconnected(self) -> bool:
        return self._disconnected

    def begin_map_loading(self) -> None:
        """Ativa trava de carregamento ao receber 0x0AC7/0x0091 sem derrubar o stream TCP ativo."""
        now = time.monotonic()
        with self._lock:
            if self._seen_007d and (now - self._last_007d_at) < 0.35:
                return
            already = self._map_loading
            self._map_loading = True
            self._map_loading_started_at = now
            self._last_map_transfer_at = now
            self._map_ready_at = 0.0
            self._post_teleport_grace_until = max(self._post_teleport_grace_until, now + 0.85)
            self._seen_accept = False
            self._seen_007d = False
        if not already:
            print("[PacketRelay] Trava de carregamento ativada (map_loading=True).", flush=True)

    def on_map_accept(self) -> None:
        """Registra confirmação de entrada no mapa (S->C 0x0073/0x0283/0x02EB/0x0A18) e libera imediatamente."""
        unlocked = False
        now = time.monotonic()
        with self._lock:
            self._seen_accept = True
            self._disconnected = False
            self._bot_suspended_until = 0.0
            if self._map_loading:
                self._post_teleport_grace_until = max(self._post_teleport_grace_until, now + 0.85)
                self._teleport_pending_until = min(self._teleport_pending_until, now + 0.85)
                self._map_loading = False
                self._map_ready_at = 0.0
                unlocked = True
        if unlocked:
            print("[PacketRelay] Mapa aceito (S->C ACCEPT); map_loading=False.", flush=True)

    def on_world_activity(self, opcode: int | None = None) -> None:
        """Libera map_loading imediatamente ao receber pacote S->C de mundo ativo."""
        unlocked = False
        now = time.monotonic()
        with self._lock:
            if opcode in (0x0283, 0x02EB, 0x0073, 0x0A18):
                self._seen_accept = True
            if self._map_loading:
                self._post_teleport_grace_until = max(self._post_teleport_grace_until, now + 0.85)
                self._teleport_pending_until = min(self._teleport_pending_until, now + 0.85)
                self._map_loading = False
                self._map_ready_at = 0.0
                unlocked = True
        if unlocked:
            op_txt = f"0x{opcode:04X}" if opcode is not None else "S->C"
            print(
                f"[PacketRelay] Mundo ativo ({op_txt}) recebido; map_loading=False.",
                flush=True,
            )

    def on_client_actor_init(self) -> None:
        """Registra C->S 0x007D (CZ_NOTIFY_ACTORINIT) sem resetar o emulador no mesmo socket."""
        unlocked = False
        with self._lock:
            now = time.monotonic()
            self._seen_007d = True
            self._last_007d_at = now
            self._disconnected = False
            self._bot_suspended_until = 0.0
            self._abort_pending_inject = False
            if self._map_loading:
                self._post_teleport_grace_until = max(self._post_teleport_grace_until, now + 0.85)
                self._teleport_pending_until = min(self._teleport_pending_until, now + 0.85)
                self._map_loading = False
                self._map_ready_at = 0.0
                unlocked = True
        if unlocked:
            print("[PacketRelay] 0x007D confirmado; map_loading=False.", flush=True)

    def reset_session(self) -> None:
        """Reseta apenas o engine (ThemidaSendEmulator) sem descartar o TcpStreamState ativo."""
        with self._checksum_lock:
            with self._lock:
                if self.injected_packets_since_connect <= 0:
                    self._injected_offset = 0
                    self._injected_seq_offset = 0
                    self._state_dirty = False
                else:
                    self._state_dirty = True
                self._emulator_needs_resync = False
                self._abort_pending_inject = False
                self._inflight_cs_seqs.clear()
                self._inflight_cs_raw.clear()
                self._recent_signed_by_raw.clear()
                self._recent_rewritten_frames.clear()
                while not self._rewrite_queue.empty():
                    try:
                        self._rewrite_queue.get_nowait()
                    except queue.Empty:
                        break
                try:
                    self._engine.reset()
                except Exception as exc:
                    print(f"[PacketRelay] Aviso ao resetar engine: {exc}", flush=True)
        print("[PacketRelay] Engine resetado.", flush=True)

    def is_running(self) -> bool:
        return self._running and self._thread is not None and self._thread.is_alive()

    def is_calibrated(self) -> bool:
        return self._engine.is_calibrated()

    def is_active(self) -> bool:
        """Retorna True somente quando o relay está rodando, sincronizado, fora de pass-through e calibrado."""
        with self._lock:
            if not self._running or self._passthrough_only or self._stream is None:
                return False
            if not self._stream.from_syn and self._stream.native_c2s_count < self._min_native_c2s_for_attach:
                return False
            return self._engine.is_calibrated()

    def start(self, port: int | None = None) -> bool:
        if pydivert is None:
            return False
        if port is not None:
            self._port = int(port)
        self._passthrough_only = False
        if self.is_running():
            return True
        self._stop_event.clear()
        self._reopen_event.clear()
        self._stopping = False
        self._inflight_cs_seqs.clear()
        self._inflight_cs_raw.clear()
        self._recent_signed_by_raw.clear()
        self._recent_rewritten_frames.clear()
        self._rewrite_queue = queue.Queue()
        self._rewrite_thread = threading.Thread(
            target=self._rewrite_loop, name="PacketRelayRewrite", daemon=True
        )
        self._rewrite_thread.start()
        self._thread = threading.Thread(target=self._run_loop, name="PacketRelayWinDivert", daemon=True)
        self._thread.start()
        self._watchdog_thread = threading.Thread(
            target=self._watchdog_loop, name="PacketRelayWatchdog", daemon=True
        )
        self._watchdog_thread.start()
        return True

    def has_active_seq_offset(self) -> bool:
        """Retorna True se a conexão TCP ativa teve pacotes injetados que alteraram o offset SEQ/ACK ou checksum."""
        with self._lock:
            if not self._running:
                return False
            if self.injected_packets_since_connect > 0:
                return True
            st = self._stream
            if st is not None and st.seq_delta != 0:
                return True
            return self._injected_seq_offset > 0

    def detach(self) -> None:
        """Desacopla a automação com segurança (pass-through se houver delta TCP ativo)."""
        self.stop(force=False)

    def stop(self, *, force: bool = False) -> None:
        if self._stopping and not self.is_running():
            return
        if not force and self.has_active_seq_offset():
            self._passthrough_only = True
            print(
                "[PacketRelay] Detach seguro: delta SEQ/ACK ativo; mantendo modo pass-through "
                "para tradução de seq/ack sem novas injeções.",
                flush=True,
            )
            return
        # 1) Bloqueia novas injeções do bot, mantendo _run_loop e _rewrite_loop ativos
        #    para traduzir SEQ/ACK de pacotes em trânsito durante a drenagem.
        self._stopping = True
        if self._running or (self._thread is not None and self._thread.is_alive()):
            drain_end = time.monotonic() + 0.40
            while time.monotonic() < drain_end:
                if self._rewrite_queue.empty() and getattr(self._rewrite_queue, "unfinished_tasks", 0) == 0:
                    if time.monotonic() >= drain_end - 0.10:
                        break
                time.sleep(0.02)
        # 2) Sinaliza parada dos loops e drena completamente a fila de reescrita
        #    antes de fechar o handle WinDivert.
        self._stop_event.set()
        self._rewrite_queue.put(None)
        if self._rewrite_thread is not None and self._rewrite_thread.is_alive():
            self._rewrite_thread.join(timeout=1.5)
        div = self._divert
        if div is not None:
            try:
                div.close()
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        if self._watchdog_thread is not None and self._watchdog_thread.is_alive():
            self._watchdog_thread.join(timeout=1.5)
        self._running = False
        with self._lock:
            self._streams.clear()
            self._stream = None
        close_fn = getattr(self._engine, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception:
                pass

    def graceful_drain_and_close(self, max_wait: float = 1.8, quiet_s: float = 0.35) -> None:
        """Bloqueia novas injeções, drena pacotes C->S em trânsito e fecha o handle WinDivert."""
        if self._stopping and not self.is_running():
            return
        self._bot_paused = True
        self._abort_pending_inject = True
        self.cancel_pending_injects()

        if self.is_running() or (self._thread is not None and self._thread.is_alive()):
            deadline = time.monotonic() + max(0.0, float(max_wait))
            while time.monotonic() < deadline:
                now = time.monotonic()
                rewrite_idle = (
                    self._rewrite_queue.empty()
                    and getattr(self._rewrite_queue, "unfinished_tasks", 0) == 0
                )
                with self._lock:
                    last_c2s = self._last_client_c2s_ts
                    awaiting_09d0 = self._awaiting_09d0
                    last_09cf = self._last_09cf_at
                c2s_quiet = (last_c2s <= 0.0) or ((now - last_c2s) >= quiet_s)
                not_loading = not self.is_map_loading()
                gg_pending = awaiting_09d0 and (last_09cf > 0.0) and ((now - last_09cf) < 0.50)
                if rewrite_idle and c2s_quiet and not_loading and not gg_pending:
                    break
                time.sleep(0.02)

        with self._lock:
            injected_total = int(self.injected_packets_since_connect)

        resync_ok = False
        resync_fn = getattr(self._engine, "resync_client_checksum_state", None)
        if callable(resync_fn) and injected_total > 0:
            try:
                resync_fn()
                resync_ok = True
                print(
                    f"[PacketRelay] Checksum nativo do Ragexe.exe resincronizado antes do detach "
                    f"(injected_packets_since_connect={injected_total}).",
                    flush=True,
                )
            except Exception as exc:
                print(f"[PacketRelay] Aviso ao resincronizar checksum no detach: {exc}", flush=True)
        elif injected_total == 0:
            resync_ok = True
            print(
                "[PacketRelay] Detach limpo (injected_packets_since_connect=0; estado nativo intacto).",
                flush=True,
            )
        else:
            print(
                f"[PacketRelay] Detach seguro: mantendo tradução SEQ/ACK e rewrite C->S em modo pass-through "
                f"até troca de mapa/desconexão (injected_packets_since_connect={injected_total}).",
                flush=True,
            )

        self.stop(force=resync_ok)

    def _find_active_ragexe_map_socket(self) -> tuple[str, int] | None:
        """Consulta conexões TCP ESTABLISHED externas de Ragexe.exe (excluindo loopback e 6900/6121)."""
        try:
            import ipaddress
            import psutil
        except ImportError:
            return None

        proc = None
        preferred_pid = self.target_pid or self._ragexe_pid
        if preferred_pid is not None:
            try:
                cand = psutil.Process(preferred_pid)
                if (cand.name() or "").lower() == "ragexe.exe":
                    proc = cand
                    self._ragexe_pid = int(preferred_pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                if self.target_pid is None:
                    self._ragexe_pid = None
        if proc is None:
            for p in psutil.process_iter(["pid", "name"]):
                try:
                    if (p.info.get("name") or "").lower() == "ragexe.exe":
                        proc = p
                        self._ragexe_pid = int(p.info["pid"])
                        break
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        if proc is None:
            return None
        try:
            conns = proc.net_connections(kind="tcp")
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return None

        candidates: list[tuple[str, int]] = []
        for c in conns:
            if c.status != psutil.CONN_ESTABLISHED or not c.raddr:
                continue
            rip = str(c.raddr.ip)
            rport = int(c.raddr.port)
            if rport in (443, 4500, 6121, 6900):
                continue
            try:
                ip_obj = ipaddress.ip_address(rip)
            except ValueError:
                continue
            if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_link_local:
                continue
            candidates.append((rip, rport))
        if not candidates:
            return None
        preferred = [item for item in candidates if 22000 <= item[1] <= 22999]
        return preferred[-1] if preferred else candidates[-1]

    def set_target_pid(self, pid: int | None) -> None:
        """Define explicitamente o PID alvo do Ragexe.exe para isolamento multi-cliente."""
        with self._lock:
            self.target_pid = int(pid) if pid else None
            self._ragexe_pid = self.target_pid
            self._port_owner_cache.clear()
            self.active_src_port = None

    def _is_port_owned_by_target_pid(self, src_port: int, *, force_refresh: bool = False) -> bool:
        """Verifica em cache se src_port pertence ao PID alvo (Ragexe.exe)."""
        target_pid = self.target_pid or self._ragexe_pid
        if target_pid is None:
            self._find_active_ragexe_map_socket()
            target_pid = self.target_pid or self._ragexe_pid
        if target_pid is None:
            return True
        now = time.monotonic()
        if not force_refresh:
            cached = self._port_owner_cache.get(src_port)
            if cached is not None and (now - cached[1]) < 15.0:
                return cached[0] == target_pid
        try:
            import psutil
        except ImportError:
            return True
        found_owner = 0
        try:
            proc = psutil.Process(target_pid)
            for c in proc.net_connections(kind="tcp"):
                if c.laddr and c.laddr.port:
                    lport = int(c.laddr.port)
                    self._port_owner_cache[lport] = (target_pid, now)
                    if lport == src_port:
                        found_owner = target_pid
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        if found_owner == target_pid:
            return True
        try:
            for c in psutil.net_connections(kind="tcp"):
                if c.laddr and c.laddr.port and int(c.laddr.port) == src_port:
                    owner_pid = int(c.pid or 0)
                    self._port_owner_cache[src_port] = (owner_pid, now)
                    return owner_pid == target_pid
        except Exception:
            pass
        self._port_owner_cache[src_port] = (0, now)
        return False

    def _watchdog_loop(self) -> None:
        """Verifica a cada 2.0s se o socket ativo do Ragexe.exe divergiu do alvo WinDivert."""
        while not self._stop_event.wait(2.0):
            if not self._running:
                continue
            now = time.monotonic()
            with self._lock:
                self._is_map_loading_locked(now)
                no_sc_traffic = (self._last_sc_at == 0.0) or ((now - self._last_sc_at) >= 2.0)
                checking = no_sc_traffic or self._map_loading
                cur_ip = self._server_ip
                cur_port = self._port
                active_ip = self._active_filter_ip
            if not checking:
                continue
            sock = self._find_active_ragexe_map_socket()
            if sock is None:
                continue
            new_ip, new_port = sock
            if new_ip != cur_ip or new_port != cur_port or (active_ip and new_ip != active_ip):
                if new_port == cur_port and cur_ip is None and active_ip is None:
                    with self._lock:
                        if self._server_ip is None:
                            self._server_ip = new_ip
                    continue
                print(
                    f"[PacketRelay] Sincronizando alvo WinDivert com socket ativo -> {new_ip}:{new_port}",
                    flush=True,
                )
                self.set_target_port(new_port, server_ip=new_ip)

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            self._reopen_event.clear()
            with self._lock:
                target_port = self._port
                target_ip = self._server_ip
                self._active_filter_ip = target_ip
                all_ports = sorted({p for p in (target_port, *self._draining_ports) if p > 0})
            if target_ip:
                flt = (
                    f"tcp and (ip.DstAddr == {target_ip} or ip.SrcAddr == {target_ip}) "
                    f"and tcp.DstPort != 443 and tcp.SrcPort != 443 "
                    f"and tcp.DstPort != 4500 and tcp.SrcPort != 4500 "
                    f"and tcp.DstPort != 6121 and tcp.SrcPort != 6121 "
                    f"and tcp.DstPort != 6900 and tcp.SrcPort != 6900"
                )
            else:
                port_clauses = " or ".join(
                    f"(tcp.DstPort == {p} or tcp.SrcPort == {p})" for p in all_ports
                )
                flt = f"tcp and ({port_clauses})"
            try:
                with pydivert.WinDivert(flt) as w:
                    self._divert = w
                    self._running = True
                    pending_pkt = self._pending_reinject_pkt
                    self._pending_reinject_pkt = None
                    if pending_pkt is not None:
                        try:
                            w.send(pending_pkt)
                        except Exception as exc:
                            print(f"[PacketRelay] ERRO ao reinjetar pacote pós-reopen: {exc}", flush=True)
                    for pkt in w:
                        if self._stop_event.is_set() or self._reopen_event.is_set():
                            break
                        self._handle_packet(w, pkt)
                        if self._stop_event.is_set() or self._reopen_event.is_set():
                            break
            except Exception as exc:
                if not self._stop_event.is_set() and not self._reopen_event.is_set():
                    print(f"[PacketRelay] WinDivert encerrado/erro (porta {target_port}): {exc}", flush=True)
                    break
            finally:
                self._divert = None
            if not self._reopen_event.is_set():
                break
        self._running = False

    @staticmethod
    def _is_unicorn_timeout_error(exc: Exception) -> bool:
        msg = str(exc)
        if "insns=0/" in msg or "timed out" in msg.lower():
            return True
        idx = msg.find("elapsed=")
        if idx != -1:
            tail = msg[idx + 8 :]
            end_idx = tail.find("ms/")
            if end_idx != -1:
                try:
                    elapsed_ms = float(tail[:end_idx])
                    rest = tail[end_idx + 3 :]
                    lim_end = rest.find("ms")
                    if lim_end != -1:
                        limit_ms = float(rest[:lim_end])
                        if elapsed_ms >= limit_ms * 0.95:
                            return True
                except ValueError:
                    pass
        return False

    def _rewrite_loop(self) -> None:
        """Re-assina frames C->S em thread dedicada (ordem FIFO) para nao bloquear a captura WinDivert."""
        while True:
            item = self._rewrite_queue.get()
            if item is None:
                break
            orig_tcp_seq_item: int | None = None
            raw_orig_item: bytes | None = None
            try:
                if len(item) == 8:
                    w, pkt, payload, stream_from_syn, do_rewrite, modified, orig_tcp_seq, conn_key = item
                else:
                    w, pkt, payload, stream_from_syn, do_rewrite, modified, orig_tcp_seq = item
                    conn_key = None
                orig_tcp_seq_item = orig_tcp_seq
                raw_orig_item = payload if payload else None
                sent = False
                drop_unsigned = False
                retransmit_cached = False
                send_div = self._divert or w
                with self._checksum_lock:
                    if (do_rewrite or self.injected_packets_since_connect > 0) and payload:
                        try:
                            cached_payload: bytes | None = None
                            with self._lock:
                                st = self._streams.get(conn_key) if conn_key is not None else self._stream
                                if st is not None:
                                    cached_payload = st.signed_cache.get((orig_tcp_seq, payload))
                                    if cached_payload is None:
                                        cached_payload = _lookup_cached_rewrite(
                                            st.rewritten_by_seq, orig_tcp_seq, len(payload)
                                        )
                            if st is None:
                                do_rewrite = False
                            elif cached_payload is not None and len(cached_payload) == len(payload):
                                retransmit_cached = True
                                if cached_payload != payload:
                                    pkt.payload = cached_payload
                                    payload = cached_payload
                                    modified = True
                                print(
                                    f"[PacketRelay] retransmit C->S seq=0x{orig_tcp_seq:08X} len={len(payload)} "
                                    f"(cached, sem re-assinar)",
                                    flush=True,
                                )
                            else:
                                raw_orig_payload = payload
                                with self._lock:
                                    st_cur = self._streams.get(conn_key) if conn_key is not None else self._stream
                                    prev_partial = bytes(st_cur.c2s_partial_buf) if st_cur is not None else b""
                                    prev_rem = int(st_cur.c2s_expected_rem) if st_cur is not None else 0
                                parsed = _parse_c2s_stream_segments(
                                    prev_partial, prev_rem, raw_orig_payload, self._get_c2s_lengths()
                                )
                                if parsed is None:
                                    op_bad = struct.unpack_from("<H", raw_orig_payload, 0)[0] if len(raw_orig_payload) >= 2 else 0
                                    print(
                                        f"[PacketRelay] C->S opcode desconhecido ou desalinhado op=0x{op_bad:04X} "
                                        f"len={len(raw_orig_payload)}; abortando rewrite e repassando TCP original.",
                                        flush=True,
                                    )
                                    with self._lock:
                                        st_cur = self._streams.get(conn_key) if conn_key is not None else self._stream
                                        if st_cur is not None:
                                            st_cur.c2s_partial_buf.clear()
                                            st_cur.c2s_expected_rem = 0
                                    new_payload = raw_orig_payload
                                else:
                                    complete_frames, new_partial, new_rem = parsed
                                    if self.injected_packets_since_connect > 0 and not complete_frames and len(raw_orig_payload) >= 3:
                                        op_stalled = struct.unpack_from("<H", raw_orig_payload, 0)[0]
                                        print(
                                            f"[PacketRelay] C->S fragmentado op=0x{op_stalled:04X} len={len(raw_orig_payload)} "
                                            f"(repassando sem drop; new_rem={new_rem}).",
                                            flush=True,
                                        )
                                    out_buf = bytearray(raw_orig_payload)
                                    for chk_idx, frame in complete_frames:
                                        if len(frame) < 3:
                                            continue
                                        frame_key = bytes(frame)
                                        op = struct.unpack_from("<H", frame_key, 0)[0]
                                        chk_orig = frame_key[-1]
                                        raw_orig = frame_key.hex()
                                        now_frame = time.monotonic()
                                        cache_key = (conn_key, frame_key)
                                        cached_frame: bytes | None = None
                                        with self._lock:
                                            stale_frames = [
                                                k for k, (_, ts) in self._recent_rewritten_frames.items()
                                                if (now_frame - ts) > 15.0
                                            ]
                                            for k in stale_frames:
                                                del self._recent_rewritten_frames[k]
                                            hit = self._recent_rewritten_frames.get(cache_key)
                                            if hit is not None and (now_frame - hit[1]) <= 15.0 and len(hit[0]) == len(frame_key):
                                                cached_frame = hit[0]
                                        if cached_frame is not None:
                                            out_buf[chk_idx] = cached_frame[-1]
                                            print(
                                                f"[PacketRelay] retransmit frame C->S op=0x{op:04X} len={len(frame_key)} "
                                                f"raw_orig={raw_orig} raw_new={cached_frame.hex()} (cached, sem re-assinar)",
                                                flush=True,
                                            )
                                            continue
                                        with self._lock:
                                            st_cur = self._streams.get(conn_key) if conn_key is not None else self._stream
                                            cnt = (st_cur.packet_counter + 1) if st_cur is not None else 0
                                            native_cnt = st_cur.native_c2s_count if st_cur is not None else 0
                                            inj_cnt = int(self.injected_packets_since_connect)
                                        t0_rw = time.perf_counter()
                                        new_frame: bytes | None = None
                                        max_attempts = 3
                                        for attempt in range(1, max_attempts + 1):
                                            try:
                                                new_frame = self._engine.rewrite_client_packet(
                                                    frame,
                                                    {
                                                        "stream": st_cur,
                                                        "counter": cnt,
                                                        "native_c2s_count": native_cnt,
                                                        "injected_packets_since_connect": inj_cnt,
                                                    },
                                                )
                                                break
                                            except Exception as rw_exc:
                                                if attempt < max_attempts and self._is_unicorn_timeout_error(rw_exc):
                                                    print(
                                                        f"[PacketRelay] Unicorn timeout em op=0x{op:04X} "
                                                        f"(tentativa {attempt}/{max_attempts}), retentando...",
                                                        flush=True,
                                                    )
                                                    time.sleep(0.005)
                                                    continue
                                                raise
                                        assert new_frame is not None
                                        out_buf[chk_idx] = new_frame[-1]
                                        chk_new = new_frame[-1]
                                        raw_new_bytes = bytes(frame[:-1] + bytes((chk_new,)))
                                        done_frame_ts = time.monotonic()
                                        with self._lock:
                                            st_cur = self._streams.get(conn_key) if conn_key is not None else self._stream
                                            if st_cur is not None:
                                                st_cur.packet_counter += 1
                                            self._recent_rewritten_frames[cache_key] = (raw_new_bytes, done_frame_ts)
                                        dt_ms = (time.perf_counter() - t0_rw) * 1000.0
                                        raw_new = raw_new_bytes.hex()
                                        print(
                                            f"[PacketRelay] rewrite C->S op=0x{op:04X} len={len(frame)} "
                                            f"chk=0x{chk_orig:02X}->0x{chk_new:02X} "
                                            f"raw_orig={raw_orig} raw_new={raw_new} (dt={dt_ms:.1f}ms)",
                                            flush=True,
                                        )
                                    with self._lock:
                                        st_cur = self._streams.get(conn_key) if conn_key is not None else self._stream
                                        if st_cur is not None:
                                            st_cur.c2s_partial_buf = bytearray(new_partial)
                                            st_cur.c2s_expected_rem = new_rem
                                    new_payload = bytes(out_buf)
                                if len(new_payload) == len(payload):
                                    now_done = time.monotonic()
                                    with self._lock:
                                        st_cur = self._streams.get(conn_key) if conn_key is not None else self._stream
                                        if st_cur is not None:
                                            st_cur.rewritten_by_seq[orig_tcp_seq] = new_payload
                                            st_cur.signed_cache[(orig_tcp_seq, raw_orig_payload)] = new_payload
                                        self._recent_signed_by_raw[raw_orig_payload] = (now_done, new_payload)
                                        stale_raw = [
                                            k for k, (ts, _) in self._recent_signed_by_raw.items()
                                            if (now_done - ts) > 1.5
                                        ]
                                        for k in stale_raw:
                                            del self._recent_signed_by_raw[k]
                                    if new_payload != payload:
                                        pkt.payload = new_payload
                                        payload = new_payload
                                        modified = True
                        except Exception as exc:
                            print(f"[PacketRelay] ERRO _rewrite_loop (re-assinar {len(payload)}B): {exc}", flush=True)

                    if not drop_unsigned:
                        with self._lock:
                            st_send = self._streams.get(conn_key) if conn_key is not None else self._stream
                            if st_send is not None and orig_tcp_seq is not None and pkt.tcp is not None:
                                mapped_seq = st_send.sent_seq_by_orig.get(orig_tcp_seq)
                                if mapped_seq is None:
                                    mapped_seq = (orig_tcp_seq + st_send.seq_delta) & 0xFFFFFFFF
                                    st_send.sent_seq_by_orig[orig_tcp_seq] = mapped_seq
                                if pkt.tcp.seq_num != mapped_seq:
                                    pkt.tcp.seq_num = mapped_seq
                                    modified = True
                            try:
                                if modified or do_rewrite or retransmit_cached:
                                    pkt.recalculate_checksums()
                                send_div.send(pkt)
                                sent = True
                            except Exception as exc:
                                if not self._stop_event.is_set():
                                    print(f"[PacketRelay] ERRO _rewrite_loop (envio C->S): {exc}", flush=True)
                                try:
                                    pkt.recalculate_checksums()
                                    fallback_div = self._divert or send_div
                                    fallback_div.send(pkt)
                                    sent = True
                                except Exception as exc2:
                                    if not self._stop_event.is_set():
                                        print(f"[PacketRelay] ERRO _rewrite_loop (fallback envio C->S): {exc2}", flush=True)

                if sent and do_rewrite and payload:
                    self._log_dialog_c2s(payload)
                    if self._on_c2s_packet is not None:
                        try:
                            self._on_c2s_packet(payload)
                        except Exception:
                            pass
                    if self._on_packet is not None:
                        try:
                            self._on_packet("C->S", payload, stream_from_syn)
                        except Exception:
                            pass
            except Exception as exc:
                if not self._stop_event.is_set():
                    print(f"[PacketRelay] ERRO _rewrite_loop: {exc}", flush=True)
            finally:
                if orig_tcp_seq_item is not None or raw_orig_item is not None:
                    with self._lock:
                        if orig_tcp_seq_item is not None:
                            self._inflight_cs_seqs.discard(orig_tcp_seq_item)
                        if raw_orig_item is not None:
                            self._inflight_cs_raw.discard(raw_orig_item)
                self._rewrite_queue.task_done()

    def _log_dialog_c2s(self, payload: bytes) -> None:
        """Registra pacotes C->S de diálogo/Kafra com nome legível e bytes exatos."""
        if not payload or len(payload) < 2:
            return
        frames = _slice_ro_frames(payload, self._get_c2s_lengths(), is_c2s=True)
        for frame in frames:
            if len(frame) < 2:
                continue
            op = struct.unpack_from("<H", frame, 0)[0]
            if op not in self._DIALOG_C2S_DESCS and self._seed32 is not None:
                try:
                    _t, _s, dec = RagnarokPacketCodec(self._seed32).encode(frame)
                    if len(dec) >= 2:
                        dec_op = struct.unpack_from("<H", dec, 0)[0]
                        if dec_op in self._DIALOG_C2S_DESCS:
                            op = dec_op
                except Exception:
                    pass
            info = self._DIALOG_C2S_DESCS.get(op)
            if info is not None:
                name, desc = info
                print(
                    f"[TCP C->S] 0x{op:04X} ({len(frame)}B) | {name} — {desc} | "
                    f"Hex: {frame.hex(' ').upper()}",
                    flush=True,
                )

    _NATIVE_ACTION_OPCODES = frozenset((0x035F, 0x0437, 0x00A7))

    def _contains_native_action_opcode(self, payload: bytes) -> bool:
        """Retorna True se o payload C->S nativo contiver movimento/ação (0x035F, 0x0360, 0x00A7)."""
        if not payload or len(payload) < 2:
            return False
        for frame in _slice_ro_frames(payload, self._get_c2s_lengths(), is_c2s=True):
            if len(frame) < 2:
                continue
            op = struct.unpack_from("<H", frame, 0)[0]
            if op in self._NATIVE_ACTION_OPCODES:
                return True
            if self._seed32 is not None:
                try:
                    _t, _s, dec = RagnarokPacketCodec(self._seed32).encode(frame)
                    if len(dec) >= 2 and struct.unpack_from("<H", dec, 0)[0] in self._NATIVE_ACTION_OPCODES:
                        return True
                except Exception:
                    pass
        return False

    @staticmethod
    def _conn_key(pkt, tcp, is_outbound: bool) -> tuple[str, int, str, int]:
        if is_outbound:
            return (str(pkt.src_addr), int(tcp.src_port), str(pkt.dst_addr), int(tcp.dst_port))
        return (str(pkt.dst_addr), int(tcp.dst_port), str(pkt.src_addr), int(tcp.src_port))

    def _handle_packet(self, w, pkt) -> None:
        tcp = pkt.tcp
        if tcp is None:
            w.send(pkt)
            return

        payload = bytes(pkt.payload) if pkt.payload else b""
        now = time.monotonic()
        modified = False
        should_rewrite = False
        fast_forward_raw = False
        drop_duplicate_inflight = False

        drain_forward = False
        drain_modified = False
        with self._lock:
            cur_port = self._port
            if tcp.dst_port != cur_port and tcp.src_port != cur_port:
                if tcp.dst_port in self._draining_ports or tcp.src_port in self._draining_ports:
                    is_drain_out = tcp.dst_port in self._draining_ports
                    drain_port = int(tcp.dst_port if is_drain_out else tcp.src_port)
                    drain_key = self._conn_key(pkt, tcp, is_drain_out)
                    dst = self._streams.get(drain_key)
                    if dst is not None:
                        if is_drain_out:
                            if dst.seq_delta:
                                tcp.seq_num = (tcp.seq_num + dst.seq_delta) & 0xFFFFFFFF
                                drain_modified = True
                            if dst.ack_delta:
                                tcp.ack_num = (tcp.ack_num + dst.ack_delta) & 0xFFFFFFFF
                                drain_modified = True
                        else:
                            if dst.seq_delta:
                                tcp.ack_num = (tcp.ack_num - dst.seq_delta) & 0xFFFFFFFF
                                drain_modified = True
                            if dst.ack_delta:
                                tcp.seq_num = (tcp.seq_num - dst.ack_delta) & 0xFFFFFFFF
                                drain_modified = True
                    if tcp.fin or tcp.rst:
                        self._streams.pop(drain_key, None)
                        if not any(k[1] == drain_port or k[3] == drain_port for k in self._streams):
                            self._draining_ports.discard(drain_port)
                    drain_forward = True
                elif (
                    tcp.syn
                    and not tcp.ack
                    and tcp.dst_port not in (443, 4500, 6121, 6900)
                    and self._map_loading
                    and self._is_port_owned_by_target_pid(int(tcp.src_port), force_refresh=True)
                ):
                    if cur_port > 0 and cur_port != int(tcp.dst_port):
                        self._draining_ports.add(cur_port)
                    self._port = int(tcp.dst_port)
                    cur_port = self._port
                    self._reset_active_session_locked(clear_non_draining=True)
                    self._notify_session_reset("nova_conexao_tcp")
                else:
                    w.send(pkt)
                    return
        if drain_forward:
            if drain_modified:
                pkt.recalculate_checksums()
            w.send(pkt)
            return

        session_reset_reason: str | None = None
        with self._lock:
            cur_port = self._port
            is_outbound_hint = (tcp.dst_port == cur_port)
            pkt_src_port = int(tcp.src_port) if is_outbound_hint else int(tcp.dst_port)
            active_src = self.active_src_port
            is_new_syn = (len(payload) == 0 and tcp.syn and is_outbound_hint and not tcp.ack)
            if active_src is not None and pkt_src_port == active_src:
                port_ok = True
            else:
                port_ok = self._is_port_owned_by_target_pid(pkt_src_port, force_refresh=is_new_syn)
                if port_ok:
                    self.active_src_port = pkt_src_port
        if not port_ok:
            w.send(pkt)
            return

        new_syn_log: str | None = None
        outbound_sent = False
        c2s_ctx = self._checksum_lock if is_outbound_hint else contextlib.nullcontext()
        with c2s_ctx:
            with self._lock:
                cur_port = self._port
                is_outbound = (tcp.dst_port == cur_port)
                conn_key = self._conn_key(pkt, tcp, is_outbound)
                if self._server_ip is None:
                    self._server_ip = pkt.dst_addr if is_outbound else pkt.src_addr
                if payload:
                    self._last_traffic_at = now
                    if not is_outbound:
                        self._last_sc_at = now
                if self._map_loading:
                    self._is_map_loading_locked(now)
                if len(payload) == 0 and tcp.syn:
                    if is_outbound and not tcp.ack:
                        port_pair = (int(tcp.src_port), int(tcp.dst_port))
                        if conn_key not in self._streams and port_pair not in self._initialized_tcp_pairs:
                            if len(self._initialized_tcp_pairs) >= 64:
                                self._initialized_tcp_pairs.clear()
                            self._initialized_tcp_pairs.add(port_pair)
                            self._reset_active_session_locked(clear_non_draining=True)
                            session_reset_reason = "nova_conexao_tcp"
                            self.active_src_port = int(tcp.src_port)
                            st = TcpStreamState(
                                src_addr=pkt.src_addr,
                                src_port=tcp.src_port,
                                dst_addr=pkt.dst_addr,
                                dst_port=tcp.dst_port,
                                interface=pkt.interface,
                                seq_delta=0,
                                ack_delta=0,
                                next_client_seq=(tcp.seq_num + 1) & 0xFFFFFFFF,
                                next_server_seq=0,
                                last_window=_tcp_window(tcp),
                                from_syn=True,
                                updated_at=now,
                            )
                            self._streams[conn_key] = st
                            self._stream = st
                            new_syn_log = (
                                f"[PacketRelay] Nova conexão TCP PID={self.target_pid or self._ragexe_pid} -> "
                                f"{pkt.dst_addr}:{tcp.dst_port} (src_port={tcp.src_port}); estado resetado."
                            )
                        else:
                            st = self._streams.get(conn_key)
                            if st is not None:
                                st.updated_at = now
                                self._stream = st
                    elif not is_outbound and tcp.ack:
                        st = self._streams.get(conn_key)
                        if st is not None:
                            st.next_server_seq = (tcp.seq_num + 1) & 0xFFFFFFFF
                            st.updated_at = now
                    fast_forward_raw = True
                elif is_outbound:
                    st = self._streams.get(conn_key)
                    if st is None:
                        st = TcpStreamState(
                            src_addr=pkt.src_addr,
                            src_port=tcp.src_port,
                            dst_addr=pkt.dst_addr,
                            dst_port=tcp.dst_port,
                            interface=pkt.interface,
                            next_client_seq=(tcp.seq_num + len(payload)) & 0xFFFFFFFF,
                            next_server_seq=tcp.ack_num,
                            last_window=_tcp_window(tcp),
                            from_syn=False,
                            updated_at=now,
                        )
                        self._streams[conn_key] = st
                        self._stream = st
                        if payload and not tcp.syn:
                            st.native_c2s_count += 1
                            self._last_client_c2s_ts = time.monotonic()
                            self._client_input_seq += 1
                            if self._awaiting_09d0 and len(payload) >= 2:
                                for c2s_f in _slice_ro_frames(payload, self._get_c2s_lengths(), is_c2s=True):
                                    if len(c2s_f) >= 2 and struct.unpack_from("<H", c2s_f, 0)[0] == 0x09D0:
                                        self._awaiting_09d0 = False
                                        break
                            if self._contains_native_action_opcode(payload):
                                self._native_action_seq += 1
                                self._abort_pending_inject = True
                        if (
                            self.injected_packets_since_connect > 0
                            and payload
                            and len(payload) >= 3
                            and not tcp.syn
                        ):
                            orig_tcp_seq = tcp.seq_num & 0xFFFFFFFF
                            st.sent_seq_by_orig[orig_tcp_seq] = orig_tcp_seq
                            if self._rewrite_thread is None or not self._rewrite_thread.is_alive():
                                self._rewrite_thread = threading.Thread(
                                    target=self._rewrite_loop, name="PacketRelayRewrite", daemon=True
                                )
                                self._rewrite_thread.start()
                            self._inflight_cs_seqs.add(orig_tcp_seq)
                            self._inflight_cs_raw.add(payload)
                            should_rewrite = True
                            self._rewrite_queue.put(
                                (w, pkt, payload, bool(st.from_syn), True, modified, orig_tcp_seq, conn_key)
                            )
                    else:
                        self._stream = st
                        st.interface = pkt.interface
                        st.last_window = _tcp_window(tcp)
                        st.updated_at = now
                        if payload and not tcp.syn:
                            st.native_c2s_count += 1
                            self._last_client_c2s_ts = time.monotonic()
                            self._client_input_seq += 1
                            if self._awaiting_09d0 and len(payload) >= 2:
                                for c2s_f in _slice_ro_frames(payload, self._get_c2s_lengths(), is_c2s=True):
                                    if len(c2s_f) >= 2 and struct.unpack_from("<H", c2s_f, 0)[0] == 0x09D0:
                                        self._awaiting_09d0 = False
                                        break
                            if self._contains_native_action_opcode(payload):
                                self._native_action_seq += 1
                                self._abort_pending_inject = True
                        orig_tcp_seq = tcp.seq_num & 0xFFFFFFFF
                        step = len(payload) + (1 if tcp.fin else 0)
                        new_next = (tcp.seq_num + step) & 0xFFFFFFFF
                        if ((new_next - st.next_client_seq) & 0xFFFFFFFF) < 0x80000000:
                            st.next_client_seq = new_next
                        mapped_seq = st.sent_seq_by_orig.get(orig_tcp_seq) if step > 0 else None
                        if mapped_seq is not None:
                            if tcp.seq_num != mapped_seq:
                                tcp.seq_num = mapped_seq
                                modified = True
                        elif st.seq_delta:
                            tcp.seq_num = (orig_tcp_seq + st.seq_delta) & 0xFFFFFFFF
                            if step > 0:
                                st.sent_seq_by_orig[orig_tcp_seq] = tcp.seq_num
                            modified = True
                        elif step > 0:
                            st.sent_seq_by_orig[orig_tcp_seq] = orig_tcp_seq
                        if len(st.sent_seq_by_orig) > 1024:
                            st.sent_seq_by_orig.pop(next(iter(st.sent_seq_by_orig)))
                        if st.ack_delta:
                            tcp.ack_num = (tcp.ack_num + st.ack_delta) & 0xFFFFFFFF
                            modified = True
                        # Pass-through puro quando injected_packets_since_connect == 0.
                        # Assim que injected_packets_since_connect > 0, TODO segmento C->S do Ragexe.exe
                        # (incluindo CZ_GAMEGUARD_RES 0x09D0, 0x035F/0x0437 manuais, keepalive 0x0360)
                        # DEVE ser fatiado, passo-a-passo no ThemidaSendEmulator e re-assinado antes do envio.
                        if (
                            self.injected_packets_since_connect > 0
                            and payload
                            and len(payload) >= 3
                            and not tcp.syn
                        ):
                            if self._rewrite_thread is None or not self._rewrite_thread.is_alive():
                                self._rewrite_thread = threading.Thread(
                                    target=self._rewrite_loop, name="PacketRelayRewrite", daemon=True
                                )
                                self._rewrite_thread.start()
                            stale_raw = [
                                k for k, (ts, _) in self._recent_signed_by_raw.items()
                                if (now - ts) > 1.5
                            ]
                            for k in stale_raw:
                                del self._recent_signed_by_raw[k]
                            cached_signed = st.signed_cache.get((orig_tcp_seq, payload))
                            if cached_signed is None:
                                cached_signed = _lookup_cached_rewrite(
                                    st.rewritten_by_seq, orig_tcp_seq, len(payload)
                                )
                            if cached_signed is not None and len(cached_signed) == len(payload):
                                if cached_signed != payload:
                                    pkt.payload = cached_signed
                                    payload = cached_signed
                                    modified = True
                            elif orig_tcp_seq in self._inflight_cs_seqs:
                                drop_duplicate_inflight = True
                            else:
                                self._inflight_cs_seqs.add(orig_tcp_seq)
                                self._inflight_cs_raw.add(payload)
                                should_rewrite = True
                                self._rewrite_queue.put(
                                    (w, pkt, payload, bool(st.from_syn), True, modified, orig_tcp_seq, conn_key)
                                )
                    if (tcp.fin or tcp.rst) and not should_rewrite:
                        self._streams.pop(conn_key, None)
                        if self._stream is st:
                            self._stream = None
                else:
                    st = self._streams.get(conn_key)
                    step = len(payload) + (1 if tcp.syn or tcp.fin else 0)
                    if st is None and not tcp.syn:
                        st = TcpStreamState(
                            src_addr=pkt.dst_addr,
                            src_port=tcp.dst_port,
                            dst_addr=pkt.src_addr,
                            dst_port=tcp.src_port,
                            interface=pkt.interface,
                            next_client_seq=tcp.ack_num,
                            next_server_seq=(tcp.seq_num + step) & 0xFFFFFFFF,
                            last_window=65535,
                            updated_at=now,
                        )
                        self._streams[conn_key] = st
                        self._stream = st
                    elif st is not None:
                        self._stream = st
                        st.updated_at = now
                        new_srv_next = (tcp.seq_num + step) & 0xFFFFFFFF
                        if ((new_srv_next - st.next_server_seq) & 0xFFFFFFFF) < 0x80000000:
                            st.next_server_seq = new_srv_next
                        if st.seq_delta:
                            tcp.ack_num = (tcp.ack_num - st.seq_delta) & 0xFFFFFFFF
                            modified = True
                        if st.ack_delta:
                            tcp.seq_num = (tcp.seq_num - st.ack_delta) & 0xFFFFFFFF
                            modified = True
                        if st.rewritten_by_seq:
                            client_ack = tcp.ack_num & 0xFFFFFFFF
                            acked_seqs = [
                                seq
                                for seq, cached in st.rewritten_by_seq.items()
                                if ((client_ack - ((seq + len(cached)) & 0xFFFFFFFF)) & 0xFFFFFFFF) < 0x80000000
                            ]
                            for seq in acked_seqs:
                                del st.rewritten_by_seq[seq]
                        if st.signed_cache:
                            client_ack = tcp.ack_num & 0xFFFFFFFF
                            acked_keys = [
                                key
                                for key, cached in st.signed_cache.items()
                                if ((client_ack - ((key[0] + len(cached)) & 0xFFFFFFFF)) & 0xFFFFFFFF) < 0x80000000
                            ]
                            for key in acked_keys:
                                del st.signed_cache[key]
                    if tcp.fin or tcp.rst:
                        reason = "RST" if tcp.rst else "EOF"
                        print(
                            f"[PacketRelay] Conexão encerrada pelo servidor ({reason}) porta={self._port}",
                            flush=True,
                        )
                        was_active = (self._stream is st) or not (
                            int(tcp.src_port) in self._draining_ports
                            or int(tcp.dst_port) in self._draining_ports
                        )
                        self._streams.pop(conn_key, None)
                        if self._stream is st:
                            self._stream = None
                        if was_active:
                            self.session_epoch += 1
                            session_reset_reason = f"disconnect_{'rst' if tcp.rst else 'eof'}"
                        if self._passthrough_only and not self._streams and not self._draining_ports:
                            self._stop_event.set()
                active_st = self._streams.get(conn_key)
                stream_from_syn = bool(active_st.from_syn) if active_st is not None else False

            if is_outbound_hint and is_outbound and not fast_forward_raw and not should_rewrite and not drop_duplicate_inflight:
                if modified:
                    pkt.recalculate_checksums()
                w.send(pkt)
                outbound_sent = True

        if is_outbound_hint and is_outbound and outbound_sent and payload and not tcp.syn and not self._state_dirty:
            try:
                self._engine.sync_passive()
            except Exception:
                pass

        if session_reset_reason is not None:
            self._notify_session_reset(session_reset_reason)

        if new_syn_log is not None:
            print(new_syn_log, flush=True)

        if fast_forward_raw:
            w.send(pkt)
            return

        if should_rewrite:
            return

        pending_switch: tuple[str, int] | None = None
        if payload and not is_outbound and len(payload) >= 2:
            sc_frames = _slice_ro_frames(payload, self._get_c2s_lengths(), is_c2s=False)
            for frame in sc_frames:
                if len(frame) < 2:
                    continue
                sc_op = struct.unpack_from("<H", frame, 0)[0]
                if sc_op not in self._ACTIVE_WORLD_SC_OPCODES and len(frame) >= 6:
                    alt_op = struct.unpack_from("<H", frame, 4)[0]
                    if alt_op in (0x0283, 0x02EB, 0x0A18, 0x0073):
                        sc_op = alt_op
                if sc_op == 0x09CF:
                    with self._lock:
                        self._last_09cf_at = time.monotonic()
                        self._awaiting_09d0 = True
                if sc_op == 0x0BC7:
                    # Kick do servidor — para qualquer injeção e marca sessão como desconectada até novo login/mapa
                    with self._lock:
                        self._disconnected = True
                        self._bot_suspended_until = float("inf")
                        self._abort_pending_inject = True
                        self._walk_last_cell = None
                        self._injected_offset = 0
                        self._injected_seq_offset = 0
                        self.injected_packets_since_connect = 0
                        self._awaiting_09d0 = False
                        self._state_dirty = False
                        self._emulator_needs_resync = False
                        self.session_epoch += 1
                    print(
                        "[PacketRelay] 0x0BC7 ZC_NOTIFY_BAN — sessão marcada como desconectada; "
                        "injeções interrompidas até novo login/mapa.",
                        flush=True,
                    )
                    self._notify_session_reset("0x0BC7")
                if sc_op == 0x00B3:
                    with self._lock:
                        self.injected_packets_since_connect = 0
                        self._state_dirty = False
                        self._emulator_needs_resync = False
                        self._post_teleport_grace_until = max(self._post_teleport_grace_until, time.monotonic() + 0.85)
                        if self._stream is not None:
                            self._stream.injected_count = 0
                        if len(frame) < 3 or frame[2] == 0:
                            self.session_epoch += 1
                    if len(frame) < 3 or frame[2] == 0:
                        self._notify_session_reset("0x00B3")
                if sc_op in (0x0091, 0x0AC5, 0x0AC7, 0x0092):
                    if sc_op == 0x0091 and self.injected_packets_since_connect > 0:
                        self._emulator_needs_resync = True
                    self.begin_map_loading()
                    if sc_op in (0x0091, 0x0AC7, 0x0092):
                        with self._lock:
                            self.session_epoch += 1
                        self._notify_session_reset(f"0x{sc_op:04X}")
                    if sc_op != 0x0091:
                        target = _extract_server_move_target(frame)
                        if target is not None:
                            pending_switch = target
                            op_name = "HC_NOTIFY_ZONESVR" if sc_op == 0x0AC5 else "ZC_NPCACK_SERVERMOVE"
                            print(
                                f"[PacketRelay] 0x{sc_op:04X} ({op_name}) -> "
                                f"{target[0] or self._server_ip}:{target[1]}",
                                flush=True,
                            )
                elif sc_op in (0x0283, 0x02EB, 0x0A18, 0x0073):
                    if self._map_loading:
                        self.on_map_accept()
                elif sc_op in (0x023C, 0x00F2):
                    if sc_op == 0x023C and (len(frame) < 6 or struct.unpack_from("<H", frame, 4)[0] != 0):
                        # PIN incorreto/falha: descarta pendente para não cachear hash inválido
                        self._pending_storage_pin_32 = None
                    elif self._pending_storage_pin_32 is not None and len(self._pending_storage_pin_32) == 32:
                        self._cached_storage_pin_32 = self._pending_storage_pin_32
                        self._pending_storage_pin_32 = None
                        pin_hex = self._cached_storage_pin_32.hex()
                        print(f"[PacketRelay] 0x023B hash capturado e validado ({pin_hex[:12]}...).", flush=True)
                        cb = self._on_storage_pin_cached
                        if callable(cb):
                            try:
                                cb(self._kafra_pin, pin_hex)
                            except Exception:
                                pass
                elif self._map_loading and sc_op in self._ACTIVE_WORLD_SC_OPCODES:
                    self.on_world_activity(sc_op)

        if pending_switch is not None:
            if modified:
                pkt.recalculate_checksums()
            new_ip, new_port = pending_switch
            need_reopen = self.set_target_port(
                new_port, server_ip=new_ip or None, defer_reopen=True, reset_engine=False
            )
            w.send(pkt)
            if need_reopen:
                div = self._divert
                if div is not None:
                    try:
                        div.close()
                    except Exception:
                        pass
            if self._on_packet is not None:
                try:
                    self._on_packet("S->C", payload, stream_from_syn)
                except Exception:
                    pass
            return

        if not outbound_sent and not should_rewrite and not drop_duplicate_inflight:
            if modified:
                pkt.recalculate_checksums()
            w.send(pkt)
        if payload:
            if is_outbound and not outbound_sent and not tcp.syn:
                if not self._state_dirty:
                    try:
                        with self._checksum_lock:
                            if not self._state_dirty:
                                self._engine.sync_passive()
                    except Exception:
                        pass
            if is_outbound and (self._map_loading or self._emulator_needs_resync):
                is_actor_init = False
                if len(payload) >= 2 and struct.unpack_from("<H", payload, 0)[0] == 0x007D:
                    is_actor_init = True
                elif self._seed32 is not None and len(payload) >= 2:
                    try:
                        _t, _s, dec = RagnarokPacketCodec(self._seed32).encode(payload[:3])
                        if len(dec) >= 2 and struct.unpack_from("<H", dec, 0)[0] == 0x007D:
                            is_actor_init = True
                    except Exception:
                        pass
                if not is_actor_init and self._map_loading and len(payload) in (2, 3) and not tcp.syn and not tcp.fin:
                    if self._seen_accept or self._last_sc_at > self._map_loading_started_at:
                        is_actor_init = True
                if is_actor_init:
                    if self._emulator_needs_resync:
                        try:
                            with self._checksum_lock:
                                self._engine.reset()
                            self._emulator_needs_resync = False
                            print("[PacketRelay] ThemidaSendEmulator ressincronizado pós-0x0091/0x007D.", flush=True)
                        except Exception as exc:
                            print(
                                f"[PacketRelay] ERRO ao ressincronizar ThemidaSendEmulator pós-0x0091/0x007D: {exc}",
                                flush=True,
                            )
                    self.on_client_actor_init()
            if is_outbound:
                if len(payload) >= 36:
                    c2s_op = struct.unpack_from("<H", payload, 0)[0]
                    if c2s_op == 0x023B:
                        self._pending_storage_pin_32 = bytes(payload[4:36])
                elif len(payload) >= 2:
                    c2s_op = struct.unpack_from("<H", payload, 0)[0]
                    if c2s_op in (0x00A7, 0x0439):
                        self._teleport_pending_until = max(self._teleport_pending_until, time.monotonic() + 2.5)
                    elif c2s_op == 0x0438 and len(payload) >= 6:
                        sk_id = struct.unpack_from("<H", payload, 4)[0]
                        if sk_id == 26:
                            self._teleport_pending_until = max(self._teleport_pending_until, time.monotonic() + 2.5)
                self._log_dialog_c2s(payload)
            if is_outbound and self._on_c2s_packet is not None:
                try:
                    self._on_c2s_packet(payload)
                except Exception:
                    pass
            if self._on_packet is not None:
                try:
                    self._on_packet("C->S" if is_outbound else "S->C", payload, stream_from_syn)
                except Exception:
                    pass

    _VERIFIED_C2S_BODY_LENGTHS: dict[int, int] = {
        0x035F: 5,   # CZ_REQUEST_MOVE2 (6B no fio com 1B checksum)
        0x0437: 7,   # CZ_REQUEST_ACT2 (8B no fio com 1B checksum)
        0x0362: 6,   # CZ_ITEM_PICKUP2 (7B no fio com 1B checksum)
        0x00B2: 3,   # CZ_RESTART (4B no fio)
        0x0438: 10,  # CZ_USE_SKILL2 (11B no fio)
        0x0366: 10,  # CZ_USE_SKILL_TOGROUND (11B no fio)
        0x0439: 8,   # CZ_USE_ITEM (9B no fio)
        0x0090: 7,   # CZ_CONTACTNPC (8B no fio)
        0x00B9: 6,   # CZ_REQ_NEXT_SCRIPT (7B no fio)
        0x00B8: 7,   # CZ_CHOOSE_MENU (8B no fio)
        0x0146: 6,   # CZ_CLOSE_DIALOG (7B no fio)
        0x0364: 8,   # CZ_MOVE_ITEM_FROM_BODY_TO_STORE (9B no fio)
        0x023B: 36,  # CZ_ACK_STORE_PASSWORD (37B no fio)
        0x00F7: 2,   # CZ_CLOSE_STORE (3B no fio)
        0x00A7: 8,   # CZ_USE_ITEM (LATAM: 9B no fio)
        0x0AF4: 11,  # CZ_USE_SKILL_TOGROUND2 (LATAM: 12B no fio)
        0x0436: 23,  # CZ_ENTER2 (24B no fio)
    }

    def is_client_input_active(self, window_s: float | None = None) -> bool:
        """Retorna True se o Ragexe.exe enviou um pacote C->S real recentemente (janela padrão 350 ms)."""
        w = self._client_input_quiet_s if window_s is None else float(window_s)
        return (time.monotonic() - self._last_client_c2s_ts) < w

    def _send_wire_c2s(
        self,
        wire_payload: bytes,
        *,
        use_checksum_engine: bool = False,
        skip_xor: bool = False,
        bypass_cooldown: bool = False,
    ) -> bool:
        if pydivert is None or not wire_payload or self._stopping or self._passthrough_only:
            return False
        if use_checksum_engine and not skip_xor:
            if len(wire_payload) < 2:
                return False
            op_chk = struct.unpack_from("<H", wire_payload, 0)[0]
            expected_len = self._VERIFIED_C2S_BODY_LENGTHS.get(op_chk)
            if expected_len is None or len(wire_payload) != expected_len:
                print(
                    f"[PacketRelay] Abortando inject_c2s: opcode/tamanho não verificado "
                    f"op=0x{op_chk:04X} len={len(wire_payload)} (esperado={expected_len}).",
                    flush=True,
                )
                return False
        if self._disconnected or self._bot_paused or self.is_bot_suspended or self.is_client_input_active():
            return False
        start_input_seq = self._client_input_seq
        start_native_action_seq = self._native_action_seq
        self._abort_pending_inject = False
        while True:
            wait_s = 0.250 - (time.monotonic() - self._last_inject_ts)
            if wait_s <= 0.0:
                break
            time.sleep(min(wait_s, 0.250))
            if (
                self._stopping
                or self._disconnected
                or self._bot_paused
                or self.is_bot_suspended
                or self.is_client_input_active()
                or self._client_input_seq != start_input_seq
                or self._abort_pending_inject
                or self._native_action_seq != start_native_action_seq
            ):
                return False
        if self._rewrite_thread is not None and self._rewrite_thread.is_alive():
            self._rewrite_queue.join()
        if (
            self._disconnected
            or self._bot_paused
            or self.is_bot_suspended
            or self.is_client_input_active()
            or self._client_input_seq != start_input_seq
            or self._abort_pending_inject
            or self._native_action_seq != start_native_action_seq
        ):
            return False
        with self._checksum_lock:
            with self._lock:
                st = self._stream
                div = self._divert
                if not self._running or self._passthrough_only or div is None or st is None:
                    return False
                if st.native_c2s_count < 1:
                    return False
                if not st.from_syn and st.native_c2s_count < self._min_native_c2s_for_attach:
                    return False
                if not self._engine.is_calibrated():
                    print(
                        "[PacketRelay] Abortando inject_c2s: engine de checksum não calibrado.",
                        flush=True,
                    )
                    return False
                if self._port in (4500, 6121, 6900):
                    return False
                if self._is_map_loading_locked():
                    return False
                now_inj = time.monotonic()
                if now_inj < self._post_teleport_grace_until or now_inj < self._teleport_pending_until:
                    return False
                if self._disconnected or self._bot_paused or now_inj < self._bot_suspended_until:
                    return False
                if (
                    self._client_input_seq != start_input_seq
                    or self._abort_pending_inject
                    or self._native_action_seq != start_native_action_seq
                    or not self._rewrite_queue.empty()
                ):
                    return False
                # Safety gate: nunca injeta C->S enquanto o usuário envia pacotes reais (pausa de 350 ms)
                if (now_inj - self._last_client_c2s_ts) < self._client_input_quiet_s:
                    return False
                walk_cell: tuple[int, int] | None = None
                is_walk_op = len(wire_payload) >= 5 and struct.unpack_from("<H", wire_payload, 0)[0] == 0x035F
                if is_walk_op:
                    b0, b1, b2 = wire_payload[2], wire_payload[3], wire_payload[4]
                    walk_cell = ((b0 << 2) | (b1 >> 6), ((b1 & 0x3F) << 4) | (b2 >> 4))
                    if self._walk_last_cell == walk_cell:
                        return False
                min_inject_gap = 0.250
                if (now_inj - self._last_inject_ts) < min_inject_gap:
                    return False
                if use_checksum_engine:
                    if not self._engine.is_calibrated():
                        print(
                            "[PacketRelay] Abortando inject_c2s: engine de checksum não calibrado.",
                            flush=True,
                        )
                        return False
                    try:
                        payload = self._engine.append_checksum(
                            wire_payload,
                            {
                                "stream": st,
                                "counter": st.packet_counter + 1,
                                "native_c2s_count": st.native_c2s_count,
                                "injected_packets_since_connect": self.injected_packets_since_connect,
                                "skip_xor": skip_xor,
                                "commit_state": True,
                                "force_refresh": (self._injected_offset == 0),
                            },
                        )
                    except Exception as exc:
                        print(
                            f"[PacketRelay] Abortando inject_c2s: falha ao calcular checksum ({exc}).",
                            flush=True,
                        )
                        if self._find_active_ragexe_map_socket() is None:
                            self._disconnected = True
                            print("[PacketRelay] Socket do Ragexe.exe desconectado detectado; interrompendo injeções.", flush=True)
                        return False
                    if not isinstance(payload, (bytes, bytearray)) or len(payload) != len(wire_payload) + 1:
                        got_desc = (
                            f"{len(payload)}B"
                            if isinstance(payload, (bytes, bytearray))
                            else type(payload).__name__
                        )
                        print(
                            f"[PacketRelay] Abortando inject_c2s: checksum inválido "
                            f"(esperado {len(wire_payload) + 1}B, obtido {got_desc}).",
                            flush=True,
                        )
                        if self._find_active_ragexe_map_socket() is None:
                            self._disconnected = True
                            print("[PacketRelay] Socket do Ragexe.exe desconectado detectado; interrompendo injeções.", flush=True)
                        return False
                    payload = bytes(payload)
                    st.packet_counter += 1
                    self._injected_offset += 1
                    self._injected_seq_offset += 1
                    self._state_dirty = True
                else:
                    payload = bytes(wire_payload)

                if len(payload) >= 2:
                    op = struct.unpack_from("<H", payload, 0)[0]
                    print(
                        f"[PacketRelay] inject C->S op=0x{op:04X} len={len(payload)} hex={payload.hex()}",
                        flush=True,
                    )

                seq = (st.next_client_seq + st.seq_delta) & 0xFFFFFFFF
                ack = (st.next_server_seq + st.ack_delta) & 0xFFFFFFFF

                ip_id = self._ip_id_counter
                self._ip_id_counter = (self._ip_id_counter % 0xFFFF) + 1

                # Constrói pacote IPv4/TCP sintético C->S
                ip_hdr = struct.pack(
                    "!BBHHHBBH4s4s",
                    0x45, 0, 40 + len(payload), ip_id, 0x4000, 64, 6, 0,
                    _ipv4_bytes(st.src_addr), _ipv4_bytes(st.dst_addr),
                )
                tcp_hdr = struct.pack(
                    "!HHIIBBHHH",
                    st.src_port, st.dst_port, seq, ack,
                    0x50, 0x18, st.last_window or 65535, 0, 0,
                )
                raw_pkt = ip_hdr + tcp_hdr + payload
                pkt = pydivert.Packet(raw_pkt, st.interface, pydivert.Direction.OUTBOUND)
                pkt.recalculate_checksums()
                st.seq_delta = (st.seq_delta + len(payload)) & 0xFFFFFFFF
                st.injected_count += 1
                self.injected_packets_since_connect += 1
                div.send(pkt)
                done_inj = time.monotonic()
                self._last_inject_ts = done_inj
                if walk_cell is not None:
                    self._walk_last_cell = walk_cell
                    self._walk_last_ts = done_inj
                return True

    def _inject_c2s(self, body_without_trailer: bytes) -> bool:
        return self._send_wire_c2s(body_without_trailer, use_checksum_engine=True)

    def send_client_packet(
        self,
        raw_payload: bytes,
        *,
        seed32: int | None = None,
        encode: bool = False,
        append_checksum: bool | None = None,
        bypass_cooldown: bool = False,
    ) -> bool:
        """Prepara (em claro por padrao, ou LCG+XOR se encode=True) e injeta um pacote C->S no fluxo TCP ativo."""
        payload = bytes(raw_payload)
        if not payload:
            raise ValueError("raw_payload nao pode ser vazio")
        if encode:
            active_seed = self._seed32 if seed32 is None else (int(seed32) & 0xFFFFFFFF)
            if active_seed is None:
                raise ValueError("seed32 (m_obfKey_lo) obrigatoria para codificar pacote C->S")
            _tag, _slot, payload = RagnarokPacketCodec(active_seed).encode(payload)
        use_chk = True if append_checksum is None else bool(append_checksum)
        return self._send_wire_c2s(
            payload,
            use_checksum_engine=use_chk,
            skip_xor=bool(encode),
            bypass_cooldown=bool(bypass_cooldown),
        )

    def walk(self, x: int, y: int, *, seed32: int | None = None, encode: bool = False) -> bool:
        """Injeta movimento CZ_REQUEST_MOVE2 (0x035F) no fluxo TCP C->S.

        Flood-guard: recusa re-envio do mesmo (x, y) dentro de 2 s e bloqueia
        envios enquanto o bot estiver suspenso por 0x0BC7.
        """
        now = time.monotonic()
        if self._bot_paused or now < self._bot_suspended_until or now < self._teleport_pending_until or now < self._post_teleport_grace_until:
            return False
        cell = (int(x), int(y))
        if self._walk_c2s_last_cell == cell and (now - self._walk_c2s_last_ts) < 0.4:
            return False
        if self._walk_last_cell == cell:
            return False
        self._walk_c2s_last_cell = cell
        self._walk_c2s_last_ts = now
        ok = self.send_client_packet(
            RagnarokPacketCodec.pack_walk(x, y), seed32=seed32, encode=encode
        )
        if ok:
            self._walk_last_cell = cell
            self._walk_last_ts = now
        return ok

    def respawn(self, restart_type: int = 0, *, seed32: int | None = None, encode: bool = False) -> bool:
        """Injeta CZ_RESTART (0x00B2) no fluxo TCP C->S (0=ponto de retorno, 1=seleção de char)."""
        return self.send_client_packet(
            struct.pack("<HB", 0x00B2, int(restart_type) & 0xFF),
            seed32=seed32,
            encode=encode,
        )

    def attack(
        self,
        target_id: int,
        continuous: bool = True,
        *,
        action_type: int | None = None,
        seed32: int | None = None,
        encode: bool = False,
        bypass_cooldown: bool | None = None,
    ) -> bool:
        """Injeta acao/ataque CZ_REQUEST_ACT2 (0x0437) no fluxo TCP C->S."""
        act = (0x07 if continuous else 0x00) if action_type is None else (int(action_type) & 0xFF)
        bp = bool(continuous) if bypass_cooldown is None else bool(bypass_cooldown)
        return self.send_client_packet(
            RagnarokPacketCodec.pack_action(target_id, act),
            seed32=seed32,
            encode=encode,
            bypass_cooldown=bp,
        )

    def sit(self, player_aid: int | None = None, *, seed32: int | None = None, encode: bool = False) -> bool:
        """Injeta acao sentar CZ_REQUEST_ACT2 (0x0437, action=0x02, target_id=0) no fluxo TCP C->S."""
        target_id = 0 if player_aid is None else (int(player_aid) & 0xFFFFFFFF)
        return self.send_client_packet(
            struct.pack("<HIB", 0x0437, target_id, 0x02), seed32=seed32, encode=encode
        )

    def stand(self, player_aid: int | None = None, *, seed32: int | None = None, encode: bool = False) -> bool:
        """Injeta acao levantar CZ_REQUEST_ACT2 (0x0437, action=0x03, target_id=0) no fluxo TCP C->S."""
        target_id = 0 if player_aid is None else (int(player_aid) & 0xFFFFFFFF)
        return self.send_client_packet(
            struct.pack("<HIB", 0x0437, target_id, 0x03), seed32=seed32, encode=encode
        )

    def contact_npc(
        self, npc_id: int, action: int = 1, *, seed32: int | None = None, encode: bool = False
    ) -> bool:
        """Injeta CZ_CONTACTNPC (0x0090) para interagir com NPC."""
        return self.send_client_packet(
            struct.pack("<HIB", 0x0090, int(npc_id) & 0xFFFFFFFF, int(action) & 0xFF),
            seed32=seed32,
            encode=encode,
        )

    def npc_next(self, npc_id: int, *, seed32: int | None = None, encode: bool = False) -> bool:
        """Injeta CZ_REQ_NEXT_SCRIPT (0x00B9) para avançar diálogo de NPC."""
        return self.send_client_packet(
            struct.pack("<HI", 0x00B9, int(npc_id) & 0xFFFFFFFF),
            seed32=seed32,
            encode=encode,
        )

    def npc_menu(
        self, npc_id: int, choice: int, *, seed32: int | None = None, encode: bool = False
    ) -> bool:
        """Injeta CZ_CHOOSE_MENU (0x00B8) para escolher opção no menu do NPC."""
        return self.send_client_packet(
            struct.pack("<HIB", 0x00B8, int(npc_id) & 0xFFFFFFFF, int(choice) & 0xFF),
            seed32=seed32,
            encode=encode,
        )

    def close_npc(self, npc_id: int, *, seed32: int | None = None, encode: bool = False) -> bool:
        """Injeta CZ_CLOSE_DIALOG (0x0146) para fechar diálogo de NPC."""
        return self.send_client_packet(
            struct.pack("<HI", 0x0146, int(npc_id) & 0xFFFFFFFF),
            seed32=seed32,
            encode=encode,
            bypass_cooldown=True,
        )

    def store_put_item(
        self, inv_index: int, amount: int, *, seed32: int | None = None, encode: bool = False
    ) -> bool:
        """Injeta CZ_MOVE_ITEM_FROM_BODY_TO_STORE (0x0364) para depositar item no armazém."""
        return self.send_client_packet(
            struct.pack("<HHI", 0x0364, int(inv_index) & 0xFFFF, int(amount) & 0xFFFFFFFF),
            seed32=seed32,
            encode=encode,
        )

    def set_kafra_pin(
        self,
        pin: str,
        cached_32_hex: str | None = None,
        on_cached: Callable[[str, str], None] | None = None,
    ) -> None:
        """Configura a senha do armazém (e opcionalmente o payload 32B já validado)."""
        pin_str = str(pin or "").strip()
        if pin_str != self._kafra_pin:
            self._cached_storage_pin_32 = None
        self._kafra_pin = pin_str
        if cached_32_hex is not None:
            hex_clean = str(cached_32_hex).strip()
            if len(hex_clean) == 64:
                try:
                    raw = bytes.fromhex(hex_clean)
                    if len(raw) == 32:
                        self._cached_storage_pin_32 = raw
                except ValueError:
                    pass
            elif hex_clean == "":
                self._cached_storage_pin_32 = None
        if self._cached_storage_pin_32 is None and not self._kafra_pin and cached_32_hex is None:
            self._cached_storage_pin_32 = bytes.fromhex(DEFAULT_KAFRA_PIN_HASH_HEX)
        if on_cached is not None:
            self._on_storage_pin_cached = on_cached

    def send_storage_pin(
        self,
        pin: str | None = None,
        *,
        hash_hex: str | None = None,
        seed32: int | None = None,
        encode: bool = False,
    ) -> bool:
        """Envia CZ_ACK_STORE_PASSWORD (0x023B, 36B + 1B checksum = 37B) para abrir o armazém.

        Usa `hash_hex` (64 chars) ou o hash de 32 bytes capturado do cliente quando
        disponível; caso haja apenas senha em texto sem hash capturado, calcula
        SHA-256 ASCII como tentativa inicial; sem senha nem hash, usa o fallback padrão.
        """
        pin_str = str(pin if pin is not None else self._kafra_pin or "").strip()
        pw32: bytes | None = None
        if hash_hex:
            try:
                raw = bytes.fromhex(str(hash_hex).strip())
                if len(raw) == 32:
                    pw32 = raw
            except ValueError:
                pw32 = None
        if pw32 is None and self._cached_storage_pin_32 is not None and len(self._cached_storage_pin_32) == 32:
            pw32 = self._cached_storage_pin_32
        if pw32 is None:
            if pin_str:
                pw32 = hashlib.sha256(pin_str.encode("ascii", errors="ignore")).digest()
            else:
                pw32 = bytes.fromhex(DEFAULT_KAFRA_PIN_HASH_HEX)
        pkt = struct.pack("<HH", 0x023B, 0x0003) + pw32[:32].ljust(32, b"\x00")
        return self.send_client_packet(pkt, seed32=seed32, encode=encode, bypass_cooldown=True)

    def close_store(self, *, seed32: int | None = None, encode: bool = False) -> bool:
        """Injeta CZ_CLOSE_STORE (0x00F7) para fechar o armazém."""
        return self.send_client_packet(
            struct.pack("<H", 0x00F7),
            seed32=seed32,
            encode=encode,
        )

    def pickup(self, item_id: int, *, seed32: int | None = None, encode: bool = False) -> bool:
        """Injeta coleta CZ_ITEM_PICKUP2 (0x0362) no fluxo TCP C->S."""
        return self.send_client_packet(
            RagnarokPacketCodec.pack_pickup(item_id), seed32=seed32, encode=encode
        )

    def send_move(self, x: int, y: int) -> bool:
        return self._inject_c2s(struct.pack("<H", 0x035F) + pack_ro_coords(x, y, 0))

    def send_attack(self, gid: int, action_type: int = 7) -> bool:
        return self._inject_c2s(struct.pack("<HIB", 0x0437, int(gid) & 0xFFFFFFFF, int(action_type) & 0xFF))

    def send_skill_target(
        self,
        skill_id: int,
        skill_lv: int,
        target_gid: int,
        *,
        seed32: int | None = None,
        encode: bool = False,
    ) -> bool:
        """Injeta CZ_USE_SKILL (0x0438, 10B) no fluxo TCP C->S."""
        pkt = struct.pack(
            "<HHHI",
            0x0438,
            int(skill_lv) & 0xFFFF,
            int(skill_id) & 0xFFFF,
            int(target_gid) & 0xFFFFFFFF,
        )
        if seed32 is not None or encode:
            ok = self.send_client_packet(pkt, seed32=seed32, encode=encode)
        else:
            ok = self._inject_c2s(pkt)
        if ok and int(skill_id) == 26:
            self._teleport_pending_until = max(self._teleport_pending_until, time.monotonic() + 2.0)
        return ok

    def send_skill_ground(
        self,
        skill_id: int,
        skill_lv: int,
        x: int,
        y: int,
        *,
        flag: int = 0,
        seed32: int | None = None,
        encode: bool = False,
    ) -> bool:
        """Injeta CZ_USE_SKILL_TOGROUND2 (0x0AF4, 11B LATAM: <HHHHHB) no fluxo TCP C->S."""
        pkt = struct.pack(
            "<HHHHHB",
            0x0AF4,
            int(skill_lv) & 0xFFFF,
            int(skill_id) & 0xFFFF,
            int(x) & 0xFFFF,
            int(y) & 0xFFFF,
            int(flag) & 0xFF,
        )
        if seed32 is not None or encode:
            ok = self.send_client_packet(pkt, seed32=seed32, encode=encode)
        else:
            ok = self._inject_c2s(pkt)
        if ok and int(skill_id) == 26:
            self._teleport_pending_until = max(self._teleport_pending_until, time.monotonic() + 2.0)
        return ok

    def send_pickup(self, item_gid: int) -> bool:
        return self._inject_c2s(struct.pack("<HI", 0x0362, int(item_gid) & 0xFFFFFFFF))

    def use_item(
        self,
        inv_index: int,
        target_aid: int | None = None,
        *,
        seed32: int | None = None,
        encode: bool = False,
    ) -> bool:
        """Injeta CZ_USE_ITEM (0x00A7, 8B LATAM: <HHI) no fluxo TCP C->S."""
        aid = int(target_aid if target_aid is not None else self.player_aid) & 0xFFFFFFFF
        pkt = struct.pack("<HHI", 0x00A7, int(inv_index) & 0xFFFF, aid)
        ok = self.send_client_packet(pkt, seed32=seed32, encode=encode)
        if ok:
            self._teleport_pending_until = max(self._teleport_pending_until, time.monotonic() + 2.0)
        return ok


def _lookup_cached_rewrite(
    rewritten_by_seq: dict[int, bytes], seq: int, length: int
) -> bytes | None:
    """Recupera exatamente `length` bytes cacheados para `seq` (incluindo segmentos coalescidos)."""
    if length <= 0 or not rewritten_by_seq:
        return None
    exact = rewritten_by_seq.get(seq)
    if exact is not None and len(exact) == length:
        return exact
    out = bytearray(length)
    covered = bytearray(length)
    for c_seq, c_bytes in rewritten_by_seq.items():
        c_len = len(c_bytes)
        if c_len == 0:
            continue
        # Distância modular de seq relativo a c_seq
        rel = (seq - c_seq) & 0xFFFFFFFF
        if rel < c_len:
            take = min(length, c_len - rel)
            out[0:take] = c_bytes[rel : rel + take]
            covered[0:take] = b"\x01" * take
        else:
            # c_seq começa dentro de [seq, seq + length)
            off = (c_seq - seq) & 0xFFFFFFFF
            if off < length:
                take = min(length - off, c_len)
                out[off : off + take] = c_bytes[:take]
                covered[off : off + take] = b"\x01" * take
    return bytes(out) if all(covered) else None


def _tcp_window(tcp) -> int:
    win = getattr(tcp, "window", None)
    if win is None:
        win = getattr(tcp, "window_size", 65535)
    return int(win or 65535) & 0xFFFF


def _ipv4_bytes(addr: str) -> bytes:
    parts = [int(p) & 0xFF for p in addr.split(".")]
    if len(parts) != 4:
        raise ValueError(f"Endereço IPv4 inválido: {addr}")
    return bytes(parts)


def _extract_server_move_target(frame: bytes) -> tuple[str, int] | None:
    """Extrai (ip, port) de HC_NOTIFY_ZONESVR (0x0AC5 156B) ou ZC_NPCACK_SERVERMOVE (0x0AC7 156B / 0x0092 28B)."""
    if len(frame) < 28:
        return None
    op = struct.unpack_from("<H", frame, 0)[0]
    if op not in (0x0AC5, 0x0AC7, 0x0092):
        return None

    # Layout padrão rAthena: opcode(2) + (cid(4)+map(16) | map(16)+x(2)+y(2)) + ip(4) + port(2) [+ domain(128)]
    ip_std = frame[22:26]
    port_std = struct.unpack_from("<H", frame, 26)[0]

    # Layout alternativo com ip(4)+port(2) nos últimos 6 bytes do payload de 156B
    if op in (0x0AC5, 0x0AC7) and len(frame) >= 156:
        ip_tail = frame[150:154]
        port_tail = struct.unpack_from("<H", frame, 154)[0]
        if (ip_std == b"\x00\x00\x00\x00" or port_std == 0) and port_tail > 0 and ip_tail != b"\x00\x00\x00\x00":
            return ".".join(str(b) for b in ip_tail), int(port_tail)

    if port_std > 0:
        ip_str = "" if ip_std == b"\x00\x00\x00\x00" else ".".join(str(b) for b in ip_std)
        return ip_str, int(port_std)
    return None


_PACKET_RELAY = PacketRelay()


def get_packet_relay() -> PacketRelay:
    return _PACKET_RELAY


__all__ = [
    "ChecksumEngine",
    "NullChecksumEngine",
    "CallableChecksumEngine",
    "JsonParamsChecksumEngine",
    "UnicornChecksumEngine",
    "load_checksum_engine",
    "read_obf_seed_from_process",
    "PacketRelay",
    "get_packet_relay",
    "pack_ro_coords",
]


def _parse_hex_u32(raw: str, flag_name: str, parser: argparse.ArgumentParser) -> int:
    text = raw.strip()
    try:
        val = int(text, 16) if text.lower().startswith("0x") else int(text, 16)
    except ValueError:
        parser.error(f"{flag_name} invalido (esperado hexadecimal, ex.: 0x12345678): {raw!r}")
    if val < 0 or val > 0xFFFFFFFF:
        parser.error(f"{flag_name} fora de 32 bits: 0x{val:X}")
    return val


def _c2s_expected_frame_len(buf: bytes, lengths: dict[int, int]) -> int | None:
    """Retorna o tamanho total do quadro C->S no fio, 0 se precisar de mais bytes, ou None se inválido."""
    if len(buf) < 2:
        return 0
    op = struct.unpack_from("<H", buf, 0)[0]
    base_len = lengths.get(op)
    if base_len == -1:
        if len(buf) < 4:
            return 0
        pkt_len = struct.unpack("<H", buf[2:4])[0]
        if pkt_len < 4 or pkt_len > 4096:
            return None
        return pkt_len + 1
    if base_len is not None and base_len >= 2:
        return base_len + 1
    return None


def _parse_c2s_stream_segments(
    prev_partial: bytes,
    prev_rem: int,
    segment: bytes,
    lengths: dict[int, int],
) -> tuple[list[tuple[int, bytes]], bytes, int] | None:
    """Parseia um segmento TCP C->S com reassembly stateful de pacotes divididos/coalescidos.

    Retorna ``([(chk_offset_in_segment, frame_bytes), ...], new_partial, new_rem)``
    ou ``None`` caso encontre opcode desconhecido ou limite desalinhado (abort-safe).
    """
    if not segment:
        return ([], prev_partial, prev_rem)
    n = len(segment)
    offset = 0
    complete: list[tuple[int, bytes]] = []

    if prev_partial:
        if prev_rem == 0:
            combined = prev_partial + segment
            expected_len = _c2s_expected_frame_len(combined, lengths)
            if expected_len is None:
                return None
            if expected_len == 0:
                return ([], combined, 0)
            take = expected_len - len(prev_partial)
            if take <= 0:
                return None
            if take > n:
                return ([], combined, take - n)
            complete.append((take - 1, prev_partial + segment[:take]))
            offset = take
        else:
            if prev_rem > n:
                return ([], prev_partial + segment, prev_rem - n)
            complete.append((prev_rem - 1, prev_partial + segment[:prev_rem]))
            offset = prev_rem

    new_partial = b""
    new_rem = 0
    while offset < n:
        rem = n - offset
        expected_len = _c2s_expected_frame_len(segment[offset : offset + 4], lengths)
        if expected_len is None:
            return None
        if expected_len == 0:
            new_partial = segment[offset:]
            new_rem = 0
            break

        if offset + expected_len <= n:
            complete.append((offset + expected_len - 1, segment[offset : offset + expected_len]))
            offset += expected_len
        else:
            new_partial = segment[offset:]
            new_rem = expected_len - rem
            break

    return (complete, new_partial, new_rem)


def _slice_ro_frames(segment: bytes, lengths: dict[int, int], is_c2s: bool) -> list[bytes]:
    """Fatia um segmento TCP em quadros RO individuais usando PacketLenMap (+1B C->S map)."""
    if not segment:
        return []
    frames: list[bytes] = []
    offset = 0
    n = len(segment)
    trailer = 1 if is_c2s else 0

    while offset < n:
        rem = n - offset
        if rem < 2:
            frames.append(segment[offset:])
            break
        opcode = struct.unpack_from("<H", segment, offset)[0]
        base_len = lengths.get(opcode)

        if base_len == -1:
            if rem < 4:
                frames.append(segment[offset:])
                break
            var_len = struct.unpack_from("<H", segment, offset + 2)[0]
            expected_len = var_len + trailer
            if var_len >= 4 and offset + expected_len <= n:
                frames.append(segment[offset : offset + expected_len])
                offset += expected_len
                continue
            frames.append(segment[offset:])
            break

        if base_len is not None and base_len >= 2:
            expected_len = base_len + trailer
            if offset + expected_len <= n:
                frames.append(segment[offset : offset + expected_len])
                offset += expected_len
                continue

        frames.append(segment[offset:])
        break

    return frames


def get_process_command_line(pid: int) -> str:
    """Extrai a linha de comando completa de um processo Windows via PEB (NtQueryInformationProcess) com fallback."""
    if os.name == "nt" and pid > 0:
        try:
            import ctypes
            from ctypes import wintypes

            PROCESS_QUERY_INFORMATION = 0x0400
            PROCESS_VM_READ = 0x0010
            ProcessBasicInformation = 0
            ProcessWow64Information = 26

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            ntdll = ctypes.WinDLL("ntdll", use_last_error=True)

            kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
            kernel32.CloseHandle.restype = wintypes.BOOL
            kernel32.ReadProcessMemory.argtypes = (
                wintypes.HANDLE,
                wintypes.LPCVOID,
                wintypes.LPVOID,
                ctypes.c_size_t,
                ctypes.POINTER(ctypes.c_size_t),
            )
            kernel32.ReadProcessMemory.restype = wintypes.BOOL
            ntdll.NtQueryInformationProcess.argtypes = (
                wintypes.HANDLE,
                ctypes.c_ulong,
                wintypes.LPVOID,
                ctypes.c_ulong,
                ctypes.POINTER(ctypes.c_ulong),
            )
            ntdll.NtQueryInformationProcess.restype = ctypes.c_long

            h_proc = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, int(pid))
            if h_proc:
                try:
                    def _rpm(addr: int, size: int) -> bytes | None:
                        buf = ctypes.create_string_buffer(size)
                        read_sz = ctypes.c_size_t(0)
                        ok = kernel32.ReadProcessMemory(h_proc, ctypes.c_void_p(addr), buf, size, ctypes.byref(read_sz))
                        if not ok or read_sz.value < size:
                            return None
                        return buf.raw[:read_sz.value]

                    wow64_peb = ctypes.c_ulonglong(0)
                    ret_len = ctypes.c_ulong(0)
                    st_wow = ntdll.NtQueryInformationProcess(
                        h_proc, ProcessWow64Information, ctypes.byref(wow64_peb), ctypes.sizeof(wow64_peb), ctypes.byref(ret_len)
                    )
                    if st_wow == 0 and wow64_peb.value != 0:
                        # Processo 32-bit (WOW64): PEB32+0x10 -> ProcessParameters32; +0x40 -> UNICODE_STRING32 CommandLine
                        peb_raw = _rpm(wow64_peb.value + 0x10, 4)
                        if peb_raw:
                            proc_params = struct.unpack_from("<I", peb_raw, 0)[0]
                            if proc_params:
                                ustr = _rpm(proc_params + 0x40, 8)
                                if ustr:
                                    length, _max_len, buf_ptr = struct.unpack_from("<HHI", ustr, 0)
                                    if 0 < length <= 32768 and buf_ptr:
                                        cmd_bytes = _rpm(buf_ptr, length)
                                        if cmd_bytes:
                                            return cmd_bytes.decode("utf-16-le", errors="replace").rstrip("\x00")
                    else:
                        # Processo 64-bit nativo: PBI[8:16] -> PEB64; PEB64+0x20 -> ProcessParameters64; +0x70 -> UNICODE_STRING64
                        pbi = ctypes.create_string_buffer(48)
                        st_basic = ntdll.NtQueryInformationProcess(
                            h_proc, ProcessBasicInformation, pbi, ctypes.sizeof(pbi), ctypes.byref(ret_len)
                        )
                        if st_basic == 0:
                            peb_addr = struct.unpack_from("<Q", pbi.raw, 8)[0]
                            if peb_addr:
                                peb_raw = _rpm(peb_addr + 0x20, 8)
                                if peb_raw:
                                    proc_params = struct.unpack_from("<Q", peb_raw, 0)[0]
                                    if proc_params:
                                        ustr = _rpm(proc_params + 0x70, 16)
                                        if ustr:
                                            length, _max_len, buf_ptr = struct.unpack_from("<HH4xQ", ustr, 0)
                                            if 0 < length <= 32768 and buf_ptr:
                                                cmd_bytes = _rpm(buf_ptr, length)
                                                if cmd_bytes:
                                                    return cmd_bytes.decode("utf-16-le", errors="replace").rstrip("\x00")
                finally:
                    kernel32.CloseHandle(h_proc)
        except Exception:
            pass

    try:
        import psutil
        from subprocess import list2cmdline

        cmdline_list = psutil.Process(int(pid)).cmdline()
        if cmdline_list:
            return list2cmdline(cmdline_list)
    except Exception:
        pass

    if os.name == "nt" and pid > 0:
        try:
            import subprocess

            out = subprocess.check_output(
                ["wmic", "process", "where", f"processid={int(pid)}", "get", "CommandLine", "/value"],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=3.0,
            )
            for line in out.splitlines():
                if line.startswith("CommandLine="):
                    val = line.split("=", 1)[1].strip()
                    if val:
                        return val
        except Exception:
            pass
    return ""


def get_pid_tcp_ports(pid: int) -> dict[int, tuple[str, int]]:
    """Retorna {local_port: (remote_ip, remote_port)} de sockets TCP IPv4 do PID via GetExtendedTcpTable."""
    ports: dict[int, tuple[str, int]] = {}
    if os.name == "nt" and pid > 0:
        try:
            import ctypes
            from ctypes import wintypes
            import socket

            AF_INET = 2
            TCP_TABLE_OWNER_PID_ALL = 5
            ERROR_INSUFFICIENT_BUFFER = 122

            iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
            iphlpapi.GetExtendedTcpTable.argtypes = (
                wintypes.LPVOID,
                ctypes.POINTER(wintypes.DWORD),
                wintypes.BOOL,
                wintypes.ULONG,
                ctypes.c_int,
                wintypes.ULONG,
            )
            iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD

            size = wintypes.DWORD(0)
            res = iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
            if res == ERROR_INSUFFICIENT_BUFFER and size.value >= 4:
                buf = ctypes.create_string_buffer(size.value)
                res = iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
                if res == 0:
                    raw = buf.raw[: size.value]
                    num_entries = struct.unpack_from("<I", raw, 0)[0]
                    row_size = 24  # 6 x DWORD (dwState, dwLocalAddr, dwLocalPort, dwRemoteAddr, dwRemotePort, dwOwningPid)
                    max_entries = min(num_entries, (len(raw) - 4) // row_size)
                    for idx in range(max_entries):
                        off = 4 + idx * row_size
                        _state, _laddr, lport_raw, raddr_raw, rport_raw, owner_pid = struct.unpack_from("<6I", raw, off)
                        if owner_pid != pid:
                            continue
                        local_port = socket.ntohs(lport_raw & 0xFFFF)
                        if local_port <= 0:
                            continue
                        remote_port = socket.ntohs(rport_raw & 0xFFFF)
                        remote_ip = socket.inet_ntoa(struct.pack("<I", raddr_raw))
                        ports[local_port] = (remote_ip, remote_port)
                    return ports
        except Exception:
            pass

    try:
        import psutil

        proc = psutil.Process(int(pid))
        conns = proc.net_connections(kind="tcp") if hasattr(proc, "net_connections") else proc.connections(kind="tcp")
        for c in conns:
            if c.laddr:
                lport = int(c.laddr.port)
                r_ip = str(c.raddr.ip) if c.raddr else "0.0.0.0"
                r_port = int(c.raddr.port) if c.raddr else 0
                ports[lport] = (r_ip, r_port)
    except Exception:
        pass
    return ports


_DEBUG_EXPLICIT_PACKETS: dict[tuple[int, str], tuple[int, str]] = {
    # Login Server
    (0x0064, "C->S"): (55, "CA_LOGIN"),
    (0x0AC4, "S->C"): (-1, "AC_ACCEPT_LOGIN"),
    (0x0069, "S->C"): (-1, "AC_ACCEPT_LOGIN"),
    (0x006A, "S->C"): (23, "AC_REFUSE_LOGIN"),
    (0x083E, "S->C"): (26, "AC_REFUSE_LOGIN"),
    # Char Server & 4-Digit PIN
    (0x0065, "C->S"): (17, "CH_ENTER"),
    (0x082D, "S->C"): (-1, "HC_ACCEPT_ENTER_NEO_UNION_HEADER"),
    (0x09A0, "S->C"): (6, "HC_CHARLIST_NOTIFY"),
    (0x0B6F, "S->C"): (-1, "HC_ACCEPT_ENTER"),
    (0x099D, "S->C"): (-1, "HC_ACCEPT_ENTER"),
    (0x08B9, "S->C"): (12, "HC_SECOND_PASSWD_LOGIN"),
    (0x08B8, "C->S"): (10, "CH_SECOND_PASSWD_ACK"),
    (0x020B, "S->C"): (-1, "HC_SECOND_PASSWD_REQ"),
    (0x08BB, "S->C"): (8, "HC_SECOND_PASSWD_REQ"),
    (0x0066, "C->S"): (3, "CH_SELECT_CHAR"),
    (0x0071, "S->C"): (28, "HC_NOTIFY_ZONESVR"),
    (0x0AC5, "S->C"): (156, "HC_NOTIFY_ZONESVR"),
    # Map Server
    (0x0436, "C->S"): (23, "CZ_ENTER2"),
    (0x0072, "C->S"): (19, "CZ_ENTER"),
    (0x02EB, "S->C"): (13, "ZC_ACCEPT_ENTER2"),
    (0x0A18, "S->C"): (14, "ZC_ACCEPT_ENTER3"),
    (0x09CF, "S->C"): (-1, "ZC_GAMEGUARD_REQ"),
    (0x09D0, "C->S"): (-1, "CZ_GAMEGUARD_RES"),
    (0x0AC7, "S->C"): (156, "ZC_NPCACK_SERVERMOVE"),
}

_DEBUG_STAGE_BY_OPCODE: dict[int, str] = {
    0x0064: "LOGIN",
    0x0AC4: "LOGIN",
    0x0069: "LOGIN",
    0x006A: "LOGIN",
    0x083E: "LOGIN",
    0x0065: "CHAR",
    0x082D: "CHAR",
    0x09A0: "CHAR",
    0x0B6F: "CHAR",
    0x099D: "CHAR",
    0x08B9: "CHAR",
    0x08B8: "CHAR",
    0x020B: "CHAR",
    0x08BB: "CHAR",
    0x0066: "CHAR",
    0x0071: "CHAR",
    0x0AC5: "CHAR",
    0x0436: "MAP",
    0x0072: "MAP",
    0x02EB: "MAP",
    0x0A18: "MAP",
    0x09CF: "MAP",
    0x09D0: "MAP",
    0x0AC7: "MAP",
}


def _load_debug_packet_catalog() -> tuple[dict[int, int], dict[int, int], dict[tuple[int, str], str]]:
    """Carrega comprimentos e nomes de pacotes C->S e S->C do catálogo LATAM + definições explícitas Login/Char/Map."""
    c2s_lengths: dict[int, int] = {}
    s2c_lengths: dict[int, int] = {}
    names: dict[tuple[int, str], str] = {}

    try:
        from rathena_feed import DEFAULT_LENGTHS, packet_lengths

        base_lengths = packet_lengths(DEFAULT_LENGTHS)
        for op, sz in base_lengths.items():
            c2s_lengths[int(op)] = int(sz)
            s2c_lengths[int(op)] = int(sz)
    except Exception:
        pass

    cat_candidates = [
        Path(__file__).resolve().parent / "docs" / "latam_packets_catalog.csv",
        Path(os.path.dirname(sys.executable)) / "docs" / "latam_packets_catalog.csv",
    ]
    for cat_path in cat_candidates:
        if not cat_path.is_file():
            continue
        try:
            import csv as _csv

            with cat_path.open("r", encoding="utf-8", newline="") as fp:
                for row in _csv.DictReader(fp):
                    op_str = str(row.get("opcode_hex", "")).strip()
                    sz_str = str(row.get("tamanho_latam", "")).strip()
                    direction = str(row.get("direcao", "")).strip()
                    sym = str(row.get("nome_simbolico", "")).strip()
                    if not op_str or not sz_str:
                        continue
                    op = int(op_str, 16)
                    sz = int(sz_str)
                    if direction == "C->S":
                        c2s_lengths[op] = sz
                        if sym:
                            names[(op, "C->S")] = sym
                    elif direction == "S->C":
                        s2c_lengths[op] = sz
                        if sym:
                            names[(op, "S->C")] = sym
            break
        except Exception:
            pass

    for (op, direction), (sz, sym) in _DEBUG_EXPLICIT_PACKETS.items():
        if direction == "C->S":
            c2s_lengths[op] = sz
        else:
            s2c_lengths[op] = sz
        names[(op, direction)] = sym

    return c2s_lengths, s2c_lengths, names


def _seq_diff(a: int, b: int) -> int:
    """Diferença modular assinada de números de sequência TCP de 32 bits (a - b)."""
    d = (int(a) - int(b)) & 0xFFFFFFFF
    return d - 0x100000000 if d >= 0x80000000 else d


@dataclass
class _TcpFlowStream:
    """Buffer de reassembly direcional ordenado por número de sequência TCP."""

    next_seq: int | None = None
    ooo: dict[int, bytes] = field(default_factory=dict)
    buf: bytearray = field(default_factory=bytearray)

    def push(self, seq: int, payload: bytes, *, is_syn: bool = False) -> None:
        seq &= 0xFFFFFFFF
        if is_syn:
            syn_next = (seq + 1) & 0xFFFFFFFF
            if self.next_seq is None:
                self.next_seq = syn_next
            if not payload:
                return
            seq = syn_next

        if not payload:
            return

        if self.next_seq is None:
            self.next_seq = seq

        delta = _seq_diff(seq, self.next_seq)
        if delta == 0:
            self.buf.extend(payload)
            self.next_seq = (self.next_seq + len(payload)) & 0xFFFFFFFF
        elif delta < 0:
            overlap = -delta
            if overlap < len(payload):
                self.buf.extend(payload[overlap:])
                self.next_seq = (self.next_seq + len(payload) - overlap) & 0xFFFFFFFF
        else:
            existing = self.ooo.get(seq)
            if existing is None or len(payload) > len(existing):
                self.ooo[seq] = payload

        # Drena segmentos fora de ordem que já estejam contíguos
        while self.ooo:
            ready_seqs = [s for s in self.ooo if _seq_diff(s, self.next_seq) <= 0]
            if not ready_seqs:
                break
            ready_seqs.sort(key=lambda s: _seq_diff(s, self.next_seq))
            for s in ready_seqs:
                seg = self.ooo.pop(s)
                d = _seq_diff(s, self.next_seq)
                if d <= 0:
                    trim = -d
                    if trim < len(seg):
                        self.buf.extend(seg[trim:])
                        self.next_seq = (self.next_seq + len(seg) - trim) & 0xFFFFFFFF

        # Proteção contra perda permanente de segmento para não travar o stream indefinidamente
        if len(self.ooo) > 64:
            earliest = min(self.ooo, key=lambda s: _seq_diff(s, self.next_seq))
            if _seq_diff(earliest, self.next_seq) > 65536:
                self.next_seq = earliest
                seg = self.ooo.pop(earliest)
                self.buf.extend(seg)
                self.next_seq = (self.next_seq + len(seg)) & 0xFFFFFFFF


def _decode_cstr(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("latin-1", errors="replace").strip()


def _parse_debug_frame(
    opcode: int,
    direction: str,
    frame: bytes,
) -> tuple[dict, list[tuple[str, int]], list[tuple[str, int]]]:
    """Decodifica campos-chave dos pacotes de Login, Char (incluindo PIN) e Map."""
    import socket

    parsed: dict = {}
    char_endpoints: list[tuple[str, int]] = []
    map_endpoints: list[tuple[str, int]] = []

    if opcode == 0x0064 and direction == "C->S" and len(frame) >= 55:
        ver = struct.unpack_from("<I", frame, 2)[0]
        user = _decode_cstr(frame[6:30])
        clienttype = frame[54]
        parsed = {"version": ver, "username": user, "clienttype": clienttype}
    elif opcode in (0x0AC4, 0x0069) and direction == "S->C" and len(frame) >= 47:
        login_id1, account_id, login_id2 = struct.unpack_from("<3I", frame, 4)
        last_ip = socket.inet_ntoa(frame[16:20])
        last_login = _decode_cstr(frame[20:46])
        sex = frame[46]
        parsed = {
            "login_id1": f"0x{login_id1:08X}",
            "account_id": account_id,
            "login_id2": f"0x{login_id2:08X}",
            "last_ip": last_ip,
            "last_login": last_login,
            "sex": sex,
        }
        servers_off = 47
        entry_sz = 32
        if opcode == 0x0AC4 and len(frame) >= 64:
            parsed["web_auth_token_hex"] = frame[47:64].hex()
            if (len(frame) - 64) % 160 == 0:
                servers_off = 64
                entry_sz = 160
            elif (len(frame) - 64) % 32 == 0:
                servers_off = 64
                entry_sz = 32
        servers = []
        pos = servers_off
        while pos + 32 <= len(frame):
            ip_str = socket.inet_ntoa(frame[pos : pos + 4])
            port = struct.unpack_from("<H", frame, pos + 4)[0]
            srv_name = _decode_cstr(frame[pos + 6 : pos + 26])
            users, state, is_new = struct.unpack_from("<3H", frame, pos + 26)
            servers.append(
                {"ip": ip_str, "port": port, "name": srv_name, "users": users, "state": state, "new": is_new}
            )
            if port > 0:
                char_endpoints.append((ip_str, port))
            pos += entry_sz
        parsed["char_servers"] = servers
    elif opcode == 0x006A and direction == "S->C" and len(frame) >= 23:
        parsed = {"error_code": frame[2], "block_date": _decode_cstr(frame[3:23])}
    elif opcode == 0x083E and direction == "S->C" and len(frame) >= 26:
        err = struct.unpack_from("<I", frame, 2)[0]
        parsed = {"error_code": err, "block_date": _decode_cstr(frame[6:26])}
    elif opcode == 0x0065 and direction == "C->S" and len(frame) >= 17:
        acc_id, lid1, lid2 = struct.unpack_from("<3I", frame, 2)
        ctype = struct.unpack_from("<H", frame, 14)[0]
        sex = frame[16]
        parsed = {
            "account_id": acc_id,
            "login_id1": f"0x{lid1:08X}",
            "login_id2": f"0x{lid2:08X}",
            "client_type": ctype,
            "sex": sex,
        }
    elif opcode == 0x082D and direction == "S->C" and len(frame) >= 9:
        parsed = {
            "total_slot": frame[4],
            "premium_start": frame[5],
            "premium_end": frame[6],
            "extension_start": frame[7],
            "extension_end": frame[8],
        }
    elif opcode == 0x09A0 and direction == "S->C" and len(frame) >= 6:
        parsed = {"pages": struct.unpack_from("<I", frame, 2)[0]}
    elif opcode == 0x08B9 and direction == "S->C" and len(frame) >= 12:
        seed, acc_id, state = struct.unpack_from("<IIH", frame, 2)
        parsed = {
            "seed": f"0x{seed:08X}",
            "seed_int": seed,
            "account_id": acc_id,
            "state": state,
            "raw_hex": frame.hex(),
        }
    elif opcode == 0x08B8 and direction == "C->S" and len(frame) >= 10:
        acc_id = struct.unpack_from("<I", frame, 2)[0]
        pin_payload = frame[6:10]
        parsed = {
            "account_id": acc_id,
            "payload_len": len(frame),
            "pin_payload_hex": pin_payload.hex(),
            "raw_hex": frame.hex(),
        }
    elif opcode == 0x08BB and direction == "S->C" and len(frame) >= 8:
        acc_id, state = struct.unpack_from("<IH", frame, 2)
        parsed = {"account_id": acc_id, "state": state}
    elif opcode == 0x0066 and direction == "C->S" and len(frame) >= 3:
        parsed = {"slot": frame[2]}
    elif opcode in (0x0071, 0x0AC5) and direction == "S->C" and len(frame) >= 28:
        char_id = struct.unpack_from("<I", frame, 2)[0]
        map_name = _decode_cstr(frame[6:22])
        ip_str = socket.inet_ntoa(frame[22:26])
        port = struct.unpack_from("<H", frame, 26)[0]
        parsed = {"char_id": char_id, "map_name": map_name, "ip": ip_str, "port": port}
        if opcode == 0x0AC5 and len(frame) >= 156:
            parsed["domain"] = _decode_cstr(frame[28:156])
        if port > 0:
            map_endpoints.append((ip_str, port))
    elif opcode in (0x0436, 0x0072) and direction == "C->S" and len(frame) >= 19:
        acc_id, char_id, auth_code, client_time = struct.unpack_from("<4I", frame, 2)
        sex = frame[18]
        parsed = {
            "account_id": acc_id,
            "char_id": char_id,
            "auth_code": f"0x{auth_code:08X}",
            "client_time": client_time,
            "sex": sex,
        }
    elif opcode in (0x02EB, 0x0A18) and direction == "S->C" and len(frame) >= 13:
        tick = struct.unpack_from("<I", frame, 2)[0]
        x, y, d = unpack_ro_coords(frame[6:9])
        x_size, y_size = frame[9], frame[10]
        parsed = {"tick": tick, "x": x, "y": y, "dir": d, "x_size": x_size, "y_size": y_size}
    elif opcode in (0x09CF, 0x09D0) and len(frame) >= 4:
        parsed = {"payload_len": len(frame)}
    elif opcode == 0x0AC7 and direction == "S->C" and len(frame) >= 28:
        map_name = _decode_cstr(frame[2:18])
        x, y = struct.unpack_from("<HH", frame, 18)
        ip_str = socket.inet_ntoa(frame[22:26])
        port = struct.unpack_from("<H", frame, 26)[0]
        parsed = {"map_name": map_name, "x": x, "y": y, "ip": ip_str, "port": port}
        if len(frame) >= 156:
            parsed["domain"] = _decode_cstr(frame[28:156])
        if port > 0:
            map_endpoints.append((ip_str, port))

    return parsed, char_endpoints, map_endpoints


class DebugPacketSniffer:
    """Sniffer TCP 100% passivo (pydivert.Flag.SNIFF) multi-porta para captura de Login, Char, PIN e Map."""

    def __init__(
        self,
        target_pid: int,
        *,
        log_dir: Path | str = "logs",
        cmdline: str = "",
        exe_path: str = "",
        stop_event: threading.Event | None = None,
    ) -> None:
        self.target_pid = int(target_pid)
        self.log_dir = Path(log_dir)
        self.cmdline = str(cmdline or "")
        self.exe_path = str(exe_path or "")
        self.stop_event = stop_event or threading.Event()

        self._c2s_lengths, self._s2c_lengths, self._pkt_names = _load_debug_packet_catalog()
        self._flows: dict[tuple[tuple[int, str, int], str], _TcpFlowStream] = {}
        self._flow_stages: dict[tuple[int, str, int], str] = {}
        self._char_endpoints: set[tuple[str, int]] = set()
        self._map_endpoints: set[tuple[str, int]] = set()
        self._known_ports: dict[int, tuple[str, int]] = {}
        self._last_table_refresh = 0.0
        self._divert = None
        self._io_lock = threading.Lock()

        ts_tag = time.strftime("%Y%m%d_%H%M%S")
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.log_dir / f"login_debug_{ts_tag}.log"
        self.jsonl_path = self.log_dir / f"login_debug_{ts_tag}.jsonl"
        self._log_fp = self.log_path.open("w", encoding="utf-8")
        self._jsonl_fp = self.jsonl_path.open("w", encoding="utf-8")

        self._write_startup_banner()

    def _write_startup_banner(self) -> None:
        ts_now = round(time.time(), 6)
        ts_str = time.strftime("%Y-%m-%d %H:%M:%S")
        startup_rec = {
            "ts": ts_now,
            "stage": "PROCESS",
            "dir": "LOCAL",
            "local_port": 0,
            "remote_addr": "",
            "opcode": "0x0000",
            "name": "RAGEXE_STARTUP",
            "len": 0,
            "hex": "",
            "parsed": {
                "pid": self.target_pid,
                "exe": self.exe_path,
                "cmdline": self.cmdline,
            },
        }
        with self._io_lock:
            self._log_fp.write(
                f"[{ts_str}] [PROCESS] Ragexe.exe PID={self.target_pid} exe={self.exe_path!r} cmdline={self.cmdline!r}\n"
            )
            self._log_fp.flush()
            self._jsonl_fp.write(json.dumps(startup_rec, ensure_ascii=False) + "\n")
            self._jsonl_fp.flush()

    def _infer_stage(self, flow_id: tuple[int, str, int], opcode: int | None = None) -> str:
        _lport, r_ip, r_port = flow_id
        if opcode is not None and opcode in _DEBUG_STAGE_BY_OPCODE:
            st = _DEBUG_STAGE_BY_OPCODE[opcode]
            self._flow_stages[flow_id] = st
            return st
        cached = self._flow_stages.get(flow_id)
        if cached:
            return cached
        if (r_ip, r_port) in self._char_endpoints or r_port == 6121:
            self._flow_stages[flow_id] = "CHAR"
            return "CHAR"
        if (r_ip, r_port) in self._map_endpoints or (22000 <= r_port <= 22199) or r_port == 5121:
            self._flow_stages[flow_id] = "MAP"
            return "MAP"
        if r_port == 6900:
            self._flow_stages[flow_id] = "LOGIN"
            return "LOGIN"
        return "UNKNOWN"

    def _emit_frame(
        self,
        flow_id: tuple[int, str, int],
        direction: str,
        stage: str,
        opcode: int,
        name: str,
        frame: bytes,
        parsed: dict,
    ) -> None:
        local_port, r_ip, r_port = flow_id
        remote_addr = f"{r_ip}:{r_port}"
        op_hex = f"0x{opcode:04X}"
        raw_hex = frame.hex()
        ts_now = round(time.time(), 6)
        ts_str = time.strftime("%H:%M:%S") + f".{int((ts_now % 1) * 1000):03d}"

        rec = {
            "ts": ts_now,
            "stage": stage,
            "dir": direction,
            "local_port": local_port,
            "remote_addr": remote_addr,
            "opcode": op_hex,
            "name": name,
            "len": len(frame),
            "hex": raw_hex,
            "parsed": parsed,
        }
        parsed_txt = f" | {json.dumps(parsed, ensure_ascii=False)}" if parsed else ""
        log_line = (
            f"[{ts_str}] [{stage}] {direction} {local_port}<->{remote_addr} "
            f"{op_hex} {name} ({len(frame)}B){parsed_txt} | hex={raw_hex}\n"
        )
        with self._io_lock:
            self._log_fp.write(log_line)
            self._log_fp.flush()
            self._jsonl_fp.write(json.dumps(rec, ensure_ascii=False) + "\n")
            self._jsonl_fp.flush()

        # Progresso conciso no stdout destacando handshakes críticos
        is_highlight = opcode in _DEBUG_EXPLICIT_PACKETS or name == "UNKNOWN_OPCODE"
        if is_highlight:
            print(
                f"[Debug:{stage}] {direction} {local_port}<->{remote_addr} {op_hex} {name} ({len(frame)}B){parsed_txt}",
                flush=True,
            )

    def _drain_stream(self, flow_id: tuple[int, str, int], direction: str, stream: _TcpFlowStream) -> None:
        lengths = self._c2s_lengths if direction == "C->S" else self._s2c_lengths
        buf = stream.buf
        while len(buf) >= 2:
            opcode = struct.unpack_from("<H", buf, 0)[0]
            stage = self._infer_stage(flow_id, opcode=opcode)
            trailer = 1 if (direction == "C->S" and stage == "MAP") else 0
            base_len = lengths.get(opcode)

            if base_len == -1:
                if len(buf) < 4:
                    break
                var_len = struct.unpack_from("<H", buf, 2)[0]
                expected_len = var_len + trailer
                if var_len < 4 or var_len > 32768:
                    raw_chunk = bytes(buf)
                    buf.clear()
                    self._emit_frame(
                        flow_id,
                        direction,
                        stage,
                        opcode,
                        "UNKNOWN_OR_INVALID_VARLEN",
                        raw_chunk,
                        {"invalid_var_len": var_len},
                    )
                    break
                if len(buf) < expected_len:
                    break
                frame = bytes(buf[:expected_len])
                del buf[:expected_len]
            elif base_len is not None and base_len >= 2:
                expected_len = base_len + trailer
                if len(buf) < expected_len:
                    break
                frame = bytes(buf[:expected_len])
                del buf[:expected_len]
            else:
                raw_chunk = bytes(buf)
                buf.clear()
                name = self._pkt_names.get((opcode, direction), "UNKNOWN_OPCODE")
                self._emit_frame(flow_id, direction, stage, opcode, name, raw_chunk, {"unframed": True})
                break

            name = self._pkt_names.get((opcode, direction), f"OP_{opcode:04X}")
            parsed, char_eps, map_eps = _parse_debug_frame(opcode, direction, frame)
            for ep in char_eps:
                self._char_endpoints.add(ep)
            for ep in map_eps:
                self._map_endpoints.add(ep)
            self._emit_frame(flow_id, direction, stage, opcode, name, frame, parsed)

    def _refresh_ports(self, *, force: bool = False) -> None:
        now = time.monotonic()
        if not force and (now - self._last_table_refresh) < 0.05:
            return
        self._last_table_refresh = now
        self._known_ports = get_pid_tcp_ports(self.target_pid)

    def run(self) -> None:
        if pydivert is None:
            raise RuntimeError("pydivert nao disponivel; instale pydivert para usar --debug.")
        self._refresh_ports(force=True)
        print(
            f"[Debug] Sniffer passivo WinDivert (Flag.SNIFF) iniciado para Ragexe.exe PID={self.target_pid}.\n"
            f"[Debug] Logs: {self.log_path} | {self.jsonl_path}",
            flush=True,
        )
        try:
            with pydivert.WinDivert("tcp and ip", flags=pydivert.Flag.SNIFF) as w:
                self._divert = w
                for pkt in w:
                    if self.stop_event.is_set():
                        break
                    tcp = pkt.tcp
                    if tcp is None:
                        continue
                    is_outbound = bool(pkt.is_outbound)
                    direction = "C->S" if is_outbound else "S->C"
                    local_port = int(tcp.src_port if is_outbound else tcp.dst_port)
                    remote_ip = str(pkt.dst_addr if is_outbound else pkt.src_addr)
                    remote_port = int(tcp.dst_port if is_outbound else tcp.src_port)
                    is_syn = bool(tcp.syn)

                    self._refresh_ports(force=is_syn and local_port not in self._known_ports)
                    if local_port not in self._known_ports:
                        continue

                    flow_id = (local_port, remote_ip, remote_port)
                    key = (flow_id, direction)
                    stream = self._flows.get(key)
                    if stream is None:
                        stream = _TcpFlowStream()
                        self._flows[key] = stream
                        stage = self._infer_stage(flow_id)
                        print(
                            f"[Debug] Novo fluxo TCP [{stage}] {local_port} <-> {remote_ip}:{remote_port}",
                            flush=True,
                        )

                    payload = bytes(pkt.payload or b"")
                    stream.push(int(tcp.seq_num), payload, is_syn=is_syn)
                    if stream.buf:
                        self._drain_stream(flow_id, direction, stream)
        finally:
            self._divert = None
            self.close()

    def stop(self) -> None:
        self.stop_event.set()
        div = self._divert
        if div is not None:
            try:
                div.close()
            except Exception:
                pass

    def close(self) -> None:
        with self._io_lock:
            for fp in (self._log_fp, self._jsonl_fp):
                try:
                    fp.flush()
                    fp.close()
                except Exception:
                    pass


def _run_sniff_c2s(args: argparse.Namespace) -> None:
    """Modo passivo: captura S->C e C->S (desde o SYN) e salva em tools/session_handshake.jsonl."""
    try:
        from rathena_feed import DEFAULT_LENGTHS, packet_lengths

        lengths = packet_lengths(DEFAULT_LENGTHS)
    except Exception as exc:
        print(f"[sniff] Aviso: falha ao carregar PacketLenMap ({exc}); gravando segmentos inteiros.", flush=True)
        lengths = {}

    reader = None
    if bool(getattr(args, "no_mem", False)) or bool(getattr(args, "no_physmem", False)):
        print("[sniff] Leitura de memoria desativada; capturando S->C e C->S apenas via rede.", flush=True)
    else:
        from themida_send_emu import _Win32ProcessReader

        try:
            reader = _Win32ProcessReader()
            reader.open()
            inst_val = reader.read_u32(S_INSTANCE_VA)
            seed_init = reader.read_u32(S_INSTANCE_VA + CRAG_OBF_SEED_OFFSET) if inst_val else 0
            print(
                f"[sniff] ReadProcessMemory ativo (PID={reader.pid}) | "
                f"[0x{S_INSTANCE_VA:08X}]=0x{inst_val:08X} | m_obfKey_lo=0x{seed_init:08X}",
                flush=True,
            )
        except Exception as exc:
            print(f"[sniff] Aviso: leitura de m_obfKey_lo indisponivel ({exc}); capturando apenas rede.", flush=True)
            if reader is not None:
                try:
                    reader.close()
                except Exception:
                    pass
                reader = None

    output_path = Path(getattr(args, "output", DEFAULT_SESSION_PATH))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    jsonl_fp = output_path.open("w", encoding="utf-8")

    global_index = 0
    dir_indices = {"C->S": 0, "S->C": 0}
    io_lock = threading.Lock()

    def _on_packet(direction: str, payload: bytes, from_syn: bool) -> None:
        nonlocal global_index
        is_c2s = direction == "C->S"
        frames = _slice_ro_frames(payload, lengths, is_c2s=is_c2s)

        seed_str = "N/A"
        seed32_val: int | None = None
        if is_c2s and reader is not None:
            try:
                inst = reader.read_u32(S_INSTANCE_VA)
                if inst:
                    seed32_val = reader.read_u32(S_INSTANCE_VA + CRAG_OBF_SEED_OFFSET)
                    seed_str = f"0x{seed32_val:08X}"
            except Exception as exc:
                seed_str = f"err({exc})"

        with io_lock:
            ts_now = round(time.time(), 6)
            for frame in frames:
                opcode = f"0x{struct.unpack_from('<H', frame, 0)[0]:04X}" if len(frame) >= 2 else "0x0000"
                dir_idx = dir_indices[direction]
                dir_indices[direction] += 1

                if is_c2s:
                    payload_wo = frame[:-1].hex() if len(frame) >= 1 else ""
                    csum: int | None = frame[-1] if len(frame) >= 1 else None
                else:
                    payload_wo = frame.hex()
                    csum = None

                rec = {
                    "packet_index": global_index,
                    "dir_index": dir_idx,
                    "stream_role": "map",
                    "direction": direction,
                    "from_syn": from_syn,
                    "opcode": opcode,
                    "length": len(frame),
                    "raw_hex": frame.hex(),
                    "payload_without_checksum": payload_wo,
                    "checksum_byte": csum,
                    "ts": ts_now,
                }
                global_index += 1
                jsonl_fp.write(json.dumps(rec, ensure_ascii=False) + "\n")

                if is_c2s:
                    dec_str = ""
                    if seed32_val is not None:
                        tag_b, slot_i, dec = RagnarokPacketCodec(seed32_val).encode(frame)
                        dec_str = f" tag=0x{tag_b:02X} slot={slot_i} xor={dec.hex()}"
                    chk_str = f"0x{csum:02X}" if csum is not None else "N/A"
                    print(
                        f"[sniff C->S #{dir_idx:03d}] op={opcode} len={len(frame):3d} chk={chk_str} "
                        f"syn={int(from_syn)} wire={frame.hex()} | m_obfKey_lo={seed_str}{dec_str}",
                        flush=True,
                    )
                else:
                    preview = frame[:32].hex() + ("..." if len(frame) > 32 else "")
                    print(
                        f"[sniff S->C #{dir_idx:03d}] op={opcode} len={len(frame):3d} "
                        f"syn={int(from_syn)} wire={preview}",
                        flush=True,
                    )
            jsonl_fp.flush()

    relay = PacketRelay(
        port=args.port,
        checksum_engine=NullChecksumEngine(),
        on_packet=_on_packet,
    )
    if not relay.start(args.port):
        jsonl_fp.close()
        if reader is not None:
            reader.close()
        raise SystemExit("[erro] Nao foi possivel iniciar PacketRelay (WinDivert/pydivert).")

    dur = float(args.sniff_seconds)
    print(
        f"[sniff] Capturando S->C e C->S na porta {args.port} -> {output_path} "
        f"(duracao={dur:.1f}s; Ctrl+C para sair)...",
        flush=True,
    )
    try:
        if dur <= 0:
            while True:
                time.sleep(0.25)
        else:
            deadline = time.monotonic() + dur
            while time.monotonic() < deadline:
                time.sleep(0.1)
    except KeyboardInterrupt:
        pass
    finally:
        relay.stop()
        if reader is not None:
            reader.close()
        jsonl_fp.flush()
        jsonl_fp.close()
        print(
            f"[sniff] Encerrado (S->C={dir_indices['S->C']}, C->S={dir_indices['C->S']}, "
            f"total={global_index}) salvo em {output_path}.",
            flush=True,
        )


def _parse_xy_pair(spec: str, parser: argparse.ArgumentParser) -> tuple[int, int]:
    parts = [p.strip() for p in spec.split(",")]
    if len(parts) != 2:
        parser.error(f"--test-walk-seq espera coordenadas no formato X,Y (recebido: {spec!r})")
    try:
        return int(parts[0]), int(parts[1])
    except ValueError:
        parser.error(f"--test-walk-seq contem coordenada invalida: {spec!r}")


def _run_auto_farm(args) -> None:
    from bot_farm_controller import BotFarmController
    from rathena_feed import RelayWorldBridge, World
    from rathena_terrain import Terrain

    seed32: int | None = None
    if args.encode_xor:
        if args.seed32 is not None:
            seed32 = int(args.seed32, 16) & 0xFFFFFFFF
        else:
            seed32 = read_obf_seed_from_process()

    world = World(initial_map=args.map)
    bridge = RelayWorldBridge(world)
    terrain = Terrain()

    relay = PacketRelay(
        port=args.port,
        seed32=seed32,
        on_packet=bridge.on_packet,
        use_unicorn=(True if args.use_unicorn else None),
        device_path=args.device,
        dtb=args.dtb,
    )
    if args.rewrite_c2s:
        print("[PacketRelay] Aviso: --rewrite-c2s ignorado; pacotes originais do Ragexe.exe nunca sao reescritos.", flush=True)

    if not relay.start(args.port):
        raise SystemExit("[erro] Nao foi possivel iniciar PacketRelay (WinDivert/pydivert).")

    ctrl = BotFarmController(
        relay,
        world,
        terrain,
        map_name=args.map,
        seed32=seed32,
        encode_xor=bool(args.encode_xor),
    )
    try:
        deadline = time.monotonic() + max(0.5, float(args.wait_stream))
        print(f"[AutoFarm] Aguardando trafego TCP na porta {args.port}...", flush=True)
        while time.monotonic() < deadline and not relay.has_stream():
            time.sleep(0.05)
        if not relay.has_stream():
            raise SystemExit(f"[erro] Nenhum trafego TCP capturado na porta {args.port} em {args.wait_stream:.1f}s.")
        ctrl.start()
        print("[AutoFarm] Controlador autonomo iniciado (Ctrl+C para encerrar).", flush=True)
        hold_s = float(args.hold)
        end_at = (time.monotonic() + hold_s) if hold_s > 0 else None
        try:
            while end_at is None or time.monotonic() < end_at:
                time.sleep(0.25)
        except KeyboardInterrupt:
            print("\n[AutoFarm] Encerrando...", flush=True)
    finally:
        ctrl.stop()
        relay.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="Relay TCP WinDivert e injecao de pacotes C->S")
    parser.add_argument("--port", type=int, default=22015, help="Porta TCP do map-server (padrao: 22015)")
    parser.add_argument("--test-walk", nargs=2, type=int, metavar=("X", "Y"), help="Injeta walk(X, Y) (0x035F) na sessao ativa")
    parser.add_argument(
        "--test-walk-seq",
        nargs=2,
        metavar=("X1,Y1", "X2,Y2"),
        help="Injeta dois comandos walk(X, Y) (0x035F) sequenciais com intervalo de 3s",
    )
    parser.add_argument("--sniff-c2s", action="store_true", help="Modo passivo: captura S->C e C->S e salva em tools/session_handshake.jsonl")
    parser.add_argument("--sniff-seconds", type=float, default=30.0, help="Duracao (s) do modo --sniff-c2s (padrao: 30.0; <=0 ate Ctrl+C)")
    parser.add_argument("--no-mem", "--no-physmem", dest="no_mem", action="store_true", help="Nao le memoria do Ragexe.exe no modo --sniff-c2s (captura apenas rede)")
    parser.add_argument("--output", type=Path, default=DEFAULT_SESSION_PATH, help=f"JSONL de saida no modo --sniff-c2s (padrao: {DEFAULT_SESSION_PATH})")
    parser.add_argument("--seed32", default=None, help="m_obfKey_lo em hexadecimal (usado apenas com --encode-xor)")
    parser.add_argument("--device", default=None, help="Caminho do dispositivo pmem para leitura de seed32 (padrao: \\\\.\\pmem)")
    parser.add_argument("--dtb", default=None, help="DTB do Ragexe.exe em hexadecimal (opcional)")
    parser.add_argument("--encode-xor", action="store_true", help="Aplica ofuscacao LCG+XOR antes de enviar (padrao: payload em claro)")
    parser.add_argument("--use-unicorn", action="store_true", help="Usa emulacao Unicorn (themida_send_emu.py) para calcular o trailer de 1 byte")
    parser.add_argument("--rewrite-c2s", action="store_true", help="Recalcula frame a frame o trailer de 1B de pacotes C->S do Ragexe apos injecao")
    parser.add_argument("--wait-stream", type=float, default=10.0, help="Tempo maximo (s) aguardando trafego TCP ativo (padrao: 10.0)")
    parser.add_argument("--hold", type=float, default=2.0, help="Tempo (s) mantendo o relay ativo apos injetar (padrao: 2.0; <=0 para modo continuo ate Ctrl+C)")
    parser.add_argument("--auto-farm", action="store_true", help="Ativa controlador autonomo de farm (LOOT/COMBAT/PATROL) via pacotes de rede")
    parser.add_argument("--map", default=None, help="Nome inicial do mapa (ex: prt_fild08) para o modo --auto-farm")
    args = parser.parse_args()

    if not args.sniff_c2s and args.test_walk is None and args.test_walk_seq is None and not args.auto_farm:
        parser.print_help()
        return

    if pydivert is None:
        raise SystemExit("[erro] pydivert nao esta instalado neste ambiente.")

    if args.sniff_c2s:
        _run_sniff_c2s(args)
        return

    if args.auto_farm:
        _run_auto_farm(args)
        return

    walk_targets: list[tuple[int, int]] = (
        [_parse_xy_pair(args.test_walk_seq[0], parser), _parse_xy_pair(args.test_walk_seq[1], parser)]
        if args.test_walk_seq is not None
        else [(int(args.test_walk[0]), int(args.test_walk[1]))]
    )

    seed32: int | None = None
    if args.encode_xor:
        if args.seed32 is not None:
            seed32 = _parse_hex_u32(args.seed32, "--seed32", parser)
        else:
            try:
                seed32 = read_obf_seed_from_process()
            except Exception as exc:
                raise SystemExit(f"[erro] Falha ao ler m_obfKey_lo em modo somente-leitura: {exc}") from None

    post_inject_log = threading.Event()

    def _on_relay_packet(direction: str, pkt_bytes: bytes, _from_syn: bool) -> None:
        if not post_inject_log.is_set() or len(pkt_bytes) < 2:
            return
        op = struct.unpack("<H", pkt_bytes[:2])[0]
        if direction == "C->S":
            print(f"[relay C->S] op=0x{op:04X} len={len(pkt_bytes):3d} chk=0x{pkt_bytes[-1]:02X}", flush=True)
        else:
            print(f"[relay S->C] op=0x{op:04X} len={len(pkt_bytes):3d}", flush=True)

    relay = PacketRelay(
        port=args.port,
        seed32=seed32,
        on_packet=_on_relay_packet,
        use_unicorn=(True if args.use_unicorn else None),
        device_path=args.device,
        dtb=args.dtb,
    )
    if args.rewrite_c2s:
        print("[PacketRelay] Aviso: --rewrite-c2s ignorado; pacotes originais do Ragexe.exe nunca sao reescritos.", flush=True)
    if isinstance(relay.checksum_engine, UnicornChecksumEngine):
        modo = "explicito (--use-unicorn)" if args.use_unicorn else "fallback automatico (checksum_params.json ausente)"
        print(f"[PacketRelay] Engine Unicorn ativa ({modo}).", flush=True)
    elif not relay.is_calibrated():
        print("[PacketRelay] Aviso: tools/checksum_params.json ausente/nao calibrado; trailer de 1 byte nao sera anexado.", flush=True)
    if not relay.start(args.port):
        raise SystemExit("[erro] Nao foi possivel iniciar PacketRelay (WinDivert/pydivert).")

    try:
        deadline = time.monotonic() + max(0.5, float(args.wait_stream))
        print(f"[PacketRelay] Aguardando trafego TCP na porta {args.port}...")
        while time.monotonic() < deadline and not relay.has_stream():
            time.sleep(0.05)
        if not relay.has_stream():
            raise SystemExit(
                f"[erro] Nenhum trafego TCP capturado na porta {args.port} em {args.wait_stream:.1f}s "
                "(verifique a porta do map-server e mova o personagem/aguarde um pacote)."
            )
        ok = False
        for idx, (x, y) in enumerate(walk_targets):
            if idx > 0:
                print(f"[PacketRelay] Aguardando 3.0s antes do proximo walk({x}, {y})...", flush=True)
                time.sleep(3.0)
            raw_pkt = RagnarokPacketCodec.pack_walk(x, y)
            if args.encode_xor and seed32 is not None:
                tag_byte, slot_idx, encoded = RagnarokPacketCodec(seed32).encode(raw_pkt)
                print(
                    f"[PacketRelay] walk({x}, {y}) -> 0x035F raw={raw_pkt.hex()} | "
                    f"seed32=0x{seed32:08X} tag=0x{tag_byte:02X} slot={slot_idx} wire={encoded.hex()}",
                    flush=True,
                )
            else:
                print(f"[PacketRelay] walk({x}, {y}) -> 0x035F payload={raw_pkt.hex()} (em claro)", flush=True)
            try:
                ok = relay.walk(x, y, seed32=seed32, encode=bool(args.encode_xor))
            except Exception as exc:
                raise SystemExit(f"[erro] Falha ao calcular/injetar walk({x}, {y}): {exc}") from None
            print(f"[PacketRelay] walk({x}, {y}) injetado: {ok}", flush=True)
            if ok:
                post_inject_log.set()
            else:
                break
        if ok:
            if float(args.hold) <= 0:
                print("[PacketRelay] Modo continuo ativo (--hold 0; Ctrl+C para encerrar)...", flush=True)
                try:
                    while True:
                        time.sleep(0.2)
                except KeyboardInterrupt:
                    print("\n[PacketRelay] Encerrando modo continuo...", flush=True)
            else:
                time.sleep(float(args.hold))
    finally:
        relay.stop()


if __name__ == "__main__":
    main()

