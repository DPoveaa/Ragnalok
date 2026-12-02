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
        if not self.is_calibrated() or len(payload) < 3:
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
            if self._emu is not None:
                reset_fn = getattr(self._emu, "reset", None)
                if callable(reset_fn):
                    reset_fn()
                else:
                    self._emu.clear_advanced_state()

    def sync_passive(self) -> None:
        emu = self._emu
        if emu is not None:
            emu.mark_dirty()

    def close(self) -> None:
        with self._lock:
            if self._emu is not None:
                self._emu.close()
                self._emu = None

    def append_checksum(self, payload_without_trailer: bytes, context: dict | None = None) -> bytes:
        skip_xor = self._skip_xor if not context else bool(context.get("skip_xor", self._skip_xor))
        commit_state = True if not context else bool(context.get("commit_state", True))
        force_refresh = False if not context else bool(context.get("force_refresh", False))
        with self._lock:
            return self._get_emu().build_packet(
                bytes(payload_without_trailer),
                skip_xor=skip_xor,
                commit_state=commit_state,
                force_refresh=force_refresh,
            )

    def sign_packet(self, payload_without_trailer: bytes, *, skip_xor: bool = False, commit_state: bool = True) -> bytes:
        with self._lock:
            return self._get_emu().sign_packet(
                bytes(payload_without_trailer), skip_xor=skip_xor, commit_state=commit_state
            )

    def rewrite_client_packet(self, frame_with_trailer: bytes, context: dict | None = None) -> bytes:
        if len(frame_with_trailer) < 3:
            return frame_with_trailer
        body = frame_with_trailer[:-1]
        signed = self.append_checksum(body, context)
        return body + bytes((signed[-1],))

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
        self._state_dirty: bool = False
        self._native_action_seq: int = 0
        self._abort_pending_inject: bool = False
        self._bot_paused: bool = False
        self._seed32: int | None = None if seed32 is None else (int(seed32) & 0xFFFFFFFF)
        self._on_c2s_packet: Callable[[bytes], None] | None = on_c2s_packet
        self._on_packet: Callable[[str, bytes, bool], None] | None = on_packet
        self._lock = threading.Lock()
        self._checksum_lock = threading.Lock()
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
        self._ragexe_pid: int | None = None
        self._watchdog_thread: threading.Thread | None = None
        self._last_params_check: float = 0.0
        self._c2s_lengths: dict[int, int] | None = None
        self._rewrite_queue: queue.Queue = queue.Queue()
        self._rewrite_thread: threading.Thread | None = None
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

                self._c2s_lengths = packet_lengths(DEFAULT_LENGTHS)
            except Exception:
                self._c2s_lengths = {}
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

    def _reset_active_session_locked(
        self, *, clear_non_draining: bool = False, reset_engine: bool = True
    ) -> None:
        """Reseta todo estado da sessão ativa (streams não-drenando, fila de reescrita e engine de checksum)."""
        if clear_non_draining:
            stale_keys = [
                k for k in self._streams
                if k[1] == self._port or k[3] == self._port
                or (k[1] not in self._draining_ports and k[3] not in self._draining_ports)
            ]
            for k in stale_keys:
                self._streams.pop(k, None)
        self._stream = None
        self._injected_seq_offset = 0
        self._injected_offset = 0
        self._state_dirty = False
        self._abort_pending_inject = False
        self._bot_suspended_until = 0.0
        self._seen_accept = False
        self._seen_007d = False
        self._disconnected = False
        self._walk_last_cell = None
        self._walk_c2s_last_cell = None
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
            self._post_teleport_grace_until = max(self._post_teleport_grace_until, now + 0.25)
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
            self._post_teleport_grace_until = min(self._post_teleport_grace_until, now + 0.25)
            self._teleport_pending_until = min(self._teleport_pending_until, now + 0.25)
            if self._map_loading:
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
            self._post_teleport_grace_until = min(self._post_teleport_grace_until, now + 0.25)
            self._teleport_pending_until = min(self._teleport_pending_until, now + 0.25)
            if self._map_loading:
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
            self._post_teleport_grace_until = min(max(self._post_teleport_grace_until, now + 0.25), now + 0.25)
            self._teleport_pending_until = min(self._teleport_pending_until, now + 0.25)
            self._disconnected = False
            self._bot_suspended_until = 0.0
            self._abort_pending_inject = False
            if self._map_loading:
                self._map_loading = False
                self._map_ready_at = 0.0
                unlocked = True
        if unlocked:
            print("[PacketRelay] 0x007D confirmado; map_loading=False.", flush=True)

    def reset_session(self) -> None:
        """Reseta apenas o engine (ThemidaSendEmulator) sem descartar o TcpStreamState ativo."""
        with self._checksum_lock:
            with self._lock:
                self._injected_offset = 0
                self._injected_seq_offset = 0
                self._state_dirty = False
                self._abort_pending_inject = False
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
        """Retorna True se a conexão TCP ativa teve pacotes injetados que alteraram o offset SEQ/ACK."""
        with self._lock:
            if not self._running:
                return False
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

    def _find_active_ragexe_map_socket(self) -> tuple[str, int] | None:
        """Consulta conexões TCP ESTABLISHED externas de Ragexe.exe (excluindo loopback e 6900/6121)."""
        try:
            import ipaddress
            import psutil
        except ImportError:
            return None

        proc = None
        if self._ragexe_pid is not None:
            try:
                cand = psutil.Process(self._ragexe_pid)
                if (cand.name() or "").lower() == "ragexe.exe":
                    proc = cand
            except (psutil.NoSuchProcess, psutil.AccessDenied):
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

    def _rewrite_loop(self) -> None:
        """Re-assina frames C->S em thread dedicada (ordem FIFO) para nao bloquear a captura WinDivert."""
        while True:
            item = self._rewrite_queue.get()
            if item is None:
                break
            try:
                if len(item) == 8:
                    w, pkt, payload, stream_from_syn, do_rewrite, modified, orig_tcp_seq, conn_key = item
                else:
                    w, pkt, payload, stream_from_syn, do_rewrite, modified, orig_tcp_seq = item
                    conn_key = None
                sent = False
                send_div = self._divert or w
                with self._checksum_lock:
                    if do_rewrite and payload:
                        try:
                            cached_payload: bytes | None = None
                            with self._lock:
                                st = self._streams.get(conn_key) if conn_key is not None else self._stream
                                if st is not None:
                                    cached_payload = _lookup_cached_rewrite(
                                        st.rewritten_by_seq, orig_tcp_seq, len(payload)
                                    )
                            if st is None:
                                do_rewrite = False
                            elif cached_payload is not None and len(cached_payload) == len(payload):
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
                                frames = _slice_ro_frames(payload, self._get_c2s_lengths(), is_c2s=True)
                                rewritten_frames: list[bytes] = []
                                for frame in frames:
                                    if len(frame) >= 3:
                                        with self._lock:
                                            st_cur = self._streams.get(conn_key) if conn_key is not None else self._stream
                                            if st_cur is not None:
                                                st_cur.packet_counter += 1
                                            cnt = st_cur.packet_counter if st_cur is not None else 0
                                        chk_orig = frame[-1]
                                        raw_orig = frame.hex()
                                        t0_rw = time.perf_counter()
                                        new_frame = self._engine.rewrite_client_packet(
                                            frame, {"stream": st_cur, "counter": cnt}
                                        )
                                        dt_ms = (time.perf_counter() - t0_rw) * 1000.0
                                        chk_new = new_frame[-1]
                                        raw_new = new_frame.hex()
                                        op = struct.unpack_from("<H", frame, 0)[0]
                                        print(
                                            f"[PacketRelay] rewrite C->S op=0x{op:04X} len={len(frame)} "
                                            f"chk=0x{chk_orig:02X}->0x{chk_new:02X} "
                                            f"raw_orig={raw_orig} raw_new={raw_new} (dt={dt_ms:.1f}ms)",
                                            flush=True,
                                        )
                                        rewritten_frames.append(new_frame)
                                    else:
                                        rewritten_frames.append(frame)
                                new_payload = b"".join(rewritten_frames)
                                if len(new_payload) == len(payload):
                                    with self._lock:
                                        st_cur = self._streams.get(conn_key) if conn_key is not None else self._stream
                                        if st_cur is not None:
                                            st_cur.rewritten_by_seq[orig_tcp_seq] = new_payload
                                    if new_payload != payload:
                                        pkt.payload = new_payload
                                        payload = new_payload
                                        modified = True
                                    else:
                                        # Estado do emulador voltou a bater com o raw_orig do cliente
                                        self._state_dirty = False
                        except Exception as exc:
                            print(f"[PacketRelay] ERRO _rewrite_loop (re-assinar {len(payload)}B): {exc}", flush=True)

                    try:
                        if modified or do_rewrite:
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

    _NATIVE_ACTION_OPCODES = frozenset((0x035F, 0x0360, 0x00A7))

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
                elif tcp.syn and not tcp.ack and tcp.dst_port not in (443, 4500, 6121, 6900) and self._map_loading:
                    if cur_port > 0 and cur_port != int(tcp.dst_port):
                        self._draining_ports.add(cur_port)
                    self._port = int(tcp.dst_port)
                    cur_port = self._port
                    self._reset_active_session_locked(clear_non_draining=True)
                else:
                    w.send(pkt)
                    return
        if drain_forward:
            if drain_modified:
                pkt.recalculate_checksums()
            w.send(pkt)
            return

        with self._lock:
            is_outbound_hint = (tcp.dst_port == self._port)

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
                                f"[PacketRelay] Nova conexão TCP -> {pkt.dst_addr}:{tcp.dst_port} "
                                f"(src_port={tcp.src_port}); estado resetado."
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
                            if self._contains_native_action_opcode(payload):
                                self._native_action_seq += 1
                                self._abort_pending_inject = True
                    else:
                        self._stream = st
                        st.interface = pkt.interface
                        st.last_window = _tcp_window(tcp)
                        st.updated_at = now
                        if payload and not tcp.syn:
                            st.native_c2s_count += 1
                            self._last_client_c2s_ts = time.monotonic()
                            self._client_input_seq += 1
                            if self._contains_native_action_opcode(payload):
                                self._native_action_seq += 1
                                self._abort_pending_inject = True
                        orig_tcp_seq = tcp.seq_num & 0xFFFFFFFF
                        step = len(payload) + (1 if tcp.fin else 0)
                        new_next = (tcp.seq_num + step) & 0xFFFFFFFF
                        if ((new_next - st.next_client_seq) & 0xFFFFFFFF) < 0x80000000:
                            st.next_client_seq = new_next
                        if st.seq_delta:
                            tcp.seq_num = (tcp.seq_num + st.seq_delta) & 0xFFFFFFFF
                            modified = True
                        if st.ack_delta:
                            tcp.ack_num = (tcp.ack_num + st.ack_delta) & 0xFFFFFFFF
                            modified = True
                        # Bypass de rewrite quando _state_dirty == False (estado sincronizado com o cliente).
                        # Só aciona Unicorn rewrite quando _state_dirty for True.
                        if (
                            not self._map_loading
                            and self._state_dirty
                            and payload
                            and len(payload) >= 3
                            and not tcp.syn
                            and self._engine.is_calibrated()
                            and self._rewrite_thread is not None
                            and self._rewrite_thread.is_alive()
                        ):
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
                        st.next_server_seq = (tcp.seq_num + step) & 0xFFFFFFFF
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
                    if tcp.fin or tcp.rst:
                        self._streams.pop(conn_key, None)
                        if self._stream is st:
                            self._stream = None
                        if self._passthrough_only and not self._streams and not self._draining_ports:
                            self._stop_event.set()
                active_st = self._streams.get(conn_key)
                stream_from_syn = bool(active_st.from_syn) if active_st is not None else False

            if is_outbound_hint and is_outbound and not fast_forward_raw and not should_rewrite:
                if modified:
                    pkt.recalculate_checksums()
                w.send(pkt)
                outbound_sent = True
                if payload and not tcp.syn and not self._state_dirty:
                    try:
                        self._engine.sync_passive()
                    except Exception:
                        pass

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
                if sc_op == 0x0BC7:
                    # Kick do servidor — para qualquer injeção e marca sessão como desconectada até novo login/mapa
                    with self._lock:
                        self._disconnected = True
                        self._bot_suspended_until = float("inf")
                        self._abort_pending_inject = True
                        self._walk_last_cell = None
                        self._injected_offset = 0
                        self._injected_seq_offset = 0
                        self._state_dirty = False
                    print(
                        "[PacketRelay] 0x0BC7 ZC_NOTIFY_BAN — sessão marcada como desconectada; "
                        "injeções interrompidas até novo login/mapa.",
                        flush=True,
                    )
                if sc_op in (0x0091, 0x0AC5, 0x0AC7, 0x0092):
                    self.begin_map_loading()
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

        if not outbound_sent:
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
            if is_outbound and self._map_loading:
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
                if not is_actor_init and len(payload) in (2, 3) and not tcp.syn and not tcp.fin:
                    if self._seen_accept or self._last_sc_at > self._map_loading_started_at:
                        is_actor_init = True
                if is_actor_init:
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
                if not st.from_syn and st.native_c2s_count < self._min_native_c2s_for_attach:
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
                    if self._walk_last_cell == walk_cell and (now_inj - self._walk_last_ts) < 0.65:
                        return True
                if (is_walk_op or not bypass_cooldown) and (now_inj - self._last_inject_ts) < 0.180:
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
                ack = st.next_server_seq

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
        _WALK_DEDUP_S = 2.0
        if self._walk_c2s_last_cell == cell and (now - self._walk_c2s_last_ts) < 0.4:
            return False
        if self._walk_last_cell == cell and (now - self._walk_last_ts) < _WALK_DEDUP_S:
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
    ) -> bool:
        """Injeta acao/ataque CZ_REQUEST_ACT2 (0x0437) no fluxo TCP C->S."""
        act = (0x07 if continuous else 0x00) if action_type is None else (int(action_type) & 0xFF)
        return self.send_client_packet(
            RagnarokPacketCodec.pack_action(target_id, act), seed32=seed32, encode=encode
        )

    def sit(self, player_aid: int | None = None, *, seed32: int | None = None, encode: bool = False) -> bool:
        """Injeta acao sentar CZ_REQUEST_ACT2 (0x0437, action=0x02) no fluxo TCP C->S."""
        target_id = int(self.player_aid if player_aid is None else player_aid) & 0xFFFFFFFF
        return self.send_client_packet(
            struct.pack("<HIB", 0x0437, target_id, 0x02), seed32=seed32, encode=encode
        )

    def stand(self, player_aid: int | None = None, *, seed32: int | None = None, encode: bool = False) -> bool:
        """Injeta acao levantar CZ_REQUEST_ACT2 (0x0437, action=0x03) no fluxo TCP C->S."""
        target_id = int(self.player_aid if player_aid is None else player_aid) & 0xFFFFFFFF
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
        seed32: int | None = None,
        encode: bool = False,
    ) -> bool:
        """Injeta CZ_USE_SKILL_TOGROUND (0x0366, 10B) no fluxo TCP C->S."""
        pkt = struct.pack(
            "<HHHHH",
            0x0366,
            int(skill_lv) & 0xFFFF,
            int(skill_id) & 0xFFFF,
            int(x) & 0xFFFF,
            int(y) & 0xFFFF,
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
        """Injeta CZ_USE_ITEM (0x0439, 8B) no fluxo TCP C->S."""
        aid = int(target_aid if target_aid is not None else self.player_aid) & 0xFFFFFFFF
        pkt = struct.pack("<HHI", 0x0439, int(inv_index) & 0xFFFF, aid)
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
    filled = 0
    for c_seq, c_bytes in rewritten_by_seq.items():
        c_len = len(c_bytes)
        if c_len == 0:
            continue
        # Distância modular de seq relativo a c_seq
        rel = (seq - c_seq) & 0xFFFFFFFF
        if rel < c_len:
            take = min(length, c_len - rel)
            out[0:take] = c_bytes[rel : rel + take]
            filled = max(filled, take)
        else:
            # c_seq começa dentro de [seq, seq + length)
            off = (c_seq - seq) & 0xFFFFFFFF
            if off < length:
                take = min(length - off, c_len)
                out[off : off + take] = c_bytes[:take]
                if off <= filled:
                    filled = max(filled, off + take)
    return bytes(out) if filled == length else None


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

