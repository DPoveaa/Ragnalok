"""Leitor direto somente-leitura para arquivos .grf (v0x200 / v0x300) em Python puro."""

from __future__ import annotations

from pathlib import Path
import struct
import threading
import zlib

_GRF_CACHE_LOCK = threading.Lock()
_GRF_PARSE_LOCK = threading.Lock()
_GRF_INDEX_CACHE: dict[tuple[str, int, int], dict[str, tuple[int, int, int, int, int]]] = {}
_MAX_GRF_TABLE_BYTES = 512 * 1024 * 1024

# Permutações e tabelas de substituição para o round DES legado de GRF.
_GRF_DES_IP = (
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
)
_GRF_DES_FP = tuple(_GRF_DES_IP.index(bit) + 1 for bit in range(1, 65))
_GRF_DES_E = (
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
)
_GRF_DES_P = (
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
)
_GRF_DES_SBOXES = (
    bytes.fromhex(
        "ef 03 41 fd d8 74 1e 47 26 ef fb 22 b3 d8 84 1e "
        "39 ac a7 60 62 c1 cd ba 5c 96 90 59 05 3b 7a 85 "
        "40 fd 1e c8 e7 8a 8b 21 da 43 64 9f 2d 14 b1 72 "
        "f5 5b c8 b6 9c 37 76 ec 39 a0 a3 05 52 6e 0f d9"
    ),
    bytes.fromhex(
        "a7 dd 0d 78 9e 0b e3 95 60 36 36 4f f9 60 5a a3 "
        "11 24 d2 87 c8 52 75 ec bb c1 4c ba 24 fe 8f 19 "
        "da 13 66 af 49 d0 90 06 8c 6a fb 91 37 8d 0d 78 "
        "bf 49 11 f4 23 e5 ce 3b 55 bc a2 57 e8 22 74 ce"
    ),
    bytes.fromhex(
        "2c ea c1 bf 4a 24 1f c2 79 47 a2 7c b6 d9 68 15 "
        "80 56 5d 01 33 fd f4 ae de 30 07 9b e5 83 9b 68 "
        "49 b4 2e 83 1f c2 b5 7c a2 19 d8 e5 7c 2f 83 da "
        "f7 6b 90 fe c4 01 5a 97 61 a6 3d 40 0b 58 e6 3d"
    ),
    bytes.fromhex(
        "4d d1 b2 0f 28 bd e4 78 f6 4a 0f 93 8b 17 d1 a4 "
        "3a ec c9 35 93 56 7e cb 55 20 a0 fe 6c 89 17 62 "
        "17 62 4b b1 b4 de d1 87 c9 14 3c 4a 7e a8 e2 7d "
        "a0 9f f6 5c 6a 09 8d f0 0f e3 53 25 95 36 28 cb"
    ),
)
_GRF_SHUFFLE_SWAP = {
    byte: partner
    for a, b in (
        (0x00, 0x2B), (0x6C, 0x80), (0x01, 0x68), (0x48, 0x77),
        (0x60, 0xFF), (0xB9, 0xC0), (0xFE, 0xEB),
    )
    for byte, partner in ((a, b), (b, a))
}


def _grf_permute(value: int, width: int, order: tuple[int, ...]) -> int:
    result = 0
    for bit in order:
        result = (result << 1) | ((value >> (width - bit)) & 1)
    return result


def _grf_decode_block(block: bytes) -> bytes:
    value = _grf_permute(int.from_bytes(block, "big"), 64, _GRF_DES_IP)
    expanded = _grf_permute(value & 0xFFFFFFFF, 32, _GRF_DES_E)
    substituted = 0
    for index, table in enumerate(_GRF_DES_SBOXES):
        pair = (expanded >> (36 - 12 * index)) & 0xFFF
        byte = (table[pair >> 6] & 0xF0) | (table[pair & 0x3F] & 0x0F)
        substituted = (substituted << 8) | byte
    value ^= _grf_permute(substituted, 32, _GRF_DES_P) << 32
    return _grf_permute(value, 64, _GRF_DES_FP).to_bytes(8, "big")


def _grf_decode_entry(raw: bytes, compressed_size: int, flags: int) -> bytes:
    if not flags & 0x06:
        return raw[:compressed_size]
    data = bytearray(raw)
    mixed = bool(flags & 0x02)
    digits = len(str(compressed_size))
    if digits < 3:
        cycle = 1
    elif digits < 5:
        cycle = digits + 1
    elif digits < 7:
        cycle = digits + 9
    else:
        cycle = digits + 15

    block_count = len(data) // 8
    for index in range(min(block_count, 20)):
        offset = index * 8
        data[offset:offset + 8] = _grf_decode_block(data[offset:offset + 8])
    if mixed:
        plaintext_index = 0
        for index in range(20, block_count):
            offset = index * 8
            if index % cycle == 0:
                data[offset:offset + 8] = _grf_decode_block(data[offset:offset + 8])
                continue
            if plaintext_index and plaintext_index % 7 == 0:
                block = data[offset:offset + 8]
                last = _GRF_SHUFFLE_SWAP.get(block[7], block[7])
                data[offset:offset + 8] = bytes((
                    block[3], block[4], block[6], block[0],
                    block[1], block[2], block[5], last,
                ))
            plaintext_index += 1
    return bytes(data[:compressed_size])


class GrfReader:
    """Leitor direto somente-leitura (`rb`) para arquivos GRF (v0x200 / v0x300) usando struct + zlib."""

    def __init__(self, path: str | Path = r"D:\Jogos\Ragnarok\data.grf"):
        self.path = Path(path)
        self.entries: dict[str, tuple[int, int, int, int, int]] = {}
        self._parse_index()

    def _parse_index(self) -> None:
        if not self.path.is_file():
            return
        try:
            st = self.path.stat()
            cache_key = (str(self.path.resolve()), int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            cache_key = None

        if cache_key is not None:
            with _GRF_CACHE_LOCK:
                cached = _GRF_INDEX_CACHE.get(cache_key)
                if cached is not None:
                    self.entries = cached
                    return

        parsed: dict[str, tuple[int, int, int, int, int]] = {}
        raw_table: bytes = b""
        try:
            with _GRF_PARSE_LOCK:
                if cache_key is not None:
                    with _GRF_CACHE_LOCK:
                        cached = _GRF_INDEX_CACHE.get(cache_key)
                        if cached is not None:
                            self.entries = cached
                            return
                with open(self.path, "rb") as f:
                    file_size = st.st_size if cache_key is not None else self.path.stat().st_size
                    header = f.read(46)
                    if len(header) < 46:
                        return
                    if not (header.startswith(b"Master of Magic\0") or header.startswith(b"Event Horizon\0")):
                        return
                    version = struct.unpack_from("<I", header, 42)[0]
                    major = (version >> 8) & 0xFF
                    is_64 = (major == 3 and header[35] == header[36] == header[37] == 0)
                    if is_64:
                        table_offset = struct.unpack_from("<q", header, 30)[0]
                        seek_pos = 46 + table_offset + 4
                        if table_offset < 0 or seek_pos + 8 > file_size:
                            return
                        f.seek(seek_pos)
                        size_hdr = f.read(8)
                        if len(size_hdr) < 8:
                            return
                        compressed_size, uncompressed_size = struct.unpack("<II", size_hdr)
                        if (
                            compressed_size <= 0
                            or compressed_size > _MAX_GRF_TABLE_BYTES
                            or seek_pos + 8 + compressed_size > file_size
                            or uncompressed_size > _MAX_GRF_TABLE_BYTES
                        ):
                            return
                        comp_data = f.read(compressed_size)
                        if len(comp_data) != compressed_size:
                            return
                        decomp = zlib.decompressobj()
                        raw_table = decomp.decompress(comp_data, _MAX_GRF_TABLE_BYTES)
                        del comp_data
                        unpack = struct.Struct("<IIIBq").unpack_from
                        trailer = 21
                    elif major in (2, 3):
                        table_offset = struct.unpack_from("<I", header, 30)[0]
                        seek_pos = 46 + table_offset
                        if seek_pos + 8 > file_size:
                            return
                        f.seek(seek_pos)
                        size_hdr = f.read(8)
                        if len(size_hdr) < 8:
                            return
                        compressed_size, uncompressed_size = struct.unpack("<II", size_hdr)
                        if (
                            compressed_size <= 0
                            or compressed_size > _MAX_GRF_TABLE_BYTES
                            or seek_pos + 8 + compressed_size > file_size
                            or uncompressed_size > _MAX_GRF_TABLE_BYTES
                        ):
                            return
                        comp_data = f.read(compressed_size)
                        if len(comp_data) != compressed_size:
                            return
                        decomp = zlib.decompressobj()
                        raw_table = decomp.decompress(comp_data, _MAX_GRF_TABLE_BYTES)
                        del comp_data
                        unpack = struct.Struct("<IIIBI").unpack_from
                        trailer = 17
                    else:
                        return

                pos = 0
                total = len(raw_table)
                find = raw_table.find
                while pos < total:
                    search_end = min(total, pos + 1024)
                    end = find(b"\0", pos, search_end)
                    if end < 0:
                        break
                    name_bytes = raw_table[pos:end]
                    pos = end + 1
                    if pos + trailer > total:
                        break
                    entry_hdr = raw_table[pos:pos + trailer]
                    if len(entry_hdr) != trailer:
                        break
                    c, ca, u, fl, off = unpack(entry_hdr, 0)
                    pos += trailer
                    if not name_bytes or len(name_bytes) > 512 or not (fl & 0x01) or off < 0:
                        continue
                    if name_bytes.isascii():
                        name_str = name_bytes.decode("ascii").lower().replace("/", "\\")
                    else:
                        try:
                            name_str = name_bytes.decode("cp949", errors="replace").lower().replace("/", "\\")
                        except (UnicodeError, MemoryError):
                            name_str = name_bytes.decode("latin-1", errors="replace").lower().replace("/", "\\")
                    parsed[name_str] = (off, c, ca, u, fl)
        except Exception as exc:
            print(f"[GrfReader] Aviso ao ler GRF ({self.path}): {exc}", flush=True)
            return
        finally:
            raw_table = b""

        self.entries = parsed
        if cache_key is not None and parsed:
            with _GRF_CACHE_LOCK:
                _GRF_INDEX_CACHE[cache_key] = parsed

    def _lookup(self, path: str):
        norm = path.lower().replace("/", "\\").strip("\\")
        if norm in self.entries:
            return self.entries[norm]
        data_norm = f"data\\{norm}"
        if data_norm in self.entries:
            return self.entries[data_norm]
        if norm.startswith("data\\"):
            sub_norm = norm[5:]
            if sub_norm in self.entries:
                return self.entries[sub_norm]
        return None

    def __contains__(self, path: str) -> bool:
        return self._lookup(path) is not None

    def namelist(self) -> list[str]:
        return list(self.entries.keys())

    def read(self, path: str) -> bytes:
        entry = self._lookup(path)
        if entry is None:
            raise FileNotFoundError(f"{path} nao encontrado em {self.path}")
        off, c, ca, u, fl = entry
        with open(self.path, "rb") as f:
            f.seek(46 + off)
            raw = f.read(ca)
        if c > ca or len(raw) != ca:
            raise ValueError(f"Entrada GRF truncada: {path}")
        data = zlib.decompress(_grf_decode_entry(raw, c, fl))
        if len(data) != u:
            raise ValueError(f"Tamanho incorreto na entrada GRF: {path}")
        return data

    def read_gat(self, map_name: str) -> bytes:
        norm = map_name.lower().removesuffix(".gat").removesuffix(".rsw").removesuffix(".gnd")
        return self.read(f"data\\{norm}.gat")

    def close(self) -> None:
        pass

    def __enter__(self) -> GrfReader:
        return self

    def __exit__(self, *args) -> None:
        pass


__all__ = ["GrfReader"]
