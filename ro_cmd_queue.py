#!/usr/bin/env python3
"""Serializador de protocolo Ragnarok Online (LCG + XOR) e buffer circular de comandos."""

from __future__ import annotations

import argparse
import ctypes
import struct
import time
from typing import Any


LCG_SEED_SUB = 0x61C88647
LCG_MUL = 0x10A860C1
LCG_MOD = 0xFFFFFFFB
RING_CAPACITY = 16
SLOT_PAYLOAD_MAX = 24
VTABLE_COPY_COUNT = 64
S_INSTANCE_VA = 0x017FD1B0

# Layout alinhado em cave RWX (.themida) a partir de 0x01F72260 (ou base dinamica)
RING_BUFFER_VA = 0x01F72260   # CommandRingBuffer32 (524 bytes: head, tail, capacity=16, slots[16])
CTRL_BLOCK_VA = 0x01F72480    # ControlBlock32: orig_fn_ptr[4B], key8[8B], scratch_buf[32B]
TRAMPOLINE_VA = 0x01F724B0    # Trampolim para hook_va direto (bytes roubados + jmp retorno)
DISPATCH_TABLE_VA = 0x01F724C0  # Tabela de 64 ponteiros (256 bytes)
ADAPTER_CODE_VA = 0x01F725C0  # Rotina adaptadora x86 (__thiscall)
CTRL_OFFSET = CTRL_BLOCK_VA - RING_BUFFER_VA
TRAMPOLINE_OFFSET = TRAMPOLINE_VA - RING_BUFFER_VA
DISPATCH_TABLE_OFFSET = DISPATCH_TABLE_VA - RING_BUFFER_VA
ADAPTER_CODE_OFFSET = ADAPTER_CODE_VA - RING_BUFFER_VA
ARCH3_REGION_SIZE = 0x460
CRAG_SENDPACKET_VA = 0x004075A0
CSTREAM_FLUSHSEND_VA = 0x00408AC0
CRAG_OBF_SEED_OFFSET = 0x88


def compute_arch3_layout(base_va: int = RING_BUFFER_VA) -> dict[str, int]:
    """Calcula os enderecos do buffer circular, bloco de controle, trampolim, tabela e adaptador."""
    base = int(base_va) & 0xFFFFFFFF
    return {
        "ring_buffer_va": base,
        "ctrl_block_va": base + CTRL_OFFSET,
        "trampoline_va": base + TRAMPOLINE_OFFSET,
        "dispatch_table_va": base + DISPATCH_TABLE_OFFSET,
        "adapter_code_va": base + ADAPTER_CODE_OFFSET,
    }
TEXT_START_VA = 0x00401000
TEXT_END_VA = 0x01197FFF


def _is_text_va(va: int) -> bool:
    addr = int(va) & 0xFFFFFFFF
    return TEXT_START_VA <= addr <= TEXT_END_VA


def pack_ro_coords(x: int, y: int, direction: int = 0) -> bytes:
    """Empacota coordenadas (x, y, direction) no formato compacto de 3 bytes do cliente RO."""
    xi = int(x) & 0x3FF
    yi = int(y) & 0x3FF
    di = int(direction) & 0x0F
    b0 = (xi >> 2) & 0xFF
    b1 = ((xi & 0x03) << 6) | ((yi >> 4) & 0x3F)
    b2 = ((yi & 0x0F) << 4) | di
    return bytes((b0, b1, b2))


def unpack_ro_coords(raw: bytes) -> tuple[int, int, int]:
    """Desempacota coordenadas (x, y, direction) do formato compacto de 3 bytes do cliente RO."""
    b0, b1, b2 = raw[0], raw[1], raw[2]
    x = (b0 << 2) | (b1 >> 6)
    y = ((b1 & 0x3F) << 4) | (b2 >> 4)
    d = b2 & 0x0F
    return (x, y, d)


assert unpack_ro_coords(pack_ro_coords(87, 130, 0)) == (87, 130, 0)
assert unpack_ro_coords(pack_ro_coords(276, 371, 0)) == (276, 371, 0)


class RagnarokPacketCodec:
    """Codec de pacotes com ofuscacao LCG 32-bit (0x004075A0 / 0x004FD4C0) e serializadores binarios."""

    def __init__(self, initial_seed32: int = 0) -> None:
        self.seed32 = int(initial_seed32) & 0xFFFFFFFF

    @staticmethod
    def derive_key(seed32: int) -> bytes:
        """Gera a chave de 8 bytes via LCG 32-bit a partir de seed32."""
        state = (int(seed32) - LCG_SEED_SUB) & 0xFFFFFFFF
        key = bytearray(8)
        for i in range(8):
            state = (state * LCG_MUL) % LCG_MOD
            key[i] = (state >> 16) & 0xFF
        return bytes(key)

    def encode(self, payload: bytes, seed32: int | None = None) -> tuple[int, int, bytes]:
        """Aplica XOR com chave expandida de 16 bytes e retorna (tag_byte, slot_idx, encoded_bytes)."""
        active_seed = self.seed32 if seed32 is None else (int(seed32) & 0xFFFFFFFF)
        key = self.derive_key(active_seed)
        expanded = key + key
        encoded = bytes(b ^ expanded[idx % 16] for idx, b in enumerate(payload))
        return key[0], active_seed & 3, encoded

    @staticmethod
    def pack_walk(x: int, y: int) -> bytes:
        """Serializa pacote CZ_REQUEST_MOVE2 (0x035F, 5 bytes) com coordenadas em 3 bytes."""
        return struct.pack("<H", 0x035F) + pack_ro_coords(x, y, 0)

    @staticmethod
    def pack_action(target_gid: int, action_type: int) -> bytes:
        """Serializa pacote CZ_REQUEST_ACT2 (0x0437, 7 bytes)."""
        return struct.pack("<HIB", 0x0437, int(target_gid) & 0xFFFFFFFF, int(action_type) & 0xFF)

    @staticmethod
    def pack_use_skill(skill_id: int, skill_lv: int, target_gid: int) -> bytes:
        """Serializa pacote CZ_USE_SKILL (0x0438, 10 bytes)."""
        return struct.pack(
            "<HHHI",
            0x0438,
            int(skill_lv) & 0xFFFF,
            int(skill_id) & 0xFFFF,
            int(target_gid) & 0xFFFFFFFF,
        )

    @staticmethod
    def pack_use_item(item_index: int, account_id: int) -> bytes:
        """Serializa pacote CZ_USE_ITEM (0x0439, 8 bytes)."""
        return struct.pack("<HHI", 0x0439, int(item_index) & 0xFFFF, int(account_id) & 0xFFFFFFFF)

    @staticmethod
    def pack_pickup(item_gid: int) -> bytes:
        """Serializa pacote CZ_ITEM_PICKUP2 (0x0362, 6 bytes)."""
        return struct.pack("<HI", 0x0362, int(item_gid) & 0xFFFFFFFF)


class CommandSlot32(ctypes.Structure):
    """Slot de comando de layout fixo de 32 bytes."""

    _pack_ = 1
    _fields_ = [
        ("seq", ctypes.c_uint32),
        ("tag_byte", ctypes.c_uint8),
        ("slot_idx", ctypes.c_uint8),
        ("length", ctypes.c_uint16),
        ("payload", ctypes.c_uint8 * SLOT_PAYLOAD_MAX),
    ]


class CommandRingBuffer32(ctypes.Structure):
    """Buffer circular de layout fixo com capacidade para 16 slots de 32 bytes."""

    _pack_ = 1
    _fields_ = [
        ("head", ctypes.c_uint32),
        ("tail", ctypes.c_uint32),
        ("capacity", ctypes.c_uint32),
        ("slots", CommandSlot32 * RING_CAPACITY),
    ]

    def __init__(self, capacity: int = RING_CAPACITY) -> None:
        super().__init__()
        self.head = 0
        self.tail = 0
        self.capacity = min(int(capacity), RING_CAPACITY)

    def count(self) -> int:
        """Retorna a quantidade de comandos atualmente enfileirados."""
        return (self.head - self.tail) & 0xFFFFFFFF

    def is_empty(self) -> bool:
        """Indica se o buffer circular esta vazio."""
        return self.head == self.tail

    def is_full(self) -> bool:
        """Indica se o buffer circular atingiu a capacidade maxima."""
        return self.count() >= self.capacity

    def enqueue(self, seq: int, tag_byte: int, slot_idx: int, data: bytes) -> bool:
        """Enfileira um comando serializado no proximo slot disponivel."""
        if self.is_full() or len(data) > SLOT_PAYLOAD_MAX:
            return False
        idx = self.head % self.capacity
        slot = self.slots[idx]
        slot.seq = int(seq) & 0xFFFFFFFF
        slot.tag_byte = int(tag_byte) & 0xFF
        slot.slot_idx = int(slot_idx) & 0xFF
        slot.length = len(data)
        ctypes.memset(slot.payload, 0, SLOT_PAYLOAD_MAX)
        for i, b in enumerate(data):
            slot.payload[i] = b
        self.head = (self.head + 1) & 0xFFFFFFFF
        return True

    def dequeue(self) -> tuple[int, int, int, bytes] | None:
        """Remove e retorna (seq, tag_byte, slot_idx, payload_bytes) do slot mais antigo."""
        if self.is_empty():
            return None
        idx = self.tail % self.capacity
        slot = self.slots[idx]
        data = bytes(slot.payload[: slot.length])
        result = (slot.seq, slot.tag_byte, slot.slot_idx, data)
        self.tail = (self.tail + 1) & 0xFFFFFFFF
        return result


class ControlBlock32(ctypes.Structure):
    """Bloco de controle em 0x01F72480: orig_fn_ptr[4B], key8[8B], scratch_buf[32B]."""

    _pack_ = 1
    _fields_ = [
        ("orig_fn_ptr", ctypes.c_uint32),
        ("key8", ctypes.c_uint8 * 8),
        ("scratch_buf", ctypes.c_uint8 * 32),
    ]


def _p32(val: int) -> bytes:
    return struct.pack("<I", int(val) & 0xFFFFFFFF)


def _i8(val: int) -> bytes:
    return struct.pack("<b", int(val))


def validate_x86_adapter(code: bytes, code_va: int = ADAPTER_CODE_VA) -> list[tuple[int, str, str]]:
    """Valida e desmonta a rotina x86 gerada usando capstone (32-bit)."""
    import capstone

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    insns = [(insn.address, insn.mnemonic, insn.op_str, insn.size) for insn in md.disasm(code, code_va)]
    decoded_bytes = sum(item[3] for item in insns)
    if decoded_bytes != len(code):
        raise ValueError(
            f"Validacao capstone falhou: {decoded_bytes}/{len(code)} bytes decodificados"
        )
    return [(addr, mnem, op) for addr, mnem, op, _ in insns]


def build_x86_adapter(
    base_addr: int = RING_BUFFER_VA,
    target_fn_va: int = CRAG_SENDPACKET_VA,
    instance_ptr_va: int = S_INSTANCE_VA,
    seed_va: int | None = None,
) -> bytes:
    """Gera e valida via capstone o adaptador x86 que preserva registradores e chama SendPacket."""
    ring_va = int(base_addr) & 0xFFFFFFFF
    head_va = ring_va + 0x00
    tail_va = ring_va + 0x04
    slots_va = ring_va + 0x0C

    ctrl_va = ring_va + (CTRL_BLOCK_VA - RING_BUFFER_VA)
    orig_fn_ptr_va = ctrl_va + 0x00
    key8_va = ctrl_va + 0x04
    scratch_buf_va = ctrl_va + 0x0C
    adapter_va = ring_va + (ADAPTER_CODE_VA - RING_BUFFER_VA)
    inst_va = int(instance_ptr_va) & 0xFFFFFFFF
    active_seed_va = (inst_va + CRAG_OBF_SEED_OFFSET) if seed_va is None else (int(seed_va) & 0xFFFFFFFF)

    code = bytearray()

    # Preserva eflags e todos os registradores de proposito geral (pushfd; pushad)
    code += b"\x9C\x60"

    # Compara head ([head_va]) e tail ([tail_va]); se iguais, vai para exit_restore
    code += b"\xA1" + _p32(head_va)
    code += b"\x3B\x05" + _p32(tail_va)
    code += b"\x0F\x84\x00\x00\x00\x00"
    je_empty_patch_off = len(code) - 4

    # Carrega ecx = read_u32(instance_ptr_va); se nulo, sai sem consumir
    code += b"\x8B\x0D" + _p32(inst_va)     # mov ecx, dword ptr [instance_ptr_va]
    code += b"\x85\xC9"                     # test ecx, ecx
    code += b"\x0F\x84\x00\x00\x00\x00"
    je_null_patch_off = len(code) - 4

    # Slot atual: (head & 0xF) * 32 + slots_va
    code += b"\x83\xE0\x0F"                 # and eax, 0xF
    code += b"\xC1\xE0\x05"                 # shl eax, 5
    code += b"\x8D\xB0" + _p32(slots_va)    # lea esi, [eax + slots_va]
    code += b"\x0F\xB7\x5E\x06"             # movzx ebx, word ptr [esi + 6] (pkt_len)
    code += b"\x83\xC6\x08"                 # add esi, 8 (&slot.payload)
    code += b"\xBF" + _p32(scratch_buf_va)  # mov edi, scratch_buf_va
    code += b"\x89\xD9"                     # mov ecx, ebx
    code += b"\xFC"                         # cld
    code += b"\xF3\xA4"                     # rep movsb
    code += b"\xFF\x05" + _p32(head_va)     # inc dword ptr [head_va]

    # Le seed32 em active_seed_va (0x017FD1B0 + 0x88)
    code += b"\xA1" + _p32(active_seed_va)  # mov eax, dword ptr [active_seed_va]
    code += b"\x2D" + _p32(LCG_SEED_SUB)    # sub eax, 0x61C88647

    # 8 iteracoes LCG -> key8_va
    code += b"\xB9" + _p32(LCG_MOD)         # mov ecx, 0xFFFFFFFB
    code += b"\xBE\x08\x00\x00\x00"         # mov esi, 8
    code += b"\xBF" + _p32(key8_va)         # mov edi, key8_va
    lcg_loop_off = len(code)
    code += b"\xBA" + _p32(LCG_MUL)         # mov edx, 0x10A860C1
    code += b"\xF7\xE2"                     # mul edx
    code += b"\xF7\xF1"                     # div ecx
    code += b"\x89\xD0"                     # mov eax, edx
    code += b"\xC1\xEA\x10"                 # shr edx, 16
    code += b"\x88\x17"                     # mov [edi], dl
    code += b"\x47"                         # inc edi
    code += b"\x4E"                         # dec esi
    code += b"\x75" + _i8(lcg_loop_off - (len(code) + 2))

    # XOR in-place em scratch_buf_va (comprimento em ebx)
    code += b"\x31\xF6"                     # xor esi, esi
    code += b"\x85\xDB"                     # test ebx, ebx
    code += b"\x74\x00"                     # jz xor_done
    jz_xor_patch_off = len(code) - 1
    xor_loop_off = len(code)
    code += b"\x89\xF2"                     # mov edx, esi
    code += b"\x83\xE2\x07"                 # and edx, 7
    code += b"\x8A\x82" + _p32(key8_va)     # mov al, [edx + key8_va]
    code += b"\x30\x86" + _p32(scratch_buf_va)  # xor [esi + scratch_buf_va], al
    code += b"\x46"                         # inc esi
    code += b"\x39\xDE"                     # cmp esi, ebx
    code += b"\x72" + _i8(xor_loop_off - (len(code) + 2))
    code[jz_xor_patch_off] = (len(code) - (jz_xor_patch_off + 1)) & 0xFF

    # Monta os 9 DWORDs na pilha (__thiscall, ret 0x24) com ecx = read_u32(instance_ptr_va)
    code += b"\x8B\x0D" + _p32(inst_va)     # mov ecx, dword ptr [instance_ptr_va]
    code += b"\x8B\x15" + _p32(active_seed_va)  # mov edx, dword ptr [active_seed_va]
    code += b"\x83\xE2\x03"                 # and edx, 3 (slot ativo)
    code += b"\x83\xEC\x24"                 # sub esp, 0x24
    code += b"\x31\xC0"                     # xor eax, eax
    for disp in (0x04, 0x08, 0x0C, 0x10, 0x14, 0x18, 0x1C, 0x20):
        code += b"\x89\x44\x24" + struct.pack("<B", disp)
    code += b"\x0F\xB6\x05" + _p32(key8_va) # movzx eax, byte ptr [key8_va]
    code += b"\x89\x04\x24"                 # mov [esp], eax
    code += b"\xC7\x44\xD4\x04" + _p32(scratch_buf_va)  # mov dword ptr [esp+edx*8+4], scratch_buf_va
    code += b"\x89\x5C\xD4\x08"             # mov [esp+edx*8+8], ebx

    # call target_fn_va
    call_rel32 = (int(target_fn_va) - (adapter_va + len(code) + 5)) & 0xFFFFFFFF
    code += b"\xE8" + _p32(call_rel32)

    # exit_restore:
    exit_off = len(code)
    for patch_off in (je_empty_patch_off, je_null_patch_off):
        je_rel32 = (exit_off - (patch_off + 4)) & 0xFFFFFFFF
        code[patch_off : patch_off + 4] = _p32(je_rel32)

    code += b"\x61\x9D"                     # popad; popfd
    code += b"\xFF\x25" + _p32(orig_fn_ptr_va)  # jmp dword ptr [orig_fn_ptr_va]

    result = bytes(code)
    validate_x86_adapter(result, code_va=adapter_va)
    return result


def _build_inline_trampoline(
    hook_va: int,
    code_bytes: bytes,
    trampoline_va: int,
    adapter_va: int = ADAPTER_CODE_VA,
) -> tuple[bytes, bytes, bytes]:
    """Calcula bytes roubados (>=5B em fronteira de instrucao), trampolim e patch JMP rel32."""
    import capstone

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    stolen_len = 0
    for insn in md.disasm(code_bytes, hook_va):
        stolen_len += insn.size
        if stolen_len >= 5:
            break
    if stolen_len < 5:
        raise RuntimeError(f"Nao foi possivel extrair >=5 bytes validos em 0x{hook_va:08X}")

    orig_bytes = code_bytes[:stolen_len]
    trampoline = bytearray(orig_bytes)
    ret_va = (hook_va + stolen_len) & 0xFFFFFFFF
    ret_rel32 = (ret_va - ((trampoline_va + len(trampoline)) + 5)) & 0xFFFFFFFF
    trampoline += b"\xE9" + _p32(ret_rel32)
    validate_x86_adapter(bytes(trampoline), code_va=trampoline_va)

    jmp_rel32 = (int(adapter_va) - (hook_va + 5)) & 0xFFFFFFFF
    patch_bytes = b"\xE9" + _p32(jmp_rel32) + (b"\x90" * (stolen_len - 5))
    return orig_bytes, bytes(trampoline), patch_bytes


class Arch3CommandClient:
    """Controlador de comandos via memoria fisica (Arquitetura 3)."""

    def __init__(
        self,
        bridge: Any,
        s_instance_va: int = S_INSTANCE_VA,
        base_va: int | None = None,
    ) -> None:
        self.bridge = bridge
        self.s_instance_va = int(s_instance_va)
        self.base_va: int | None = None if base_va is None else (int(base_va) & 0xFFFFFFFF)
        self._apply_layout(RING_BUFFER_VA if self.base_va is None else self.base_va)
        self.instance_ptr: int | None = None
        self.orig_vtable: int | None = None
        self.tick_slot_index: int | None = None
        self.orig_fn_ptr: int | None = None
        self.hook_va: int | None = None
        self.orig_hook_bytes: bytes | None = None
        self.orig_region_bytes: bytes | None = None
        self._seq: int = 1

    def _apply_layout(self, base_va: int) -> dict[str, int]:
        layout = compute_arch3_layout(base_va)
        self.ring_buffer_va = layout["ring_buffer_va"]
        self.ctrl_block_va = layout["ctrl_block_va"]
        self.trampoline_va = layout["trampoline_va"]
        self.dispatch_table_va = layout["dispatch_table_va"]
        self.adapter_code_va = layout["adapter_code_va"]
        return layout

    def _is_region_mapped(self, base_va: int, size: int = ARCH3_REGION_SIZE) -> bool:
        try:
            self.bridge.translate_range_pages(int(base_va) & 0xFFFFFFFF, int(size))
            return True
        except Exception:
            return False

    def resolve_base_va(self, base_va: int | None = None, min_size: int = ARCH3_REGION_SIZE) -> int:
        """Usa base_va explicito ou localiza cave RWX (P=1, R/W=1, NX=0) na PT do processo."""
        chosen = base_va if base_va is not None else self.base_va
        if chosen is None:
            chosen = find_rwx_cave_in_process_pt(self.bridge, dtb=self.bridge.dtb, min_size=min_size)
        chosen_addr = int(chosen) & 0xFFFFFFFF
        self.bridge.translate_range_pages(chosen_addr, ARCH3_REGION_SIZE)
        self.base_va = chosen_addr
        self._apply_layout(chosen_addr)
        return chosen_addr

    def _resolve_instance_and_vtable(self) -> tuple[int, int, bool]:
        """Resolve (instance_ptr, orig_vtable, inline_instance) suportando instancia inline em s_instance_va."""
        raw_val = self.bridge.read_u32(self.s_instance_va)
        if raw_val == 0:
            raise RuntimeError(f"s_instance nulo em 0x{self.s_instance_va:08X}")

        deref_val = self.bridge.read_u32(raw_val)
        if deref_val == 0:
            raise RuntimeError(f"ponteiro nulo em [0x{raw_val:08X} + 0x00]")

        if _is_text_va(deref_val):
            return self.s_instance_va, raw_val, True
        return raw_val, deref_val, False

    def _log_pre_write_state(
        self,
        dtb: int,
        inst_val: int,
        base_va: int,
        hook_va: int,
        base_pages: list[tuple[int, int]],
        hook_pages: list[tuple[int, int]],
        orig_hook_bytes: bytes,
        orig_region: bytes,
        extra_label: str = "",
    ) -> None:
        """Exibe DTB, enderecos virtuais/fisicos e bytes originais antes de qualquer escrita."""
        suffix = f" | {extra_label}" if extra_label else ""
        print(
            f"[arch3] Pre-escrita: DTB=0x{dtb:X} | s_instance(0x{self.s_instance_va:08X})=0x{inst_val:08X} "
            f"| base_va=0x{base_va:08X} | hook_va=0x{hook_va:08X}{suffix}"
        )
        for p_va, p_pa in base_pages:
            print(f"[arch3]   alvo base  VA=0x{p_va:08X} -> PA=0x{p_pa:X}")
        for p_va, p_pa in hook_pages:
            print(f"[arch3]   alvo hook  VA=0x{p_va:08X} -> PA=0x{p_pa:X}")
        print(
            f"[arch3]   orig_hook_bytes ({len(orig_hook_bytes)}B)={orig_hook_bytes.hex()} | "
            f"orig_base[0..16]={orig_region[:16].hex()} ({len(orig_region)}B)"
        )

    def install(
        self,
        tick_slot_index: int | None = None,
        hook_va: int | None = None,
        target_fn_va: int = CRAG_SENDPACKET_VA,
        base_va: int | None = None,
    ) -> None:
        """Instala o CommandRingBuffer32, bloco de controle, adaptador x86 e ponto de disparo."""
        if (self.instance_ptr is not None and self.orig_vtable is not None) or (
            self.hook_va is not None and self.orig_hook_bytes is not None
        ):
            raise RuntimeError("Arch3CommandClient ja esta instalado; chame uninstall() antes de reinstalar")

        active_base_va = self.resolve_base_va(base_va=base_va)
        dtb = self.bridge.dtb if self.bridge.dtb is not None else self.bridge.find_process_dtb()

        if tick_slot_index is None:
            active_hook_va = CSTREAM_FLUSHSEND_VA if hook_va is None else (int(hook_va) & 0xFFFFFFFF)
            if not _is_text_va(active_hook_va):
                raise ValueError(f"hook_va fora da secao .text: 0x{active_hook_va:08X}")

            inst_val = self.bridge.read_u32(self.s_instance_va)
            if inst_val == 0:
                raise RuntimeError(f"s_instance nulo em 0x{self.s_instance_va:08X}")

            hook_pages = self.bridge.translate_range_pages(active_hook_va, 32)
            base_pages = self.bridge.translate_range_pages(active_base_va, ARCH3_REGION_SIZE)
            code_probe = self.bridge.read_va(active_hook_va, 32)
            orig_bytes, trampoline, patch_bytes = _build_inline_trampoline(
                active_hook_va,
                code_probe,
                self.trampoline_va,
                adapter_va=self.adapter_code_va,
            )
            adapter_code = build_x86_adapter(
                base_addr=active_base_va,
                target_fn_va=target_fn_va,
                instance_ptr_va=self.s_instance_va,
                seed_va=self.s_instance_va + CRAG_OBF_SEED_OFFSET,
            )
            orig_region = self.bridge.read_va(active_base_va, ARCH3_REGION_SIZE)

            self._log_pre_write_state(
                dtb=dtb,
                inst_val=inst_val,
                base_va=active_base_va,
                hook_va=active_hook_va,
                base_pages=base_pages,
                hook_pages=hook_pages,
                orig_hook_bytes=orig_bytes,
                orig_region=orig_region,
            )

            ring = CommandRingBuffer32(RING_CAPACITY)
            self.bridge.write_va(self.ring_buffer_va, bytes(ring))

            ctrl = ControlBlock32()
            ctrl.orig_fn_ptr = self.trampoline_va
            self.bridge.write_va(self.ctrl_block_va, bytes(ctrl))

            self.bridge.write_va(self.trampoline_va, trampoline)
            self.bridge.write_va(self.adapter_code_va, adapter_code)

            self.instance_ptr = inst_val
            self.orig_fn_ptr = self.trampoline_va
            self.hook_va = active_hook_va
            self.orig_hook_bytes = orig_bytes
            self.orig_region_bytes = orig_region
            try:
                self.bridge.write_va(active_hook_va, patch_bytes)
            except Exception:
                try:
                    self.bridge.write_va(self.ring_buffer_va, orig_region)
                except Exception:
                    pass
                self.instance_ptr = None
                self.orig_fn_ptr = None
                self.hook_va = None
                self.orig_hook_bytes = None
                self.orig_region_bytes = None
                raise
            return

        slot_idx = int(tick_slot_index)
        if not (0 <= slot_idx < VTABLE_COPY_COUNT):
            raise ValueError(
                f"tick_slot_index fora do intervalo [0, {VTABLE_COPY_COUNT - 1}]: {slot_idx}"
            )

        instance_ptr, orig_vtable, _inline = self._resolve_instance_and_vtable()
        orig_ptrs = list(
            struct.unpack(
                f"<{VTABLE_COPY_COUNT}I",
                self.bridge.read_va(orig_vtable, VTABLE_COPY_COUNT * 4),
            )
        )

        orig_fn_ptr = (
            int(hook_va) & 0xFFFFFFFF
            if (hook_va is not None and _is_text_va(hook_va))
            else orig_ptrs[slot_idx]
        )
        if not _is_text_va(orig_fn_ptr):
            raise RuntimeError(
                f"Slot {slot_idx} da vtable 0x{orig_vtable:08X} nao aponta para .text valido: 0x{orig_fn_ptr:08X}"
            )

        adapter_code = build_x86_adapter(
            base_addr=active_base_va,
            target_fn_va=target_fn_va,
            instance_ptr_va=self.s_instance_va,
            seed_va=self.s_instance_va + CRAG_OBF_SEED_OFFSET,
        )
        base_pages = self.bridge.translate_range_pages(active_base_va, ARCH3_REGION_SIZE)
        vtable_pages = self.bridge.translate_range_pages(instance_ptr + 0x00, 4)
        orig_vtable_bytes = self.bridge.read_va(instance_ptr + 0x00, 4)
        orig_region = self.bridge.read_va(active_base_va, ARCH3_REGION_SIZE)

        self._log_pre_write_state(
            dtb=dtb,
            inst_val=instance_ptr,
            base_va=active_base_va,
            hook_va=orig_fn_ptr,
            base_pages=base_pages,
            hook_pages=vtable_pages,
            orig_hook_bytes=orig_vtable_bytes,
            orig_region=orig_region,
            extra_label=f"tick_slot={slot_idx} orig_vtable=0x{orig_vtable:08X}",
        )

        ring = CommandRingBuffer32(RING_CAPACITY)
        self.bridge.write_va(self.ring_buffer_va, bytes(ring))

        ctrl = ControlBlock32()
        ctrl.orig_fn_ptr = orig_fn_ptr
        self.bridge.write_va(self.ctrl_block_va, bytes(ctrl))

        patched_ptrs = list(orig_ptrs)
        patched_ptrs[slot_idx] = self.adapter_code_va
        self.bridge.write_va(self.dispatch_table_va, struct.pack(f"<{VTABLE_COPY_COUNT}I", *patched_ptrs))
        self.bridge.write_va(self.adapter_code_va, adapter_code)

        self.instance_ptr = instance_ptr
        self.orig_vtable = orig_vtable
        self.tick_slot_index = slot_idx
        self.orig_fn_ptr = orig_fn_ptr
        self.orig_region_bytes = orig_region
        try:
            self.bridge.write_u32(instance_ptr + 0x00, self.dispatch_table_va)
        except Exception:
            try:
                self.bridge.write_va(self.ring_buffer_va, orig_region)
            except Exception:
                pass
            self.instance_ptr = None
            self.orig_vtable = None
            self.tick_slot_index = None
            self.orig_fn_ptr = None
            self.orig_region_bytes = None
            raise

    def uninstall(self) -> None:
        """Restaura o ponto de disparo original (bytes originais de hook_va ou vtable original) e a regiao base."""
        if self.hook_va is not None and self.orig_hook_bytes is not None:
            self.bridge.write_va(self.hook_va, self.orig_hook_bytes)
            if self.orig_region_bytes is not None:
                self.bridge.write_va(self.ring_buffer_va, self.orig_region_bytes)
            self.hook_va = None
            self.orig_hook_bytes = None
            self.orig_region_bytes = None
            self.instance_ptr = None
            self.orig_fn_ptr = None
            return
        if self.instance_ptr is None or self.orig_vtable is None:
            return
        self.bridge.write_u32(self.instance_ptr + 0x00, self.orig_vtable)
        if self.orig_region_bytes is not None:
            self.bridge.write_va(self.ring_buffer_va, self.orig_region_bytes)
        self.instance_ptr = None
        self.orig_vtable = None
        self.tick_slot_index = None
        self.orig_fn_ptr = None
        self.orig_region_bytes = None

    def enqueue_packet(self, raw_payload: bytes) -> bool:
        """Enfileira um payload limpo no slot (tail & 0xF) e incrementa tail."""
        payload = bytes(raw_payload)
        if not payload or len(payload) > SLOT_PAYLOAD_MAX:
            raise ValueError(f"Tamanho de payload invalido: {len(payload)} (max {SLOT_PAYLOAD_MAX})")

        head, tail = struct.unpack("<II", self.bridge.read_va(self.ring_buffer_va, 8))
        if ((tail - head) & 0xFFFFFFFF) >= RING_CAPACITY:
            return False

        slot = CommandSlot32()
        slot.seq = self._seq
        slot.tag_byte = 0
        slot.slot_idx = 0
        slot.length = len(payload)
        for i, b in enumerate(payload):
            slot.payload[i] = b

        slot_va = self.ring_buffer_va + 0x0C + (tail & 0xF) * ctypes.sizeof(CommandSlot32)
        self.bridge.write_va(slot_va, bytes(slot))
        self.bridge.write_u32(self.ring_buffer_va + 0x04, (tail + 1) & 0xFFFFFFFF)
        self._seq = (self._seq + 1) & 0xFFFFFFFF
        return True

    def walk(self, x: int, y: int) -> bool:
        """Enfileira movimento para (x, y) via CZ_REQUEST_MOVE2."""
        return self.enqueue_packet(RagnarokPacketCodec.pack_walk(x, y))

    def attack(self, target_gid: int, action_type: int = 7) -> bool:
        """Enfileira ataque ao alvo via CZ_REQUEST_ACT2."""
        return self.enqueue_packet(RagnarokPacketCodec.pack_action(target_gid, action_type))

    def pickup(self, item_gid: int) -> bool:
        """Enfileira coleta de item no chao via CZ_ITEM_PICKUP2."""
        return self.enqueue_packet(RagnarokPacketCodec.pack_pickup(item_gid))

    def use_skill(self, skill_id: int, skill_lv: int, target_gid: int) -> bool:
        """Enfileira uso de skill em alvo via CZ_USE_SKILL."""
        return self.enqueue_packet(RagnarokPacketCodec.pack_use_skill(skill_id, skill_lv, target_gid))

    def use_item(self, item_index: int, account_id: int) -> bool:
        """Enfileira uso de item do inventario via CZ_USE_ITEM."""
        return self.enqueue_packet(RagnarokPacketCodec.pack_use_item(item_index, account_id))


def find_rwx_cave_in_process_pt(
    bridge: Any,
    dtb: int | None = None,
    min_size: int = ARCH3_REGION_SIZE,
) -> int:
    """Desativado: physmem/winpmem removido por seguranca anti-cheat."""
    raise RuntimeError("physmem_bridge foi removido; use apenas PacketRelay TCP + ReadProcessMemory.")


def _parse_hex_va(raw: str, flag_name: str, parser: argparse.ArgumentParser) -> int:
    """Valida e converte um endereco virtual em formato hexadecimal (ex.: 0x01965000)."""
    text = raw.strip()
    if not text.lower().startswith("0x"):
        parser.error(f"{flag_name} deve estar em formato hexadecimal (ex.: 0x01965000), recebido: {raw!r}")
    try:
        val = int(text, 16)
    except ValueError:
        parser.error(f"{flag_name} invalido (esperado hexadecimal ex.: 0x01965000), recebido: {raw!r}")
    if val < 0 or val > 0xFFFFFFFF:
        parser.error(f"{flag_name} fora do intervalo de 32 bits: 0x{val:X}")
    return val


def main() -> None:
    parser = argparse.ArgumentParser(description="Serializador de protocolo Ragnarok Online (somente --dry-run)")
    parser.add_argument("--device", default=r"\\.\pmem", help="Obsoleto (physmem removido)")
    parser.add_argument("--dtb", default=None, help="DTB em hexadecimal (opcional)")
    parser.add_argument("--tick-slot", type=int, default=None, help="Indice de slot da vtable (opcional)")
    parser.add_argument(
        "--hook-va",
        default=None,
        help=f"VA de disparo direto em hexadecimal (padrao: 0x{CSTREAM_FLUSHSEND_VA:08X})",
    )
    parser.add_argument(
        "--base-va",
        default=None,
        help=f"Base virtual em hexadecimal para buffer/adaptador (opcional; se omitido, busca cave RWX na PT do processo)",
    )
    parser.add_argument("--test-walk", nargs=2, type=int, metavar=("X", "Y"), help="Enfileira walk(X, Y) (0x035F)")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Serializa o pacote 0x035F e exibe o layout calculado sem abrir ou ler \\\\.\\pmem",
    )
    args = parser.parse_args()

    if args.test_walk is None:
        parser.print_help()
        return

    x, y = args.test_walk
    pkt = RagnarokPacketCodec.pack_walk(x, y)
    hook_va = CSTREAM_FLUSHSEND_VA if args.hook_va is None else _parse_hex_va(args.hook_va, "--hook-va", parser)
    explicit_base_va = None if args.base_va is None else _parse_hex_va(args.base_va, "--base-va", parser)
    print(f"walk({x}, {y}) -> 0x035F payload={pkt.hex()} ({len(pkt)}B)")

    if args.dry_run:
        dry_base_va = RING_BUFFER_VA if explicit_base_va is None else explicit_base_va
        layout = compute_arch3_layout(dry_base_va)
        print(f"Layout calculado para base=0x{dry_base_va:08X} (sem acesso a \\\\.\\pmem):")
        print(f"  RING_BUFFER    VA=0x{layout['ring_buffer_va']:08X}")
        print(f"  CTRL_BLOCK     VA=0x{layout['ctrl_block_va']:08X}")
        print(f"  TRAMPOLINE     VA=0x{layout['trampoline_va']:08X}")
        print(f"  DISPATCH_TABLE VA=0x{layout['dispatch_table_va']:08X}")
        print(f"  ADAPTER_CODE   VA=0x{layout['adapter_code_va']:08X}")
        print(f"  SEND_PACKET    VA=0x{CRAG_SENDPACKET_VA:08X}")
        print(f"  HOOK_VA        VA=0x{hook_va:08X}")
        adapter = build_x86_adapter(
            base_addr=dry_base_va,
            target_fn_va=CRAG_SENDPACKET_VA,
            instance_ptr_va=S_INSTANCE_VA,
            seed_va=S_INSTANCE_VA + CRAG_OBF_SEED_OFFSET,
        )
        print(f"Adaptador x86 validado via capstone ({len(adapter)}B)")
        print("Dry-run concluido sem abrir ou ler \\\\.\\pmem.")
        return

    raise SystemExit("[erro] Execucao via physmem/winpmem removida por seguranca anti-cheat; use --dry-run ou packet_relay.py.")


if __name__ == "__main__":
    main()



