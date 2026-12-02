"""Seletor visual de Itens (com ícones do data.grf) e Monstros para Whitelist/Blacklist."""

from __future__ import annotations

import io
import json
from pathlib import Path
import re
import struct
import tkinter as tk
from typing import Any, Callable

try:
    from PIL import Image, ImageTk
except ImportError:
    Image = None
    ImageTk = None

from grf_reader import GrfReader

ITEM_TIERS_PATH = Path(__file__).resolve().with_name("item_tiers.json")


def load_item_tiers(path: Path | str = ITEM_TIERS_PATH) -> dict[str, list[int]]:
    """Carrega item_tiers.json ({'t1': [...], 't3': [...]}); todo item fora de T1/T3 é T2."""
    p = Path(path)
    if p.is_file():
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                t1 = sorted({int(x) for x in raw.get("t1", []) if str(x).strip().isdigit()})
                t3 = sorted({int(x) for x in raw.get("t3", []) if str(x).strip().isdigit()} - set(t1))
                return {"t1": t1, "t3": t3}
        except (OSError, ValueError, TypeError):
            pass
    return {"t1": [], "t3": []}


def save_item_tiers(tiers: dict[str, list[int]], path: Path | str = ITEM_TIERS_PATH) -> None:
    """Persiste os tiers T1/T3 em item_tiers.json."""
    t1 = sorted({int(x) for x in (tiers or {}).get("t1", [])})
    t3 = sorted({int(x) for x in (tiers or {}).get("t3", [])} - set(t1))
    Path(path).write_text(
        json.dumps({"t1": t1, "t3": t3}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def classify_tier_from_store(item_id: int, tiers: dict[str, list[int]] | None = None) -> int:
    """Retorna 1 (T1 Ouro), 3 (T3 Ignorar) ou 2 (T2 Padrão)."""
    data = tiers if tiers is not None else load_item_tiers()
    iid = int(item_id or 0)
    if iid in data.get("t1", ()):
        return 1
    if iid in data.get("t3", ()):
        return 3
    return 2


def set_item_tier_in_store(
    item_id: int,
    tier: int,
    tiers: dict[str, list[int]] | None = None,
    path: Path | str = ITEM_TIERS_PATH,
) -> dict[str, list[int]]:
    """Define o tier (1, 2 ou 3) de item_id e persiste em item_tiers.json."""
    data = tiers if tiers is not None else load_item_tiers(path)
    iid = int(item_id)
    t1 = set(int(x) for x in data.get("t1", ()))
    t3 = set(int(x) for x in data.get("t3", ()))
    t1.discard(iid)
    t3.discard(iid)
    if int(tier) == 1:
        t1.add(iid)
    elif int(tier) == 3:
        t3.add(iid)
    data["t1"] = sorted(t1)
    data["t3"] = sorted(t3)
    save_item_tiers(data, path)
    return data


def _strip_ro_colors(text: str) -> str:
    return re.sub(r"\^[0-9a-fA-F]{6}", "", text or "").strip()


def _resolve_existing(*candidates: Path) -> Path | None:
    for cand in candidates:
        if cand and cand.is_file():
            return cand
    return None


class GrfCatalogIndex:
    """Indexa itemInfo.lua, monstros-pt-br.json e extrai ícones .bmp de data.grf."""

    def __init__(
        self,
        *,
        grf_path: str | Path | None = None,
        item_info_path: str | Path | None = None,
        mobs_json_path: str | Path | None = None,
        fallback_item_names: dict[int, str] | None = None,
        fallback_mob_names: dict[int, str] | None = None,
    ) -> None:
        base_dir = Path(__file__).resolve().parent
        cwd = Path.cwd()
        self.grf_path = (
            Path(grf_path)
            if grf_path
            else _resolve_existing(cwd / "data.grf", base_dir / "data.grf")
        )
        self.item_info_path = (
            Path(item_info_path)
            if item_info_path
            else _resolve_existing(
                cwd / "System" / "itemInfo.lua",
                cwd / "itemInfo.lua",
                base_dir / "System" / "itemInfo.lua",
                base_dir / "itemInfo.lua",
            )
        )
        self.mobs_json_path = (
            Path(mobs_json_path)
            if mobs_json_path
            else _resolve_existing(
                cwd / "monstros-pt-br.json",
                base_dir / "monstros-pt-br.json",
            )
        )
        self.items: dict[int, dict[str, Any]] = {}
        self.mobs: dict[int, str] = {}
        self._mob_sprites: dict[int, str] = {}
        self._item_name_to_id: dict[str, int] = {}
        self._grf: GrfReader | None = None
        self._grf_item_map: dict[str, str] | None = None
        self._grf_collection_map: dict[str, str] | None = None
        self._grf_mob_spr_map: dict[str, str] | None = None
        self._icon_cache: dict[int, Any] = {}
        self._mob_sprite_cache: dict[int, Any] = {}
        self._load_catalogs(fallback_item_names or {}, fallback_mob_names or {})

    def _load_catalogs(
        self,
        fallback_items: dict[int, str],
        fallback_mobs: dict[int, str],
    ) -> None:
        for iid, name in fallback_items.items():
            try:
                self.items[int(iid)] = {
                    "id": int(iid),
                    "name": str(name),
                    "resource": "",
                    "desc": "",
                }
            except Exception:
                pass
        if self.item_info_path and self.item_info_path.is_file():
            self._parse_item_info_lua(self.item_info_path)

        for mid, name in fallback_mobs.items():
            try:
                self.mobs[int(mid)] = str(name)
            except Exception:
                pass
        if self.mobs_json_path and self.mobs_json_path.is_file():
            self._load_mobs_json(self.mobs_json_path)
        for iid, info in self.items.items():
            nm = str(info.get("name") or "").strip().lower()
            if nm and nm not in self._item_name_to_id:
                self._item_name_to_id[nm] = iid
        try:
            from rathena_terrain import get_mob_catalog
            by_id = get_mob_catalog().get("by_id", {})
            for mid, entry in by_id.items():
                spr = str(entry.get("sprite") or entry.get("aegis") or entry.get("name") or "").strip()
                if spr:
                    self._mob_sprites[int(mid)] = spr
        except Exception:
            pass

    def _parse_item_info_lua(self, path: Path) -> None:
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            try:
                text = path.read_text(encoding="latin-1", errors="ignore")
            except Exception:
                return
        block_re = re.compile(r"\[(\d+)\]\s*=\s*\{(.*?)\n\t?\}", re.DOTALL)
        disp_re = re.compile(r'identifiedDisplayName\s*=\s*"([^"]*)"')
        res_re = re.compile(r'identifiedResourceName\s*=\s*"([^"]*)"')
        desc_re = re.compile(r'identifiedDescriptionName\s*=\s*\{(.*?)\}', re.DOTALL)
        str_re = re.compile(r'"([^"]*)"')
        for m in block_re.finditer(text):
            iid = int(m.group(1))
            body = m.group(2)
            dm = disp_re.search(body)
            rm = res_re.search(body)
            name = dm.group(1).strip() if dm else self.items.get(iid, {}).get("name", f"Item #{iid}")
            resource = rm.group(1).strip() if rm else ""
            desc = ""
            dsm = desc_re.search(body)
            if dsm:
                lines = [_strip_ro_colors(s) for s in str_re.findall(dsm.group(1))]
                desc = " | ".join(ln for ln in lines if ln)[:180]
            self.items[iid] = {
                "id": iid,
                "name": name or f"Item #{iid}",
                "resource": resource,
                "desc": desc,
            }

    def _load_mobs_json(self, path: Path) -> None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return
        if isinstance(data, dict):
            for k, v in data.items():
                if not str(k).isdigit():
                    continue
                mid = int(k)
                if isinstance(v, dict):
                    name = str(v.get("name") or v.get("nome") or v.get("aName") or "").strip()
                else:
                    name = str(v or "").strip()
                if name:
                    self.mobs[mid] = name

    def _ensure_grf(self) -> None:
        if self._grf is not None or self.grf_path is None or not self.grf_path.is_file():
            return
        try:
            self._grf = GrfReader(self.grf_path)
            item_map: dict[str, str] = {}
            coll_map: dict[str, str] = {}
            mob_spr_map: dict[str, str] = {}
            for entry_name in self._grf.namelist():
                low = entry_name.replace("/", "\\").lower()
                if low.endswith(".bmp"):
                    stem = low.rsplit("\\", 1)[-1][:-4]
                    if "\\item\\" in low:
                        item_map[stem] = entry_name
                    elif "\\collection\\" in low:
                        coll_map[stem] = entry_name
                elif low.endswith(".spr") and "\\몬스터\\" in low:
                    stem = low.rsplit("\\", 1)[-1][:-4]
                    mob_spr_map[stem] = entry_name
            self._grf_item_map = item_map
            self._grf_collection_map = coll_map
            self._grf_mob_spr_map = mob_spr_map
        except Exception:
            self._grf = None
            self._grf_item_map = {}
            self._grf_collection_map = {}
            self._grf_mob_spr_map = {}

    def get_item_icon(self, item_id: int) -> Any:
        if item_id in self._icon_cache:
            return self._icon_cache[item_id]
        if Image is None or ImageTk is None:
            self._icon_cache[item_id] = None
            return None
        info = self.items.get(int(item_id))
        resource = str((info or {}).get("resource") or "").strip().lower()
        if not resource:
            self._icon_cache[item_id] = None
            return None
        self._ensure_grf()
        if self._grf is None:
            self._icon_cache[item_id] = None
            return None
        grf_key = (self._grf_item_map or {}).get(resource) or (self._grf_collection_map or {}).get(resource)
        if not grf_key:
            self._icon_cache[item_id] = None
            return None
        try:
            raw = self._grf.read(grf_key)
            img = Image.open(io.BytesIO(raw)).convert("RGBA")
            pixels = img.getdata()
            cleaned = [
                (0, 0, 0, 0) if (r >= 250 and g <= 5 and b >= 250) else (r, g, b, a)
                for (r, g, b, a) in pixels
            ]
            img.putdata(cleaned)
            if img.size != (24, 24):
                img = img.resize((24, 24), Image.NEAREST)
            photo = ImageTk.PhotoImage(img)
            self._icon_cache[item_id] = photo
            return photo
        except Exception:
            self._icon_cache[item_id] = None
            return None

    def get_item_id_by_name(self, name: str) -> int | None:
        return self._item_name_to_id.get(str(name or "").strip().lower())

    def get_mob_sprite(self, mob_id: int) -> Any:
        if mob_id in self._mob_sprite_cache:
            return self._mob_sprite_cache[mob_id]
        if Image is None or ImageTk is None:
            self._mob_sprite_cache[mob_id] = None
            return None
        self._ensure_grf()
        if self._grf is None or not self._grf_mob_spr_map:
            self._mob_sprite_cache[mob_id] = None
            return None
        candidates = []
        spr_hint = self._mob_sprites.get(int(mob_id), "")
        if spr_hint:
            candidates.append(spr_hint.lower())
            candidates.append(spr_hint.lower().replace(" ", "_"))
        m_name = self.mobs.get(int(mob_id), "")
        if m_name:
            candidates.append(m_name.lower())
            candidates.append(m_name.lower().replace(" ", "_"))
        candidates.append(str(mob_id))
        grf_key = None
        for cand in candidates:
            if cand in self._grf_mob_spr_map:
                grf_key = self._grf_mob_spr_map[cand]
                break
        if not grf_key:
            self._mob_sprite_cache[mob_id] = None
            return None
        try:
            raw = self._grf.read(grf_key)
            if len(raw) < 1032 or raw[:2] != b"SP":
                self._mob_sprite_cache[mob_id] = None
                return None
            version = struct.unpack_from("<H", raw, 2)[0]
            pal_count = struct.unpack_from("<H", raw, 4)[0]
            off = 8 if version >= 0x0200 else 6
            if pal_count <= 0 or len(raw) < off + 4 + 1024:
                self._mob_sprite_cache[mob_id] = None
                return None
            w, h = struct.unpack_from("<HH", raw, off)
            off += 4
            if w <= 0 or h <= 0 or w > 512 or h > 512:
                self._mob_sprite_cache[mob_id] = None
                return None
            total = w * h
            if version >= 0x0201:
                comp_len = struct.unpack_from("<H", raw, off)[0]
                off += 2
                comp = raw[off:off + comp_len]
                idx_buf = bytearray()
                i = 0
                n_comp = len(comp)
                while i < n_comp and len(idx_buf) < total:
                    b = comp[i]
                    i += 1
                    if b == 0:
                        cnt = comp[i] if i < n_comp else 1
                        i += 1
                        idx_buf.extend(b"\x00" * max(1, cnt))
                    else:
                        idx_buf.append(b)
                if len(idx_buf) < total:
                    idx_buf.extend(b"\x00" * (total - len(idx_buf)))
            else:
                idx_buf = bytearray(raw[off:off + total])
                if len(idx_buf) < total:
                    idx_buf.extend(b"\x00" * (total - len(idx_buf)))
            pal = raw[-1024:]
            rgba = bytearray(total * 4)
            for p_idx in range(total):
                c = idx_buf[p_idx]
                if c == 0:
                    continue
                po = c * 4
                ro = p_idx * 4
                rgba[ro] = pal[po]
                rgba[ro + 1] = pal[po + 1]
                rgba[ro + 2] = pal[po + 2]
                rgba[ro + 3] = 255
            img = Image.frombytes("RGBA", (w, h), bytes(rgba))
            scale = min(28.0 / w, 28.0 / h)
            nw, nh = max(1, int(round(w * scale))), max(1, int(round(h * scale)))
            if (nw, nh) != (w, h):
                img = img.resize((nw, nh), Image.NEAREST)
            canvas = Image.new("RGBA", (28, 28), (0, 0, 0, 0))
            canvas.paste(img, ((28 - nw) // 2, (28 - nh) // 2), img)
            photo = ImageTk.PhotoImage(canvas)
            self._mob_sprite_cache[mob_id] = photo
            return photo
        except Exception:
            self._mob_sprite_cache[mob_id] = None
            return None

    def search_items(self, query: str, limit: int = 25) -> list[dict[str, Any]]:
        q = str(query or "").strip().lower()
        out: list[dict[str, Any]] = []
        for iid, info in self.items.items():
            name = str(info.get("name") or "")
            if not q or q in name.lower() or q == str(iid) or str(iid).startswith(q):
                out.append(info)
                if len(out) >= limit:
                    break
        return out

    def search_mobs(self, query: str, limit: int = 30) -> list[dict[str, Any]]:
        q = str(query or "").strip().lower()
        out: list[dict[str, Any]] = []
        for mid, name in self.mobs.items():
            if not q or q in name.lower() or q == str(mid) or str(mid).startswith(q):
                out.append({"id": mid, "name": name})
                if len(out) >= limit:
                    break
        return out


class VisualCatalogPanel(tk.Frame):
    """Painel visual compacto de busca de Itens (com ícones GRF) e Monstros."""

    def __init__(
        self,
        parent: tk.Widget,
        catalog: GrfCatalogIndex,
        *,
        drop_whitelist: set,
        drop_blacklist: set,
        mob_whitelist: set,
        mob_blacklist: set,
        on_change: Callable[[], None],
        item_tier_fn: Callable[[int, str], int] | None = None,
        item_tiers: dict[str, list[int]] | None = None,
        bind_entry_fn: Callable[[tk.Entry, str], None] | None = None,
        bg: str = "#12141d",
        surface: str = "#222638",
        fg: str = "#eef0f8",
        accent: str = "#8b5cf6",
    ) -> None:
        super().__init__(parent, bg=bg)
        self.catalog = catalog
        self.drop_whitelist = drop_whitelist
        self.drop_blacklist = drop_blacklist
        self.mob_whitelist = mob_whitelist
        self.mob_blacklist = mob_blacklist
        self.on_change = on_change
        self.item_tier_fn = item_tier_fn
        self.item_tiers = item_tiers if item_tiers is not None else load_item_tiers()
        self._bg = bg
        self._surface = surface
        self._fg = fg
        self._accent = accent
        self._mode = tk.StringVar(value="items")
        self._tier_filter = tk.StringVar(value="ALL")
        self._desc_var = tk.StringVar(value="Digite nome ou ID para buscar itens (com ícone GRF) ou monstros.")

        top = tk.Frame(self, bg=bg)
        top.pack(fill="x", pady=(2, 2))
        btn_style = dict(
            bg=surface, fg=fg, activebackground="#3b82f6", activeforeground="#ffffff",
            relief="flat", bd=0, font=("Segoe UI", 8), padx=6, pady=2, cursor="hand2",
        )
        self._btn_items = tk.Button(top, text="Itens", command=lambda: self._set_mode("items"), **btn_style)
        self._btn_mobs = tk.Button(top, text="Monstros", command=lambda: self._set_mode("mobs"), **btn_style)
        self._btn_items.pack(side="left", padx=(0, 2))
        self._btn_mobs.pack(side="left", padx=(0, 4))

        self._query_ent = tk.Entry(top, bg=surface, fg=fg, insertbackground=fg, relief="flat", bd=2, font=("Segoe UI", 9))
        self._query_ent.pack(side="left", fill="x", expand=True, padx=2)
        if bind_entry_fn is not None:
            bind_entry_fn(self._query_ent, surface)
        self._query_ent._hud_submit = self.refresh_results
        tk.Button(top, text="Buscar", command=self.refresh_results, **btn_style).pack(side="left", padx=(2, 0))

        self._tier_bar = tk.Frame(self, bg=bg)
        self._tier_bar.pack(fill="x", pady=(0, 2))
        self._btn_t1 = tk.Button(self._tier_bar, text="T1", command=lambda: self._set_tier_filter("T1"), **btn_style)
        self._btn_tall = tk.Button(self._tier_bar, text="T2 / Todos", command=lambda: self._set_tier_filter("ALL"), **btn_style)
        self._btn_t3 = tk.Button(self._tier_bar, text="T3", command=lambda: self._set_tier_filter("T3"), **btn_style)
        self._btn_t1.pack(side="left", padx=(0, 2))
        self._btn_tall.pack(side="left", padx=(0, 2))
        self._btn_t3.pack(side="left", padx=(0, 2))

        tk.Label(
            self, textvariable=self._desc_var, bg=bg, fg="#93c5fd",
            font=("Segoe UI", 8), anchor="w", wraplength=390, justify="left",
        ).pack(fill="x", pady=(0, 2))

        list_wrap = tk.Frame(self, bg=bg)
        list_wrap.pack(fill="both", expand=True)
        self._canvas = tk.Canvas(list_wrap, bg=surface, highlightthickness=0, height=180)
        scroll = tk.Scrollbar(list_wrap, orient="vertical", command=self._canvas.yview)
        self._rows_frame = tk.Frame(self._canvas, bg=surface)
        self._rows_frame.bind(
            "<Configure>",
            lambda _e: self._canvas.configure(scrollregion=self._canvas.bbox("all")),
        )
        self._canvas.create_window((0, 0), window=self._rows_frame, anchor="nw")
        self._canvas.configure(yscrollcommand=scroll.set)
        self._canvas.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        self._set_mode("items")

    def _set_mode(self, mode: str) -> None:
        self._mode.set(mode)
        self._btn_items.configure(bg=self._accent if mode == "items" else self._surface)
        self._btn_mobs.configure(bg=self._accent if mode == "mobs" else self._surface)
        if mode == "items":
            self._tier_bar.pack(fill="x", pady=(0, 2), before=self._canvas.master)
        else:
            self._tier_bar.pack_forget()
        self._update_tier_filter_buttons()
        self.refresh_results()

    def _set_tier_filter(self, filt: str) -> None:
        self._tier_filter.set(filt)
        self._update_tier_filter_buttons()
        self.refresh_results()

    def _update_tier_filter_buttons(self) -> None:
        cur = self._tier_filter.get()
        self._btn_t1.configure(bg="#b45309" if cur == "T1" else self._surface)
        self._btn_tall.configure(bg=self._accent if cur == "ALL" else self._surface)
        self._btn_t3.configure(bg="#991b1b" if cur == "T3" else self._surface)

    def _set_item_tier(self, item_id: int, tier: int) -> None:
        set_item_tier_in_store(item_id, tier, self.item_tiers)
        self.on_change()
        self.refresh_results()

    def _toggle_membership(self, kind: str, entry_id: int, target: str) -> None:
        wl = self.drop_whitelist if kind == "items" else self.mob_whitelist
        bl = self.drop_blacklist if kind == "items" else self.mob_blacklist
        if target == "wl":
            bl.discard(entry_id)
            wl.add(entry_id)
        elif target == "bl":
            wl.discard(entry_id)
            bl.add(entry_id)
        else:
            wl.discard(entry_id)
            bl.discard(entry_id)
        self.on_change()
        self.refresh_results()

    def refresh_results(self) -> None:
        for child in self._rows_frame.winfo_children():
            child.destroy()
        query = self._query_ent.get().strip()
        mode = self._mode.get()
        if mode == "items":
            tfilt = self._tier_filter.get()
            if tfilt in ("T1", "T3"):
                ids = self.item_tiers.get("t1" if tfilt == "T1" else "t3", [])
                q_low = query.lower()
                rows = []
                for iid in ids:
                    info = self.catalog.items.get(int(iid), {})
                    iname = str(info.get("name") or f"Item #{iid}")
                    if not q_low or q_low in iname.lower() or q_low in str(iid):
                        rows.append({"id": int(iid), "name": iname, "desc": info.get("desc", "")})
            else:
                rows = self.catalog.search_items(query, limit=25)
        else:
            rows = self.catalog.search_mobs(query, limit=30)
        wl = self.mob_whitelist
        bl = self.mob_blacklist
        b_style = dict(
            bg=self._bg, fg=self._fg, activebackground="#3b82f6", activeforeground="#ffffff",
            relief="flat", bd=0, font=("Segoe UI", 7), padx=4, pady=1, cursor="hand2",
        )
        for item in rows:
            eid = int(item["id"])
            name = str(item["name"])
            row_f = tk.Frame(self._rows_frame, bg=self._surface, pady=1)
            row_f.pack(fill="x", padx=2, pady=1)
            if mode == "items":
                icon = self.catalog.get_item_icon(eid)
                if icon is not None:
                    ic_lbl = tk.Label(row_f, image=icon, bg=self._surface)
                    ic_lbl.image = icon
                    ic_lbl.pack(side="left", padx=(2, 4))
                cur_tier = classify_tier_from_store(eid, self.item_tiers)
                tier_fg = "#FFD700" if cur_tier == 1 else ("#94A3B8" if cur_tier == 3 else self._fg)
                desc = str(item.get("desc") or "")
                lbl = tk.Label(
                    row_f, text=f"{name} (#{eid}) [T{cur_tier}]", bg=self._surface, fg=tier_fg,
                    font=("Segoe UI", 8), anchor="w", width=24,
                )
                lbl.pack(side="left", fill="x", expand=True)
                if desc:
                    lbl.bind("<Enter>", lambda _e, d=desc: self._desc_var.set(d))
                tk.Button(
                    row_f, text="-> T1",
                    command=lambda i=eid: self._set_item_tier(i, 1),
                    **{**b_style, "bg": "#b45309" if cur_tier == 1 else self._bg},
                ).pack(side="left", padx=1)
                tk.Button(
                    row_f, text="-> T2",
                    command=lambda i=eid: self._set_item_tier(i, 2),
                    **{**b_style, "bg": "#1d4ed8" if cur_tier == 2 else self._bg},
                ).pack(side="left", padx=1)
                tk.Button(
                    row_f, text="-> T3",
                    command=lambda i=eid: self._set_item_tier(i, 3),
                    **{**b_style, "bg": "#991b1b" if cur_tier == 3 else self._bg},
                ).pack(side="left", padx=1)
            else:
                spr = self.catalog.get_mob_sprite(eid)
                if spr is not None:
                    sp_lbl = tk.Label(row_f, image=spr, bg=self._surface)
                    sp_lbl.image = spr
                    sp_lbl.pack(side="left", padx=(2, 4))
                tag = " [FOCO]" if eid in wl else (" [IGN]" if eid in bl else "")
                tag_fg = "#22c55e" if eid in wl else ("#ef4444" if eid in bl else self._fg)
                tk.Label(
                    row_f, text=f"{name} (#{eid}){tag}", bg=self._surface, fg=tag_fg,
                    font=("Segoe UI", 8), anchor="w", width=26,
                ).pack(side="left", fill="x", expand=True)

                tk.Button(
                    row_f, text="+W",
                    command=lambda k=mode, i=eid: self._toggle_membership(k, i, "wl"),
                    **{**b_style, "bg": "#15803d" if eid in wl else self._bg},
                ).pack(side="left", padx=1)
                tk.Button(
                    row_f, text="+B",
                    command=lambda k=mode, i=eid: self._toggle_membership(k, i, "bl"),
                    **{**b_style, "bg": "#b91c1c" if eid in bl else self._bg},
                ).pack(side="left", padx=1)
                if eid in wl or eid in bl:
                    tk.Button(
                        row_f, text="✕",
                        command=lambda k=mode, i=eid: self._toggle_membership(k, i, "rm"),
                        **b_style,
                    ).pack(side="left", padx=1)



class VisualIconList(tk.Frame):
    """Lista visual rolável com [Ícone/Sprite] [Nome + ID] [Botões de Ação]."""

    def __init__(
        self,
        parent: tk.Widget,
        catalog: GrfCatalogIndex | None,
        *,
        kind: str = "item",
        height: int = 84,
        actions: list[tuple[str, Callable[[Any], None]]] | None = None,
        bg: str = "#12141d",
        surface: str = "#222638",
        fg: str = "#eef0f8",
        select_bg: str = "#3b82f6",
    ) -> None:
        super().__init__(parent, bg=bg)
        self.catalog = catalog
        self.kind = kind
        self.actions = actions or []
        self._bg = bg
        self._surface = surface
        self._fg = fg
        self._select_bg = select_bg
        self._rows_signature: tuple = ()

        self._canvas = tk.Canvas(self, bg=surface, highlightthickness=0, height=height)
        scroll = tk.Scrollbar(self, orient="vertical", command=self._canvas.yview)
        self._inner = tk.Frame(self._canvas, bg=surface)
        self._inner.bind(
            "<Configure>",
            lambda _e: self._canvas.configure(scrollregion=self._canvas.bbox("all")),
        )
        self._canvas.create_window((0, 0), window=self._inner, anchor="nw")
        self._canvas.configure(yscrollcommand=scroll.set)
        self._canvas.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    def set_rows(self, rows: list[tuple[Any, str, int | None]]) -> None:
        sig = tuple((k, t, eid) for k, t, eid in rows)
        if sig == self._rows_signature:
            return
        self._rows_signature = sig
        for child in self._inner.winfo_children():
            child.destroy()
        btn_style = dict(
            bg=self._bg, fg=self._fg, activebackground=self._select_bg, activeforeground="#ffffff",
            relief="flat", bd=0, font=("Segoe UI", 7), padx=4, pady=1, cursor="hand2",
        )
        for key, text, eid in rows:
            rf = tk.Frame(self._inner, bg=self._surface, pady=1)
            rf.pack(fill="x", padx=2, pady=1)
            photo = None
            if self.catalog is not None and eid is not None and eid > 0:
                photo = (
                    self.catalog.get_item_icon(eid)
                    if self.kind == "item"
                    else self.catalog.get_mob_sprite(eid)
                )
            if photo is not None:
                ic_lbl = tk.Label(rf, image=photo, bg=self._surface)
                ic_lbl.image = photo
                ic_lbl.pack(side="left", padx=(2, 4))
            tk.Label(
                rf, text=text, bg=self._surface, fg=self._fg,
                font=("Segoe UI", 8), anchor="w",
            ).pack(side="left", fill="x", expand=True)
            for b_txt, b_cb in self.actions:
                tk.Button(
                    rf, text=b_txt,
                    command=lambda k=key, cb=b_cb: cb(k),
                    **btn_style,
                ).pack(side="right", padx=1)
