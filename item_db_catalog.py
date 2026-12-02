"""Catálogo completo e em memória O(1) de itens, preços NPC, categorias e taxas de drop."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import statistics
import threading
import time
from typing import Any

_CATALOG_VERSION = 3
_LOCK = threading.Lock()
_SINGLETON: "ItemDropCatalog | None" = None

# Cores fixas por categoria (prioridade máxima)
COLOR_CARD = "#E040FB"       # Magenta/Roxo vibrante (RGB 224, 64, 251)
COLOR_EQUIPMENT = "#00E5FF"  # Ciano Elétrico (RGB 0, 229, 255)

# Cores dinâmicas por raridade (baseadas na % de drop)
COLOR_MYTHIC = "#FF3D00"     # < 0.1%   - Mítico (S+)
COLOR_VERY_RARE = "#FFD600"  # < 1.0%   - Muito Raro (S)
COLOR_RARE = "#FF9100"       # < 5.0%   - Raro (A)
COLOR_UNCOMMON = "#76FF03"   # < 20.0%  - Incomum (B)
COLOR_COMMON = "#ECEFF1"     # >= 20.0% - Comum (C)

_EQUIP_KEYWORDS = (
    "defesa :", "defesa:",
    "ataque :", "ataque:",
    "equipa em :", "equipa em:",
    "tipo : equipamento", "tipo: equipamento",
    "tipo : arma", "tipo: arma",
    "tipo : escudo", "tipo: escudo",
    "tipo : armadura", "tipo: armadura",
    "tipo : capa", "tipo: capa",
    "tipo : calçado", "tipo: calçado",
    "tipo : calçados", "tipo: calçados",
    "tipo : acessório", "tipo: acessório",
    "tipo : visual", "tipo: visual",
    "nível da arma", "nivel da arma",
    "propriedade :", "propriedade:",
)

_CONSUMABLE_KEYWORDS = (
    "dê um clique duplo",
    "de um clique duplo",
    "recupera ",
    "tipo : item consumível", "tipo: item consumível",
    "tipo : consumível", "tipo: consumível",
    "poção ", "pergaminho ",
)


def _strip_ro_colors(text: str) -> str:
    return re.sub(r"\^[0-9A-Fa-f]{6}", "", text).strip()


def _extract_lua_string(body: str, key: str) -> str:
    # Suporta [=[...]=], [==[...]==] e "..."
    m = re.search(
        rf"\b{key}\s*=\s*(?:\[(=*)\[(.*?)\]\1\]|\"([^\"]*)\")",
        body,
        re.DOTALL,
    )
    if not m:
        return ""
    val = m.group(2) if m.group(2) is not None else (m.group(3) or "")
    return val.strip()


def _extract_lua_int(body: str, key: str, default: int = 0) -> int:
    m = re.search(rf"\b{key}\s*=\s*(-?\d+)", body)
    if not m:
        return default
    try:
        return int(m.group(1))
    except ValueError:
        return default


def _extract_lua_desc(body: str) -> str:
    m = re.search(r"\bidentifiedDescriptionName\s*=\s*\{(.*?)\n\s*\}", body, re.DOTALL)
    if not m:
        m = re.search(r"\bunidentifiedDescriptionName\s*=\s*\{(.*?)\n\s*\}", body, re.DOTALL)
    if not m:
        return ""
    block = m.group(1)
    parts: list[str] = []
    for sm in re.finditer(r"\[(=*)\[(.*?)\]\1\]|\"([^\"]*)\"", block, re.DOTALL):
        raw = sm.group(2) if sm.group(2) is not None else (sm.group(3) or "")
        cleaned = _strip_ro_colors(raw)
        if cleaned and not cleaned.startswith("---"):
            parts.append(cleaned)
    return " | ".join(parts)


def _is_card_item(iid: int, name: str, desc_low: str, card_prefix_ids: set[int]) -> bool:
    if iid in card_prefix_ids:
        return True
    nlow = name.strip().lower()
    if nlow.startswith("carta ") or nlow.endswith(" card") or " carta " in nlow:
        return True
    if 4001 <= iid <= 4799 or 27000 <= iid <= 27999 or 31000 <= iid <= 31999:
        if "carta" in nlow or "card" in nlow or "carta" in desc_low or "combina" in desc_low or "equipa em" in desc_low:
            return True
    return False


def _estimate_zeny_sell(iid: int, category: str, desc_low: str, slot_count: int) -> int:
    if category == "card":
        return 10
    if category == "equipment":
        # Tenta estimar pelo nível da arma ou defesa no texto
        m_lv = re.search(r"n[íi]vel da arma\s*:\s*(\d+)", desc_low)
        if m_lv:
            wlv = int(m_lv.group(1))
            return {1: 250, 2: 1200, 3: 5000, 4: 15000}.get(wlv, 1000)
        m_def = re.search(r"defesa\s*:\s*(\d+)", desc_low)
        if m_def:
            dval = int(m_def.group(1))
            return max(200, min(25000, dval * 150 + slot_count * 500))
        return 1000 + slot_count * 500
    if category == "consumable":
        if "poção branca" in desc_low or "branca" in desc_low:
            return 600
        if "poção azul" in desc_low:
            return 2500
        if "poção amarela" in desc_low:
            return 275
        if "poção laranja" in desc_low:
            return 100
        return 25
    return 10


def classify_rarity(category: str, drop_pct: float | None) -> tuple[str, str, str, bool]:
    """Retorna (tier_code, tier_label, hex_color, is_emphasized)."""
    if category == "card":
        return ("Carta", "Carta", COLOR_CARD, True)
    if category == "equipment":
        return ("Equip", "Equip", COLOR_EQUIPMENT, False)
    if drop_pct is None or drop_pct >= 20.0:
        return ("C", "Comum", COLOR_COMMON, False)
    if drop_pct < 0.1:
        return ("S+", "Mítico", COLOR_MYTHIC, True)
    if drop_pct < 1.0:
        return ("S", "Muito Raro", COLOR_VERY_RARE, True)
    if drop_pct < 5.0:
        return ("A", "Raro", COLOR_RARE, False)
    return ("B", "Incomum", COLOR_UNCOMMON, False)


def format_zeny(zeny: int) -> str:
    if zeny <= 0:
        return "0z"
    return f"{int(zeny):,}".replace(",", ".") + "z"


def format_drop_rate(rate: float | None) -> str:
    if rate is None:
        return ""
    if rate < 0.1:
        s = f"{rate:.2f}"
    elif rate < 10.0:
        s = f"{rate:.1f}"
    else:
        s = f"{rate:.0f}" if abs(rate - round(rate)) < 0.05 else f"{rate:.1f}"
    return s.replace(".", ",") + "%"


class ItemDropCatalog:
    """Índice em memória O(1) para metadados de itens e taxas de drop."""

    def __init__(
        self,
        *,
        cache_path: str | Path | None = None,
        item_info_path: str | Path | None = None,
        grf_path: str | Path | None = None,
    ) -> None:
        base_dir = Path(__file__).resolve().parent
        self.base_dir = base_dir
        self.cache_path = Path(cache_path) if cache_path else (base_dir / "data" / "item_drop_catalog.json")
        self.item_info_path = Path(item_info_path) if item_info_path else self._find_first(
            Path(r"D:\Jogos\Ragnarok\System\itemInfo.lua"),
            base_dir / "System" / "itemInfo.lua",
            base_dir / "itemInfo.lua",
        )
        self.grf_path = Path(grf_path) if grf_path else self._find_first(
            Path(r"D:\Jogos\Ragnarok\data.grf"),
            base_dir / "data.grf",
        )

        # Dicionários O(1) indexados por item_id (int)
        self.items: dict[int, dict[str, Any]] = {}
        self.names: dict[int, str] = {}
        self.categories: dict[int, str] = {}
        self.zeny_sell: dict[int, int] = {}
        self.default_drop_rate: dict[int, float | None] = {}
        self.mob_drop_rates: dict[int, dict[int, float]] = {}

        self._load_or_build()

    @staticmethod
    def _find_first(*candidates: Path) -> Path | None:
        for p in candidates:
            if p.is_file():
                return p
        return None

    def _source_signature(self) -> dict[str, int]:
        sig: dict[str, int] = {"version": _CATALOG_VERSION}
        for label, p in (("item_info", self.item_info_path), ("grf", self.grf_path)):
            if p and p.is_file():
                try:
                    st = p.stat()
                    sig[f"{label}_mtime"] = int(st.st_mtime)
                    sig[f"{label}_size"] = int(st.st_size)
                except OSError:
                    pass
        return sig

    def _load_or_build(self) -> None:
        sig = self._source_signature()
        if self.cache_path.is_file():
            try:
                raw = json.loads(self.cache_path.read_text(encoding="utf-8"))
                if raw.get("sig") == sig and isinstance(raw.get("items"), dict):
                    self._hydrate_from_cache(raw["items"])
                    return
            except Exception:
                pass
        self._build_and_save(sig)

    def _hydrate_from_cache(self, raw_items: dict[str, dict[str, Any]]) -> None:
        names: dict[int, str] = {}
        categories: dict[int, str] = {}
        zeny_sell: dict[int, int] = {}
        default_drop: dict[int, float | None] = {}
        mob_drops: dict[int, dict[int, float]] = {}

        for k, entry in raw_items.items():
            iid = int(k)
            names[iid] = entry["n"]
            categories[iid] = entry["c"]
            zeny_sell[iid] = entry["z"]
            default_drop[iid] = entry.get("d")
            raw_md = entry.get("m")
            if raw_md:
                mob_drops[iid] = {int(mk): mv for mk, mv in raw_md.items()}

        self.names = names
        self.categories = categories
        self.zeny_sell = zeny_sell
        self.default_drop_rate = default_drop
        self.mob_drop_rates = mob_drops

    def _parse_grf_tables(self) -> tuple[set[int], dict[int, str], dict[int, int]]:
        card_ids: set[int] = set()
        display_names: dict[int, str] = {}
        slot_counts: dict[int, int] = {}
        if not self.grf_path or not self.grf_path.is_file():
            return card_ids, display_names, slot_counts
        try:
            from grf_reader import GrfReader
            grf = GrfReader(self.grf_path)
            if "data\\cardprefixnametable.txt" in grf:
                raw = grf.read("data\\cardprefixnametable.txt").decode("cp1252", errors="replace")
                for line in raw.splitlines():
                    line = line.strip()
                    if not line or line.startswith("//"):
                        continue
                    parts = line.split("#")
                    if parts[0].isdigit():
                        card_ids.add(int(parts[0]))
            if "data\\idnum2itemdisplaynametable.txt" in grf:
                raw = grf.read("data\\idnum2itemdisplaynametable.txt").decode("cp1252", errors="replace")
                for line in raw.splitlines():
                    line = line.strip()
                    if not line or line.startswith("//"):
                        continue
                    parts = line.split("#")
                    if len(parts) >= 2 and parts[0].isdigit():
                        nm = parts[1].replace("_", " ").strip()
                        if nm:
                            display_names[int(parts[0])] = nm
            if "data\\itemslotcounttable.txt" in grf:
                raw = grf.read("data\\itemslotcounttable.txt").decode("cp1252", errors="replace")
                for line in raw.splitlines():
                    line = line.strip()
                    if not line or line.startswith("//"):
                        continue
                    parts = line.split("#")
                    if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                        slot_counts[int(parts[0])] = int(parts[1])
        except Exception as exc:
            print(f"[ItemDropCatalog] Aviso ao ler tabelas da GRF: {exc}", flush=True)
        return card_ids, display_names, slot_counts

    def _parse_local_item_db_prices(self) -> dict[int, int]:
        prices: dict[int, int] = {}
        for pattern in ("item_db*.json", "item_db*.yml", "item_db*.yaml", "item_db*.txt"):
            for p in self.base_dir.rglob(pattern):
                if ".git" in p.parts:
                    continue
                try:
                    if p.suffix == ".json":
                        data = json.loads(p.read_text(encoding="utf-8"))
                        if isinstance(data, dict):
                            for k, v in data.items():
                                if str(k).isdigit() and isinstance(v, dict):
                                    sell = v.get("Sell") or v.get("sell")
                                    if sell is None and v.get("Buy") is not None:
                                        sell = int(v["Buy"]) // 2
                                    if sell is not None:
                                        prices[int(k)] = int(sell)
                    elif p.suffix in (".yml", ".yaml"):
                        # Parser leve sem dependência obrigatória de PyYAML
                        cur_id = None
                        cur_buy = None
                        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                            m_id = re.match(r"^\s*-?\s*Id:\s*(\d+)", line)
                            if m_id:
                                cur_id = int(m_id.group(1))
                                cur_buy = None
                                continue
                            if cur_id is not None:
                                m_sell = re.match(r"^\s*Sell:\s*(\d+)", line)
                                if m_sell:
                                    prices[cur_id] = int(m_sell.group(1))
                                    continue
                                m_buy = re.match(r"^\s*Buy:\s*(\d+)", line)
                                if m_buy:
                                    cur_buy = int(m_buy.group(1))
                                    prices.setdefault(cur_id, cur_buy // 2)
                except Exception:
                    pass
        return prices

    def _parse_mob_drops(self) -> tuple[dict[int, dict[int, float]], dict[int, str]]:
        drops_by_item: dict[int, dict[int, float]] = {}
        item_names_from_mobs: dict[int, str] = {}

        # 1) Catálogo interno de monstros em rathena_terrain.py
        try:
            from rathena_terrain import KNOWN_MOB_PRESETS
            for mob_id, entry in KNOWN_MOB_PRESETS.items():
                for d in entry.get("drops", ()):
                    iid = int(d["item_id"])
                    rate = float(d["rate"])
                    drops_by_item.setdefault(iid, {})[int(mob_id)] = rate
                    if d.get("item_name"):
                        item_names_from_mobs[iid] = str(d["item_name"])
        except Exception:
            pass

        # 2) Arquivos locais mob_db*.json / .yml / .yaml se existirem
        for pattern in ("mob_db*.json", "mob_db*.yml", "mob_db*.yaml"):
            for p in self.base_dir.rglob(pattern):
                if ".git" in p.parts:
                    continue
                try:
                    if p.suffix == ".json":
                        data = json.loads(p.read_text(encoding="utf-8"))
                        if isinstance(data, dict):
                            for mk, mv in data.items():
                                if str(mk).isdigit() and isinstance(mv, dict):
                                    for d in mv.get("drops", ()):
                                        iid = int(d.get("item_id") or d.get("id") or 0)
                                        rate = float(d.get("rate") or 0.0)
                                        if iid > 0 and rate > 0:
                                            drops_by_item.setdefault(iid, {})[int(mk)] = rate
                except Exception:
                    pass
        return drops_by_item, item_names_from_mobs

    def _build_and_save(self, sig: dict[str, int]) -> None:
        card_prefix_ids, grf_names, grf_slots = self._parse_grf_tables()
        local_prices = self._parse_local_item_db_prices()
        drops_by_item, mob_item_names = self._parse_mob_drops()

        lua_items: dict[int, tuple[str, str, int, int]] = {}
        if self.item_info_path and self.item_info_path.is_file():
            try:
                text = self.item_info_path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                text = self.item_info_path.read_text(encoding="cp1252", errors="replace")

            entry_re = re.compile(r"^\s*\[(\d+)\]\s*=", re.MULTILINE)
            matches = list(entry_re.finditer(text))
            for idx, m in enumerate(matches):
                iid = int(m.group(1))
                start = m.end()
                end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
                body = text[start:end]
                name = _extract_lua_string(body, "identifiedDisplayName") or _extract_lua_string(body, "unidentifiedDisplayName")
                slot_cnt = _extract_lua_int(body, "slotCount", 0)
                class_num = _extract_lua_int(body, "ClassNum", 0)
                desc = _extract_lua_desc(body)
                lua_items[iid] = (name, desc, slot_cnt, class_num)

        all_ids = set(lua_items.keys()) | set(grf_names.keys()) | set(card_prefix_ids) | set(drops_by_item.keys())

        cache_payload: dict[str, dict[str, Any]] = {}
        for iid in sorted(all_ids):
            lua_entry = lua_items.get(iid)
            if lua_entry:
                raw_name, desc, lua_slots, class_num = lua_entry
            else:
                raw_name, desc, lua_slots, class_num = "", "", 0, 0

            name = raw_name or grf_names.get(iid) or mob_item_names.get(iid) or f"Item #{iid}"
            slots = lua_slots if lua_slots > 0 else grf_slots.get(iid, 0)
            if slots > 0 and "[" not in name:
                name = f"{name} [{slots}]"

            desc_low = desc.lower()
            if _is_card_item(iid, name, desc_low, card_prefix_ids):
                category = "card"
            elif class_num > 0 or slots > 0 or any(kw in desc_low for kw in _EQUIP_KEYWORDS):
                category = "equipment"
            elif any(kw in desc_low for kw in _CONSUMABLE_KEYWORDS):
                category = "consumable"
            else:
                category = "etc"

            zeny = local_prices.get(iid)
            if zeny is None:
                zeny = _estimate_zeny_sell(iid, category, desc_low, slots)

            mob_rates = drops_by_item.get(iid, {})
            if mob_rates:
                def_rate = round(float(statistics.median(mob_rates.values())), 4)
            elif category == "card":
                def_rate = 0.01
            else:
                def_rate = None

            self.items[iid] = {
                "name": name,
                "category": category,
                "zeny_sell": zeny,
                "default_drop_rate": def_rate,
                "drop_rates": mob_rates,
            }
            self.names[iid] = name
            self.categories[iid] = category
            self.zeny_sell[iid] = zeny
            self.default_drop_rate[iid] = def_rate
            if mob_rates:
                self.mob_drop_rates[iid] = mob_rates

            rec: dict[str, Any] = {"n": name, "c": category, "z": zeny}
            if def_rate is not None:
                rec["d"] = def_rate
            if mob_rates:
                rec["m"] = {str(mk): mv for mk, mv in mob_rates.items()}
            cache_payload[str(iid)] = rec

        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.cache_path.with_suffix(".tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"sig": sig, "items": cache_payload}, f, ensure_ascii=False, separators=(",", ":"))
            os.replace(tmp, self.cache_path)
        except Exception as exc:
            print(f"[ItemDropCatalog] Aviso ao salvar cache: {exc}", flush=True)

    def resolve_drop(self, item_id: int, mob_id: int | None = None, fallback_name: str | None = None) -> tuple[str, str, int, float | None]:
        """Lookup O(1) para renderização: (name, category, zeny_sell, drop_rate)."""
        name = self.names.get(item_id) or fallback_name or f"Item #{item_id}"
        category = self.categories.get(item_id, "etc")
        zeny = self.zeny_sell.get(item_id, 10)
        rate: float | None = None
        if mob_id is not None:
            mr = self.mob_drop_rates.get(item_id)
            if mr is not None:
                rate = mr.get(mob_id)
        if rate is None:
            rate = self.default_drop_rate.get(item_id)
        return name, category, zeny, rate

    def stats(self) -> dict[str, int]:
        cats = {"card": 0, "equipment": 0, "consumable": 0, "etc": 0}
        for c in self.categories.values():
            cats[c] = cats.get(c, 0) + 1
        return {
            "total_items": len(self.names),
            "cards": cats["card"],
            "equipment": cats["equipment"],
            "consumables": cats["consumable"],
            "etc": cats["etc"],
            "items_with_mob_drops": len(self.mob_drop_rates),
            "mob_drop_pairs": sum(len(v) for v in self.mob_drop_rates.values()),
        }


def get_item_drop_catalog() -> ItemDropCatalog:
    global _SINGLETON
    if _SINGLETON is not None:
        return _SINGLETON
    with _LOCK:
        if _SINGLETON is None:
            _SINGLETON = ItemDropCatalog()
        return _SINGLETON
