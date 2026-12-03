"""Controlador autônomo de farm via pacotes de rede (PacketRelay + World + Terrain A*)."""

from __future__ import annotations

import ctypes
from enum import Enum
import hashlib
import json
import math
from pathlib import Path
import random
import re
import struct
import sys
import tempfile
import threading
import time
from typing import Any, Callable

from rathena_feed import World, is_named_event_mob
from rathena_terrain import (
    CITY_KAFRA,
    EDEN_EXIT_MAP,
    EDEN_EXIT_PORTAL,
    Gat,
    KNOWN_CITIES,
    MAP_PORTALS,
    Terrain,
    find_map_route,
    plan_kafra_route,
)

DEFAULT_KAFRA_PIN_HASH_HEX = "248f558972519a05265c7cf9c4e6a0dcec62e539bb6bbc811a60c06faccb7ec8"
DEFAULT_KAFRA_PROTECTED_ITEMS = frozenset({601, 602})
DEFAULT_UNSTOREABLE_ITEM_IDS = frozenset({6008, 6219, 22508})
PROTECTED_KEEP_ITEM_IDS = frozenset({601, 602, 6008, 6219, 22508})
PROTECTED_HEAL_BUFF_IDS = frozenset({501, 502, 503, 504, 505, 506, 507, 508, 509, 511, 512, 515})


class BotMode(str, Enum):
    IDLE = "IDLE"
    FARM = "FARM"
    KAFRA = "KAFRA"
    GOTO = "GOTO"


def _normalize_kafra_hash_hex(value: str | None) -> str:
    s = str(value or "").strip().lower()
    if len(s) == 64 and re.fullmatch(r"[0-9a-f]{64}", s):
        return s
    return ""


def _norm_map(name: str | None) -> str:
    return str(name or "").strip().lower().removesuffix(".gat").removesuffix(".rsw")


def _norm_map_group(name: str | None) -> str:
    s = str(name or "").strip().lower().removesuffix(".gat").removesuffix(".rsw")
    s = re.sub(r"_[a-z]$", "", s)
    s = re.sub(r"(\d)[a-z]$", r"\1", s)
    return "gef_fild10" if s == "gef_f10" else s


class ActionWatchdog:
    """Monitora ações (ATTACK 0x0437, SKILL 0x0438, LOOT 0x0362) contra travamento em quinas e spam de ataque."""

    TIMEOUT_S: float = 0.9
    MAX_BYPASS_ATTEMPTS: int = 2
    UNREACHABLE_COOLDOWN_S: float = 20.0
    MAX_ATTACK_ATTEMPTS: int = 3
    ATTACK_MIN_INTERVAL_S: float = 0.35
    DAMAGE_VERIFY_TIMEOUT_S: float = 3.0
    GHOST_ACK_TIMEOUT_S: float = 1.5

    def __init__(self) -> None:
        self.pending_action: tuple[str, int, float, tuple[int, int]] | None = None
        self.corner_attempts: dict[int, int] = {}
        self.corner_hold_until: dict[int, float] = {}
        self.attack_attempts: dict[int, int] = {}
        self.last_attack_send_ts: dict[int, float] = {}
        self.first_attack_send_ts: dict[int, float] = {}
        self.last_timeout_kind: str = ""

    def clear(self) -> None:
        self.pending_action = None
        self.corner_attempts.clear()
        self.corner_hold_until.clear()
        self.attack_attempts.clear()
        self.last_attack_send_ts.clear()
        self.first_attack_send_ts.clear()
        self.last_timeout_kind = ""

    def clear_target(self, target_gid: int) -> None:
        gid = int(target_gid)
        if self.pending_action is not None and self.pending_action[1] == gid:
            self.pending_action = None
        self.corner_attempts.pop(gid, None)
        self.corner_hold_until.pop(gid, None)
        self.attack_attempts.pop(gid, None)
        self.last_attack_send_ts.pop(gid, None)
        self.first_attack_send_ts.pop(gid, None)

    def can_send_attack(self, target_gid: int, now: float) -> bool:
        gid = int(target_gid)
        if self.attack_attempts.get(gid, 0) >= self.MAX_ATTACK_ATTEMPTS:
            return False
        if (now - self.last_attack_send_ts.get(gid, 0.0)) < self.ATTACK_MIN_INTERVAL_S:
            return False
        return True

    def record_attack_sent(self, target_gid: int, now: float) -> None:
        gid = int(target_gid)
        self.attack_attempts[gid] = self.attack_attempts.get(gid, 0) + 1
        self.last_attack_send_ts[gid] = float(now)
        self.first_attack_send_ts.setdefault(gid, float(now))

    def has_observed_damage(self, world: World, target_gid: int, since_ts: float) -> bool:
        gid = int(target_gid)
        dmg_map = getattr(world, "mobs_damaged_by_me", None) or {}
        if float(dmg_map.get(gid, 0.0) or 0.0) > since_ts:
            return True
        hp_drop_map = getattr(world, "mobs_hp_drop_ts", None) or {}
        if float(hp_drop_map.get(gid, 0.0) or 0.0) > since_ts:
            return True
        ent = world.entity("mob", gid)
        if ent is not None and float(getattr(ent, "last_combat_damage", 0.0) or 0.0) > since_ts:
            return True
        return False

    def check_damage_timeout(self, world: World, target_gid: int, now: float) -> bool:
        gid = int(target_gid)
        first_ts = self.first_attack_send_ts.get(gid)
        if first_ts is None:
            return False
        if self.has_combat_ack(world, gid, first_ts):
            self.attack_attempts[gid] = 0
            self.first_attack_send_ts[gid] = float(now)
            return False
        return (now - first_ts) >= self.DAMAGE_VERIFY_TIMEOUT_S

    def has_combat_ack(self, world: World, target_gid: int, since_ts: float) -> bool:
        gid = int(target_gid)
        ack_map = getattr(world, "mobs_combat_ack_ts", None) or {}
        if float(ack_map.get(gid, 0.0) or 0.0) > (since_ts - 0.05):
            return True
        dist_fail_map = getattr(world, "mobs_attack_dist_fail", None) or {}
        df_entry = dist_fail_map.get(gid)
        if df_entry is not None and float(df_entry[0]) >= (since_ts - 0.5):
            return True
        return self.has_observed_damage(world, gid, since_ts)

    def check_ghost_timeout(self, world: World, target_gid: int, now: float) -> bool:
        gid = int(target_gid)
        first_ts = self.first_attack_send_ts.get(gid)
        if first_ts is None:
            return False
        if self.has_combat_ack(world, gid, first_ts):
            return False
        return (now - first_ts) >= self.GHOST_ACK_TIMEOUT_S

    def register(self, tipo: str, target_gid: int, now: float, player_cell: tuple[int, int]) -> None:
        gid = int(target_gid)
        cell = (int(player_cell[0]), int(player_cell[1]))
        if self.pending_action is not None:
            cur_tipo, cur_gid, _ts, _cell = self.pending_action
            if cur_tipo == tipo and cur_gid == gid:
                return
        self.pending_action = (tipo, gid, float(now), cell)

    def is_pending_or_holding(self, target_gid: int, now: float) -> bool:
        gid = int(target_gid)
        if self.pending_action is not None and self.pending_action[1] == gid:
            return True
        return now < self.corner_hold_until.get(gid, 0.0)

    def evaluate(self, world: World, player_cell: tuple[int, int], now: float) -> tuple[str, int] | None:
        if self.pending_action is None:
            return None
        tipo, target_gid, start_ts, start_cell = self.pending_action
        moved = (
            getattr(world, "last_player_move_pkt_time", 0.0) > start_ts
            or (int(player_cell[0]), int(player_cell[1])) != start_cell
        )
        attacked = getattr(world, "last_player_attack_ts", 0.0) > start_ts
        last_added = getattr(world, "last_item_added", None)
        looted = (
            (last_added is not None and last_added[0] > start_ts and last_added[1] > 0)
            or getattr(world, "last_item_disappear_ts", 0.0) > start_ts
            or (tipo == "LOOT" and world.entity("drop", target_gid) is None)
        )
        if moved or attacked or looted:
            self.pending_action = None
            self.corner_attempts.pop(target_gid, None)
            self.corner_hold_until.pop(target_gid, None)
            return ("HEALTHY", target_gid)
        if (now - start_ts) >= self.TIMEOUT_S:
            self.pending_action = None
            self.last_timeout_kind = tipo
            return ("TIMEOUT", target_gid)
        return ("PENDING", target_gid)


class BotFarmController:
    """Máquina de estados autônoma (LOOT -> COMBAT -> PATROL) operando 100% via pacotes."""

    def __init__(
        self,
        relay: Any,
        world: World,
        terrain: Terrain | None = None,
        *,
        map_name: str | None = None,
        map_resolver: Callable[[], str | None] | None = None,
        loot_radius: float = 18.0,
        vision_radius: float = 20.0,
        attack_range: float = 2.0,
        cmd_cooldown_s: float = 0.45,
        attack_reissue_s: float = 2.5,
        target_timeout_s: float = 12.0,
        step_stride: int = 12,
        patrol_waypoints: list[tuple[int, int]] | None = None,
        seed32: int | None = None,
        encode_xor: bool = False,
        combat_enabled: bool = True,
        loot_enabled: bool = True,
        auto_respawn: bool = True,
        auto_return_map: bool = True,
        map_route_fn: Callable[[str, str], list[tuple[str, str, int, int]]] | None = None,
        survival_enabled: bool = True,
        hp_flee_pct: float = 30.0,
        hp_sit_pct: float = 50.0,
        hp_resume_pct: float = 80.0,
        sp_sit_pct: float = 20.0,
        sp_resume_pct: float = 50.0,
        item_tier_fn: Callable[[int, str], int] | None = None,
        auto_store_kafra: bool = False,
        kafra_weight_pct: float = 75.0,
        kafra_slots: int = 88,
        keep_in_bag: tuple[str, ...] | list[str] = (),
        kafra_locations_fn: Callable[[str], list[dict]] | None = None,
        item_name_fn: Callable[[int], str] | None = None,
        kafra_pin: str = "",
        kafra_pin_hash_hex: str | None = None,
        kafra_storage_number: int = 3,
        game_hwnd: int | None = None,
        game_hwnd_fn: Callable[[], int | None] | None = None,
        skills_config: list[dict] | None = None,
        mob_filter_mode: str = "Todos",
        mob_whitelist: set[int] | list[int] | tuple[int, ...] = (),
        mob_blacklist: set[int] | list[int] | tuple[int, ...] = (),
        drop_filter_mode: str = "Todos",
        drop_whitelist: set[int] | list[int] | tuple[int, ...] = (),
        drop_blacklist: set[int] | list[int] | tuple[int, ...] = (),
        keep_tier1_in_bag: bool = True,
        kafra_deposit_rule: str = "all",
        kafra_deposit_items: tuple[str, ...] | list[str] = (),
        kafra_protected_items: tuple[int, ...] | list[int] | set[int] | None = None,
        config_path: str | Path | None = None,
        anti_ks_enabled: bool = False,
        flee_mvp_enabled: bool = False,
        flee_level_diff: int = 10,
        flee_action: str = "fly_wing",
        sit_rest_enabled: bool = True,
        auto_skills_enabled: bool = True,
        patrol_ab_enabled: bool = False,
        patrol_ab_points: tuple[tuple[int, int], tuple[int, int]] | None = None,
        patrol_ab_point_a: tuple[int, int] | list[int] | None = None,
        patrol_ab_point_b: tuple[int, int] | list[int] | None = None,
        patrol_ab_loot: bool = True,
        patrol_ab_farm: bool = True,
        nav_mode: str = "EXPLORE_MAP",
        corner_bypass_fn: Callable[..., list[tuple[int, int]]] | None = None,
    ) -> None:
        self.relay = relay
        self.world = world
        self.terrain = terrain if terrain is not None else Terrain()
        self.fallback_map = map_name
        self.map_resolver = map_resolver
        self._was_map_loading: bool = False
        self._pending_post_teleport_reset: bool = False
        self.loot_radius = float(loot_radius)
        self.vision_radius = float(vision_radius)
        self.attack_range = float(attack_range)
        self.cmd_cooldown_s = max(0.25, float(cmd_cooldown_s))
        self.attack_reissue_s = max(2.0, float(attack_reissue_s))
        self.target_timeout_s = max(3.0, float(target_timeout_s))
        self.step_stride = max(1, int(step_stride))
        self.patrol_waypoints = list(patrol_waypoints or [])
        self.seed32 = seed32
        self.encode_xor = bool(encode_xor)
        self.combat_enabled = bool(combat_enabled)
        self.loot_enabled = bool(loot_enabled)
        self.auto_respawn = bool(auto_respawn)
        self.auto_return_map = bool(auto_return_map)
        self.map_route_fn = map_route_fn
        self.survival_enabled = bool(survival_enabled)
        self.hp_flee_pct = float(hp_flee_pct)
        self.hp_sit_pct = float(hp_sit_pct)
        self.hp_resume_pct = float(hp_resume_pct)
        self.sp_sit_pct = float(sp_sit_pct)
        self.sp_resume_pct = float(sp_resume_pct)
        self.item_tier_fn = item_tier_fn
        self.auto_store_kafra = bool(auto_store_kafra)
        self.kafra_weight_pct = float(kafra_weight_pct)
        self.kafra_slots = int(kafra_slots)
        self.keep_in_bag = {str(x).strip().lower() for x in (keep_in_bag or ()) if str(x).strip()}
        self.kafra_locations_fn = kafra_locations_fn
        self.item_name_fn = item_name_fn
        self.kafra_pin = str(kafra_pin or "").strip()
        norm_hash = _normalize_kafra_hash_hex(kafra_pin_hash_hex)
        if kafra_pin_hash_hex is None and not self.kafra_pin:
            norm_hash = DEFAULT_KAFRA_PIN_HASH_HEX
        self.kafra_pin_hash_hex: str = norm_hash
        self.kafra_storage_number = max(1, min(3, int(kafra_storage_number or 3)))
        self.game_hwnd = int(game_hwnd) if game_hwnd else None
        self.ragexe_hwnd: int | None = int(game_hwnd) if game_hwnd else None
        self.game_hwnd_fn = game_hwnd_fn
        self.skills_config: list[dict] = [dict(s) for s in (skills_config or []) if isinstance(s, dict)]
        self.mob_filter_mode: str = mob_filter_mode if mob_filter_mode in ("Todos", "Whitelist", "Blacklist") else "Todos"
        self.mob_whitelist: set[int] = {int(x) for x in (mob_whitelist or ()) if str(x).strip()}
        self.mob_blacklist: set[int] = {int(x) for x in (mob_blacklist or ()) if str(x).strip()}
        self.drop_filter_mode: str = drop_filter_mode if drop_filter_mode in ("Todos", "Whitelist", "Blacklist") else "Todos"
        self.drop_whitelist: set[int] = {int(x) for x in (drop_whitelist or ()) if str(x).strip()}
        self.drop_blacklist: set[int] = {int(x) for x in (drop_blacklist or ()) if str(x).strip()}
        self.keep_tier1_in_bag: bool = bool(keep_tier1_in_bag)
        self.kafra_deposit_rule: str = kafra_deposit_rule if kafra_deposit_rule in ("all", "tier2_only", "deposit_list") else "all"
        self.kafra_deposit_items: set[str] = {str(x).strip().lower() for x in (kafra_deposit_items or ()) if str(x).strip()}
        self.config_path: Path = Path(config_path) if config_path is not None else (Path(__file__).resolve().parent / "filters_config.json")
        if kafra_protected_items is not None:
            self.kafra_protected_items: set[int] = {
                int(x) for x in kafra_protected_items if str(x).strip().isdigit() and int(x) > 0
            }
        else:
            self.kafra_protected_items = set(DEFAULT_KAFRA_PROTECTED_ITEMS)
        self.anti_ks_enabled: bool = bool(anti_ks_enabled)
        self.flee_mvp_enabled: bool = bool(flee_mvp_enabled)
        self.flee_level_diff: int = max(1, int(flee_level_diff or 10))
        self.flee_action: str = flee_action if flee_action in ("fly_wing", "teleport_skill", "retreat") else "fly_wing"
        self.sit_rest_enabled: bool = bool(sit_rest_enabled)
        self.auto_skills_enabled: bool = bool(auto_skills_enabled)
        self.patrol_ab_enabled: bool = bool(patrol_ab_enabled)
        self.patrol_ab_point_a: tuple[int, int] | None = (
            (int(patrol_ab_point_a[0]), int(patrol_ab_point_a[1]))
            if patrol_ab_point_a and len(patrol_ab_point_a) >= 2
            else None
        )
        self.patrol_ab_point_b: tuple[int, int] | None = (
            (int(patrol_ab_point_b[0]), int(patrol_ab_point_b[1]))
            if patrol_ab_point_b and len(patrol_ab_point_b) >= 2
            else None
        )
        if patrol_ab_points is not None:
            self.patrol_ab_points: tuple[tuple[int, int], tuple[int, int]] | None = patrol_ab_points
        elif self.patrol_ab_point_a is not None and self.patrol_ab_point_b is not None:
            self.patrol_ab_points = (self.patrol_ab_point_a, self.patrol_ab_point_b)
        else:
            self.patrol_ab_points = None
        self.patrol_ab_loot: bool = bool(patrol_ab_loot)
        self.patrol_ab_farm: bool = bool(patrol_ab_farm)
        nm = str(nav_mode or "EXPLORE_MAP").strip().upper()
        self.nav_mode: str = nm if nm in ("EXPLORE_MAP", "WAYPOINT_PATROL") else "EXPLORE_MAP"
        self._last_flee_escape_ts: float = 0.0

        self.is_dead: bool = False
        self.last_farm_map: str | None = None
        self._death_ts: float = 0.0
        self._respawn_sent_ts: float = 0.0
        self._respawn_delay_s: float = 2.0
        self._returning_to_map: bool = False
        self._post_teleport_grace_until: float = 0.0
        self._teleport_grace_until: float = 0.0
        self._teleport_grace_logged_until: float = 0.0
        self._last_seen_map_warp_ts: float = 0.0
        self._last_seen_map_ready_ts: float = 0.0
        self._teleport_pending_until: float = 0.0
        self._disconnect_logged: bool = False
        self._is_resting: bool = False
        self._last_sit_ts: float = 0.0
        self._sit_pending_until: float = 0.0
        self._last_move_seen_ts: float = 0.0
        self._standing_wait_until: float = 0.0
        self._skill_last_cast_ts: dict[int, float] = {}
        self._travel_goal: tuple[str, str] | None = None
        self._flee_goal: tuple[int, int] | None = None
        self._flee_until: float = 0.0
        self._kafra_active: bool = False
        self._kafra_phase: str = "IDLE"
        self._kafra_close_store_sent: bool = False
        self._kafra_close_dialog_sent: bool = False
        self._kafra_dialog_key_sent: bool = False
        self._kafra_talk_vk_dismissed: bool = False
        self._kafra_close_sent_at: float = 0.0
        self._kafra_return_map: str | None = None
        self._kafra_action_ts: float = 0.0
        self._kafra_npc_aid: int | None = None
        self._kafra_put_queue: list[tuple[int, int, int]] = []
        self._kafra_sent_indices: set[int] = set()
        self._kafra_item_retries: int = 0
        self._kafra_pending_deposit: tuple[int, int, float, int] | None = None
        self._unstoreable_item_ids: set[int] = {6008, 6219, 22508}
        self._kafra_snapshot_frozen: bool = False
        self._kafra_wait_storage_open_ts: float = 0.0
        self._kafra_close_step: int = 0
        self._kafra_close_ts: float = 0.0
        self._kafra_latched: bool = False
        self._last_kafra_finish_ts: float = 0.0
        self._post_kafra_baseline_weight: int = 0
        self._kafra_no_route_until: float = 0.0  # cooldown quando não há rota para cidade
        self._pin_sent_for_current_prompt: bool = False  # limita 0x023B a 1 envio por 0x023A
        self._kafra_storage_selected: bool = False  # True após escolher Armazém / Armazém 1/2/3 via 0x00B8
        self._kafra_close_dialog_seq: int = -1
        self._kafra_close_dialog_ts: float = 0.0
        self._kafra_pin_attempts: int = 0
        self._kafra_invalid_aids: dict[int, float] = {}  # aid -> expiração após timeout 0x0090
        self._kafra_contact_aid: int | None = None
        self._kafra_contact_ts: float = 0.0
        self._kafra_cancel_count: int = 0
        self._kafra_butterfly_ts: float = 0.0
        self._last_kafra_route_log: str = ""

        self.mode: BotMode = BotMode.IDLE
        self.substate: str = "IDLE"
        self.last_status_msg: str = "Aguardando comando"
        self._return_to_farm_after_kafra: bool = False
        self._kafra_deposit_total: int = 0
        self._kafra_deposit_done: int = 0
        self._previous_mode: BotMode | None = None
        self._pre_return_mode: BotMode = BotMode.IDLE
        self._pre_kafra_mode: BotMode = BotMode.IDLE
        self.state: str = "IDLE"
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._last_cmd_ts: float = 0.0
        self._target_mob_id: int | None = None
        self._target_mob_since: float = 0.0
        self._last_attack_ts: float = 0.0
        self._last_combat_walk_ts: float = 0.0
        self._last_combat_walk_cell: tuple[int, int] | None = None
        self._last_attack_mob_id: int | None = None
        self._target_drop_id: int | None = None
        self._last_pickup_id: int | None = None
        self._last_pickup_ts: float = 0.0
        self._pending_loot_pickup: tuple[int, float, tuple[int, int], tuple[int, int]] | None = None
        self._loot_approach_retries: dict[int, int] = {}
        self._last_walk_step: tuple[int, int] | None = None
        self._last_walk_ts: float = 0.0
        self._last_sent_walk_cell: tuple[int, int] | None = None
        self._last_sent_walk_ts: float = 0.0
        self._walk_ack_pending_ts: float = 0.0
        self._walk_ack_waypoint: tuple[int, int] | None = None
        self._walk_progress_since: float = 0.0
        self._walk_progress_start_cell: tuple[int, int] | None = None
        self._portal_entry_target: tuple[int, int] | None = None
        self._portal_entry_stall_since: float = 0.0
        self._portal_entry_last_cell: tuple[int, int] | None = None
        self._portal_entry_retry: int = 0
        self._portal_entry_last_nudge_ts: float = 0.0
        self._return_kafra_plan: dict[str, Any] | None = None
        self._return_kafra_aid: int | None = None
        self._return_kafra_contact_ts: float = 0.0
        self._return_kafra_retries: int = 0
        self._return_kafra_action_ts: float = 0.0
        self._return_kafra_invalid_aids: dict[int, float] = {}
        self._return_kafra_failed: bool = False
        self._return_kafra_menu_stage: int = 0
        self._nav_goal: tuple[str, int, int] | None = None
        self._drop_attempts: dict[int, int] = {}
        self._ignored_until: dict[int, float] = {}
        self._patrol_goal: tuple[int, int] | None = None  # Destino ativo de EXPLORE ou PATROL.
        self._patrol_idx: int = 0
        self._visited_cells: dict[tuple[int, int], float] = {}
        self.PATROL_SECTOR_SIZE: int = 16
        self.PATROL_COVERAGE_RESET_RATIO: float = 0.85
        self.visited_sectors: dict[tuple[int, int], dict[str, float | int]] = {}
        self._walkable_sectors: dict[tuple[int, int], list[tuple[int, int]]] = {}
        self._patrol_sector_map_key: tuple[str, int, int] | None = None
        self._patrol_blocked_goals: dict[tuple[int, int], float] = {}
        self._patrol_blocked_sectors: dict[tuple[int, int], float] = {}
        self._patrol_last_progress_ts: float = 0.0
        self._patrol_best_dist: int | None = None
        self._patrol_progress_cell: tuple[int, int] | None = None
        self._last_player_cell: tuple[int, int] | None = None
        self._last_tick_player_cell: tuple[int, int] | None = None
        self._last_move_dir: tuple[float, float] | None = None
        self._last_active_sector: tuple[int, int] | None = None
        self._last_explore_goal: tuple[int, int] | None = None
        self._last_explore_sector: tuple[int, int] | None = None
        self._recent_explore_sectors: dict[tuple[int, int], float] = {}
        self._recent_explore_sector_history: list[tuple[int, int]] = []
        self._patrol_cached_path: tuple[tuple[int, int], list[tuple[int, int]]] | None = None
        self._current_path: list[tuple[int, int]] = []
        self._current_target_cell: tuple[int, int] | None = None
        self._commands_sent: int = 0
        self._last_log_state: str = ""
        self._last_map: str | None = map_name
        self._inject_fail_count: int = 0
        self._inject_backoff_until: float = 0.0
        self._pause_reason: str = ""
        self.corner_bypass_fn = corner_bypass_fn
        self._action_watchdog = ActionWatchdog()
        self._combat_no_progress_since: float = 0.0
        self._combat_last_dist: int | None = None
        self._combat_last_mob_id: int | None = None
        self._combat_last_cell: tuple[int, int] | None = None
        self._last_seen_native_action_seq: int = int(getattr(self.relay, "_native_action_seq", 0) or 0)
        self._last_session_epoch: int = int(getattr(self.relay, "session_epoch", 0) or 0)
        add_reset_cb = getattr(self.relay, "add_session_reset_callback", None)
        if callable(add_reset_cb):
            add_reset_cb(self._on_relay_session_reset)

    def set_options(
        self,
        *,
        combat_enabled: bool | None = None,
        loot_enabled: bool | None = None,
        auto_respawn: bool | None = None,
        auto_return_map: bool | None = None,
        survival_enabled: bool | None = None,
        hp_flee_pct: float | None = None,
        hp_sit_pct: float | None = None,
        hp_resume_pct: float | None = None,
        sp_sit_pct: float | None = None,
        sp_resume_pct: float | None = None,
        auto_store_kafra: bool | None = None,
        kafra_weight_pct: float | None = None,
        kafra_slots: int | None = None,
        keep_in_bag: tuple[str, ...] | list[str] | None = None,
        kafra_pin: str | None = None,
        kafra_pin_hash_hex: str | None = None,
        kafra_storage_number: int | None = None,
        game_hwnd: int | None = None,
        game_hwnd_fn: Callable[[], int | None] | None = None,
        skills_config: list[dict] | None = None,
        mob_filter_mode: str | None = None,
        mob_whitelist: set[int] | list[int] | tuple[int, ...] | None = None,
        mob_blacklist: set[int] | list[int] | tuple[int, ...] | None = None,
        drop_filter_mode: str | None = None,
        drop_whitelist: set[int] | list[int] | tuple[int, ...] | None = None,
        drop_blacklist: set[int] | list[int] | tuple[int, ...] | None = None,
        keep_tier1_in_bag: bool | None = None,
        kafra_deposit_rule: str | None = None,
        kafra_deposit_items: tuple[str, ...] | list[str] | None = None,
        kafra_protected_items: tuple[int, ...] | list[int] | set[int] | None = None,
        anti_ks_enabled: bool | None = None,
        flee_mvp_enabled: bool | None = None,
        flee_level_diff: int | None = None,
        flee_action: str | None = None,
        sit_rest_enabled: bool | None = None,
        auto_skills_enabled: bool | None = None,
        patrol_ab_enabled: bool | None = None,
        patrol_ab_points: tuple[tuple[int, int], tuple[int, int]] | None = None,
        patrol_ab_point_a: tuple[int, int] | list[int] | None = None,
        patrol_ab_point_b: tuple[int, int] | list[int] | None = None,
        patrol_ab_loot: bool | None = None,
        patrol_ab_farm: bool | None = None,
        nav_mode: str | None = None,
        patrol_waypoints: list[tuple[int, int]] | None = None,
        corner_bypass_fn: Callable[..., list[tuple[int, int]]] | None = None,
        **kwargs: Any,
    ) -> None:
        """Atualiza em tempo real se combate, coleta, respawn, sobrevivência e Kafra estão habilitados."""
        with self._lock:
            if combat_enabled is not None:
                self.combat_enabled = bool(combat_enabled)
                if not self.combat_enabled:
                    self._target_mob_id = None
            if loot_enabled is not None:
                self.loot_enabled = bool(loot_enabled)
                if not self.loot_enabled:
                    self._target_drop_id = None
            if auto_respawn is not None:
                self.auto_respawn = bool(auto_respawn)
            if auto_return_map is not None:
                self.auto_return_map = bool(auto_return_map)
            if survival_enabled is not None:
                self.survival_enabled = bool(survival_enabled)
            if hp_flee_pct is not None:
                self.hp_flee_pct = float(hp_flee_pct)
            if hp_sit_pct is not None:
                self.hp_sit_pct = float(hp_sit_pct)
            if hp_resume_pct is not None:
                self.hp_resume_pct = float(hp_resume_pct)
            if sp_sit_pct is not None:
                self.sp_sit_pct = float(sp_sit_pct)
            if sp_resume_pct is not None:
                self.sp_resume_pct = float(sp_resume_pct)
            if auto_store_kafra is not None:
                self.auto_store_kafra = bool(auto_store_kafra)
            if kafra_weight_pct is not None:
                self.kafra_weight_pct = float(kafra_weight_pct)
            if kafra_slots is not None:
                self.kafra_slots = int(kafra_slots)
            if keep_in_bag is not None:
                self.keep_in_bag = {str(x).strip().lower() for x in keep_in_bag if str(x).strip()}
            if kafra_pin is not None:
                self.kafra_pin = str(kafra_pin or "").strip()
            if kafra_pin_hash_hex is not None:
                self.kafra_pin_hash_hex = _normalize_kafra_hash_hex(kafra_pin_hash_hex)
            if kafra_storage_number is not None:
                self.kafra_storage_number = max(1, min(3, int(kafra_storage_number or 3)))
            if skills_config is not None:
                self.skills_config = [dict(s) for s in skills_config if isinstance(s, dict)]
            if mob_filter_mode is not None and mob_filter_mode in ("Todos", "Whitelist", "Blacklist"):
                self.mob_filter_mode = mob_filter_mode
            if mob_whitelist is not None:
                self.mob_whitelist = {int(x) for x in mob_whitelist if str(x).strip()}
            if mob_blacklist is not None:
                self.mob_blacklist = {int(x) for x in mob_blacklist if str(x).strip()}
            if drop_filter_mode is not None and drop_filter_mode in ("Todos", "Whitelist", "Blacklist"):
                self.drop_filter_mode = drop_filter_mode
            if drop_whitelist is not None:
                self.drop_whitelist = {int(x) for x in drop_whitelist if str(x).strip()}
            if drop_blacklist is not None:
                self.drop_blacklist = {int(x) for x in drop_blacklist if str(x).strip()}
            if keep_tier1_in_bag is not None:
                self.keep_tier1_in_bag = bool(keep_tier1_in_bag)
            if kafra_deposit_rule is not None and kafra_deposit_rule in ("all", "tier2_only", "deposit_list"):
                self.kafra_deposit_rule = kafra_deposit_rule
            if kafra_deposit_items is not None:
                self.kafra_deposit_items = {str(x).strip().lower() for x in kafra_deposit_items if str(x).strip()}
            if kafra_protected_items is not None:
                self.kafra_protected_items = {
                    int(x) for x in kafra_protected_items if str(x).strip().isdigit() and int(x) > 0
                }
            if anti_ks_enabled is not None:
                self.anti_ks_enabled = bool(anti_ks_enabled)
            if flee_mvp_enabled is not None:
                self.flee_mvp_enabled = bool(flee_mvp_enabled)
            if flee_level_diff is not None:
                self.flee_level_diff = max(1, int(flee_level_diff))
            if flee_action is not None and flee_action in ("fly_wing", "teleport_skill", "retreat"):
                self.flee_action = flee_action
            if sit_rest_enabled is not None:
                self.sit_rest_enabled = bool(sit_rest_enabled)
            if auto_skills_enabled is not None:
                self.auto_skills_enabled = bool(auto_skills_enabled)
            if patrol_ab_point_a is not None:
                self.patrol_ab_point_a = (
                    (int(patrol_ab_point_a[0]), int(patrol_ab_point_a[1]))
                    if len(patrol_ab_point_a) >= 2
                    else None
                )
            if patrol_ab_point_b is not None:
                self.patrol_ab_point_b = (
                    (int(patrol_ab_point_b[0]), int(patrol_ab_point_b[1]))
                    if len(patrol_ab_point_b) >= 2
                    else None
                )
            if patrol_ab_points is not None:
                self.patrol_ab_points = patrol_ab_points
            elif self.patrol_ab_point_a is not None and self.patrol_ab_point_b is not None:
                self.patrol_ab_points = (self.patrol_ab_point_a, self.patrol_ab_point_b)
            else:
                self.patrol_ab_points = None
            if patrol_ab_enabled is not None:
                has_ab = bool(
                    self.patrol_ab_point_a is not None
                    and self.patrol_ab_point_b is not None
                    and self.patrol_ab_points is not None
                )
                self.patrol_ab_enabled = bool(patrol_ab_enabled) and has_ab
                if not self.patrol_ab_enabled and self.nav_mode == "WAYPOINT_PATROL" and not self.patrol_waypoints:
                    self.nav_mode = "EXPLORE_MAP"
            if patrol_ab_loot is not None:
                self.patrol_ab_loot = bool(patrol_ab_loot)
            if patrol_ab_farm is not None:
                self.patrol_ab_farm = bool(patrol_ab_farm)
            if nav_mode is not None:
                nm = str(nav_mode or "EXPLORE_MAP").strip().upper()
                if nm in ("EXPLORE_MAP", "WAYPOINT_PATROL") and nm != self.nav_mode:
                    self.nav_mode = nm
                    self._patrol_goal = None
                    self._patrol_cached_path = None
                    self._patrol_idx = 0
            if patrol_waypoints is not None:
                self.patrol_waypoints = list(patrol_waypoints)
            if corner_bypass_fn is not None:
                self.corner_bypass_fn = corner_bypass_fn
            if game_hwnd is not None:
                self.game_hwnd = int(game_hwnd) if game_hwnd else None
            if game_hwnd_fn is not None:
                self.game_hwnd_fn = game_hwnd_fn

    def set_mode(self, mode: str) -> BotMode:
        """Define o modo explícito do BotFarmController: IDLE, FARM, KAFRA ou GOTO."""
        raw = str(mode or "IDLE").strip().upper()
        alias_map = {
            "PAUSED": BotMode.IDLE,
            "IDLE": BotMode.IDLE,
            "FARM": BotMode.FARM,
            "KAFRA": BotMode.KAFRA,
            "GOTO": BotMode.GOTO,
            "NAVIGATING": BotMode.GOTO,
            "RETURNING": BotMode.GOTO,
        }
        target = alias_map.get(raw, BotMode.IDLE)
        with self._lock:
            if target == BotMode.IDLE:
                self.mode = BotMode.IDLE
                self.substate = "IDLE"
                self._previous_mode = None
                self._return_to_farm_after_kafra = False
                self._kafra_active = False
                self._kafra_phase = "IDLE"
                self._kafra_put_queue.clear()
                self._kafra_deposit_total = 0
                self._kafra_deposit_done = 0
                self._target_mob_id = None
                self._target_drop_id = None
                self._patrol_goal = None
                self._patrol_cached_path = None
                self._current_path = []
                self._current_target_cell = None
                self._flee_goal = None
                self._nav_goal = None
                self._travel_goal = None
                self._returning_to_map = False
                self._return_kafra_plan = None
                self._standing_wait_until = 0.0
                self._walk_ack_pending_ts = 0.0
                self._walk_progress_since = 0.0
                self._reset_portal_entry_watchdog()
                self._action_watchdog.clear()
                self.state = "IDLE"
                self.last_status_msg = "Parado pelo usuário"
                cancel_fn = getattr(self.relay, "cancel_pending_injects", None)
                if callable(cancel_fn):
                    cancel_fn()
                return self.mode
            if target == BotMode.KAFRA:
                if self.mode == BotMode.KAFRA and self._kafra_active:
                    self._kafra_active = False
                    self._kafra_phase = "IDLE"
                    self._kafra_put_queue.clear()
                    self._kafra_deposit_total = 0
                    self._kafra_deposit_done = 0
                    self._return_to_farm_after_kafra = False
                    self.mode = BotMode.IDLE
                    self.substate = "IDLE"
                    self.state = "IDLE"
                    self.last_status_msg = "Kafra cancelada pelo usuário"
                    return self.mode
                self._start_kafra_locked(return_to_farm=False)
                return self.mode
            if target == BotMode.GOTO:
                self._kafra_active = False
                self._kafra_phase = "IDLE"
                self._kafra_put_queue.clear()
                self._return_to_farm_after_kafra = False
                self._target_mob_id = None
                self._target_drop_id = None
                self._patrol_goal = None
                self._patrol_cached_path = None
                self.mode = BotMode.GOTO
                self.substate = "WALKING"
                self.state = "NAVIGATING"
                return self.mode
            # BotMode.FARM: cancela imediatamente GOTO/KAFRA ativo e inicia FARM
            self._kafra_active = False
            self._kafra_phase = "IDLE"
            self._kafra_close_store_sent = False
            self._kafra_close_dialog_sent = False
            self._kafra_close_sent_at = 0.0
            self._kafra_put_queue.clear()
            self._kafra_deposit_total = 0
            self._kafra_deposit_done = 0
            self._return_to_farm_after_kafra = False
            self._nav_goal = None
            self._travel_goal = None
            self._returning_to_map = False
            self._current_path = []
            self._current_target_cell = None
            self.mode = BotMode.FARM
            self.substate = "WALKING"
            self._inject_fail_count = 0
            self._inject_backoff_until = 0.0
            self._pause_reason = ""
            if self.state in ("PAUSED", "IDLE", "NAVIGATING", "RETURNING", "KAFRA_STORAGE"):
                self.state = "IDLE"
            self.last_status_msg = "Farm ativo"
            return self.mode

    def pause(self) -> None:
        """Pausa imediatamente o controller e cancela alvo/caminhada atual."""
        self.set_mode(BotMode.IDLE)

    def _start_kafra_locked(self, *, return_to_farm: bool) -> None:
        self._return_to_farm_after_kafra = bool(return_to_farm)
        self._pre_kafra_mode = BotMode.FARM if return_to_farm else BotMode.IDLE
        self.mode = BotMode.KAFRA
        self.substate = "WALKING"
        self.state = "KAFRA_STORAGE"
        self.last_status_msg = "Iniciando rota para Kafra"
        self._kafra_active = True
        self._kafra_phase = "WALKING"
        self._kafra_close_store_sent = False
        self._kafra_close_dialog_sent = False
        self._kafra_dialog_key_sent = False
        self._kafra_talk_vk_dismissed = False
        self._kafra_close_sent_at = 0.0
        self._kafra_action_ts = 0.0
        self._kafra_npc_aid = None
        self._kafra_no_route_until = 0.0
        self._returning_to_map = False
        self._nav_goal = None
        self._travel_goal = None
        self._target_mob_id = None
        self._target_drop_id = None
        self._patrol_goal = None
        self._current_path = []
        self._current_target_cell = None
        self._kafra_put_queue.clear()
        self._kafra_sent_indices.clear()
        self._kafra_item_retries = 0
        self._kafra_pending_deposit = None
        self._kafra_snapshot_frozen = False
        self._kafra_deposit_total = 0
        self._kafra_deposit_done = 0
        self._kafra_close_step = 0
        self._kafra_close_ts = 0.0
        self._pin_sent_for_current_prompt = False
        self._kafra_storage_selected = False
        self._kafra_close_dialog_seq = -1
        self._kafra_close_dialog_ts = 0.0
        self._kafra_pin_attempts = 0
        self._kafra_contact_aid = None
        self._kafra_contact_ts = 0.0
        self._kafra_cancel_count = 0
        self._kafra_butterfly_ts = 0.0

    def _count_eligible_storable_items(self) -> int:
        """Conta quantos itens não-equipados, não-protegidos e armazenáveis existem na mochila."""
        if self.world is None:
            return 0
        with self.world.lock:
            inv_snap = dict(getattr(self.world, "inventory", {}) or {})
        count_ok = 0
        for _idx, item in inv_snap.items():
            name_id = int(item[0])
            cnt = int(item[1]) if len(item) > 1 else 1
            equipped = bool(item[3]) if len(item) > 3 else False
            if equipped or cnt <= 0:
                continue
            if name_id in self.kafra_protected_items or name_id in self._unstoreable_item_ids:
                continue
            count_ok += 1
        return count_ok

    def trigger_kafra_storage(self, *, return_to_farm: bool = False) -> None:
        """Aciona a rotina TCP KAFRA_STORAGE (autônoma retorna para IDLE; auto-Kafra em FARM retorna para FARM)."""
        with self._lock:
            self._start_kafra_locked(return_to_farm=return_to_farm)

    def _persist_kafra_protected_items(self, items: list[int]) -> None:
        """Persiste kafra_protected_items no arquivo JSON de configuração do bot."""
        cfg_path = self.config_path
        tmp_path: Path | None = None
        try:
            data: dict[str, Any] = {}
            if cfg_path.exists():
                with open(cfg_path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, dict):
                        data = loaded
            data["kafra_protected_items"] = list(items)
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=cfg_path.parent,
                prefix=".filters_config-", suffix=".tmp", delete=False,
            ) as tmp:
                tmp_path = Path(tmp.name)
                json.dump(data, tmp, indent=2, ensure_ascii=False)
            tmp_path.replace(cfg_path)
        except Exception as exc:
            print(f"[BotFarm] Falha ao persistir kafra_protected_items: {exc}", flush=True)
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def get_kafra_protected_items(self) -> list[int]:
        """Retorna a lista ordenada de item_ids protegidos contra depósito na Kafra."""
        with self._lock:
            return sorted(self.kafra_protected_items)

    def add_kafra_protected_item(self, item_id: int) -> list[int]:
        """Adiciona um item_id à lista de itens protegidos na Kafra e persiste em JSON."""
        iid = int(item_id)
        if iid <= 0:
            return self.get_kafra_protected_items()
        with self._lock:
            self.kafra_protected_items.add(iid)
            items = sorted(self.kafra_protected_items)
        self._persist_kafra_protected_items(items)
        return items

    def remove_kafra_protected_item(self, item_id: int) -> list[int]:
        """Remove um item_id da lista de itens protegidos na Kafra e persiste em JSON."""
        iid = int(item_id)
        with self._lock:
            self.kafra_protected_items.discard(iid)
            items = sorted(self.kafra_protected_items)
        self._persist_kafra_protected_items(items)
        return items

    def _resolve_game_hwnd(self) -> int | None:
        """Obtém o HWND da janela do Ragexe.exe sem alterar foco."""
        if sys.platform != "win32":
            return None
        from ctypes import wintypes
        user32 = ctypes.windll.user32
        user32.IsWindow.argtypes = (wintypes.HWND,)
        user32.IsWindow.restype = wintypes.BOOL
        user32.FindWindowW.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR)
        user32.FindWindowW.restype = wintypes.HWND
        if callable(self.game_hwnd_fn):
            try:
                hwnd = self.game_hwnd_fn()
                if hwnd and user32.IsWindow(int(hwnd)):
                    self.ragexe_hwnd = int(hwnd)
                    self.game_hwnd = int(hwnd)
                    return int(hwnd)
            except Exception:
                pass
        for cached in (self.ragexe_hwnd, self.game_hwnd):
            if cached and user32.IsWindow(int(cached)):
                return int(cached)
        for cls_name, win_name in (("Ragnarok", None), (None, "Ragnarok")):
            try:
                hwnd = user32.FindWindowW(cls_name, win_name)
                if hwnd and user32.IsWindow(int(hwnd)):
                    self.ragexe_hwnd = int(hwnd)
                    self.game_hwnd = int(hwnd)
                    return int(hwnd)
            except Exception:
                pass
        return None

    def _dismiss_client_npc_dialog(self) -> bool:
        """Envia VK_RETURN (scan=0x1C) via PostMessageW ao Ragexe.exe para fechar diálogo NPC (0x00B6)."""
        if sys.platform != "win32":
            return False
        hwnd = self._resolve_game_hwnd()
        if not hwnd:
            print("[BotFarm] KAFRA VK_RETURN: HWND do Ragexe.exe não encontrado.", flush=True)
            return False
        from ctypes import wintypes
        user32 = ctypes.windll.user32
        user32.PostMessageW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
        user32.PostMessageW.restype = wintypes.BOOL
        ok_down = bool(user32.PostMessageW(hwnd, 0x0100, 0x0D, 0x001C0001))
        time.sleep(0.03)
        ok_up = bool(user32.PostMessageW(hwnd, 0x0101, 0x0D, 0xC01C0001))
        return ok_down and ok_up

    def _post_vk_return_to_game(self) -> bool:
        """Envia VK_RETURN via PostMessageW ao Ragexe.exe em segundo plano (sem roubar foco)."""
        return self._dismiss_client_npc_dialog()

    def reset_map(self, new_map: str | None = None) -> None:
        """Reseta estado interno de alvos e rotas ao trocar de mapa."""
        with self._lock:
            self._target_mob_id = None
            self._target_drop_id = None
            self._patrol_goal = None
            self._current_path = []
            self._current_target_cell = None
            self.patrol_ab_enabled = False
            self.patrol_ab_point_a = None
            self.patrol_ab_point_b = None
            self.patrol_ab_points = None
            self.nav_mode = "EXPLORE_MAP"
            self.state = "IDLE"
        self._visited_cells.clear()
        self.visited_sectors.clear()
        self._walkable_sectors.clear()
        self._patrol_sector_map_key = None
        self._patrol_blocked_goals.clear()
        self._patrol_blocked_sectors.clear()
        self._patrol_last_progress_ts = 0.0
        self._patrol_best_dist = None
        self._patrol_progress_cell = None
        self._last_player_cell = None
        self._last_tick_player_cell = None
        self._last_move_dir = None
        self._last_active_sector = None
        self._last_explore_goal = None
        self._last_explore_sector = None
        self._recent_explore_sectors.clear()
        self._recent_explore_sector_history.clear()
        self._patrol_cached_path = None
        self._drop_attempts.clear()
        self._ignored_until.clear()
        self._last_cmd_ts = 0.0
        self._last_attack_ts = 0.0
        self._last_attack_mob_id = None
        self._last_pickup_id = None
        self._last_pickup_ts = 0.0
        self._pending_loot_pickup = None
        self._loot_approach_retries.clear()
        self._is_resting = False
        self._last_sit_ts = 0.0
        self._sit_pending_until = 0.0
        self._last_move_seen_ts = 0.0
        self._flee_goal = None
        self._flee_until = 0.0
        self._last_walk_step = None
        self._last_walk_ts = 0.0
        self._last_sent_walk_cell = None
        self._last_sent_walk_ts = 0.0
        self._nav_goal = None
        self._target_mob_since = 0.0
        self._last_log_state = ""
        self._action_watchdog.clear()
        self._combat_no_progress_since = 0.0
        self._combat_last_dist = None
        self._combat_last_mob_id = None
        self._combat_last_cell = None
        if new_map:
            self._last_map = new_map
            self.fallback_map = new_map
            preload_fn = getattr(self.terrain, "preload_map_async", None)
            if callable(preload_fn):
                try:
                    preload_fn(new_map)
                except Exception:
                    pass

    def _on_relay_session_reset(self, reason: str) -> None:
        self._last_session_epoch = int(getattr(self.relay, "session_epoch", 0) or 0)
        self.reset_session(reason)

    def reset_session(self, reason: str = "session_reset") -> None:
        """Purga 100% do estado de alvos, watchdog e entidades em reconexão TCP, RST/EOF ou troca de mapa."""
        with self._lock:
            self._target_mob_id = None
            self._target_drop_id = None
            self._patrol_goal = None
            self._current_path = []
            self._current_target_cell = None
            self._nav_goal = None
            self.state = "IDLE"
            self.substate = "IDLE"
        self._action_watchdog.clear()
        self._ignored_until.clear()
        self._drop_attempts.clear()
        self._last_attack_mob_id = None
        self._last_pickup_id = None
        self._target_mob_since = 0.0
        self._combat_no_progress_since = 0.0
        self._combat_last_dist = None
        self._combat_last_mob_id = None
        self._combat_last_cell = None
        purge_fn = getattr(self.world, "purge_session_entities", None)
        if callable(purge_fn):
            purge_fn(reason)

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="BotFarmController", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._action_watchdog.clear()
        cancel_fn = getattr(self.relay, "cancel_pending_injects", None)
        if callable(cancel_fn):
            cancel_fn()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None

    def set_nav_goal(self, map_name: str, x: int, y: int) -> None:
        """Define destino manual (ex.: Clique no minimapa) para execução imediata em modo GOTO."""
        norm = str(map_name or "").lower().removesuffix(".gat").removesuffix(".rsw")
        if not norm:
            with self._lock:
                self._nav_goal = None
            return
        tx, ty = int(x), int(y)
        try:
            gat = self.terrain.for_map(norm, blocking=False) if self.terrain is not None else None
        except TypeError:
            gat = self._get_gat(norm)
        except Exception:
            gat = None
        if gat is not None and not gat.is_walkable(tx, ty):
            snapped = gat.find_nearest_walkable(tx, ty, max_radius=5)
            if snapped is not None:
                tx, ty = snapped
        with self._lock:
            self._kafra_active = False
            self._kafra_phase = "IDLE"
            self._kafra_close_store_sent = False
            self._kafra_close_dialog_sent = False
            self._kafra_close_sent_at = 0.0
            self._kafra_put_queue.clear()
            self._return_to_farm_after_kafra = False
            self._returning_to_map = False
            self._travel_goal = None
            self._previous_mode = None
            self._patrol_goal = None
            self._patrol_cached_path = None
            self._target_mob_id = None
            self._target_drop_id = None
            self._flee_goal = None
            self._current_path = []
            self._nav_goal = (norm, tx, ty)
            self._current_target_cell = (tx, ty)
            self.mode = BotMode.GOTO
            self.substate = "WALKING"
            self.state = "NAVIGATING"
            self.last_status_msg = f"Deslocando para ({tx}, {ty})"

    def clear_nav_goal(self) -> None:
        with self._lock:
            self._nav_goal = None
            if self.mode == BotMode.GOTO:
                self.mode = BotMode.IDLE
                self.substate = "IDLE"
                self._previous_mode = None
                self.state = "IDLE"

    def set_travel_goal(self, map_name: str, mode: str = "travel") -> None:
        """Define destino multi-mapa (ex.: Viajar / Viajar e Farmar) usando map_route_fn + 0x035F."""
        norm = str(map_name or "").lower().removesuffix(".gat").removesuffix(".rsw").strip()
        t_mode = "farm" if str(mode or "").lower() == "farm" else "travel"
        with self._lock:
            self._kafra_active = False
            self._kafra_phase = "IDLE"
            self._kafra_close_store_sent = False
            self._kafra_close_dialog_sent = False
            self._kafra_close_sent_at = 0.0
            self._kafra_put_queue.clear()
            self._return_to_farm_after_kafra = False
            self._nav_goal = None
            self._travel_goal = (norm, t_mode) if norm else None
            if norm:
                self._pre_return_mode = BotMode.FARM if t_mode == "farm" else BotMode.IDLE
                self.mode = BotMode.FARM if t_mode == "farm" else BotMode.GOTO
                self.substate = "TRAVEL_PORTAL"
                self.state = "RETURNING"
                self.last_status_msg = f"Viajando para {norm}"

    def clear_travel_goal(self) -> None:
        with self._lock:
            self._travel_goal = None

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            ret_map = self._kafra_return_map or self.last_farm_map or (self._travel_goal[0] if self._travel_goal else None)
            mode_val = self.mode.value if isinstance(self.mode, BotMode) else str(self.mode)
            return {
                "mode": mode_val,
                "substate": self.substate,
                "state": self.state,
                "last_status_msg": self.last_status_msg,
                "target_id": self._target_mob_id or self._target_drop_id,
                "target_cell": self._current_target_cell,
                "path": list(self._current_path),
                "patrol_goal": self._patrol_goal,
                "nav_goal": self._nav_goal,
                "goto_target": (self._nav_goal[1], self._nav_goal[2]) if self._nav_goal else None,
                "kafra_progress": (self._kafra_deposit_done, self._kafra_deposit_total) if self._kafra_deposit_total > 0 else None,
                "return_map": ret_map,
                "commands_sent": self._commands_sent,
                "pause_reason": self._pause_reason,
                "inject_fail_count": self._inject_fail_count,
            }

    def _get_gat(self, map_id: str | None) -> Gat | None:
        active_map = map_id or self.fallback_map
        if not active_map:
            return None
        try:
            return self.terrain.for_map(active_map)
        except Exception:
            return None

    def _is_client_input_active(self) -> bool:
        fn = getattr(self.relay, "is_client_input_active", None)
        return bool(fn()) if callable(fn) else False

    def _can_send_cmd(self, now: float) -> bool:
        if self._is_client_input_active():
            return False
        cur_now = max(float(now), time.monotonic())
        return (cur_now - self._last_cmd_ts) >= max(0.35, self.cmd_cooldown_s)

    def _is_map_loading(self) -> bool:
        if self.relay is not None:
            if hasattr(self.relay, "map_loading"):
                loading = bool(self.relay.map_loading)
            else:
                loading = bool(getattr(self.relay, "is_map_loading", lambda: False)())
            if not loading and self.world is not None and getattr(self.world, "_map_loading_pending", False):
                self.world._map_loading_pending = False
                self.world._map_loading_until = 0.0
            return loading
        return bool(getattr(self.world, "is_map_loading", False))

    _WALK_GLOBAL_COOLDOWN_S = 0.45
    _WALK_SAME_CELL_COOLDOWN_S = 2.0  # flood-guard: nunca re-enviar mesma célula dentro de 2 s
    _WALK_SAME_CELL_MIN_INTERVAL_S = 0.8  # intervalo mínimo mesmo em caso de falha

    def _in_post_teleport_grace(self, now: float) -> bool:
        if now < self._teleport_grace_until or now < self._post_teleport_grace_until or now < self._teleport_pending_until:
            return True
        grace_fn = getattr(self.relay, "is_post_teleport_grace", None)
        if callable(grace_fn) and grace_fn():
            return True
        pend_fn = getattr(self.relay, "is_teleport_pending", None)
        return bool(pend_fn()) if callable(pend_fn) else False

    def _log_walk_skip(self, reason: str, now: float) -> None:
        last_ts = getattr(self, "_last_walk_skip_log_ts", 0.0)
        last_reason = getattr(self, "_last_walk_skip_reason", "")
        if reason != last_reason or (now - last_ts) >= 1.0:
            self._last_walk_skip_log_ts = now
            self._last_walk_skip_reason = reason
            print(f"[BotFarm] WALK skipped: {reason}", flush=True)

    def _send_walk(
        self,
        nx: int,
        ny: int,
        now: float,
        *,
        same_cell_cooldown_s: float | None = None,
    ) -> bool:
        if self.is_dead:
            self._log_walk_skip("is_dead", now)
            return False
        if self._is_map_loading():
            self._log_walk_skip("map_loading", now)
            return False
        if self._in_post_teleport_grace(now):
            self._log_walk_skip("post_teleport_grace", now)
            return False
        if self._is_client_input_active():
            self._log_walk_skip("client_input_active", now)
            return False
        # Suspenso após 0x0BC7: não enviar nenhum pacote
        if getattr(self.relay, "is_bot_suspended", False):
            self._log_walk_skip("bot_suspended", now)
            return False
        cell = (int(nx), int(ny))
        gat = self._get_gat(self._last_map) if self._last_map else None
        pl = getattr(self.world, "player", None)
        cur_pcell: tuple[int, int] | None = None
        if pl is not None:
            try:
                px_f, py_f = pl.cell()
                if math.isfinite(px_f) and math.isfinite(py_f):
                    cur_pcell = (int(round(px_f)), int(round(py_f)))
            except Exception:
                cur_pcell = None

        # Enforce short local step (<= 10 cells from current player_x, player_y)
        if cur_pcell is not None:
            dx = cell[0] - cur_pcell[0]
            dy = cell[1] - cur_pcell[1]
            cheb = max(abs(dx), abs(dy))
            if cheb > 10:
                scale = 8.0 / float(cheb)
                cell = (
                    cur_pcell[0] + int(round(dx * scale)),
                    cur_pcell[1] + int(round(dy * scale)),
                )

        if gat is not None and getattr(gat, "width", 0) > 0 and getattr(gat, "height", 0) > 0:
            cx = max(0, min(int(gat.width) - 1, cell[0]))
            cy = max(0, min(int(gat.height) - 1, cell[1]))
            if (cx, cy) != cell:
                print(
                    f"[BotFarm] WALK fora dos limites de {self._last_map} ({gat.width}x{gat.height}): "
                    f"{cell} -> clampeado para {(cx, cy)}",
                    flush=True,
                )
                cell = (cx, cy)

            # Strict .gat type == 0 validation + clear walkable path (never cliffs/mountains/walls)
            is_type0 = (
                gat.is_strictly_walkable(cell[0], cell[1])
                if hasattr(gat, "is_strictly_walkable")
                else (gat.cell_type_at(cell[0], cell[1]) == 0)
            )
            has_los = (
                self._has_walkable_los(gat, cur_pcell, cell)
                if cur_pcell is not None
                else True
            )
            if not is_type0 or not has_los:
                best_cand: tuple[int, int] | None = None
                best_score = float("inf")
                for rad in range(1, 5):
                    for ox in range(-rad, rad + 1):
                        for oy in range(-rad, rad + 1):
                            if max(abs(ox), abs(oy)) != rad:
                                continue
                            tx, ty = cell[0] + ox, cell[1] + oy
                            if not (0 <= tx < gat.width and 0 <= ty < gat.height):
                                continue
                            ok_t0 = (
                                gat.is_strictly_walkable(tx, ty)
                                if hasattr(gat, "is_strictly_walkable")
                                else (gat.cell_type_at(tx, ty) == 0)
                            )
                            if not ok_t0:
                                continue
                            if cur_pcell is not None and max(abs(tx - cur_pcell[0]), abs(ty - cur_pcell[1])) > 10:
                                continue
                            if cur_pcell is not None and not self._has_walkable_los(gat, cur_pcell, (tx, ty)):
                                continue
                            sc = ox * ox + oy * oy
                            if sc < best_score:
                                best_score = sc
                                best_cand = (tx, ty)
                    if best_cand is not None:
                        break
                if best_cand is None:
                    self._log_walk_skip(f"unwalkable_gat_cell({cell})", now)
                    return False
                cell = best_cand

        # W24 3-byte coordinate encoding round-trip self-check
        wx_i, wy_i = int(cell[0]), int(cell[1])
        if not (0 <= wx_i <= 1023 and 0 <= wy_i <= 1023):
            self._log_walk_skip(f"w24_out_of_range({cell})", now)
            return False
        b0 = (wx_i >> 2) & 0xFF
        b1 = ((wx_i & 0x03) << 6) | ((wy_i >> 4) & 0x3F)
        b2 = ((wy_i & 0x0F) << 4) | 0
        ux = (b0 << 2) | (b1 >> 6)
        uy = ((b1 & 0x3F) << 4) | (b2 >> 4)
        ud = b2 & 0x0F
        if (ux, uy, ud) != (wx_i, wy_i, 0):
            self._log_walk_skip(f"w24_roundtrip_mismatch({cell} != {(ux, uy, ud)})", now)
            return False
        cur_now = max(float(now), time.monotonic())
        if (cur_now - self._last_cmd_ts) < 0.35:
            self._log_walk_skip("cmd_inject_gap_350ms", cur_now)
            return False
        same_cd = self._WALK_SAME_CELL_COOLDOWN_S if same_cell_cooldown_s is None else float(same_cell_cooldown_s)
        if (cur_now - self._last_sent_walk_ts) < self._WALK_GLOBAL_COOLDOWN_S:
            self._log_walk_skip(f"global_cooldown({self._WALK_GLOBAL_COOLDOWN_S:.2f}s)", cur_now)
            return False
        if self._last_sent_walk_cell == cell:
            self._log_walk_skip(f"duplicate_same_cell({cell})", cur_now)
            return False
        ok = bool(self.relay.walk(cell[0], cell[1], seed32=self.seed32, encode=self.encode_xor))
        done_ts = time.monotonic()
        print(f"[BotFarm] WALK -> ({cell[0]}, {cell[1]}) ok={ok}", flush=True)
        if ok:
            self._last_cmd_ts = done_ts
            self._last_walk_step = cell
            self._last_walk_ts = done_ts
            self._last_sent_walk_cell = cell
            self._last_sent_walk_ts = done_ts
            self._walk_ack_pending_ts = done_ts
            self._walk_ack_waypoint = cell
            if self._walk_progress_since <= 0.0:
                self._walk_progress_since = done_ts
                pl = getattr(self.world, "player", None)
                if pl is not None:
                    px_w, py_w = pl.cell()
                    self._walk_progress_start_cell = (int(round(px_w)), int(round(py_w)))
            self._commands_sent += 1
        else:
            self._log_walk_skip(f"relay_walk_false(cell={cell})", done_ts)
            # Evita spam de WALK para o mesmo destino em menos de 0.8s mesmo se falhar
            self._last_sent_walk_cell = cell
            self._last_sent_walk_ts = done_ts - max(0.0, same_cd - self._WALK_SAME_CELL_MIN_INTERVAL_S)
        return ok

    def _should_send_walk(
        self,
        player_cell: tuple[int, int],
        nxt: tuple[int, int] | None,
        player: Any,
        now: float,
        *,
        min_reissue_s: float = 1.8,
        same_cell_cooldown_s: float | None = None,
        allow_same_as_player: bool = False,
    ) -> bool:
        if nxt is None or (not allow_same_as_player and nxt == player_cell):
            return False
        cell = (int(nxt[0]), int(nxt[1]))
        same_cd = self._WALK_SAME_CELL_COOLDOWN_S if same_cell_cooldown_s is None else float(same_cell_cooldown_s)
        if (now - self._last_sent_walk_ts) < self._WALK_GLOBAL_COOLDOWN_S:
            return False
        if self._last_sent_walk_cell == cell:
            return False
        if self._last_walk_step is not None and getattr(player, "is_moving", False):
            # Lookahead: dispara o próximo WALK assim que estiver a <= 3 células do waypoint atual
            if self._cheb_dist(player_cell, self._last_walk_step) > 3 and (now - self._last_walk_ts) < min_reissue_s:
                return False
        return True

    def _resolve_live_portal_cell(
        self,
        static_portal: tuple[int, int],
        entities: list,
        max_match_dist: float = 45.0,
    ) -> tuple[int, int]:
        """Substitui a coordenada estática pela célula exata do Portal #45 visível via TCP (0x09FF/0x09FE)."""
        best_cell: tuple[int, int] | None = None
        best_dist = max_match_dist
        for (_kind, _eid), ent in entities:
            ent_kind = getattr(ent, "kind", None)
            is_warp = (
                ent_kind == "warp"
                or bool(getattr(ent, "is_portal", False))
                or getattr(ent, "job", None) == 45
                or (ent_kind != "drop" and getattr(ent, "catalog_id", None) == 45)
            )
            if not is_warp:
                continue
            ex, ey = ent.track.cell()
            ecell = (int(round(ex)), int(round(ey)))
            d = math.hypot(ecell[0] - static_portal[0], ecell[1] - static_portal[1])
            if d <= best_dist:
                best_dist = d
                best_cell = ecell
        return best_cell if best_cell is not None else static_portal

    def _reset_portal_entry_watchdog(self) -> None:
        self._portal_entry_target = None
        self._portal_entry_stall_since = 0.0
        self._portal_entry_last_cell = None
        self._portal_entry_retry = 0
        self._portal_entry_last_nudge_ts = 0.0

    def _pick_portal_nudge_cell(
        self,
        player_cell: tuple[int, int],
        portal_cell: tuple[int, int],
        gat: Any,
    ) -> tuple[int, int]:
        """Escolhe uma célula 1 passo além/através do centro do portal para forçar o area-trigger."""
        px, py = portal_cell
        dx = px - player_cell[0]
        dy = py - player_cell[1]
        sx = 1 if dx > 0 else (-1 if dx < 0 else 0)
        sy = 1 if dy > 0 else (-1 if dy < 0 else 0)
        candidates: list[tuple[int, int]] = []
        if (sx, sy) != (0, 0):
            candidates.append((px + sx, py + sy))
            if sx != 0 and sy != 0:
                candidates.append((px + sx, py))
                candidates.append((px, py + sy))
        for ox, oy in ((1, 0), (-1, 0), (0, 1), (0, -1), (1, 1), (-1, -1), (1, -1), (-1, 1)):
            c = (px + ox, py + oy)
            if c != player_cell and c not in candidates:
                candidates.append(c)
        if gat is not None and hasattr(gat, "is_walkable"):
            walkable = [c for c in candidates if gat.is_walkable(c[0], c[1])]
            if walkable:
                idx = max(0, self._portal_entry_retry - 1) % len(walkable)
                return walkable[idx]
        if candidates:
            idx = max(0, self._portal_entry_retry - 1) % len(candidates)
            return candidates[idx]
        return (px + 1, py)

    def _handle_portal_entry(
        self,
        state_name: str,
        portal_cell: tuple[int, int],
        player: Any,
        player_cell: tuple[int, int],
        gat: Any,
        now: float,
    ) -> bool:
        """Executa chegada exata (tolerância 0) e watchdog/nudge na entrada do portal."""
        with self._lock:
            self._current_path = [player_cell, portal_cell]
        self._set_state(state_name, None, portal_cell)

        if self._portal_entry_target != portal_cell:
            self._portal_entry_target = portal_cell
            self._portal_entry_last_cell = player_cell
            self._portal_entry_stall_since = now
            self._portal_entry_retry = 0
        else:
            is_moving = bool(getattr(player, "is_moving", False))
            moved_cell = self._portal_entry_last_cell != player_cell
            if moved_cell or is_moving:
                self._portal_entry_last_cell = player_cell
                self._portal_entry_stall_since = now
                if moved_cell and player_cell != portal_cell:
                    self._portal_entry_retry = 0
            elif self._portal_entry_stall_since <= 0.0:
                self._portal_entry_stall_since = now

        stalled = (
            self._portal_entry_stall_since > 0.0
            and (now - self._portal_entry_stall_since) > 1.2
        )
        at_portal = player_cell == portal_cell

        if not self._can_send_cmd(now) or self._is_map_loading():
            return True

        if (at_portal and self._portal_entry_retry == 0) or stalled:
            if (now - self._portal_entry_last_nudge_ts) < 0.8:
                return True
            if self._portal_entry_retry == 0:
                # 1ª tentativa do watchdog: re-injeta 0x035F exatamente no centro (portal_x, portal_y)
                if self._send_walk(portal_cell[0], portal_cell[1], now, same_cell_cooldown_s=0.45):
                    self._portal_entry_retry = 1
                    self._portal_entry_last_nudge_ts = now
                    self._portal_entry_stall_since = now
            else:
                # 2ª tentativa em diante: dá 1 passo através/além do centro para forçar area-trigger
                nudge_cell = self._pick_portal_nudge_cell(player_cell, portal_cell, gat)
                if self._send_walk(nudge_cell[0], nudge_cell[1], now, same_cell_cooldown_s=0.45):
                    self._portal_entry_retry += 1
                    self._portal_entry_last_nudge_ts = now
                    self._portal_entry_stall_since = now
            return True

        if self._should_send_walk(
            player_cell,
            portal_cell,
            player,
            now,
            min_reissue_s=0.8,
            same_cell_cooldown_s=0.8,
            allow_same_as_player=True,
        ):
            self._send_walk(portal_cell[0], portal_cell[1], now, same_cell_cooldown_s=0.8)
        return True

    def _get_known_portals(self, map_id: str, entities: list[Any]) -> set[tuple[int, int]]:
        """Retorna portais conhecidos do mapa atual (sessão em world.portals + entidades warp visíveis)."""
        portals: set[tuple[int, int]] = set()
        norm_map = str(map_id or "").lower().removesuffix(".gat").removesuffix(".rsw")
        world_portals = getattr(self.world, "portals", None)
        if isinstance(world_portals, dict) and norm_map:
            for cell in world_portals.get(norm_map, ()):
                portals.add((int(cell[0]), int(cell[1])))
        for (_kind, _eid), ent in entities:
            if ent.kind == "warp" or getattr(ent, "is_portal", False):
                ex, ey = ent.track.cell()
                portals.add((int(round(ex)), int(round(ey))))
        return portals

    def _build_portal_blocked(
        self,
        player_cell: tuple[int, int],
        portals: set[tuple[int, int]],
        radius: int = 5,
    ) -> set[tuple[int, int]]:
        """Bloqueia raio de 5 células ao redor de cada portal para o A* (preservando saída se já dentro)."""
        blocked: set[tuple[int, int]] = set()
        for px, py in portals:
            d_player = self._cheb_dist(player_cell, (px, py))
            block_r = radius if d_player > radius else max(1, d_player - 1)
            for dx in range(-block_r, block_r + 1):
                for dy in range(-block_r, block_r + 1):
                    blocked.add((px + dx, py + dy))
        return blocked

    def _is_near_portal(
        self,
        cell: tuple[int, int],
        portals: set[tuple[int, int]],
        radius: int = 5,
    ) -> bool:
        """True se a célula estiver a até `radius` células de qualquer portal conhecido."""
        return any(self._cheb_dist(cell, p) <= radius for p in portals)

    def _step_towards_portal(
        self,
        state_name: str,
        static_portal: tuple[int, int],
        player: Any,
        player_cell: tuple[int, int],
        entities: list,
        gat: Any,
        portal_blocked: set[tuple[int, int]],
        now: float,
    ) -> bool:
        """Navega até o portal alvo priorizando Portal #45 ao vivo, chegada exata (0) e watchdog."""
        portal_cell = self._resolve_live_portal_cell(static_portal, entities)
        travel_blocked = {c for c in portal_blocked if self._cheb_dist(c, portal_cell) > 2}
        travel_blocked.discard(player_cell)
        travel_blocked.discard(portal_cell)
        if self._cheb_dist(player_cell, portal_cell) <= 2:
            return self._handle_portal_entry(state_name, portal_cell, player, player_cell, gat, now)
        snapped_in_view = (
            self._cheb_dist(player_cell, portal_cell) <= 14
            and self._current_target_cell != portal_cell
        )
        path = (
            gat.find_path(
                player_cell, portal_cell,
                blocked_cells=travel_blocked, goal_radius=0, prefer_clearance=False,
            )
            if gat is not None
            else [player_cell, portal_cell]
        )
        if not path and gat is not None:
            for fallback_r in (1, 2):
                path = gat.find_path(
                    player_cell, portal_cell,
                    blocked_cells=travel_blocked, goal_radius=fallback_r, prefer_clearance=False,
                )
                if path:
                    break
        if path and len(path) > 1:
            self._reset_portal_entry_watchdog()
            with self._lock:
                self._current_path = path
            self._set_state(state_name, None, portal_cell)
            if self._can_send_cmd(now):
                nxt = self._next_step_from_path(path, player_cell, gat)
                reissue_s = 0.45 if snapped_in_view else 1.8
                if self._should_send_walk(player_cell, nxt, player, now, min_reissue_s=reissue_s):
                    self._send_walk(nxt[0], nxt[1], now)
            return True
        dist_to_portal = self._cheb_dist(player_cell, portal_cell)
        if dist_to_portal <= 4:
            return self._handle_portal_entry(state_name, portal_cell, player, player_cell, gat, now)
        if dist_to_portal <= 16:
            self._reset_portal_entry_watchdog()
            with self._lock:
                self._current_path = [player_cell, portal_cell]
            self._set_state(state_name, None, portal_cell)
            if self._can_send_cmd(now) and self._should_send_walk(
                player_cell,
                portal_cell,
                player,
                now,
                min_reissue_s=0.8,
                same_cell_cooldown_s=0.8,
                allow_same_as_player=True,
            ):
                self._send_walk(portal_cell[0], portal_cell[1], now, same_cell_cooldown_s=0.8)
            return True
        self._reset_portal_entry_watchdog()
        self._set_state(state_name, None, portal_cell)
        return False

    def _send_attack(self, mob_id: int, now: float) -> bool:
        if self.is_dead or self._is_map_loading() or self._in_post_teleport_grace(now) or self._is_client_input_active():
            return False
        cur_now = max(float(now), time.monotonic())
        if (cur_now - self._last_cmd_ts) < 0.35:
            return False
        if self._action_watchdog.is_pending_or_holding(mob_id, cur_now):
            return False
        if not self._action_watchdog.can_send_attack(mob_id, cur_now):
            return False
        send_start_ts = time.monotonic()
        ok = bool(
            self.relay.attack(int(mob_id), continuous=True, seed32=self.seed32, encode=self.encode_xor)
        )
        if ok:
            done_ts = time.monotonic()
            self._last_cmd_ts = done_ts
            self._last_attack_ts = done_ts
            self._last_attack_mob_id = int(mob_id)
            self._commands_sent += 1
            player = getattr(self.world, "player", None)
            p_cell = tuple(map(round, player.cell())) if player is not None else (0, 0)
            self._action_watchdog.record_attack_sent(int(mob_id), send_start_ts)
            self._action_watchdog.register("ATTACK", int(mob_id), send_start_ts, p_cell)
        return ok

    def _pick_loot_approach_cell(
        self,
        gat: Gat | None,
        player_cell: tuple[int, int],
        drop_cell: tuple[int, int],
        portal_blocked: set[tuple[int, int]],
    ) -> tuple[int, int] | None:
        """Escolhe a célula caminhável (.gat) mais próxima do item (ou adjacente <= 1 célula)."""
        if gat is None:
            return drop_cell if drop_cell != player_cell else None
        candidates: list[tuple[int, int]] = [drop_cell]
        for dx in (-1, 0, 1):
            for dy in (-1, 0, 1):
                if dx == 0 and dy == 0:
                    continue
                candidates.append((drop_cell[0] + dx, drop_cell[1] + dy))
        valid: list[tuple[int, int, float, tuple[int, int]]] = []
        for cx, cy in candidates:
            cell = (int(cx), int(cy))
            if cell == player_cell or cell in portal_blocked:
                continue
            if not gat.is_walkable(cell[0], cell[1]):
                continue
            valid.append((
                0 if cell == drop_cell else 1,
                self._cheb_dist(player_cell, cell),
                math.hypot(cell[0] - player_cell[0], cell[1] - player_cell[1]),
                cell,
            ))
        if not valid:
            return None
        valid.sort(key=lambda item: (item[0], item[1], item[2]))
        return valid[0][3]

    def _send_pickup(self, item_id: int, now: float, loot_cell: tuple[int, int] | None = None) -> bool:
        if self.is_dead or self._is_map_loading() or self._in_post_teleport_grace(now) or self._is_client_input_active():
            return False
        cur_now = max(float(now), time.monotonic())
        if (cur_now - self._last_cmd_ts) < 0.35:
            return False
        if self._action_watchdog.is_pending_or_holding(item_id, cur_now):
            return False
        ok = bool(self.relay.pickup(int(item_id), seed32=self.seed32, encode=self.encode_xor))
        if ok:
            done_ts = time.monotonic()
            self._last_cmd_ts = done_ts
            self._last_pickup_id = int(item_id)
            self._last_pickup_ts = done_ts
            self._commands_sent += 1
            try:
                with self.world.lock:
                    self.world.last_pickup_request = (int(item_id), done_ts)
            except Exception:
                pass
            player = getattr(self.world, "player", None)
            p_cell = tuple(map(round, player.cell())) if player is not None else (0, 0)
            if loot_cell is None:
                ent_drop = self.world.entity("drop", int(item_id))
                if ent_drop is not None:
                    dx, dy = ent_drop.track.cell()
                    loot_cell = (int(round(dx)), int(round(dy)))
            if loot_cell is not None:
                self._pending_loot_pickup = (
                    int(item_id),
                    done_ts,
                    (int(p_cell[0]), int(p_cell[1])),
                    (int(loot_cell[0]), int(loot_cell[1])),
                )
            self._action_watchdog.register("LOOT", int(item_id), now, p_cell)
        return ok

    def _is_player_sitting(self) -> bool:
        return bool(
            getattr(getattr(self.world, "player", None), "is_sitting", False)
            or getattr(self.world, "player_is_sitting", False)
        )

    def _is_stationary_for_sit(self, now: float) -> bool:
        player = getattr(self.world, "player", None)
        if bool(getattr(player, "is_moving", False)):
            self._last_move_seen_ts = now
            return False
        if self._last_walk_ts > 0.0 and (now - self._last_walk_ts) < 0.40:
            return False
        if self._last_move_seen_ts <= 0.0:
            self._last_move_seen_ts = now
            return False
        return (now - self._last_move_seen_ts) >= 0.40

    def _send_sit(self, now: float) -> bool:
        hp_val = int(getattr(self.world, "player_hp", 0) or 0)
        max_hp_val = int(getattr(self.world, "player_max_hp", 0) or 0)
        if (
            self.is_dead
            or bool(getattr(self.world, "player_is_dead", False))
            or (max_hp_val > 0 and hp_val <= 0)
            or self._is_map_loading()
            or self._in_post_teleport_grace(now)
        ):
            return False
        if self._is_player_sitting():
            self._sit_pending_until = 0.0
            return False
        if not self._is_stationary_for_sit(now):
            return False
        if now < self._sit_pending_until:
            return False
        if (now - self._last_sit_ts) < 1.5:
            return False
        sit_fn = getattr(self.relay, "sit", None)
        if not callable(sit_fn):
            return False
        self._last_sit_ts = now
        ok = bool(sit_fn(seed32=self.seed32, encode=self.encode_xor))
        print(f"[BotFarm] SIT -> 0x0437(0x02) ok={ok}", flush=True)
        if ok:
            self._sit_pending_until = now + 3.0
            self._last_cmd_ts = now
            self._commands_sent += 1
        return ok

    def _send_stand(self, now: float, force: bool = False) -> bool:
        if self.is_dead or self._is_map_loading():
            return False
        is_sitting = self._is_player_sitting()
        sit_pending = now < self._sit_pending_until
        if not is_sitting and not sit_pending:
            return False
        if not force and (now - self._last_sit_ts) < 1.0:
            return False
        stand_fn = getattr(self.relay, "stand", None)
        if not callable(stand_fn):
            return False
        ok = bool(stand_fn(seed32=self.seed32, encode=self.encode_xor))
        print(f"[BotFarm] STAND -> 0x0437(0x03) ok={ok}", flush=True)
        if ok:
            self._sit_pending_until = 0.0
            self._last_cmd_ts = now
            self._last_sit_ts = now
            self._commands_sent += 1
        return ok

    def _skill_ready(
        self, slot: dict, skill_info_map: dict, learned_sp: dict,
        cd_until_map: dict, sp_val: int, now: float,
    ) -> tuple[bool, int, int]:
        sk_id = int(slot.get("skill_id") or 0)
        if sk_id <= 0:
            return False, 0, 0
        info = skill_info_map.get(sk_id) or {}
        skill_lv = max(1, int(slot.get("skill_lv") or info.get("level") or 1))
        sp_cost = int(slot.get("sp_cost") or info.get("sp_cost") or learned_sp.get(sk_id) or 0)
        min_sp = int(slot.get("min_sp") or 0)
        if sp_val < max(sp_cost, min_sp):
            return False, 0, 0
        delay_s = float(slot.get("cooldown_s") or (float(slot.get("delay_ms") or 0) / 1000.0) or 0.5)
        cd_until = max(
            self._skill_last_cast_ts.get(sk_id, 0.0) + max(0.25, delay_s),
            float(cd_until_map.get(sk_id, 0.0) or 0.0),
        )
        if now < cd_until:
            return False, 0, 0
        sk_range = int(slot.get("skill_range") or info.get("range") or self.attack_range)
        return True, skill_lv, max(1, sk_range)

    def _try_cast_buff_skills(self, my_aid: int | None, sp_val: int, now: float) -> bool:
        if not my_aid or not self.skills_config or not self._can_send_cmd(now):
            return False
        send_sk = getattr(self.relay, "send_skill_target", None)
        if not callable(send_sk):
            return False
        with self.world.lock:
            skill_info_map = dict(getattr(self.world, "skill_info", {}) or {})
            learned_sp = dict(getattr(self.world, "learned_skill_sp_cost", {}) or {})
            cd_until_map = dict(getattr(self.world, "skill_cooldowns_until", {}) or {})
            active_statuses = set(getattr(self.world, "active_status_ids", ()) or ())
        for slot in self.skills_config:
            if not slot.get("enabled", True):
                continue
            mode = str(slot.get("mode") or "").strip().lower()
            if not mode.startswith("buff"):
                continue
            sk_id = int(slot.get("skill_id") or 0)
            status_id = slot.get("status_id")
            if status_id is not None and int(status_id) in active_statuses:
                continue
            ready, sk_lv, _ = self._skill_ready(slot, skill_info_map, learned_sp, cd_until_map, sp_val, now)
            if not ready:
                continue
            ok = bool(send_sk(sk_id, sk_lv, int(my_aid), seed32=self.seed32, encode=self.encode_xor))
            print(f"[BotFarm] SKILL BUFF 0x0438 id={sk_id} lv={sk_lv} aid={my_aid} ok={ok}", flush=True)
            if ok:
                self._skill_last_cast_ts[sk_id] = now
                self._last_cmd_ts = now
                self._commands_sent += 1
                self._action_watchdog.register("SKILL", int(mob_id), now, player_cell)
                return True
        return False

    def _try_cast_offensive_skill(
        self, mob_id: int, mob_cell: tuple[int, int], player_cell: tuple[int, int], sp_val: int, now: float,
    ) -> bool:
        if not self.skills_config or not self._can_send_cmd(now):
            return False
        if self._action_watchdog.is_pending_or_holding(mob_id, now):
            return False
        send_target = getattr(self.relay, "send_skill_target", None)
        send_ground = getattr(self.relay, "send_skill_ground", None)
        with self.world.lock:
            skill_info_map = dict(getattr(self.world, "skill_info", {}) or {})
            learned_sp = dict(getattr(self.world, "learned_skill_sp_cost", {}) or {})
            cd_until_map = dict(getattr(self.world, "skill_cooldowns_until", {}) or {})
        for slot in self.skills_config:
            if not slot.get("enabled", True):
                continue
            mode = str(slot.get("mode") or "").strip().lower()
            if mode.startswith("buff"):
                continue
            sk_id = int(slot.get("skill_id") or 0)
            ready, sk_lv, sk_range = self._skill_ready(slot, skill_info_map, learned_sp, cd_until_map, sp_val, now)
            if not ready or self._cheb_dist(player_cell, mob_cell) > sk_range:
                continue
            if "ground" in mode or "chao" in mode or "chão" in mode or "area" in mode:
                if not callable(send_ground):
                    continue
                ok = bool(send_ground(sk_id, sk_lv, mob_cell[0], mob_cell[1], seed32=self.seed32, encode=self.encode_xor))
                print(f"[BotFarm] SKILL GROUND 0x0366 id={sk_id} lv={sk_lv} cell={mob_cell} ok={ok}", flush=True)
            else:
                if not callable(send_target):
                    continue
                ok = bool(send_target(sk_id, sk_lv, int(mob_id), seed32=self.seed32, encode=self.encode_xor))
                print(f"[BotFarm] SKILL TARGET 0x0438 id={sk_id} lv={sk_lv} mob={mob_id} ok={ok}", flush=True)
            if ok:
                self._skill_last_cast_ts[sk_id] = now
                self._last_cmd_ts = now
                self._commands_sent += 1
                self._action_watchdog.register("SKILL", int(mob_id), now, player_cell)
                return True
        return False

    def _ensure_sector_map(self, gat: Gat | None, map_id: str | None) -> None:
        """Divide o mapa atual em setores NxN e indexa células caminháveis representativas."""
        if gat is None or gat.width <= 0 or gat.height <= 0:
            return
        map_key = (str(map_id or getattr(gat, "name", "") or ""), int(gat.width), int(gat.height))
        if self._patrol_sector_map_key == map_key and self._walkable_sectors:
            return

        sec_size = self.PATROL_SECTOR_SIZE
        sectors: dict[tuple[int, int], list[tuple[int, int]]] = {}
        n_sx = (gat.width + sec_size - 1) // sec_size
        n_sy = (gat.height + sec_size - 1) // sec_size
        has_clearance = callable(getattr(gat, "wall_clearance", None))

        for sy in range(n_sy):
            y0 = sy * sec_size
            y1 = min(gat.height, y0 + sec_size)
            cy_mid = (y0 + y1) // 2
            for sx in range(n_sx):
                x0 = sx * sec_size
                x1 = min(gat.width, x0 + sec_size)
                cx_mid = (x0 + x1) // 2
                cands: list[tuple[float, tuple[int, int]]] = []
                for cy in range(y0, y1, 2):
                    for cx in range(x0, x1, 2):
                        if not gat.is_walkable(cx, cy):
                            continue
                        clr = gat.wall_clearance(cx, cy) if has_clearance else 2
                        center_dist = abs(cx - cx_mid) + abs(cy - cy_mid)
                        rank = center_dist - (6.0 if clr >= 2 else 0.0)
                        cands.append((rank, (cx, cy)))
                if cands:
                    cands.sort(key=lambda item: item[0])
                    sectors[(sx, sy)] = [cell for _, cell in cands[:6]]

        self._walkable_sectors = sectors
        self._patrol_sector_map_key = map_key

    def _update_visited_sectors(
        self,
        player_cell: tuple[int, int],
        gat: Gat | None,
        map_id: str | None,
        now: float,
    ) -> None:
        """Atualiza direção recente, memória de setores visitados e reset/decaimento em >= 85%."""
        px, py = player_cell
        if self._last_player_cell is not None:
            mdx = px - self._last_player_cell[0]
            mdy = py - self._last_player_cell[1]
            mdist = math.hypot(mdx, mdy)
            if mdist >= 2.0:
                ux, uy = mdx / mdist, mdy / mdist
                if self._last_move_dir is not None:
                    sx = 0.6 * ux + 0.4 * self._last_move_dir[0]
                    sy = 0.6 * uy + 0.4 * self._last_move_dir[1]
                    sn = math.hypot(sx, sy)
                    if sn > 1e-6:
                        self._last_move_dir = (sx / sn, sy / sn)
                    else:
                        self._last_move_dir = (ux, uy)
                else:
                    self._last_move_dir = (ux, uy)
                self._last_player_cell = player_cell
        else:
            self._last_player_cell = player_cell

        self._ensure_sector_map(gat, map_id)
        sec_size = self.PATROL_SECTOR_SIZE
        cur_sec = (px // sec_size, py // sec_size)
        vis_r = max(14, int(round(self.vision_radius)))

        for dsx in (-1, 0, 1):
            for dsy in (-1, 0, 1):
                sec = (cur_sec[0] + dsx, cur_sec[1] + dsy)
                if self._walkable_sectors and sec not in self._walkable_sectors:
                    continue
                if dsx != 0 or dsy != 0:
                    x0 = sec[0] * sec_size
                    x1 = x0 + sec_size - 1
                    y0 = sec[1] * sec_size
                    y1 = y0 + sec_size - 1
                    dx = max(x0 - px, 0, px - x1)
                    dy = max(y0 - py, 0, py - y1)
                    if math.hypot(dx, dy) > vis_r:
                        continue

                entry = self.visited_sectors.get(sec)
                if entry is None:
                    self.visited_sectors[sec] = {"visit_count": 1, "last_visited_ts": now}
                else:
                    prev_ts = float(entry["last_visited_ts"])
                    is_reentry = (sec == cur_sec and self._last_active_sector != cur_sec)
                    min_interval = 15.0 if sec == cur_sec else 25.0
                    if is_reentry or (now - prev_ts) >= min_interval:
                        entry["visit_count"] = int(entry["visit_count"]) + 1
                    entry["last_visited_ts"] = now

        self._last_active_sector = cur_sec

    def _pick_explore_target(
        self,
        gat: Gat | None,
        player_cell: tuple[int, int],
        blocked_cells: set[tuple[int, int]],
        now: float,
    ) -> tuple[int, int] | None:
        """Escolhe o próximo destino de exploração livre no mapa (menor visit_count / last_visited_ts mais antigo)."""
        if gat is None:
            return None
        self._ensure_sector_map(gat, self._last_map)
        self._patrol_blocked_goals = {
            cell: exp for cell, exp in self._patrol_blocked_goals.items() if exp > now
        }
        self._patrol_blocked_sectors = {
            sec: exp for sec, exp in self._patrol_blocked_sectors.items() if exp > now
        }
        self._recent_explore_sectors = {
            sec: ts for sec, ts in self._recent_explore_sectors.items() if (now - ts) <= 120.0
        }
        if not self._walkable_sectors:
            return None

        px, py = player_cell
        reachable = gat.get_reachable_component(player_cell) if hasattr(gat, "get_reachable_component") else set()
        recent_cells = [
            cell for cell, ts in self._visited_cells.items() if (now - ts) <= 180.0
        ][-80:]
        forbidden_last3 = set(self._recent_explore_sector_history[-3:])

        scored: list[tuple[int, float, float, tuple[int, int], tuple[int, int]]] = []
        for pass_idx in (0, 1):
            for sec, cells in self._walkable_sectors.items():
                if sec in self._patrol_blocked_sectors:
                    continue
                if pass_idx == 0 and sec in forbidden_last3:
                    continue
                valid_cells = [
                    c for c in cells
                    if (
                        c not in blocked_cells
                        and c not in self._patrol_blocked_goals
                        and gat.is_walkable(c[0], c[1])
                        and (not reachable or c in reachable)
                    )
                ]
                if not valid_cells:
                    continue
                cand = random.choice(valid_cells)

                dx = cand[0] - px
                dy = cand[1] - py
                dist = math.hypot(dx, dy)
                if dist < 12.0 or dist > 80.0:
                    continue

                sec_info = self.visited_sectors.get(sec)
                visit_count = int(sec_info.get("visit_count", 0)) if sec_info else 0
                last_ts = float(sec_info.get("last_visited_ts", 0.0)) if sec_info else 0.0

                is_last_dest = (sec == self._last_explore_sector or cand == self._last_explore_goal)
                recent_ts = self._recent_explore_sectors.get(sec, 0.0)
                is_recent_dest = recent_ts > 0.0

                eff_visits = visit_count + (100 if is_last_dest else 0) + (3 if is_recent_dest else 0)
                age_bucket = 0.0 if last_ts <= 0.0 else round(last_ts, 0)

                score = random.uniform(-12.0, 12.0)
                if is_last_dest:
                    score -= 1000.0
                if is_recent_dest:
                    score -= 180.0 * max(0.0, 1.0 - (now - recent_ts) / 120.0)

                if recent_cells:
                    min_recent = min(max(abs(cand[0] - vx), abs(cand[1] - vy)) for vx, vy in recent_cells)
                    if min_recent < 12:
                        score -= (12 - min_recent) * 6.0

                if self._last_move_dir is not None:
                    ux, uy = dx / dist, dy / dist
                    dot = ux * self._last_move_dir[0] + uy * self._last_move_dir[1]
                    if dot < 0.0:
                        score += dot * 85.0
                    elif dot > 0.2:
                        score += dot * 15.0

                if 25.0 <= dist <= 70.0:
                    score += 36.0 - abs(dist - 42.0) * 0.25
                elif dist < 25.0:
                    score -= (25.0 - dist) * 2.5
                else:
                    score += 24.0 - (dist - 70.0) * 0.5

                scored.append((eff_visits, age_bucket, -score, sec, cand))
            if scored:
                break

        if not scored:
            return None

        scored.sort(key=lambda item: (item[0], item[1], item[2]))
        for _ev, _ab, _ns, sec, cand in scored[:24]:
            path = gat.find_path(
                player_cell,
                cand,
                blocked_cells=blocked_cells,
                goal_radius=1,
                prefer_clearance=False,
            )
            if (
                path
                and len(path) > 1
                and path[-1] != player_cell
                and self._cheb_dist(path[-1], cand) <= 3
            ):
                self._patrol_cached_path = (cand, path)
                return cand
            self._patrol_blocked_goals[cand] = now + 120.0
            self._patrol_blocked_sectors[sec] = now + 120.0

        return None

    def _pick_patrol_target(
        self,
        gat: Gat | None,
        player_cell: tuple[int, int],
        blocked_cells: set[tuple[int, int]],
        now: float,
    ) -> tuple[int, int] | None:
        """Alias de compatibilidade para _pick_explore_target."""
        return self._pick_explore_target(gat, player_cell, blocked_cells, now)

    def _next_patrol_step_from_path(
        self,
        path: list[tuple[int, int]],
        player_cell: tuple[int, int],
        gat: Gat | None = None,
    ) -> tuple[tuple[int, int] | None, list[tuple[int, int]]]:
        """Avança no path pulando células já alcançadas com lookahead <= 8 e linha de visão .gat."""
        if not path or len(path) < 2:
            return (None, [])
        closest_idx = min(
            range(len(path)),
            key=lambda i: self._cheb_dist(player_cell, path[i]),
        )
        if self._cheb_dist(player_cell, path[closest_idx]) > 5:
            return (None, [])

        start_idx = closest_idx
        while start_idx + 1 < len(path) and self._cheb_dist(player_cell, path[start_idx]) <= 2:
            start_idx += 1

        lookahead = max(6, min(10, int(self.step_stride)))
        target_idx = min(len(path) - 1, max(start_idx, closest_idx + lookahead))
        chosen_idx = target_idx
        while chosen_idx > closest_idx:
            cand = path[chosen_idx]
            d_cheb = self._cheb_dist(player_cell, cand)
            if d_cheb <= 10 and (d_cheb >= 3 or chosen_idx == len(path) - 1):
                if gat is None or (
                    (
                        gat.is_strictly_walkable(cand[0], cand[1])
                        if hasattr(gat, "is_strictly_walkable")
                        else gat.is_walkable(cand[0], cand[1])
                    )
                    and self._has_walkable_los(gat, player_cell, cand)
                ):
                    break
            chosen_idx -= 1
        if chosen_idx <= closest_idx:
            chosen_idx = min(len(path) - 1, start_idx)
        next_cell = path[chosen_idx]
        return (next_cell, path[closest_idx:])

    def _last_combat_feedback_ts(self, mob_id: int) -> float:
        """Retorna o timestamp mais recente de feedback de combate (0x08C8/0x02E1/0x0A36) para o mob."""
        gid = int(mob_id)
        ts = 0.0
        w = self.world
        if w is not None:
            for attr in ("mobs_combat_ack_ts", "mobs_damaged_by_me", "mobs_hp_drop_ts"):
                m = getattr(w, attr, None)
                if isinstance(m, dict):
                    val = float(m.get(gid, 0.0) or 0.0)
                    if val > ts:
                        ts = val
            ent = w.entity("mob", gid)
            if ent is not None:
                val = float(getattr(ent, "last_combat_damage", 0.0) or 0.0)
                if val > ts:
                    ts = val
        return ts

    @staticmethod
    def _has_walkable_los(
        gat: Gat | None,
        start: tuple[int, int],
        end: tuple[int, int],
        blocked: set[tuple[int, int]] | None = None,
    ) -> bool:
        """Verifica se todas as células na linha reta (Bresenham) entre start e end são caminháveis no .gat."""
        if gat is None:
            return True
        x0, y0 = int(start[0]), int(start[1])
        x1, y1 = int(end[0]), int(end[1])
        dx = abs(x1 - x0)
        dy = abs(y1 - y0)
        sx = 1 if x0 < x1 else -1
        sy = 1 if y0 < y1 else -1
        err = dx - dy
        cx, cy = x0, y0
        while True:
            if not gat.is_walkable(cx, cy):
                return False
            if blocked and (cx, cy) != (x0, y0) and (cx, cy) in blocked:
                return False
            if cx == x1 and cy == y1:
                break
            e2 = 2 * err
            step_x = e2 > -dy
            step_y = e2 < dx
            if step_x and step_y:
                # Supercover diagonal: evita cortar quinas de parede
                if not gat.is_walkable(cx + sx, cy) or not gat.is_walkable(cx, cy + sy):
                    return False
            if step_x:
                err -= dy
                cx += sx
            if step_y:
                err += dx
                cy += sy
        return True

    def _pick_relative_patrol_waypoint(
        self,
        gat: Gat | None,
        player_cell: tuple[int, int],
        blocked: set[tuple[int, int]],
        min_radius: int = 5,
        max_radius: int = 8,
    ) -> tuple[int, int] | None:
        """Gera waypoint de patrulha relativo caminhável (5..8 células) com LOS + A* completo no .gat."""
        px, py = int(player_cell[0]), int(player_cell[1])
        max_w = (int(gat.width) - 1) if (gat is not None and getattr(gat, "width", 0) > 0) else 511
        max_h = (int(gat.height) - 1) if (gat is not None and getattr(gat, "height", 0) > 0) else 511
        reachable = gat.get_reachable_component(player_cell) if (gat is not None and hasattr(gat, "get_reachable_component")) else set()

        candidates: list[tuple[float, tuple[int, int]]] = []
        base_ang = (
            math.atan2(self._last_move_dir[1], self._last_move_dir[0])
            if self._last_move_dir is not None
            else random.uniform(0.0, 2.0 * math.pi)
        )
        for radius in (7, 8, 6, 5):
            if radius < min_radius or radius > max_radius:
                continue
            for step in range(16):
                ang = base_ang + step * (2.0 * math.pi / 16.0) + random.uniform(-0.18, 0.18)
                cx = max(0, min(max_w, int(round(px + radius * math.cos(ang)))))
                cy = max(0, min(max_h, int(round(py + radius * math.sin(ang)))))
                cand = (cx, cy)
                if cand == player_cell or cand in blocked or cand in self._patrol_blocked_goals:
                    continue
                if math.hypot(cx - px, cy - py) < float(min_radius) - 0.5:
                    continue
                if gat is not None:
                    if not gat.is_walkable(cx, cy):
                        continue
                    if reachable and cand not in reachable:
                        continue
                    if not self._has_walkable_los(gat, player_cell, cand, blocked):
                        continue
                score = random.uniform(-2.0, 2.0)
                if cand == self._last_explore_goal:
                    score -= 100.0
                if self._last_move_dir is not None:
                    dx, dy = cx - px, cy - py
                    d = math.hypot(dx, dy) or 1.0
                    score += ((dx / d) * self._last_move_dir[0] + (dy / d) * self._last_move_dir[1]) * 4.0
                candidates.append((score, cand))
        if not candidates:
            return None
        candidates.sort(key=lambda item: item[0], reverse=True)
        for _score, cand in candidates[:12]:
            if gat is None:
                return cand
            path = gat.find_path(player_cell, cand, blocked_cells=blocked, goal_radius=0, prefer_clearance=True)
            if path and len(path) > 1 and path[-1] == cand and all(gat.is_walkable(x, y) for x, y in path):
                return cand
        return candidates[0][1] if gat is None else None

    @classmethod
    def _pick_fallback_walkable(
        cls,
        gat: Gat | None,
        player_cell: tuple[int, int],
        blocked: set[tuple[int, int]],
        min_dist: int = 5,
        max_dist: int = 8,
    ) -> tuple[int, int] | None:
        if gat is None:
            return None
        px, py = player_cell
        reachable = gat.get_reachable_component(player_cell) if hasattr(gat, "get_reachable_component") else set()
        for dist in range(min_dist, max_dist + 1):
            for i in range(16):
                ang = i * (2.0 * math.pi / 16.0)
                cx = int(round(px + dist * math.cos(ang)))
                cy = int(round(py + dist * math.sin(ang)))
                cand = (cx, cy)
                if cand in blocked or not gat.is_walkable(cx, cy):
                    continue
                if reachable and cand not in reachable:
                    continue
                if not cls._has_walkable_los(gat, player_cell, cand, blocked):
                    continue
                path = gat.find_path(player_cell, cand, blocked_cells=blocked, goal_radius=0, prefer_clearance=True)
                if path and len(path) > 1 and path[-1] == cand and all(gat.is_walkable(x, y) for x, y in path):
                    return cand
        return None

    @staticmethod
    def _pick_flee_cell(
        gat: Gat | None,
        player_cell: tuple[int, int],
        mobs: list[tuple[float, int, tuple[int, int]]],
        blocked: set[tuple[int, int]],
    ) -> tuple[int, int] | None:
        if gat is None:
            return None
        px, py = player_cell
        near_mobs = [(d, mc) for d, _mid, mc in mobs if d <= 12.0]
        if near_mobs:
            vx = sum(px - mc[0] for _d, mc in near_mobs)
            vy = sum(py - mc[1] for _d, mc in near_mobs)
        else:
            vx, vy = 1.0, 0.0
        base_ang = math.atan2(vy, vx) if (vx != 0 or vy != 0) else 0.0
        for dist in (13, 11, 15, 10):
            for offset_deg in (0, 25, -25, 50, -50, 80, -80, 120, -120):
                ang = base_ang + math.radians(offset_deg)
                cx = int(round(px + dist * math.cos(ang)))
                cy = int(round(py + dist * math.sin(ang)))
                if (cx, cy) not in blocked and gat.is_walkable(cx, cy):
                    return (cx, cy)
        return None

    @staticmethod
    def _build_mob_penalty_cells(
        mobs: list[tuple[float, int, tuple[int, int]]],
        radius: int = 6,
        penalty: float = 80.0,
    ) -> dict[tuple[int, int], float]:
        """Penaliza células a <= radius células de monstros visíveis para desviar na fuga."""
        penalties: dict[tuple[int, int], float] = {}
        for _d, _eid, (mx, my) in mobs:
            for dx in range(-radius, radius + 1):
                for dy in range(-radius, radius + 1):
                    cell = (mx + dx, my + dy)
                    if cell not in penalties:
                        penalties[cell] = penalty
        return penalties

    def _find_safe_flee_portal(
        self,
        map_id: str | None,
        player_cell: tuple[int, int],
    ) -> tuple[str, tuple[int, int]] | None:
        """Identifica via grafo de mapas o portal mais próximo que leva a um mapa seguro."""
        cur = _norm_map(map_id)
        if not cur:
            return None
        if cur in KNOWN_CITIES:
            return None
        cur_candidates = [cur]
        cur_grp = _norm_map_group(cur)
        if cur_grp and cur_grp != cur:
            cur_candidates.append(cur_grp)

        direct_safe: list[tuple[float, str, tuple[int, int]]] = []
        for c_key in cur_candidates:
            for (m_from, m_to), (wx, wy) in MAP_PORTALS.items():
                if _norm_map(m_from) == c_key and _norm_map(m_to) in KNOWN_CITIES:
                    d = math.hypot(wx - player_cell[0], wy - player_cell[1])
                    direct_safe.append((d, _norm_map(m_to), (int(wx), int(wy))))
        if direct_safe:
            direct_safe.sort(key=lambda item: item[0])
            return direct_safe[0][1], direct_safe[0][2]

        # BFS até a cidade mais próxima via MAP_PORTALS
        adj: dict[str, list[tuple[str, int, int]]] = {}
        for (m_from, m_to), (px, py) in MAP_PORTALS.items():
            adj.setdefault(_norm_map(m_from), []).append((_norm_map(m_to), int(px), int(py)))
        for start_key in cur_candidates:
            queue: list[tuple[str, list[tuple[str, int, int]]]] = [(start_key, [])]
            visited = {start_key}
            while queue:
                curr, steps = queue.pop(0)
                if curr in KNOWN_CITIES and steps:
                    dest_m, wx, wy = steps[0]
                    return dest_m, (wx, wy)
                for nxt, px, py in adj.get(curr, ()):
                    if nxt not in visited:
                        visited.add(nxt)
                        queue.append((nxt, steps + [(nxt, px, py)]))

        # Fallback: qualquer portal conhecido do mapa atual
        any_portals: list[tuple[float, str, tuple[int, int]]] = []
        for c_key in cur_candidates:
            for (m_from, m_to), (wx, wy) in MAP_PORTALS.items():
                if _norm_map(m_from) == c_key:
                    d = math.hypot(wx - player_cell[0], wy - player_cell[1])
                    any_portals.append((d, _norm_map(m_to), (int(wx), int(wy))))
        if any_portals:
            any_portals.sort(key=lambda item: item[0])
            return any_portals[0][1], any_portals[0][2]
        return None

    def _log_kafra_route(self, map_name: str, hops: int | str, method: str, nxt: str) -> None:
        sig = f"{map_name}|{hops}|{method}|{nxt}"
        if sig != self._last_kafra_route_log:
            self._last_kafra_route_log = sig
            print(
                f"[BotFarm] KAFRA_ROUTE map={map_name} hops={hops} method={method} next={nxt}",
                flush=True,
            )

    def plan_kafra_route(
        self,
        current_map: str | None,
        player_pos: tuple[float, float] | None = None,
        discovered_kafras: dict | None = None,
    ) -> dict[str, Any] | None:
        """Retorna plano BFS até a Kafra mais próxima (hop_count, next_portal, target_kafra)."""
        if not current_map:
            return None
        return plan_kafra_route(
            current_map,
            player_pos,
            discovered_kafras=discovered_kafras,
            kafra_locations_fn=self.kafra_locations_fn,
        )

    def _find_nearest_kafra_route(
        self,
        start_map: str | None,
        discovered_kafras: dict | None = None,
        player_pos: tuple[float, float] | None = None,
    ) -> tuple[list[tuple[str, int, int]], tuple[str, int, int]] | None:
        """BFS multi-mapa até a Kafra cadastrada mais próxima.
        Retorna ([(mapa, warp_x, warp_y), ...], (mapa_kafra, kafra_x, kafra_y)) ou None.
        """
        plan = self.plan_kafra_route(start_map, player_pos, discovered_kafras=discovered_kafras)
        if plan is None:
            return None
        steps = [(src, px, py) for src, _dst, px, py in plan["steps"]]
        kx, ky = plan["target_kafra"]
        return steps, (plan["dest_map"], int(kx), int(ky))

    @staticmethod
    def _snap_walkable(
        gat: Gat | None,
        cell: tuple[int, int],
        blocked_cells: set[tuple[int, int]] | None = None,
        max_radius: int = 5,
    ) -> tuple[int, int] | None:
        cx, cy = int(cell[0]), int(cell[1])
        if gat is None:
            return (cx, cy)
        if gat.is_walkable(cx, cy) and (not blocked_cells or (cx, cy) not in blocked_cells):
            return (cx, cy)
        return gat.find_nearest_walkable(cx, cy, max_radius=max_radius, blocked_cells=blocked_cells)

    def _next_step_from_path(
        self,
        path: list[tuple[int, int]],
        player_cell: tuple[int, int] | None = None,
        gat: Gat | None = None,
    ) -> tuple[int, int] | None:
        if not path or len(path) < 2:
            return path[-1] if path else None
        origin = player_cell or path[0]
        # Clampa cada salto 0x035F a no máximo 8 células com linha de visão .gat desobstruída
        max_idx = min(len(path) - 1, min(8, max(6, int(self.step_stride))))
        if gat is not None and hasattr(gat, "has_gat_line_of_sight"):
            best = path[1]
            for idx in range(1, max_idx + 1):
                cand = path[idx]
                if gat.has_gat_line_of_sight(origin, cand):
                    best = cand
                else:
                    break
            return best
        return path[max_idx]

    @staticmethod
    def _cheb_dist(a: tuple[int, int], b: tuple[int, int]) -> int:
        return max(abs(a[0] - b[0]), abs(a[1] - b[1]))

    _SUBSTATE_MAP = {
        "COMBAT": "COMBAT",
        "LOOT": "LOOTING",
        "PATROL": "WALKING",
        "EXPLORE": "WALKING",
        "NAVIGATING": "WALKING",
        "RETURNING": "TRAVEL_PORTAL",
        "RETURN_MAP": "TRAVEL_PORTAL",
        "FLEE": "FLEE",
        "REST": "REST",
        "DEAD": "DEAD",
        "IDLE": "IDLE",
        "PAUSED": "IDLE",
    }

    def _set_state(
        self,
        new_state: str,
        target_id: int | None = None,
        target_cell: tuple[int, int] | None = None,
        *,
        substate: str | None = None,
        status_msg: str | None = None,
    ) -> None:
        with self._lock:
            self.state = new_state
            self._current_target_cell = target_cell
            if substate is not None:
                self.substate = substate
            elif new_state in self._SUBSTATE_MAP:
                self.substate = self._SUBSTATE_MAP[new_state]
            if status_msg is not None:
                self.last_status_msg = status_msg
        sig = f"{new_state}:{self.substate}:{target_id}:{target_cell}"
        if sig != self._last_log_state:
            self._last_log_state = sig
            print(
                f"[BotFarm] {new_state} ({self.substate}) target={target_id} cell={target_cell}",
                flush=True,
            )

    def _abort_kafra(self, reason: str, *, cooldown_s: float = 0.0, latch: bool = False) -> bool:
        with self._lock:
            self._kafra_active = False
            self._kafra_phase = "IDLE"
            self._kafra_close_store_sent = False
            self._kafra_close_dialog_sent = False
            self._kafra_dialog_key_sent = False
            self._kafra_talk_vk_dismissed = False
            self._kafra_close_sent_at = 0.0
            self._kafra_storage_selected = False
            self._pin_sent_for_current_prompt = False
            self._kafra_snapshot_frozen = False
            self._kafra_close_step = 0
            self._kafra_put_queue.clear()
            self._kafra_sent_indices.clear()
            self._kafra_item_retries = 0
            self._kafra_pending_deposit = None
            self._kafra_deposit_total = 0
            self._kafra_deposit_done = 0
            if latch:
                self._kafra_latched = True
            if cooldown_s > 0.0:
                self._kafra_no_route_until = time.monotonic() + cooldown_s
            self._return_to_farm_after_kafra = False
            self.mode = BotMode.IDLE
            self.substate = "IDLE"
            self.state = "IDLE"
            self.last_status_msg = reason
        return False

    def _drop_tier(self, drop_ent: Any) -> int:
        if drop_ent is None:
            return 2
        if self.item_tier_fn is None:
            return 2
        item_id = int(getattr(drop_ent, "catalog_id", 0) or 0)
        name = self.item_name_fn(item_id) if self.item_name_fn is not None else ""
        try:
            return int(self.item_tier_fn(item_id, name))
        except Exception:
            return 2

    def _select_nearest_kafra_cell(
        self,
        map_id: str | None,
        player_cell: tuple[int, int],
        gat: Gat | None,
        discovered_kafras: dict | None = None,
    ) -> tuple[int, int] | None:
        """Retorna a Kafra calibrada mais próxima no mapa atual ordenada por distância A* (.gat)."""
        if not map_id:
            return None
        candidates: list[tuple[int, int]] = []
        norm_m = _norm_map(map_id)
        norm_g = _norm_map_group(map_id)

        if isinstance(discovered_kafras, dict):
            for key_m in (map_id, norm_m, norm_g):
                row = discovered_kafras.get(key_m)
                if isinstance(row, dict) and row.get("x") is not None and row.get("y") is not None:
                    c = (int(row["x"]), int(row["y"]))
                    if c not in candidates:
                        candidates.append(c)

        if self.kafra_locations_fn is not None:
            try:
                for loc in self.kafra_locations_fn(map_id) or ():
                    if isinstance(loc, dict) and loc.get("x") is not None and loc.get("y") is not None:
                        c = (int(loc["x"]), int(loc["y"]))
                        if c not in candidates:
                            candidates.append(c)
            except Exception:
                pass

        city_info = CITY_KAFRA.get(norm_m) or CITY_KAFRA.get(norm_g)
        if isinstance(city_info, dict) and city_info.get("kafra_pos"):
            kp = city_info["kafra_pos"]
            c = (int(kp[0]), int(kp[1]))
            if c not in candidates:
                candidates.append(c)

        if not candidates:
            return None

        def _walk_cost(cell: tuple[int, int]) -> tuple[int, float]:
            euclid = math.hypot(cell[0] - player_cell[0], cell[1] - player_cell[1])
            if gat is not None:
                snapped = self._snap_walkable(gat, cell, max_radius=5)
                if snapped is not None:
                    path = gat.find_path(player_cell, snapped, goal_radius=2, prefer_clearance=False)
                    if path:
                        return (len(path), euclid)
            return (999999, euclid)

        return min(candidates, key=_walk_cost)

    def _plan_smart_return(
        self,
        map_id: str,
        return_target: str,
        player_cell: tuple[int, int],
        gat: Gat | None,
        discovered_kafras: dict | None,
    ) -> tuple[str, Any] | None:
        """Planeja retorno por custo: 1-2 portais -> caminhada direta; 3+ portais -> Kafra/Aeroplano se reduzir rota."""
        route_fn = self.map_route_fn or find_map_route
        norm_cur = _norm_map(map_id)
        norm_tgt = _norm_map(return_target)
        walk_route = route_fn(norm_cur, norm_tgt)
        if not walk_route:
            walk_route = route_fn(_norm_map_group(map_id), _norm_map_group(return_target))

        if walk_route and len(walk_route) <= 2:
            return ("WALK", walk_route[0])

        if not self._return_kafra_failed:
            city_info = CITY_KAFRA.get(norm_cur) or CITY_KAFRA.get(_norm_map_group(map_id))
            teleports = (city_info or {}).get("teleports") or {}
            best_tp: tuple[int, str, str] | None = None
            base_hops = len(walk_route) if walk_route else 999
            for dest_city in teleports:
                dest_map = _norm_map(CITY_KAFRA.get(dest_city, {}).get("map") or dest_city)
                if dest_map == norm_tgt or _norm_map_group(dest_map) == _norm_map_group(norm_tgt):
                    hops = 1
                else:
                    sub = route_fn(dest_map, norm_tgt) or route_fn(_norm_map_group(dest_map), _norm_map_group(norm_tgt))
                    if not sub:
                        continue
                    hops = 1 + len(sub)
                if hops < base_hops and (best_tp is None or hops < best_tp[0]):
                    best_tp = (hops, dest_city, dest_map)
            if best_tp is not None:
                k_cell = self._select_nearest_kafra_cell(map_id, player_cell, gat, discovered_kafras)
                if k_cell is not None:
                    return ("KAFRA_TELEPORT", {"kafra_cell": k_cell, "dest_city": best_tp[1], "dest_map": best_tp[2]})

        if walk_route:
            return ("WALK", walk_route[0])
        return None

    def _execute_return_kafra_teleport(
        self,
        map_id: str,
        return_target: str,
        plan: dict[str, Any],
        player: Any,
        player_cell: tuple[int, int],
        entities: tuple,
        gat: Gat | None,
        portal_blocked: set[tuple[int, int]],
        now: float,
    ) -> bool:
        """Aproxima da Kafra mais próxima, envia 0x0090 e executa o diálogo de teleporte (0x00B4/0x00B5/0x00B8/0x00B6)."""
        k_cell = tuple(plan["kafra_cell"])
        dest_city = str(plan["dest_city"]).lower()
        dest_map = str(plan["dest_map"]).lower()

        with self.world.lock:
            npcs_snapshot = dict(getattr(self.world, "npcs", {}))
            dialog_snapshot = dict(getattr(self.world, "npc_dialog", {}))
            dialog_open = bool(dialog_snapshot.get("open", False))
            dialog_op = dialog_snapshot.get("opcode")

        self._return_kafra_invalid_aids = {
            aid: exp for aid, exp in self._return_kafra_invalid_aids.items() if exp > now
        }

        # Match live visible NPC entity within <= 8 cells of expected Kafra coords
        npc_aid: int | None = None
        npc_cell = k_cell
        best_dist = 999.0
        candidates: list[tuple[int, Any]] = []
        for eid, ent in npcs_snapshot.items():
            if getattr(ent, "kind", "npc") == "npc" and getattr(ent, "objecttype", None) != 0:
                candidates.append((int(eid), ent))
        for (_kind, eid), ent in entities:
            if getattr(ent, "kind", None) == "npc" and getattr(ent, "objecttype", None) != 0:
                candidates.append((int(eid), ent))

        for eid, ent in candidates:
            if eid in self._return_kafra_invalid_aids:
                continue
            ex, ey = ent.track.cell()
            ecell = (int(round(ex)), int(round(ey)))
            if self._cheb_dist(ecell, k_cell) <= 8:
                d = math.hypot(ex - player_cell[0], ey - player_cell[1])
                if d < best_dist:
                    best_dist = d
                    npc_aid = eid
                    npc_cell = ecell

        if npc_aid is not None:
            self._return_kafra_aid = npc_aid
        elif self._return_kafra_aid is not None and self._return_kafra_aid not in self._return_kafra_invalid_aids:
            npc_aid = self._return_kafra_aid

        walk_target = self._snap_walkable(gat, npc_cell, portal_blocked, max_radius=5) or npc_cell
        dist = self._cheb_dist(player_cell, npc_cell)
        if dist > 4:
            path = (
                gat.find_path(player_cell, walk_target, blocked_cells=portal_blocked, goal_radius=2, prefer_clearance=False)
                if gat is not None
                else [player_cell, walk_target]
            )
            if path and len(path) > 1:
                with self._lock:
                    self._current_path = path
                self._set_state("RETURNING", npc_aid, walk_target)
                if self._can_send_cmd(now):
                    nxt = self._next_step_from_path(path, player_cell, gat)
                    if self._should_send_walk(player_cell, nxt, player, now, min_reissue_s=1.5):
                        self._send_walk(nxt[0], nxt[1], now)
                return True
            self._return_kafra_failed = True
            return False

        self._set_state("RETURNING", npc_aid, npc_cell)
        if not npc_aid:
            return True

        # Retry/fallback timer: if dialog did not open within 3.0s of 0x0090, re-scan and retry up to 3 times
        if self._return_kafra_contact_ts > 0.0:
            if dialog_open and dialog_op in (0x00B4, 0x00B5, 0x00B7):
                self._return_kafra_contact_ts = 0.0
            elif (now - self._return_kafra_contact_ts) >= 3.0:
                self._return_kafra_contact_ts = 0.0
                self._return_kafra_retries += 1
                self._return_kafra_invalid_aids[npc_aid] = now + 15.0
                self._return_kafra_aid = None
                print(
                    f"[BotFarm] RETURN Kafra 0x0090 timeout 3.0s (tentativa {self._return_kafra_retries}/3)",
                    flush=True,
                )
                if self._return_kafra_retries >= 3:
                    self._return_kafra_failed = True
                    self._return_kafra_plan = None
                    print("[BotFarm] RETURN Kafra falhou 3x; fallback para rota a pé.", flush=True)
                    return False
                return True

        if (now - self._return_kafra_action_ts) < 0.8:
            return True

        dialog_text = str(dialog_snapshot.get("text") or "").lower()
        if "zeny" in dialog_text and ("insuficiente" in dialog_text or "enough" in dialog_text or "falta" in dialog_text):
            close_npc = getattr(self.relay, "close_npc", None)
            if callable(close_npc):
                close_npc(npc_aid, seed32=self.seed32, encode=self.encode_xor)
            self._return_kafra_failed = True
            self._return_kafra_plan = None
            print("[BotFarm] RETURN Kafra: zeny insuficiente; fallback para rota a pé.", flush=True)
            return False

        if not dialog_open:
            if dialog_op == 0x00B6:
                close_npc = getattr(self.relay, "close_npc", None)
                if callable(close_npc):
                    close_npc(npc_aid, seed32=self.seed32, encode=self.encode_xor)
                    self._return_kafra_action_ts = now
                    return True
            contact_fn = getattr(self.relay, "contact_npc", None)
            if callable(contact_fn):
                ok = bool(contact_fn(npc_aid, 1, seed32=self.seed32, encode=self.encode_xor))
                print(f"[BotFarm] RETURN Kafra 0x0090 gid={npc_aid} ok={ok}", flush=True)
                self._return_kafra_action_ts = now
                if ok:
                    self._return_kafra_contact_ts = now
                    self._return_kafra_menu_stage = 0
            return True

        if dialog_op in (0x00B4, 0x00B5):
            next_fn = getattr(self.relay, "npc_next", None)
            if callable(next_fn):
                next_fn(npc_aid, seed32=self.seed32, encode=self.encode_xor)
                self._return_kafra_action_ts = now
            return True

        if dialog_op == 0x00B7:
            menu_fn = getattr(self.relay, "npc_menu", None)
            if callable(menu_fn):
                options = list(dialog_snapshot.get("options") or [])
                choice = 0xFF
                if self._return_kafra_menu_stage == 0:
                    for idx, opt in enumerate(options):
                        clean = re.sub(r"^[\x00-\x1f]+", "", str(opt or "")).strip().lower()
                        if "teleporte" in clean or "teleport" in clean:
                            choice = idx + 1
                            self._return_kafra_menu_stage = 1
                            break
                    if choice == 0xFF and options:
                        # Fallback: Serviço de Teleporte costuma ser a 3ª opção da Kafra
                        choice = min(3, len(options))
                        self._return_kafra_menu_stage = 1
                else:
                    for idx, opt in enumerate(options):
                        clean = re.sub(r"^[\x00-\x1f]+", "", str(opt or "")).strip().lower()
                        if dest_city in clean or dest_map in clean:
                            choice = idx + 1
                            break
                ok = bool(menu_fn(npc_aid, choice, seed32=self.seed32, encode=self.encode_xor))
                print(
                    f"[BotFarm] RETURN Kafra 0x00B8 stage={self._return_kafra_menu_stage} choice={choice} opts={options} ok={ok}",
                    flush=True,
                )
                self._return_kafra_action_ts = now
                if choice == 0xFF:
                    self._return_kafra_failed = True
                    self._return_kafra_plan = None
                    return False
            return True

        return True

    def _run_kafra_storage(
        self,
        map_id: str | None,
        player: Any,
        player_cell: tuple[int, int],
        entities: tuple,
        gat: Gat | None,
        portal_blocked: set[tuple[int, int]],
        now: float,
    ) -> bool:
        """Executa rotina TCP KAFRA_STORAGE (viagem inter-mapas -> aproximar -> 0x0090 -> 0x00B9 -> 0x00B8 -> 0x00F2 -> 0x00F3 -> 0x00F7/0x0146)."""
        if not self._kafra_active:
            return False

        with self.world.lock:
            npcs_snapshot = dict(getattr(self.world, "npcs", {}))
            storage_open = bool(getattr(self.world, "storage_open", False))
            pin_requested = bool(getattr(self.world, "storage_pin_requested", False))
            pin_result = getattr(self.world, "storage_pin_result", None)
            storage_capacity = getattr(self.world, "storage_capacity", None)
            storage_items_snapshot = dict(getattr(self.world, "storage_items", {}) or {})
            dialog_snapshot = dict(getattr(self.world, "npc_dialog", {}))
            dialog_open = bool(dialog_snapshot.get("open", False))
            dialog_op = dialog_snapshot.get("opcode")
            inv_snapshot = dict(getattr(self.world, "inventory", {}))
            last_item_added = getattr(self.world, "last_item_added", None)
            discovered_kafras = dict(getattr(self.world, "kafras_discovered", {}) or {})

        # Limpa aids expirados e verifica timeout de 2.0s para 0x0090 sem 0x00B4/0x00B7
        self._kafra_invalid_aids = {aid: exp for aid, exp in self._kafra_invalid_aids.items() if exp > now}
        if self._kafra_contact_aid is not None and self._kafra_contact_ts > 0.0:
            if dialog_open and dialog_op in (0x00B4, 0x00B5, 0x00B7):
                self._kafra_contact_aid = None
                self._kafra_contact_ts = 0.0
            elif (now - self._kafra_contact_ts) >= 2.0 and not storage_open:
                bad_aid = self._kafra_contact_aid
                self._kafra_invalid_aids[bad_aid] = now + 60.0
                self._kafra_npc_aid = None
                self._kafra_contact_aid = None
                self._kafra_contact_ts = 0.0
                print(
                    f"[BotFarm] KAFRA timeout 2.0s sem resposta 0x00B4/0x00B7 para aid={bad_aid}; "
                    "tentando próximo candidato.",
                    flush=True,
                )

        # Coordenadas calibradas em kafras_discovered.json para o mapa atual
        calibrated_cells: list[tuple[int, int]] = []
        if map_id and discovered_kafras:
            norm_m = _norm_map_group(map_id)
            for key_m in (map_id, str(map_id).lower().removesuffix(".gat").removesuffix(".rsw").strip(), norm_m):
                row = discovered_kafras.get(key_m)
                if isinstance(row, dict) and row.get("x") is not None and row.get("y") is not None:
                    cell_k = (int(row["x"]), int(row["y"]))
                    if cell_k not in calibrated_cells:
                        calibrated_cells.append(cell_k)

        # 1) Localiza Kafra visível em world.npcs (ou entities) filtrando estritamente NPCs válidos
        kafra_ent = None
        kafra_aid = self._kafra_npc_aid if self._kafra_npc_aid not in self._kafra_invalid_aids else None
        if kafra_aid is None:
            self._kafra_npc_aid = None
        kafra_candidates: list[tuple[int, Any]] = []
        for eid, ent in npcs_snapshot.items():
            if getattr(ent, "kind", "npc") == "npc" and getattr(ent, "objecttype", None) != 0:
                kafra_candidates.append((int(eid), ent))
        if not kafra_candidates:
            for (_kind, eid), ent in entities:
                if getattr(ent, "kind", None) == "npc" and getattr(ent, "objecttype", None) != 0:
                    kafra_candidates.append((int(eid), ent))

        matched_kafras: list[tuple[float, int, Any]] = []
        for eid, ent in kafra_candidates:
            if eid in self._kafra_invalid_aids:
                continue
            kx_e, ky_e = ent.track.cell()
            cell_e = (int(round(kx_e)), int(round(ky_e)))
            ename = str(self.world.entity_names.get(eid) or getattr(ent, "name", "") or "").lower()
            if not ename and hasattr(self.world, "npc_name"):
                try:
                    ename = str(self.world.npc_name(eid, getattr(ent, "catalog_id", 0), cell_e, map_id) or "").lower()
                except Exception:
                    ename = ""
            matches_cal = any(self._cheb_dist(cell_e, cal_c) <= 2 for cal_c in calibrated_cells)
            if "kafra" in ename or matches_cal:
                d_player = math.hypot(kx_e - player_cell[0], ky_e - player_cell[1])
                matched_kafras.append((d_player, eid, ent))

        matched_kafras.sort(key=lambda item: item[0])
        if kafra_aid is not None:
            for _d, eid, ent in matched_kafras:
                if eid == kafra_aid:
                    kafra_ent = ent
                    break
        if kafra_ent is None and matched_kafras:
            _d, kafra_aid, kafra_ent = matched_kafras[0]
            self._kafra_npc_aid = kafra_aid

        target_cell = None
        if kafra_ent is not None:
            kx, ky = kafra_ent.track.cell()
            target_cell = (int(round(kx)), int(round(ky)))
        else:
            target_cell = self._select_nearest_kafra_cell(map_id, player_cell, gat, discovered_kafras)
            if target_cell is None and map_id:
                norm_m = _norm_map_group(map_id)
                if norm_m == "izlude":
                    target_cell = (128, 148)
                elif norm_m == "prontera":
                    target_cell = (151, 29)

        # 2) Se não há Kafra no mapa atual: saída de Éden (moc_para01), rota <=2 hops ou Asa/Éden (>2 hops)
        if target_cell is None:
            norm_cur_map = _norm_map(map_id)
            if not self._kafra_return_map and map_id and norm_cur_map != EDEN_EXIT_MAP:
                self._kafra_return_map = _norm_map(self.last_farm_map or map_id)

            if norm_cur_map == EDEN_EXIT_MAP:
                ex_x, ex_y = EDEN_EXIT_PORTAL
                self._log_kafra_route(norm_cur_map, 1, "EDEN_EXIT", f"server_city@({ex_x},{ex_y})")
                self._set_state("KAFRA_STORAGE", None, (int(ex_x), int(ex_y)), substate="EDEN_EXIT", status_msg="Saindo do Grupo Éden (moc_para01)")
                self._step_towards_portal(
                    "TRAVEL_KAFRA", (int(ex_x), int(ex_y)),
                    player, player_cell, entities, gat, portal_blocked, now,
                )
                return True

            plan = self.plan_kafra_route(map_id, player_cell, discovered_kafras=discovered_kafras)
            if plan is not None and plan["hop_count"] == 0:
                target_cell = plan["target_kafra"]
            elif plan is not None and 1 <= plan["hop_count"] <= 2 and plan["next_portal"] is not None:
                port_x, port_y, dst_map = plan["next_portal"]
                self._log_kafra_route(norm_cur_map, plan["hop_count"], "WALK", f"{dst_map}@({port_x},{port_y})")
                self._set_state("KAFRA_STORAGE", None, (int(port_x), int(port_y)), substate="TRAVEL_PORTAL", status_msg=f"Kafra: indo ao portal -> {dst_map}")
                self._step_towards_portal(
                    "TRAVEL_KAFRA", (int(port_x), int(port_y)),
                    player, player_cell, entities, gat, portal_blocked, now,
                )
                return True
            else:
                if (now - self._kafra_butterfly_ts) < 4.0:
                    self._set_state("KAFRA_STORAGE", None, None, substate="TRAVEL_PORTAL")
                    return True
                use_fn = getattr(self.relay, "use_item", None)
                my_aid = getattr(self.world, "player_aid", None) or getattr(self.world, "account_id", None)
                hops_label = plan["hop_count"] if plan is not None else "none"
                if callable(use_fn):
                    butterfly_cand = None
                    eden_cand = None
                    for inv_idx, item in inv_snapshot.items():
                        nid = int(item[0])
                        cnt = int(item[1]) if len(item) > 1 else 1
                        if cnt <= 0:
                            continue
                        iname = (self.item_name_fn(nid) if self.item_name_fn is not None else "").lower()
                        if butterfly_cand is None and (
                            nid == 602 or "asa de borboleta" in iname or "butterfly wing" in iname
                        ):
                            butterfly_cand = (int(inv_idx), nid)
                        elif eden_cand is None and (
                            nid in (6219, 22508)
                            or ("eden" in iname and ("mark" in iname or "emblema" in iname or "grupo" in iname))
                        ):
                            eden_cand = (int(inv_idx), nid)

                    if butterfly_cand is not None:
                        inv_idx, nid = butterfly_cand
                        ok_bw = bool(use_fn(inv_idx, my_aid, seed32=self.seed32, encode=self.encode_xor))
                        self._log_kafra_route(norm_cur_map, hops_label, "BUTTERFLY", f"save_point(id={nid},ok={ok_bw})")
                        if ok_bw:
                            self._kafra_butterfly_ts = now
                            self._teleport_pending_until = max(self._teleport_pending_until, now + 3.0)
                            self._set_state("KAFRA_STORAGE", None, None, substate="TRAVEL_PORTAL", status_msg="Usando Asa de Borboleta para Kafra")
                            return True
                    elif eden_cand is not None:
                        inv_idx, nid = eden_cand
                        ok_ed = bool(use_fn(inv_idx, my_aid, seed32=self.seed32, encode=self.encode_xor))
                        self._log_kafra_route(norm_cur_map, hops_label, "EDEN", f"moc_para01(id={nid},ok={ok_ed})")
                        if ok_ed:
                            self._kafra_butterfly_ts = now
                            self._teleport_pending_until = max(self._teleport_pending_until, now + 3.0)
                            self._set_state("KAFRA_STORAGE", None, None, substate="TRAVEL_PORTAL", status_msg="Usando Emblema do Éden para Kafra")
                            return True

                if plan is not None and plan["next_portal"] is not None:
                    port_x, port_y, dst_map = plan["next_portal"]
                    self._log_kafra_route(norm_cur_map, plan["hop_count"], "WALK", f"{dst_map}@({port_x},{port_y})")
                    self._set_state("KAFRA_STORAGE", None, (int(port_x), int(port_y)), substate="TRAVEL_PORTAL", status_msg=f"Kafra: indo ao portal -> {dst_map}")
                    self._step_towards_portal(
                        "TRAVEL_KAFRA", (int(port_x), int(port_y)),
                        player, player_cell, entities, gat, portal_blocked, now,
                    )
                    return True

                # Nenhuma Kafra visível nem rota inter-mapas — cooldown 30 s para evitar flood
                print("[BotFarm] KAFRA: sem Kafra visível nem rota para cidade — cooldown 30 s.", flush=True)
                return self._abort_kafra("Erro Kafra: sem rota ou item de retorno", cooldown_s=30.0)

        # Máquina de estados estritamente monotônica da Kafra:
        # WALKING -> TALK_KAFRA -> SEND_PIN -> WAIT_STORAGE -> DEPOSITING -> CLOSING_STORAGE -> DONE
        if self._kafra_phase == "DONE":
            return False

        # Garante kafra_aid quando próximo da Kafra
        dist = self._cheb_dist(player_cell, target_cell)
        if dist <= 4 and not kafra_aid and matched_kafras:
            _d, nearest_eid, nearest_ent = matched_kafras[0]
            nx_k, ny_k = nearest_ent.track.cell()
            if self._cheb_dist((int(round(nx_k)), int(round(ny_k))), target_cell) <= 4:
                kafra_aid = nearest_eid
                self._kafra_npc_aid = kafra_aid

        if self._kafra_phase == "CLOSING_STORAGE":
            self._set_state("KAFRA_STORAGE", kafra_aid, target_cell, substate="CLOSING_STORAGE", status_msg="Fechando armazém da Kafra")
            if not self._kafra_close_store_sent:
                ok_st = False
                close_st = getattr(self.relay, "close_store", None)
                if callable(close_st):
                    ok_st = bool(close_st(seed32=self.seed32, encode=self.encode_xor))
                if not ok_st:
                    send_client_fn = getattr(self.relay, "send_client_packet", None)
                    if callable(send_client_fn):
                        ok_st = bool(
                            send_client_fn(
                                struct.pack("<H", 0x00F7),
                                seed32=self.seed32,
                                encode=self.encode_xor,
                                bypass_cooldown=True,
                            )
                        )
                print(f"[BotFarm] KAFRA 0x00F7 (CZ_CLOSE_STORE) ok={ok_st}", flush=True)
                self._kafra_close_store_sent = True
                self._kafra_close_sent_at = now
                self._kafra_action_ts = now
                return True
            if storage_open and (now - self._kafra_close_sent_at) < 0.8:
                return True
            if not self._kafra_close_dialog_sent and (dialog_open or kafra_aid):
                close_npc = getattr(self.relay, "close_npc", None)
                if callable(close_npc) and kafra_aid:
                    close_npc(kafra_aid, seed32=self.seed32, encode=self.encode_xor)
                self._kafra_close_dialog_sent = True
            has_open_dialog = bool(
                dialog_open
                or dialog_op in (0x00B4, 0x00B5, 0x00B6, 0x00B7)
                or (bool(dialog_snapshot.get("dialog_has_close")) and not self._kafra_talk_vk_dismissed)
            )
            if not self._kafra_dialog_key_sent and has_open_dialog:
                ok_vk = self._dismiss_client_npc_dialog()
                self._kafra_dialog_key_sent = True
                print(f"[BotFarm] KAFRA CLOSING_STORAGE VK_RETURN ok={ok_vk}", flush=True)

            done_cnt = self._kafra_deposit_done
            should_return_to_farm = bool(self._return_to_farm_after_kafra)
            self._kafra_action_ts = now
            self._kafra_phase = "DONE"
            self._kafra_active = False
            self._kafra_snapshot_frozen = False
            self._kafra_close_step = 0
            self._kafra_put_queue.clear()
            self._kafra_sent_indices.clear()
            self._kafra_item_retries = 0
            self._kafra_pending_deposit = None
            self._kafra_dialog_key_sent = False
            self._kafra_talk_vk_dismissed = False
            self._kafra_deposit_total = 0
            self._kafra_deposit_done = 0
            self._kafra_latched = True
            self._last_kafra_finish_ts = now
            self._post_kafra_baseline_weight = int(
                getattr(player, "weight", getattr(self.world, "player_weight", 0)) or 0
            )
            self._return_to_farm_after_kafra = False
            return_target = self._kafra_return_map or self.last_farm_map
            self._kafra_return_map = None
            if should_return_to_farm:
                if return_target and map_id and _norm_map(map_id) != _norm_map(return_target):
                    self.last_farm_map = _norm_map(return_target)
                    self._returning_to_map = True
                    self.mode = BotMode.FARM
                    self.substate = "TRAVEL_PORTAL"
                    self.state = "RETURNING"
                    self.last_status_msg = f"Kafra concluída ({done_cnt} itens guardados); retornando para {self.last_farm_map}"
                    print(f"[BotFarm] KAFRA concluída; retornando para {self.last_farm_map}.", flush=True)
                else:
                    self.mode = BotMode.FARM
                    self.substate = "WALKING"
                    self.state = "IDLE"
                    self.last_status_msg = f"Kafra concluída ({done_cnt} itens guardados); retomando farm"
                    print("[BotFarm] KAFRA concluída; retomando FARM.", flush=True)
            else:
                self._returning_to_map = False
                self.mode = BotMode.IDLE
                self.substate = "IDLE"
                self.state = "IDLE"
                self.last_status_msg = f"Kafra concluída ({done_cnt} itens guardados)"
                print(f"[BotFarm] KAFRA autônoma concluída -> IDLE ({self.last_status_msg}).", flush=True)
            return True

        elif self._kafra_phase == "DEPOSITING":
            susp_attr = getattr(self.relay, "is_bot_suspended", False)
            suspended = bool(susp_attr() if callable(susp_attr) else susp_attr)
            if suspended or not (storage_open or dialog_op == 0x00F2):
                self._kafra_phase = "CLOSING_STORAGE"
                return True
            if self._kafra_pending_deposit is not None:
                p_item_id, _p_cnt, p_sent_ts, p_prev_store_cnt = self._kafra_pending_deposit
                cur_store_cnt = sum(
                    int(v[1]) for v in storage_items_snapshot.values() if v and int(v[0]) == p_item_id
                )
                if cur_store_cnt > p_prev_store_cnt:
                    self._kafra_pending_deposit = None
                elif last_item_added is not None and len(last_item_added) >= 3:
                    added_ts, added_id = float(last_item_added[0]), int(last_item_added[1])
                    if added_ts >= p_sent_ts and added_id == p_item_id:
                        self._unstoreable_item_ids.add(p_item_id)
                        self._kafra_pending_deposit = None
                        print(
                            f"[BotFarm] KAFRA_UNSTOREABLE item_id={p_item_id} adicionado à lista ignorada",
                            flush=True,
                        )
            if not self._kafra_snapshot_frozen:
                self._kafra_put_queue.clear()
                self._kafra_sent_indices.clear()
                self._kafra_item_retries = 0
                self._kafra_pending_deposit = None
                existing_storage_ids = {int(v[0]) for v in storage_items_snapshot.values() if v}
                store_used = int(storage_capacity[0]) if storage_capacity else len(storage_items_snapshot)
                store_max = (
                    int(storage_capacity[1])
                    if (storage_capacity and len(storage_capacity) >= 2 and int(storage_capacity[1]) > 0)
                    else 300
                )
                free_slots = (
                    max(0, store_max - store_used)
                    if (storage_capacity and len(storage_capacity) >= 2 and int(storage_capacity[1]) > 0)
                    else None
                )
                for idx, item in sorted(inv_snapshot.items()):
                    name_id, count, _tab, equipped = int(item[0]), int(item[1]), item[2], bool(item[3])
                    if equipped or count <= 0:
                        continue
                    if name_id in self.kafra_protected_items or name_id in self._unstoreable_item_ids:
                        continue
                    if free_slots is not None and name_id not in existing_storage_ids:
                        if free_slots <= 0:
                            continue
                        free_slots -= 1
                        existing_storage_ids.add(name_id)
                    self._kafra_put_queue.append((int(idx), name_id, count))
                self._kafra_snapshot_frozen = True
                inv_total = len(inv_snapshot)
                eligible = len(self._kafra_put_queue)
                self._kafra_deposit_total = eligible
                self._kafra_deposit_done = 0
                self._kafra_action_ts = now
                print(
                    f"[BotFarm] KAFRA_PLAN inv_total={inv_total} eligible={eligible} store_used={store_used}/{store_max}",
                    flush=True,
                )
                if eligible == 0:
                    print("[BotFarm] KAFRA_PLAN: Nenhum item elegível no inventário", flush=True)
                    status_msg = (
                        "Inv. parcial (relogue no char-select 1x p/ carregar todos os slots)"
                        if not getattr(self.world, "has_full_login_inventory", False)
                        else "Nenhum item elegível no inventário"
                    )
                    self._set_state(
                        "KAFRA_STORAGE", kafra_aid, target_cell,
                        substate="DEPOSITING",
                        status_msg=status_msg,
                    )
                else:
                    self._set_state(
                        "KAFRA_STORAGE", kafra_aid, target_cell,
                        substate="DEPOSITING",
                        status_msg=f"Armazém aberto: {eligible} itens para depositar",
                    )
            while self._kafra_put_queue and self._kafra_put_queue[0][0] in self._kafra_sent_indices:
                self._kafra_put_queue.pop(0)
                self._kafra_item_retries = 0
            if self._kafra_put_queue:
                self._set_state("KAFRA_STORAGE", kafra_aid, target_cell, substate="DEPOSITING")
                if (now - self._kafra_action_ts) >= 0.35:
                    idx, item_id, cnt = self._kafra_put_queue[0]
                    put_fn = getattr(self.relay, "store_put_item", None)
                    if callable(put_fn):
                        ok = bool(put_fn(idx, cnt, seed32=self.seed32, encode=self.encode_xor))
                        if ok:
                            self._kafra_put_queue.pop(0)
                            self._kafra_sent_indices.add(idx)
                            self._kafra_item_retries = 0
                            self._kafra_deposit_done += 1
                            prev_store_cnt = sum(
                                int(v[1]) for v in storage_items_snapshot.values() if v and int(v[0]) == item_id
                            )
                            self._kafra_pending_deposit = (item_id, cnt, now, prev_store_cnt)
                            msg = f"Depositando {self._kafra_deposit_done}/{self._kafra_deposit_total} (idx={idx}, qtd={cnt})"
                            self._set_state("KAFRA_STORAGE", kafra_aid, target_cell, substate="DEPOSITING", status_msg=msg)
                            print(
                                f"[BotFarm] KAFRA_DEPOSIT {self._kafra_deposit_done}/{self._kafra_deposit_total} "
                                f"idx={idx} item_id={item_id} amount={cnt} ok=True",
                                flush=True,
                            )
                        else:
                            self._kafra_item_retries += 1
                            if self._kafra_item_retries < 4:
                                print(
                                    f"[BotFarm] KAFRA_DEPOSIT retry {self._kafra_item_retries}/4 "
                                    f"idx={idx} item_id={item_id} amount={cnt} ok=False",
                                    flush=True,
                                )
                            else:
                                print(
                                    f"[BotFarm] KAFRA_DEPOSIT WARNING: skipping idx={idx} item_id={item_id} "
                                    f"amount={cnt} after {self._kafra_item_retries} failed attempts (ok=False)",
                                    flush=True,
                                )
                                self._kafra_put_queue.pop(0)
                                self._kafra_sent_indices.add(idx)
                                self._kafra_item_retries = 0
                        self._kafra_action_ts = now
                    else:
                        self._kafra_put_queue.pop(0)
                        self._kafra_item_retries = 0
                return True
            if (now - self._kafra_action_ts) < 0.50:
                self._set_state("KAFRA_STORAGE", kafra_aid, target_cell, substate="DEPOSITING")
                return True
            self._kafra_phase = "CLOSING_STORAGE"
            return True

        elif self._kafra_phase == "WAIT_STORAGE":
            self._set_state("KAFRA_STORAGE", kafra_aid, target_cell, substate="WAIT_STORAGE", status_msg="Aguardando abertura do armazém (0x00F2)")
            if storage_open or dialog_op == 0x00F2:
                self._kafra_phase = "DEPOSITING"
                self._kafra_snapshot_frozen = False
                self._kafra_action_ts = now
                return True
            if (now - self._kafra_wait_storage_open_ts) >= 4.0:
                print(
                    "[BotFarm] KAFRA timeout 4.0s aguardando 0x00F2 após 0x023C; abortando ciclo.",
                    flush=True,
                )
                return self._abort_kafra("Erro Kafra: timeout 4.0s aguardando 0x00F2")
            return True

        elif self._kafra_phase == "SEND_PIN":
            if storage_open or dialog_op == 0x00F2:
                self._kafra_phase = "DEPOSITING"
                self._kafra_snapshot_frozen = False
                self._kafra_action_ts = now
                return True
            if pin_result == 0:
                self._kafra_phase = "WAIT_STORAGE"
                self._kafra_wait_storage_open_ts = now
                self._pin_sent_for_current_prompt = False
                self._set_state("KAFRA_STORAGE", kafra_aid, target_cell, substate="WAIT_STORAGE", status_msg="PIN aceito; aguardando armazém")
                return True
            if pin_result is not None and pin_result != 0:
                if not self.kafra_pin_hash_hex:
                    print(
                        f"[BotFarm] KAFRA PIN falhou (0x023C result={pin_result}): "
                        "digite a senha uma única vez no teclado virtual do jogo para auto-captura do hash exato.",
                        flush=True,
                    )
                else:
                    print(f"[BotFarm] KAFRA PIN falhou (0x023C result={pin_result}); abortando ciclo.", flush=True)
                return self._abort_kafra(f"Erro Kafra: PIN inválido (0x023C result={pin_result})")
            susp_attr = getattr(self.relay, "is_bot_suspended", False)
            if bool(susp_attr() if callable(susp_attr) else susp_attr):
                print("[BotFarm] KAFRA PIN: relay suspenso (0x0BC7); abortando.", flush=True)
                return self._abort_kafra("Erro Kafra: relay suspenso (0x0BC7)")
            if not pin_requested and dialog_op not in (0x01D4, 0x023A):
                self._set_state("KAFRA_STORAGE", kafra_aid, target_cell, substate="SEND_PIN", status_msg="Aguardando solicitação de PIN (0x023A)")
                if self._kafra_close_dialog_ts > 0.0 and (now - self._kafra_close_dialog_ts) >= 2.0:
                    print(
                        "[BotFarm] KAFRA encerrada: 0x023A não chegou em 2.0s após 0x0146 "
                        "(ex.: zeny insuficiente); abortando sem enviar 0x023B.",
                        flush=True,
                    )
                    return self._abort_kafra("Erro Kafra: 0x023A não chegou (zeny insuficiente?)", latch=True)
                return True
            if self._pin_sent_for_current_prompt:
                self._set_state("KAFRA_STORAGE", kafra_aid, target_cell, substate="SEND_PIN", status_msg="Aguardando validação do PIN (0x023C)")
                return True
            send_client_fn = getattr(self.relay, "send_client_packet", None)
            pin_fn = getattr(self.relay, "send_storage_pin", None)
            ok = False
            if callable(pin_fn):
                ok = bool(
                    pin_fn(
                        self.kafra_pin,
                        hash_hex=self.kafra_pin_hash_hex or None,
                        seed32=self.seed32,
                        encode=self.encode_xor,
                    )
                )
                print(f"[BotFarm] KAFRA 0x023B (PIN relay) aid={kafra_aid} ok={ok}", flush=True)
            elif callable(send_client_fn):
                if self.kafra_pin_hash_hex:
                    pw32 = bytes.fromhex(self.kafra_pin_hash_hex)
                    src = "hash"
                elif self.kafra_pin:
                    pw32 = hashlib.sha256(self.kafra_pin.encode("ascii", errors="ignore")).digest()
                    src = "sha256"
                else:
                    pw32 = bytes.fromhex(DEFAULT_KAFRA_PIN_HASH_HEX)
                    src = "fallback"
                pkt = struct.pack("<HH", 0x023B, 0x0003) + pw32[:32].ljust(32, b"\x00")
                ok = bool(send_client_fn(pkt, seed32=self.seed32, encode=self.encode_xor))
                print(f"[BotFarm] KAFRA 0x023B (PIN src={src}) aid={kafra_aid} ok={ok}", flush=True)
            if callable(send_client_fn) or callable(pin_fn):
                self._kafra_action_ts = now
                if ok:
                    self._pin_sent_for_current_prompt = True
                    self._kafra_pin_attempts += 1
                    self._set_state("KAFRA_STORAGE", kafra_aid, target_cell, substate="SEND_PIN", status_msg="Enviando PIN da Kafra (0x023B)")
            return True

        elif self._kafra_phase == "WALKING":
            if storage_open or dialog_op == 0x00F2:
                self._kafra_phase = "DEPOSITING"
                self._kafra_snapshot_frozen = False
                self._kafra_action_ts = now
                return True
            if dist > 3:
                path = (
                    gat.find_path(
                        player_cell, target_cell,
                        blocked_cells=portal_blocked, goal_radius=2, prefer_clearance=False,
                    )
                    if gat is not None
                    else [player_cell, target_cell]
                )
                if path and len(path) > 1:
                    with self._lock:
                        self._current_path = path
                    self._set_state("KAFRA_STORAGE", kafra_aid, target_cell, substate="WALKING", status_msg=f"Indo até Kafra {target_cell}")
                    if self._can_send_cmd(now):
                        nxt = self._next_step_from_path(path)
                        if self._should_send_walk(player_cell, nxt, player, now, min_reissue_s=1.5):
                            self._send_walk(nxt[0], nxt[1], now)
                    return True
                return self._abort_kafra("Erro Kafra: sem caminho até a Kafra")
            self._kafra_phase = "TALK_KAFRA"

        # self._kafra_phase == "TALK_KAFRA"
        if storage_open or dialog_op == 0x00F2:
            self._kafra_phase = "DEPOSITING"
            self._kafra_snapshot_frozen = False
            self._kafra_action_ts = now
            return True
        if pin_requested or (dialog_op in (0x01D4, 0x023A) and pin_result != 0):
            self._pin_sent_for_current_prompt = False
            self._kafra_pin_attempts = 0
            self._kafra_phase = "SEND_PIN"
            return True

        self._set_state("KAFRA_STORAGE", kafra_aid, target_cell, substate="TALK_KAFRA")
        if not kafra_aid:
            return True

        dialog_seq = int(dialog_snapshot.get("seq") or 0)
        if not dialog_open and dialog_op == 0x00B6 and self._kafra_storage_selected:
            if dialog_seq != self._kafra_close_dialog_seq:
                close_npc = getattr(self.relay, "close_npc", None)
                ok_close = (
                    bool(close_npc(kafra_aid, seed32=self.seed32, encode=self.encode_xor))
                    if (callable(close_npc) and kafra_aid)
                    else False
                )
                ok_vk = self._post_vk_return_to_game()
                self._kafra_talk_vk_dismissed = bool(ok_vk)
                print(
                    f"[BotFarm] KAFRA 0x00B6 -> 0x0146 aid={kafra_aid} ok={ok_close} + VK_RETURN ok={ok_vk}; aguardando 0x023A",
                    flush=True,
                )
                self._kafra_action_ts = now
                if ok_close or not (callable(close_npc) and kafra_aid):
                    self._kafra_close_dialog_seq = dialog_seq
                    self._kafra_close_dialog_ts = now
                    self._pin_sent_for_current_prompt = False
                    self._kafra_pin_attempts = 0
                    self._kafra_storage_selected = False
                    self._kafra_phase = "SEND_PIN"
                    with self.world.lock:
                        self.world.storage_pin_result = None
            return True

        if (now - self._kafra_action_ts) < 1.5:
            return True

        dialog_text = str(dialog_snapshot.get("text") or "").lower()
        if dialog_open and "primeiro termine esse processo" in dialog_text:
            close_npc = getattr(self.relay, "close_npc", None)
            if callable(close_npc):
                ok = bool(close_npc(kafra_aid, seed32=self.seed32, encode=self.encode_xor))
                print(f"[BotFarm] KAFRA 0x0146 (processo anterior) aid={kafra_aid} ok={ok}", flush=True)
                self._kafra_action_ts = now
            return True

        if not dialog_open:
            contact_fn = getattr(self.relay, "contact_npc", None)
            if callable(contact_fn):
                ok = bool(contact_fn(kafra_aid, 1, seed32=self.seed32, encode=self.encode_xor))
                print(f"[BotFarm] KAFRA 0x0090 aid={kafra_aid} ok={ok}", flush=True)
                self._kafra_action_ts = now
                if ok:
                    self._kafra_contact_aid = kafra_aid
                    self._kafra_contact_ts = now
        elif dialog_op == 0x00B5:
            next_fn = getattr(self.relay, "npc_next", None)
            if callable(next_fn):
                ok = bool(next_fn(kafra_aid, seed32=self.seed32, encode=self.encode_xor))
                print(f"[BotFarm] KAFRA 0x00B9 aid={kafra_aid} ok={ok}", flush=True)
                self._kafra_action_ts = now
        elif dialog_op == 0x00B7:
            menu_fn = getattr(self.relay, "npc_menu", None)
            if callable(menu_fn):
                options = list(dialog_snapshot.get("options") or [])
                raw_options = list(dialog_snapshot.get("raw_options") or [])
                slot_tokens = {1: "iWe0AQ", 2: "ime0AQ", 3: "i2e0AQ"}
                storage_indices: list[int] = []
                for idx, opt in enumerate(options):
                    opt_clean = re.sub(r"^[\x00-\x1f]+", "", str(opt or "")).strip().lower()
                    raw_tok = raw_options[idx] if idx < len(raw_options) else ""
                    if "cancelar" in opt_clean or raw_tok == "1Wa0AQ":
                        continue
                    if raw_tok in slot_tokens.values() or re.search(r"\b(?:armaz[eé]m|storage)\s*[123]\b", opt_clean):
                        storage_indices.append(idx)

                choice = 0xFF
                is_storage_slot_menu = bool(storage_indices)
                if is_storage_slot_menu:
                    pref = self.kafra_storage_number if self.kafra_storage_number in slot_tokens else 3
                    pref_tok = slot_tokens[pref]
                    chosen_idx = storage_indices[-1]
                    for idx in storage_indices:
                        opt_clean = re.sub(r"^[\x00-\x1f]+", "", str(options[idx] or "")).strip().lower()
                        raw_tok = raw_options[idx] if idx < len(raw_options) else ""
                        if raw_tok == pref_tok or re.search(rf"\b(?:armaz[eé]m|storage)\s*{pref}\b", opt_clean):
                            chosen_idx = idx
                            break
                    choice = chosen_idx + 1
                else:
                    all_opts = options or raw_options
                    for idx, opt in enumerate(all_opts):
                        opt_clean = re.sub(r"^[\x00-\x1f]+", "", str(opt or "")).strip().lower()
                        if "armaz" in opt_clean or "storage" in opt_clean:
                            choice = idx + 1
                            break
                    cutin_name = str(dialog_snapshot.get("cutin") or "").lower()
                    is_kafra_ctx = bool(kafra_aid) or cutin_name.startswith("kafra")
                    if choice == 0xFF and is_kafra_ctx and len(all_opts) >= 2:
                        choice = 2
                        print(f"[BotFarm] KAFRA 0x00B7 fallback estrutural -> choice=2 (options={all_opts})", flush=True)

                if choice == 0xFF:
                    self._kafra_cancel_count += 1
                else:
                    self._kafra_cancel_count = 0

                ok = bool(menu_fn(kafra_aid, choice, seed32=self.seed32, encode=self.encode_xor))
                if ok and choice != 0xFF:
                    self._kafra_storage_selected = True
                print(f"[BotFarm] KAFRA 0x00B8 choice={choice} options={options} aid={kafra_aid} ok={ok}", flush=True)
                self._kafra_action_ts = now

                if choice == 0xFF and self._kafra_cancel_count >= 2:
                    print("[BotFarm] KAFRA abortada: choice=255 consecutivo (evitando loop infinito).", flush=True)
                    close_npc = getattr(self.relay, "close_npc", None)
                    if callable(close_npc) and kafra_aid:
                        close_npc(kafra_aid, seed32=self.seed32, encode=self.encode_xor)
                    return self._abort_kafra("Erro Kafra: menu não reconhecido (choice=255)", cooldown_s=15.0)
        return True

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            now = time.monotonic()
            if now < self._inject_backoff_until:
                self._stop_event.wait(min(0.25, self._inject_backoff_until - now))
                continue
            try:
                self.step()
                self._inject_fail_count = 0
            except Exception as exc:
                self._inject_fail_count += 1
                self._inject_backoff_until = time.monotonic() + 3.0
                print(
                    f"[BotFarm] Erro no ciclo ({self._inject_fail_count}/3, backoff 3.0s): {exc}",
                    flush=True,
                )
                if self._inject_fail_count >= 3:
                    reason = f"Pausado: 3 falhas consecutivas na injecao ({type(exc).__name__})"
                    with self._lock:
                        self.mode = BotMode.IDLE
                        self.substate = "IDLE"
                        self.state = "IDLE"
                        self._pause_reason = reason
                        self.last_status_msg = reason
                    print(f"[BotFarm] {reason}", flush=True)
            is_ready_fn = getattr(self.relay, "is_checksum_ready", None)
            wait_s = 0.20 if (callable(is_ready_fn) and not is_ready_fn()) else 0.10
            self._stop_event.wait(wait_s)

    def step(self) -> None:
        relay_epoch = int(getattr(self.relay, "session_epoch", 0) or 0)
        if relay_epoch != self._last_session_epoch:
            self._last_session_epoch = relay_epoch
            self.reset_session(f"session_epoch={relay_epoch}")
        with self._lock:
            has_manual_nav = self._nav_goal is not None or self._travel_goal is not None
        if self.mode == BotMode.IDLE and not has_manual_nav and not self._kafra_active and not self._returning_to_map:
            self._set_state("IDLE", substate="IDLE")
            return
        if not self.relay.has_stream():
            self._set_state("IDLE")
            return
        is_ready_fn = getattr(self.relay, "is_checksum_ready", None)
        if callable(is_ready_fn) and not is_ready_fn():
            warmup_fn = getattr(self.relay, "warmup_checksum_async", None)
            if callable(warmup_fn):
                warmup_fn()
            self._set_state("IDLE")
            return
        if self._is_map_loading():
            self._was_map_loading = True
            self._pending_post_teleport_reset = True
            self._reset_portal_entry_watchdog()
            with self._lock:
                self._target_mob_id = None
                self._target_drop_id = None
                self._patrol_goal = None
                self._current_path = []
                self._current_target_cell = None
            self._set_state("IDLE")
            return

        just_loaded = self._was_map_loading
        self._was_map_loading = False
        now = time.monotonic()
        if getattr(self.relay, "is_disconnected", lambda: False)():
            if not self._disconnect_logged:
                self._disconnect_logged = True
                print("[BotFarm] Socket do Ragexe.exe desconectado — pausando BotFarmController.", flush=True)
            self.mode = BotMode.IDLE
            self._set_state("IDLE", substate="IDLE", status_msg="Desconectado do Ragexe.exe")
            return
        self._disconnect_logged = False
        if just_loaded:
            self._pending_post_teleport_reset = True
            self._teleport_grace_until = max(self._teleport_grace_until, now + 0.85)
            self._post_teleport_grace_until = max(self._post_teleport_grace_until, self._teleport_grace_until)
        if self.world is not None:
            warp_ts = float(getattr(self.world, "last_map_warp_ts", 0.0) or 0.0)
            ready_ts = float(getattr(self.world, "last_map_ready_ts", 0.0) or 0.0)
            if warp_ts > self._last_seen_map_warp_ts or ready_ts > self._last_seen_map_ready_ts:
                self._last_seen_map_warp_ts = max(self._last_seen_map_warp_ts, warp_ts)
                self._last_seen_map_ready_ts = max(self._last_seen_map_ready_ts, ready_ts)
                self._pending_post_teleport_reset = True
                self._teleport_grace_until = max(self._teleport_grace_until, now + 0.85)
                self._post_teleport_grace_until = max(self._post_teleport_grace_until, self._teleport_grace_until)
        if self._in_post_teleport_grace(now):
            if self._teleport_grace_until > self._teleport_grace_logged_until:
                self._teleport_grace_logged_until = self._teleport_grace_until
                print("[BotFarm] TELEPORT_GRACE aguardando 0.85s pós-mapa...", flush=True)
            self._set_state("TELEPORT_GRACE")
            return
        try:
            resolved_aid = int(
                getattr(self.world, "player_aid", None)
                or getattr(self.world, "player_id", None)
                or getattr(self.world, "account_id", None)
                or 0
            )
            if resolved_aid:
                self.relay.player_aid = resolved_aid
        except Exception:
            pass
        map_id, player, entities = self.world.snapshot()
        if (not map_id or just_loaded or self._pending_post_teleport_reset) and self.map_resolver is not None:
            try:
                resolved = self.map_resolver()
            except Exception:
                resolved = None
            if resolved:
                if not map_id:
                    map_id = resolved
                    try:
                        self.world.map = resolved
                        self.world.current_map = f"{resolved}.gat"
                    except Exception:
                        pass
                self.fallback_map = resolved
        if map_id:
            if just_loaded or self._pending_post_teleport_reset or (self._last_map is not None and map_id != self._last_map):
                self._pending_post_teleport_reset = False
                self.reset_map(map_id)
                map_id, player, entities = self.world.snapshot()
            else:
                self._last_map = map_id
        elif self._pending_post_teleport_reset:
            self._pending_post_teleport_reset = False
            self.reset_map(None)
            map_id, player, entities = self.world.snapshot()

        last_warp_ts = float(getattr(self.world, "last_map_warp_ts", 0.0) or 0.0)
        warped_after_death = self._death_ts > 0.0 and last_warp_ts > self._death_ts
        player_is_dead_flag = bool(getattr(self.world, "player_is_dead", False))
        hp_val = int(getattr(self.world, "player_hp", 1) or 0)
        max_hp_val = int(getattr(self.world, "player_max_hp", 0) or 0)
        dead = player_is_dead_flag or (not warped_after_death and hp_val <= 0 and max_hp_val > 0)
        if dead:
            if not self.is_dead:
                self.is_dead = True
                self._is_resting = False
                self._death_ts = now
                self._respawn_sent_ts = 0.0
                self._respawn_delay_s = random.uniform(1.5, 3.0)
                if not self._returning_to_map:
                    death_map = getattr(self.world, "last_death_map", None) or map_id or self._last_map or self.fallback_map
                    if death_map:
                        self.last_farm_map = str(death_map)
                with self._lock:
                    self._target_mob_id = None
                    self._target_drop_id = None
                    self._patrol_goal = None
                    self._current_path = []
                    self._current_target_cell = None
                    self._nav_goal = None
                print(f"[BotFarm] Morte detectada em {self.last_farm_map}; ações bloqueadas.", flush=True)
            self._set_state("DEAD")
            if (
                self.auto_respawn
                and (now - self._death_ts) >= self._respawn_delay_s
                and (self._respawn_sent_ts <= self._death_ts or (now - self._respawn_sent_ts) >= 5.0)
            ):
                respawn_fn = getattr(self.relay, "respawn", None)
                if callable(respawn_fn):
                    self._respawn_sent_ts = now
                    ok = bool(respawn_fn(0, seed32=self.seed32, encode=self.encode_xor))
                    print(f"[BotFarm] RESPAWN -> 0x00B2 ok={ok}", flush=True)
            return

        if self.is_dead:
            self.is_dead = False
            self._is_resting = False
            self._respawn_sent_ts = 0.0
            with self._lock:
                self._target_mob_id = None
                self._target_drop_id = None
                self._patrol_goal = None
                self._current_path = []
                self._current_target_cell = None
            if (
                self.auto_return_map
                and self.last_farm_map
                and map_id
                and _norm_map_group(map_id) != _norm_map_group(self.last_farm_map)
            ):
                self._pre_return_mode = "FARM" if self.mode in ("FARM", "RETURNING") else "IDLE"
                self._returning_to_map = True
                self._return_kafra_failed = False
                self._return_kafra_plan = None
                self._return_kafra_retries = 0
                self._return_kafra_contact_ts = 0.0
                self.mode = "RETURNING"
                print(f"[BotFarm] Renascido em {map_id}; retornando para {self.last_farm_map}.", flush=True)
            else:
                self._set_state("IDLE")

        gat = self._get_gat(map_id)
        if player is None:
            self._set_state("IDLE")
            return

        px, py = player.cell()
        if px < 0 or py < 0:
            self._set_state("IDLE")
            return
        player_cell = (int(round(px)), int(round(py)))
        prev_tick_cell = self._last_tick_player_cell
        self._last_tick_player_cell = player_cell
        if (
            bool(getattr(player, "is_moving", False))
            or (prev_tick_cell is not None and prev_tick_cell != player_cell)
            or (self._last_walk_ts > 0.0 and (now - self._last_walk_ts) < 0.40)
        ):
            self._last_move_seen_ts = now
        elif self._last_move_seen_ts <= 0.0:
            self._last_move_seen_ts = now
        if self._is_player_sitting():
            self._sit_pending_until = 0.0
        if prev_tick_cell is not None and self._cheb_dist(prev_tick_cell, player_cell) > 12:
            self._teleport_grace_until = max(self._teleport_grace_until, now + 0.85)
            self._post_teleport_grace_until = max(self._post_teleport_grace_until, self._teleport_grace_until)
            if self._teleport_grace_until > self._teleport_grace_logged_until:
                self._teleport_grace_logged_until = self._teleport_grace_until
                print(
                    f"[BotFarm] TELEPORT_GRACE salto instantâneo {prev_tick_cell}->{player_cell} (>12 células)...",
                    flush=True,
                )
            self._set_state("TELEPORT_GRACE")
            return
        self._visited_cells[player_cell] = now
        if len(self._visited_cells) > 2048:
            cutoff = now - 600.0
            self._visited_cells = {k: v for k, v in self._visited_cells.items() if v >= cutoff}
        self._update_visited_sectors(player_cell, gat, map_id, now)

        # Manual Click Override: só cancela nav/explore ativo uma vez quando ocorre clique manual real (0x035F/0x0437/0x00A7)
        cur_native_act_seq = int(getattr(self.relay, "_native_action_seq", 0) or 0)
        if cur_native_act_seq != self._last_seen_native_action_seq:
            self._last_seen_native_action_seq = cur_native_act_seq
            with self._lock:
                had_nav_or_exp = self._nav_goal is not None or self._patrol_goal is not None
                if had_nav_or_exp:
                    self._nav_goal = None
                    self._patrol_goal = None
                    self._patrol_cached_path = None
                    self._current_path = []
                    self._current_target_cell = None
                if self.mode == BotMode.GOTO:
                    self.mode = BotMode.IDLE
                    self.substate = "IDLE"
                    self.state = "IDLE"
                    self._previous_mode = None
                    self.last_status_msg = "Deslocamento cancelado (clique manual)"

        is_waypoint_patrol = self.nav_mode == "WAYPOINT_PATROL"
        # EXPLORE reavalia o destino pelo progresso da caminhada, independentemente do ACK.
        last_move_pkt = float(getattr(self.world, "last_player_move_pkt_time", 0.0) or 0.0)
        if self._walk_ack_pending_ts > 0.0:
            if last_move_pkt >= self._walk_ack_pending_ts:
                self._walk_ack_pending_ts = 0.0
            elif (now - self._walk_ack_pending_ts) >= 0.65:
                if is_waypoint_patrol:
                    if self._walk_ack_waypoint is not None:
                        self._patrol_blocked_goals[self._walk_ack_waypoint] = now + 60.0
                    if self._patrol_goal is not None:
                        self._patrol_blocked_goals[self._patrol_goal] = now + 60.0
                    self._patrol_goal = None
                    self._patrol_cached_path = None
                    with self._lock:
                        self._current_path = []
                self._walk_ack_pending_ts = 0.0
                self._walk_progress_since = 0.0
        if self._walk_progress_since > 0.0:
            if self._walk_progress_start_cell is not None and self._cheb_dist(player_cell, self._walk_progress_start_cell) >= 2:
                self._walk_progress_since = 0.0
            elif (
                is_waypoint_patrol
                and (now - self._walk_progress_since) >= 2.0
                and self._patrol_goal is not None
                and self.state in ("EXPLORE", "PATROL")
            ):
                if self._walk_ack_waypoint is not None:
                    self._patrol_blocked_goals[self._walk_ack_waypoint] = now + 60.0
                self._patrol_blocked_goals[self._patrol_goal] = now + 60.0
                self._patrol_goal = None
                self._patrol_cached_path = None
                with self._lock:
                    self._current_path = []
                self._walk_progress_since = 0.0

        self._ignored_until = {eid: ts for eid, ts in self._ignored_until.items() if ts > now}

        mobs: list[tuple[float, int, tuple[int, int]]] = []
        drops: list[tuple[float, int, tuple[int, int]]] = []
        known_portals = self._get_known_portals(map_id, entities)
        portal_blocked = self._build_portal_blocked(player_cell, known_portals, radius=5)
        is_normal_farm = not (
            self.mode == "KAFRA"
            or self._kafra_active
            or self._travel_goal is not None
            or self._nav_goal is not None
            or self._returning_to_map
            or self._flee_goal is not None
        )
        danger_mvp_mob: tuple[float, int, tuple[int, int]] | None = None
        player_base_lv = int(getattr(self.world, "base_level", 1) or getattr(self.world, "player_level", 1) or 1)
        mob_catalog = None
        if self.flee_mvp_enabled:
            try:
                from rathena_terrain import get_mob_catalog
                mob_catalog = get_mob_catalog().get("by_id", {})
            except Exception:
                mob_catalog = {}
        mvp_boss_ids = {
            1038, 1039, 1046, 1059, 1086, 1087, 1088, 1089, 1090, 1091, 1092, 1093, 1096,
            1112, 1115, 1120, 1147, 1150, 1157, 1159, 1190, 1251, 1252, 1272, 1283, 1288,
            1289, 1295, 1302, 1307, 1312, 1373, 1388, 1389, 1399, 1418, 1492, 1511, 1582,
            1583, 1623, 1630, 1646, 1647, 1648, 1649, 1650, 1651, 1658, 1685, 1688, 1708,
            1719, 1734, 1751, 1768, 1779, 1785, 1832, 1871, 1874, 1885, 1916, 1917, 1929,
            1956, 1957, 2022, 2068, 2087, 2131, 2156, 2165, 2202, 2251, 2253, 2255,
        }
        for (_kind, eid), ent in entities:
            ex, ey = ent.track.cell()
            ecell = (int(round(ex)), int(round(ey)))
            if ent.kind == "warp" or getattr(ent, "is_portal", False):
                continue
            if eid in self._ignored_until:
                continue
            dist = math.hypot(ecell[0] - player_cell[0], ecell[1] - player_cell[1])
            if ent.kind == "drop" and dist <= self.loot_radius:
                if is_normal_farm and self._is_near_portal(ecell, known_portals, radius=5):
                    continue
                owner_aid = getattr(ent, "owner_aid", None)
                known_other = (
                    owner_aid is not None
                    and owner_aid >= 100000
                    and not self.world.is_self_entity(owner_aid)
                    and self.world.entity("player", owner_aid) is not None
                )
                if getattr(ent, "suspected_other_owner", False) or known_other:
                    continue
                item_cat = int(getattr(ent, "catalog_id", 0) or 0)
                if item_cat in self.drop_blacklist:
                    continue
                if (self.drop_filter_mode == "Whitelist" or (self.drop_filter_mode == "Todos" and self.drop_whitelist)) and item_cat not in self.drop_whitelist:
                    continue
                tier = self._drop_tier(ent)
                if tier == 3:
                    continue
                drops.append((0 if tier == 1 else 1, dist, eid, ecell))
            elif (
                ent.kind == "mob"
                and ent.objecttype not in (0, 7, 8, 9, 10)
                and (
                    (
                        int(getattr(ent, "catalog_id", 0) or 0) >= 1000
                        and not (45 <= int(getattr(ent, "catalog_id", 0) or 0) <= 999)
                    )
                    or is_named_event_mob(
                        getattr(self.world, "entity_names", {}).get(eid)
                        or getattr(ent, "name", "")
                    )
                )
                and (
                    ent.objecttype in (5, 0x0D, 0x0E)
                    or is_named_event_mob(
                        getattr(self.world, "entity_names", {}).get(eid)
                        or getattr(ent, "name", "")
                    )
                    or (
                        eid < 100000
                        and (
                            1000 <= int(getattr(ent, "catalog_id", 0) or 0) <= 3999
                            or int(getattr(ent, "catalog_id", 0) or 0) >= 10000
                        )
                    )
                )
                and (dist <= self.vision_radius or self._cheb_dist(player_cell, ecell) <= 14)
            ):
                mob_cat = int(getattr(ent, "catalog_id", 0) or 0)
                if self.flee_mvp_enabled and getattr(ent, "objecttype", None) == 5 and dist <= 14.0 and mob_cat >= 1000:
                    cat_entry = (mob_catalog or {}).get(mob_cat, {})
                    is_mvp = bool(cat_entry.get("mvp") or mob_cat in mvp_boss_ids)
                    if is_mvp:
                        mob_name = str(cat_entry.get("name") or getattr(ent, "name", "") or f"Mob#{mob_cat}")
                        if danger_mvp_mob is None or dist < danger_mvp_mob[0]:
                            danger_mvp_mob = (dist, eid, ecell, mob_cat, mob_name)
                        continue
                if self.anti_ks_enabled and eid != self._target_mob_id:
                    if float(getattr(ent, "engaged_by_other_until", 0.0) or 0.0) > now:
                        continue
                if mob_cat in self.mob_blacklist:
                    continue
                if (self.mob_filter_mode == "Whitelist" or (self.mob_filter_mode == "Todos" and self.mob_whitelist)) and mob_cat not in self.mob_whitelist:
                    continue
                if is_normal_farm and self._is_near_portal(ecell, known_portals, radius=5):
                    continue
                mobs.append((dist, eid, ecell))

        drops.sort(key=lambda item: (item[0], item[1]))
        drops = [(item[1], item[2], item[3]) for item in drops]
        attacker_gid = getattr(self.world, "last_player_attacker_gid", None)
        aggro_ts = float(getattr(self.world, "last_player_aggro_ts", 0.0) or 0.0)
        if attacker_gid is not None and (now - aggro_ts) <= 4.0:
            mobs.sort(key=lambda item: (0 if item[1] == attacker_gid else 1, item[0]))
        else:
            mobs.sort(key=lambda item: item[0])

        # 0A) RETURN_MAP (retorno ao last_farm_map após respawn ou auto-Kafra de FARM)
        return_target = self._kafra_return_map or self.last_farm_map
        if self._returning_to_map and return_target and map_id:
            if _norm_map(map_id) == _norm_map(return_target) or _norm_map_group(map_id) == _norm_map_group(return_target):
                self._returning_to_map = False
                self._kafra_return_map = None
                self._return_kafra_plan = None
                self._return_kafra_failed = False
                self.mode = self._pre_return_mode if self._pre_return_mode in (BotMode.FARM, BotMode.IDLE) else BotMode.FARM
                self.substate = "WALKING" if self.mode == BotMode.FARM else "IDLE"
                self.last_status_msg = f"Chegou em {map_id}"
                print(f"[BotFarm] Chegou ao mapa de farm {map_id}; retomando {self.mode}.", flush=True)
            else:
                self.mode = BotMode.FARM if self._pre_return_mode == BotMode.FARM else BotMode.GOTO
                self.substate = "TRAVEL_PORTAL"
                with self.world.lock:
                    discovered_kafras = dict(getattr(self.world, "kafras_discovered", {}) or {})
                plan = self._plan_smart_return(map_id, return_target, player_cell, gat, discovered_kafras)
                if plan is not None:
                    kind_p, data_p = plan
                    if kind_p == "KAFRA_TELEPORT":
                        if self._execute_return_kafra_teleport(
                            map_id, return_target, data_p, player, player_cell, entities, gat, portal_blocked, now
                        ):
                            return
                        # Fallback para caminhada se Kafra falhou
                        plan = self._plan_smart_return(map_id, return_target, player_cell, gat, discovered_kafras)
                        if plan is not None and plan[0] == "WALK":
                            data_p = plan[1]
                        else:
                            plan = None
                    if plan is not None and plan[0] == "WALK":
                        _m_from, _m_to, port_x, port_y = data_p
                        self._step_towards_portal(
                            "RETURNING", (int(port_x), int(port_y)),
                            player, player_cell, entities, gat, portal_blocked, now,
                        )
                        return

        # 0) NAV_GOAL (ex.: Clique no Minimapa -> modo GOTO puro até chegar -> IDLE)
        with self._lock:
            nav_goal = self._nav_goal
        if nav_goal is not None:
            ng_map, ng_x, ng_y = nav_goal
            norm_map = str(map_id or "").lower().removesuffix(".gat").removesuffix(".rsw")
            if ng_map != norm_map:
                with self._lock:
                    self._nav_goal = None
                    self._current_path = []
                    self._current_target_cell = None
                    self._previous_mode = None
                    self.mode = BotMode.IDLE
                self._set_state("IDLE", substate="IDLE", status_msg="Deslocamento cancelado (mudança de mapa)")
            else:
                raw_goal = (int(ng_x), int(ng_y))
                goal = self._snap_walkable(gat, raw_goal, portal_blocked, max_radius=5) or raw_goal
                if self._cheb_dist(player_cell, goal) <= 1:
                    with self._lock:
                        self._nav_goal = None
                        self._current_path = []
                        self._current_target_cell = None
                        self._previous_mode = None
                        self.mode = BotMode.IDLE
                    cancel_fn = getattr(self.relay, "cancel_pending_injects", None)
                    if callable(cancel_fn):
                        cancel_fn()
                    self._set_state("IDLE", substate="IDLE", status_msg=f"Destino ({goal[0]}, {goal[1]}) alcançado")
                    return
                else:
                    self.mode = BotMode.GOTO
                    path = (
                        gat.find_path(
                            player_cell, goal,
                            blocked_cells=portal_blocked, goal_radius=1, prefer_clearance=True,
                            max_iterations=max(7000, gat.width * gat.height),
                        )
                        if gat is not None
                        else [player_cell, goal]
                    )
                    if not path or len(path) <= 1:
                        with self._lock:
                            self._nav_goal = None
                            self._current_path = []
                            self._current_target_cell = None
                            self._previous_mode = None
                            self.mode = BotMode.IDLE
                        self._set_state("IDLE", substate="IDLE", status_msg=f"Erro GOTO: sem rota até ({goal[0]}, {goal[1]})")
                    else:
                        with self._lock:
                            self._current_path = path
                        self._set_state("NAVIGATING", None, goal, substate="WALKING", status_msg=f"Deslocando para ({goal[0]}, {goal[1]})")
                        if self._can_send_cmd(now):
                            nxt = self._next_step_from_path(path, player_cell, gat)
                            if self._should_send_walk(player_cell, nxt, player, now, min_reissue_s=1.8):
                                self._send_walk(nxt[0], nxt[1], now)
                        return

        # 0A-2) TRAVEL_GOAL (roteador multi-mapa via HUD Movimento/Rota ou Mapa-Múndi)
        with self._lock:
            travel_goal = self._travel_goal
        if travel_goal is not None and self.map_route_fn is not None and map_id:
            t_map, t_mode = travel_goal
            norm_cur = _norm_map_group(map_id)
            if norm_cur == _norm_map_group(t_map):
                with self._lock:
                    self._travel_goal = None
                    self._current_path = []
                if t_mode == "farm":
                    self.mode = BotMode.FARM
                    self.combat_enabled = True
                    self.last_farm_map = map_id
                    self._set_state("PATROL", substate="WALKING", status_msg=f"Chegou em {map_id}; iniciando farm")
                else:
                    self.mode = BotMode.IDLE
                    self._set_state("IDLE", substate="IDLE", status_msg=f"Destino {map_id} alcançado")
                    return
            else:
                self.mode = BotMode.FARM if t_mode == "farm" else BotMode.GOTO
                route = self.map_route_fn(map_id, t_map)
                if not route:
                    with self._lock:
                        self._travel_goal = None
                        self.mode = BotMode.IDLE
                    self._set_state("IDLE", substate="IDLE", status_msg=f"Erro viagem: sem rota até {t_map}")
                else:
                    _m_from, _m_to, port_x, port_y = route[0]
                    self.substate = "TRAVEL_PORTAL"
                    self.last_status_msg = f"Viajando para {t_map} (via {_m_to})"
                    if self._step_towards_portal(
                        "RETURNING", (int(port_x), int(port_y)),
                        player, player_cell, entities, gat, portal_blocked, now,
                    ):
                        return

        if self.mode == BotMode.IDLE and not self._kafra_active:
            self._set_state("IDLE", substate="IDLE")
            return

        if self.mode == BotMode.KAFRA:
            if not self._kafra_active:
                self.mode = BotMode.IDLE
                self._set_state("IDLE", substate="IDLE")
                return
            self._run_kafra_storage(map_id, player, player_cell, entities, gat, portal_blocked, now)
            return

        # 0B) FLEE (prioridade absoluta, só pega Tier 1) e REST (sentar para recuperar HP/SP)
        hp_val = int(getattr(self.world, "player_hp", 0) or 0)
        hp_max = int(getattr(self.world, "player_max_hp", 0) or 0)
        sp_val = int(getattr(self.world, "player_sp", 0) or 0)
        sp_max = int(getattr(self.world, "player_max_sp", 0) or 0)
        hp_pct = (100.0 * hp_val / hp_max) if hp_max > 0 else 100.0
        sp_pct = (100.0 * sp_val / sp_max) if sp_max > 0 else 100.0
        mob_within_6 = any(d <= 6.0 for d, _, _ in mobs)
        adjacent_threat = any(d <= 3.0 for d, _, _ in mobs) or (
            attacker_gid is not None and (now - aggro_ts) <= 2.5
        )

        if self.flee_mvp_enabled and danger_mvp_mob is not None:
            mvp_dist, mvp_eid, mvp_cell, mvp_job_id, mvp_name = danger_mvp_mob
            if self._is_resting:
                self._is_resting = False
                self._send_stand(now, force=True)
            if (
                self.flee_action in ("fly_wing", "teleport_skill")
                and not self._in_post_teleport_grace(now)
                and (now - self._last_flee_escape_ts) >= 2.0
            ):
                my_aid = getattr(self.world, "player_aid", None) or getattr(self.world, "account_id", None)
                escaped = False
                if self.flee_action == "fly_wing":
                    use_fn = getattr(self.relay, "use_item", None)
                    if callable(use_fn):
                        with self.world.lock:
                            inv_snap = dict(getattr(self.world, "inventory", {}) or {})
                        for inv_idx, item in inv_snap.items():
                            nid = int(item[0])
                            iname = (self.item_name_fn(nid) if self.item_name_fn is not None else "").lower()
                            if nid == 601 or "asa de mosca" in iname or "fly wing" in iname:
                                escaped = bool(use_fn(int(inv_idx), my_aid, seed32=self.seed32, encode=self.encode_xor))
                                print(
                                    f"[BotFarm] FLEE MVP (job_id={mvp_job_id}, nome={mvp_name}, dist={mvp_dist:.1f}) "
                                    f"-> Asa de Mosca idx={inv_idx} ok={escaped}",
                                    flush=True,
                                )
                                break
                elif self.flee_action == "teleport_skill":
                    sk_fn = getattr(self.relay, "send_skill_target", None)
                    if callable(sk_fn) and my_aid:
                        escaped = bool(sk_fn(26, 1, int(my_aid), seed32=self.seed32, encode=self.encode_xor))
                        print(
                            f"[BotFarm] FLEE MVP (job_id={mvp_job_id}, nome={mvp_name}, dist={mvp_dist:.1f}) "
                            f"-> Teleporte(26) ok={escaped}",
                            flush=True,
                        )
                if escaped:
                    self._last_flee_escape_ts = now
                    self._teleport_pending_until = max(self._teleport_pending_until, now + 2.5)
                    self._set_state("FLEE", mvp_eid, mvp_cell)
                    return
            self._flee_until = max(self._flee_until, now + 2.5)
            mobs.insert(0, (mvp_dist, mvp_eid, mvp_cell))

        if self.survival_enabled and hp_max > 0 and (hp_pct <= self.hp_flee_pct or now < self._flee_until):
            self._target_mob_id = None
            self._patrol_goal = None
            # Em FLEE, ignora drops que não sejam Tier 1
            if self.loot_enabled and drops:
                t1_drops = []
                for d_dist, d_id, d_cell in drops:
                    ent_d = self.world.entity("drop", d_id)
                    if self._drop_tier(ent_d) == 1:
                        t1_drops.append((d_dist, d_id, d_cell))
                if t1_drops:
                    _dd, d_id, d_cell = t1_drops[0]
                    if self._cheb_dist(player_cell, d_cell) <= 1 and (
                        d_id != self._last_pickup_id or (now - self._last_pickup_ts) >= 0.7
                    ):
                        self._send_pickup(d_id, now)
                        return

            mob_lt_10 = any(d < 10.0 for d, _, _ in mobs)
            mob_lt_12 = any(d < 12.0 for d, _, _ in mobs)
            last_dmg_ts = float(getattr(self.world, "last_player_damage_ts", 0.0) or 0.0)
            no_recent_dmg = (now - last_dmg_ts) >= 2.0 and (attacker_gid is None or (now - aggro_ts) >= 2.0)
            safe_portal_info = self._find_safe_flee_portal(map_id, player_cell)

            if safe_portal_info is not None:
                _dest_map, portal_cell = safe_portal_info
                live_portal = self._resolve_live_portal_cell(portal_cell, entities)
                portal_dist = self._cheb_dist(player_cell, live_portal)
                if portal_dist > 18:
                    if self._is_resting:
                        if mob_lt_10 or not no_recent_dmg:
                            self._is_resting = False
                            self._send_stand(now, force=True)
                        elif hp_pct >= self.hp_resume_pct and (sp_max <= 0 or sp_pct >= self.sp_resume_pct):
                            self._is_resting = False
                            self._flee_until = 0.0
                            self._flee_goal = None
                            self._send_stand(now)
                            return
                        else:
                            with self._lock:
                                self._current_path = []
                            self._set_state("REST", None, player_cell)
                            return
                    elif not mob_lt_12 and no_recent_dmg:
                        self._is_resting = True
                        if not getattr(player, "is_sitting", False):
                            self._send_sit(now)
                        with self._lock:
                            self._current_path = []
                        self._set_state("REST", None, player_cell)
                        return

                if self._is_resting:
                    self._is_resting = False
                    self._send_stand(now, force=True)
                self._flee_until = max(self._flee_until, now + 2.0)
                self._flee_goal = live_portal
                travel_blocked = {c for c in portal_blocked if self._cheb_dist(c, live_portal) > 2}
                travel_blocked.discard(player_cell)
                travel_blocked.discard(live_portal)
                mob_penalties = self._build_mob_penalty_cells(mobs, radius=6, penalty=80.0)
                if portal_dist <= 2:
                    self._handle_portal_entry("FLEE", live_portal, player, player_cell, gat, now)
                    return
                self._reset_portal_entry_watchdog()
                path = (
                    gat.find_path(
                        player_cell, live_portal,
                        blocked_cells=travel_blocked, penalty_cells=mob_penalties,
                        goal_radius=0, prefer_clearance=False,
                    )
                    if gat is not None
                    else [player_cell, live_portal]
                )
                if not path and gat is not None:
                    path = gat.find_path(
                        player_cell, live_portal,
                        blocked_cells=travel_blocked, penalty_cells=mob_penalties,
                        goal_radius=1, prefer_clearance=False,
                    )
                if path and len(path) > 1:
                    with self._lock:
                        self._current_path = path
                    self._set_state("FLEE", None, live_portal)
                    if self._can_send_cmd(now):
                        nxt = self._next_step_from_path(path)
                        if self._should_send_walk(player_cell, nxt, player, now, min_reissue_s=0.9):
                            self._send_walk(nxt[0], nxt[1], now)
                    return

            if self._is_resting and mob_within_6:
                self._is_resting = False
                self._send_stand(now)
            if mob_within_6:
                self._flee_until = max(self._flee_until, now + 2.0)
                if self._flee_goal is None or self._cheb_dist(player_cell, self._flee_goal) <= 2:
                    self._flee_goal = self._pick_flee_cell(gat, player_cell, mobs, portal_blocked)
                if self._flee_goal is not None:
                    mob_penalties = self._build_mob_penalty_cells(mobs, radius=6, penalty=80.0)
                    path = (
                        gat.find_path(
                            player_cell, self._flee_goal,
                            blocked_cells=portal_blocked, penalty_cells=mob_penalties,
                            goal_radius=1, prefer_clearance=False,
                        )
                        if gat is not None
                        else [player_cell, self._flee_goal]
                    )
                    if path and len(path) > 1:
                        with self._lock:
                            self._current_path = path
                        self._set_state("FLEE", None, self._flee_goal)
                        if self._can_send_cmd(now):
                            nxt = self._next_step_from_path(path)
                            if self._should_send_walk(player_cell, nxt, player, now, min_reissue_s=0.9):
                                self._send_walk(nxt[0], nxt[1], now)
                        return
                self._flee_goal = None
            else:
                # Sem mob a <= 6 células: senta e entra em REST até recuperar HP/SP
                self._flee_until = 0.0
                self._flee_goal = None
                self._is_resting = True
                if not getattr(player, "is_sitting", False):
                    self._send_sit(now)
                with self._lock:
                    self._current_path = []
                self._set_state("REST", None, player_cell)
                return

        if self._is_resting:
            under_attack = attacker_gid is not None and (now - aggro_ts) <= 2.5
            threat = adjacent_threat or under_attack or (hp_max > 0 and hp_pct <= self.hp_flee_pct and mob_within_6)
            recovered = (hp_max <= 0 or hp_pct >= self.hp_resume_pct) and (sp_max <= 0 or sp_pct >= self.sp_resume_pct)
            if threat or recovered:
                sent = self._send_stand(now, force=bool(threat))
                still_sitting = bool(getattr(player, "is_sitting", False))
                if sent or not still_sitting:
                    self._is_resting = False
                    if still_sitting:
                        self._standing_wait_until = now + 0.6
                        self._set_state("STAND", None, player_cell)
                        return
                else:
                    self._set_state("REST", None, player_cell)
                    return
            else:
                if not getattr(player, "is_sitting", False):
                    self._send_sit(now)
                with self._lock:
                    self._current_path = []
                self._set_state("REST", None, player_cell)
                return
        elif getattr(player, "is_sitting", False):
            if now >= self._standing_wait_until:
                self._send_stand(now, force=False)
                self._standing_wait_until = now + 0.6
            self._set_state("STAND", None, player_cell)
            return
        elif (
            self.sit_rest_enabled
            and not self.is_dead
            and (hp_max <= 0 or hp_val > 0)
            and not adjacent_threat
            and ((hp_max > 0 and hp_pct <= self.hp_sit_pct) or (sp_max > 0 and sp_pct <= self.sp_sit_pct))
        ):
            self._is_resting = True
            self._target_mob_id = None
            self._patrol_goal = None
            self._send_sit(now)
            with self._lock:
                self._current_path = []
            self._set_state("REST", None, player_cell)
            return

        # 0C) KAFRA_STORAGE via TCP (auto-Kafra dentro de FARM retorna para FARM)
        if self.mode == BotMode.FARM and self.auto_store_kafra and not self._kafra_active:
            if now < self._kafra_no_route_until:
                pass  # cooldown ativo: não tentar Kafra ainda
            else:
                cur_weight = int(getattr(player, "weight", getattr(self.world, "player_weight", 0)) or 0)
                max_weight = int(getattr(player, "max_weight", getattr(self.world, "player_max_weight", 0)) or 0)
                weight_pct = (100.0 * cur_weight / max_weight) if max_weight > 0 else 0.0
                slots_used = int(getattr(self.world, "estimated_slots_used", 0) or 0)
                slot_thresh = max(95, int(self.kafra_slots or 95))
                over_weight = (max_weight > 0 and weight_pct >= self.kafra_weight_pct)
                over_slots = (
                    slots_used >= slot_thresh
                    or bool(getattr(self.world, "inventory_pickup_blocked", False))
                )
                over_kafra = over_weight or over_slots
                if not over_kafra:
                    self._kafra_latched = False
                elif not self._kafra_latched:
                    anti_bounce_ok = True
                    if self._last_kafra_finish_ts > 0.0 and weight_pct < 88.0 and not over_slots:
                        elapsed_since = now - self._last_kafra_finish_ts
                        min_delta = max(50, int(max_weight * 0.03)) if max_weight > 0 else 50
                        if elapsed_since < 90.0 or cur_weight < (self._post_kafra_baseline_weight + min_delta):
                            anti_bounce_ok = False
                    if anti_bounce_ok:
                        storable_count = self._count_eligible_storable_items()
                        if storable_count >= 1:
                            print(
                                f"[BotFarm] KAFRA_TRIGGER weight={cur_weight}/{max_weight} "
                                f"({weight_pct:.1f}% >= {self.kafra_weight_pct:.1f}%) "
                                f"storable_items={storable_count}",
                                flush=True,
                            )
                            self.trigger_kafra_storage(return_to_farm=True)
        if self._kafra_active:
            if self._run_kafra_storage(map_id, player, player_cell, entities, gat, portal_blocked, now):
                return

        is_ab_patrol = (self.nav_mode == "WAYPOINT_PATROL") and bool(self.patrol_ab_enabled)
        effective_loot = self.patrol_ab_loot if is_ab_patrol else self.loot_enabled
        effective_combat = self.patrol_ab_farm if is_ab_patrol else self.combat_enabled

        # 0D) ActionWatchdog: desativado em COMBAT quando dentro do attack_range;
        # fora de alcance em COMBAT só aciona destravamento se sem progresso/dano por > 4.0s.
        # Em qualquer estado COMBAT, se nenhum dano/HP drop for observado em 3.0s, blacklist 20s.
        suppress_combat_wd = False
        if self.state == "COMBAT" and self._target_mob_id is not None:
            tgt_mob_id = self._target_mob_id
            if self._action_watchdog.check_ghost_timeout(self.world, tgt_mob_id, now):
                remove_ghost_fn = getattr(self.world, "remove_ghost_entity", None)
                if callable(remove_ghost_fn):
                    remove_ghost_fn(tgt_mob_id, reason="GID fantasma (0x0437 sem resposta S->C em 1.5s)")
                self._action_watchdog.clear_target(tgt_mob_id)
                with self._lock:
                    self._target_mob_id = None
                    self._current_target_cell = None
                    self._current_path = []
                self._set_state("IDLE")
                print(
                    f"[ActionWatchdog] target={tgt_mob_id} ghost GID (zero ZC_NOTIFY_ACT*/HP_INFO em "
                    f"{self._action_watchdog.GHOST_ACK_TIMEOUT_S:.1f}s); removido do mundo e alvo limpo.",
                    flush=True,
                )
                return
            if self._action_watchdog.check_damage_timeout(self.world, tgt_mob_id, now):
                self._ignored_until[tgt_mob_id] = now + self._action_watchdog.UNREACHABLE_COOLDOWN_S
                self._action_watchdog.clear_target(tgt_mob_id)
                with self._lock:
                    self._target_mob_id = None
                    self._current_target_cell = None
                    self._current_path = []
                self._set_state("IDLE")
                print(
                    f"[ActionWatchdog] target={tgt_mob_id} sem dano/HP drop em "
                    f"{self._action_watchdog.DAMAGE_VERIFY_TIMEOUT_S:.1f}s; blacklist "
                    f"{self._action_watchdog.UNREACHABLE_COOLDOWN_S:.0f}s",
                    flush=True,
                )
                return
            else:
                ent_tgt = self.world.entity("mob", tgt_mob_id)
                if ent_tgt is not None:
                    tx_w, ty_w = ent_tgt.track.cell()
                    dist_tgt = self._cheb_dist(player_cell, (int(round(tx_w)), int(round(ty_w))))
                    if dist_tgt <= int(self.attack_range):
                        self._action_watchdog.pending_action = None
                        self._combat_no_progress_since = now
                        self._combat_last_dist = dist_tgt
                        self._combat_last_mob_id = tgt_mob_id
                        self._combat_last_cell = player_cell
                        suppress_combat_wd = True
                    else:
                        last_atk_w = float(getattr(self.world, "last_player_attack_ts", 0.0) or 0.0)
                        last_mov_w = float(getattr(self.world, "last_player_move_pkt_time", 0.0) or 0.0)
                        progressed = (
                            self._combat_last_mob_id != tgt_mob_id
                            or self._combat_last_cell != player_cell
                            or (self._combat_last_dist is not None and dist_tgt < self._combat_last_dist)
                            or last_atk_w > self._combat_no_progress_since
                            or last_mov_w > self._combat_no_progress_since
                        )
                        if progressed or self._combat_no_progress_since <= 0.0:
                            self._combat_no_progress_since = now
                        self._combat_last_dist = dist_tgt
                        self._combat_last_mob_id = tgt_mob_id
                        self._combat_last_cell = player_cell
                        if (now - self._combat_no_progress_since) <= 4.0:
                            suppress_combat_wd = True

        wd_res = None if suppress_combat_wd else self._action_watchdog.evaluate(self.world, player_cell, now)
        if wd_res is not None:
            wd_status, wd_gid = wd_res
            if wd_status == "TIMEOUT":
                wd_kind = self._action_watchdog.last_timeout_kind
                attempts = self._action_watchdog.corner_attempts.get(wd_gid, 0) + 1
                self._action_watchdog.corner_attempts[wd_gid] = attempts
                if attempts > self._action_watchdog.MAX_BYPASS_ATTEMPTS:
                    self._ignored_until[wd_gid] = now + self._action_watchdog.UNREACHABLE_COOLDOWN_S
                    self._action_watchdog.clear_target(wd_gid)
                    with self._lock:
                        if self._target_mob_id == wd_gid:
                            self._target_mob_id = None
                            self._current_target_cell = None
                            self._current_path = []
                        if self._target_drop_id == wd_gid:
                            self._target_drop_id = None
                    self._set_state("IDLE")
                    print(
                        f"[ActionWatchdog] target={wd_gid} inacessível após {self._action_watchdog.MAX_BYPASS_ATTEMPTS} "
                        f"contornos A*; cooldown {self._action_watchdog.UNREACHABLE_COOLDOWN_S:.0f}s",
                        flush=True,
                    )
                    return
                else:
                    ent_wd = self.world.entity("drop" if wd_kind == "LOOT" else "mob", wd_gid)
                    if ent_wd is not None and gat is not None:
                        t_cell = tuple(map(round, ent_wd.track.cell()))
                        r_goal = 1 if wd_kind == "LOOT" else max(1, int(self.attack_range))
                        if callable(self.corner_bypass_fn):
                            bypass_path = self.corner_bypass_fn(
                                gat, player_cell, t_cell, attack_range=r_goal, blocked_cells=portal_blocked,
                            )
                        else:
                            bypass_path = gat.find_path(
                                player_cell, t_cell, blocked_cells=portal_blocked,
                                goal_radius=r_goal, prefer_clearance=True,
                            )
                        if bypass_path and len(bypass_path) > 1:
                            nxt = self._next_step_from_path(bypass_path)
                            if nxt is not None and nxt != player_cell:
                                with self._lock:
                                    self._current_path = bypass_path
                                self._send_walk(nxt[0], nxt[1], now)
                                self._action_watchdog.corner_hold_until[wd_gid] = now + self._action_watchdog.TIMEOUT_S
                                print(
                                    f"[ActionWatchdog] timeout {self._action_watchdog.TIMEOUT_S:.1f}s ({wd_kind}) "
                                    f"target={wd_gid}; contorno A* #{attempts} -> {nxt}",
                                    flush=True,
                                )
                                return
                    self._action_watchdog.corner_hold_until[wd_gid] = now + 0.5
                    if attempts >= self._action_watchdog.MAX_BYPASS_ATTEMPTS:
                        self._ignored_until[wd_gid] = now + self._action_watchdog.UNREACHABLE_COOLDOWN_S
                        self._action_watchdog.corner_attempts.pop(wd_gid, None)
                        with self._lock:
                            if self._target_mob_id == wd_gid:
                                self._target_mob_id = None
                                self._current_target_cell = None
                                self._current_path = []
                            if self._target_drop_id == wd_gid:
                                self._target_drop_id = None
                        self._set_state("IDLE")
                        return

        # 1) LOOT (prioritário sobre novo COMBAT, exceto sob ataque direto ou HP baixo)
        under_direct_attack = (
            attacker_gid is not None
            and (now - aggro_ts) <= 2.5
            and any(mid == attacker_gid for _, mid, _ in mobs)
        )
        low_hp_threat = bool(mobs) and hp_max > 0 and hp_pct <= max(self.hp_flee_pct, self.hp_sit_pct)
        if effective_loot and drops and not (effective_combat and (under_direct_attack or low_hp_threat)):
            self._target_mob_id = None
            active_drop_ids = {d_id for _, d_id, _ in drops}
            if self._pending_loot_pickup is not None and self._pending_loot_pickup[0] not in active_drop_ids:
                self._loot_approach_retries.pop(self._pending_loot_pickup[0], None)
                self._pending_loot_pickup = None
            for _dist, drop_id, drop_cell in drops:
                if self._pending_loot_pickup is not None and self._pending_loot_pickup[0] == drop_id:
                    _p_id, sent_ts, pos_at_send, loot_pos = self._pending_loot_pickup
                    moved_closer = (
                        self._cheb_dist(player_cell, loot_pos) < self._cheb_dist(pos_at_send, loot_pos)
                        or (
                            player_cell != pos_at_send
                            and math.hypot(player_cell[0] - loot_pos[0], player_cell[1] - loot_pos[1])
                            < math.hypot(pos_at_send[0] - loot_pos[0], pos_at_send[1] - loot_pos[1]) - 0.1
                        )
                    )
                    if moved_closer:
                        self._pending_loot_pickup = None
                    elif (now - sent_ts) >= 0.55:
                        retries = self._loot_approach_retries.get(drop_id, 0) + 1
                        self._pending_loot_pickup = None
                        self._action_watchdog.clear_target(drop_id)
                        if retries > 3:
                            self._loot_approach_retries.pop(drop_id, None)
                            self._ignored_until[drop_id] = now + 20.0
                            with self._lock:
                                if self._target_drop_id == drop_id:
                                    self._target_drop_id = None
                            continue
                        self._loot_approach_retries[drop_id] = retries
                        approach_cell = self._pick_loot_approach_cell(gat, player_cell, drop_cell, portal_blocked)
                        if approach_cell is not None:
                            with self._lock:
                                self._target_drop_id = drop_id
                                self._current_path = [player_cell, approach_cell]
                            self._set_state("LOOT", drop_id, approach_cell)
                            if self._send_walk(approach_cell[0], approach_cell[1], now):
                                self._last_pickup_ts = now
                                return
                walk_drop = self._snap_walkable(gat, drop_cell, portal_blocked, max_radius=5) or drop_cell
                path = (
                    gat.find_path(
                        player_cell, walk_drop,
                        blocked_cells=portal_blocked, goal_radius=1, prefer_clearance=False,
                    )
                    if gat is not None
                    else [player_cell, walk_drop]
                )
                if not path and self._cheb_dist(player_cell, drop_cell) > 2:
                    self._ignored_until[drop_id] = now + 5.0
                    continue
                with self._lock:
                    self._target_drop_id = drop_id
                    self._current_path = path or [player_cell, walk_drop]
                self._set_state("LOOT", drop_id, drop_cell)
                if self._cheb_dist(player_cell, drop_cell) <= 2:
                    if (
                        (self._pending_loot_pickup is None or self._pending_loot_pickup[0] != drop_id)
                        and not self._action_watchdog.is_pending_or_holding(drop_id, now)
                        and (drop_id != self._last_pickup_id or (now - self._last_pickup_ts) >= 0.35)
                    ):
                        self._send_pickup(drop_id, now, loot_cell=drop_cell)
                else:
                    if not self._can_send_cmd(now):
                        return
                    nxt = self._next_step_from_path(path or [player_cell, walk_drop], player_cell, gat)
                    if self._should_send_walk(player_cell, nxt, player, now, min_reissue_s=0.6):
                        self._send_walk(nxt[0], nxt[1], now)
                return

        self._target_drop_id = None
        self._pending_loot_pickup = None

        # 1.5) BUFF SKILLS (auto-buff via 0x0438 antes de combate/patrulha)
        if effective_combat and self.auto_skills_enabled:
            my_aid = getattr(self.world, "player_aid", None) or getattr(self.world, "account_id", None)
            if self._try_cast_buff_skills(my_aid, sp_val, now):
                return

        # 2) COMBAT
        if effective_combat and mobs and not self.is_dead and (hp_max <= 0 or hp_val > 0):
            chosen: tuple[float, int, tuple[int, int], list[tuple[int, int]]] | None = None
            # Mantém o alvo atual travado enquanto vivo, visível e alcançável
            if self._target_mob_id is not None:
                for dist, mob_id, mob_cell in mobs:
                    if mob_id == self._target_mob_id:
                        walk_mob = self._snap_walkable(gat, mob_cell, portal_blocked, max_radius=5) or mob_cell
                        path = (
                            gat.find_path(
                                player_cell, walk_mob,
                                blocked_cells=portal_blocked, goal_radius=1, prefer_clearance=False,
                            )
                            if gat is not None
                            else [player_cell, walk_mob]
                        )
                        if path or self._cheb_dist(player_cell, mob_cell) <= int(self.attack_range):
                            chosen = (dist, mob_id, mob_cell, path or [player_cell, walk_mob])
                        else:
                            self._ignored_until[mob_id] = now + 5.0
                            self._target_mob_id = None
                        break
                if chosen is None:
                    self._target_mob_id = None

            if chosen is None:
                for dist, mob_id, mob_cell in mobs:
                    walk_mob = self._snap_walkable(gat, mob_cell, portal_blocked, max_radius=5) or mob_cell
                    path = (
                        gat.find_path(
                            player_cell, walk_mob,
                            blocked_cells=portal_blocked, goal_radius=1, prefer_clearance=False,
                        )
                        if gat is not None
                        else [player_cell, walk_mob]
                    )
                    if not path and self._cheb_dist(player_cell, mob_cell) > int(self.attack_range):
                        self._ignored_until[mob_id] = now + 5.0
                        continue
                    chosen = (dist, mob_id, mob_cell, path or [player_cell, walk_mob])
                    self._target_mob_id = mob_id
                    self._target_mob_since = now
                    self._last_attack_ts = 0.0
                    break

            if chosen is not None:
                _dist, mob_id, mob_cell, path = chosen
                with self._lock:
                    if not is_waypoint_patrol:
                        self._patrol_goal = None
                        self._patrol_cached_path = None
                    self._current_path = path
                self._set_state("COMBAT", mob_id, mob_cell)
                mob_cheb = self._cheb_dist(player_cell, mob_cell)
                in_attack_range = mob_cheb <= int(self.attack_range)
                dist_fail_map = getattr(self.world, "mobs_attack_dist_fail", None)
                dist_fail = dist_fail_map.get(mob_id) if isinstance(dist_fail_map, dict) else None
                recent_dist_fail = (
                    dist_fail is not None
                    and (now - float(dist_fail[0])) <= 2.5
                    and float(dist_fail[0]) >= (self._last_attack_ts - 0.15)
                )
                if recent_dist_fail and not in_attack_range:
                    if self._action_watchdog.pending_action is not None and self._action_watchdog.pending_action[1] == mob_id:
                        self._action_watchdog.pending_action = None
                    if (now - self._last_combat_walk_ts) >= 1.0 and self._can_send_cmd(now):
                        fail_goal = self._snap_walkable(
                            gat, (int(dist_fail[1]), int(dist_fail[2])), portal_blocked, max_radius=5
                        ) or (int(dist_fail[1]), int(dist_fail[2]))
                        approach_path = (
                            gat.find_path(
                                player_cell, fail_goal,
                                blocked_cells=portal_blocked, goal_radius=1, prefer_clearance=False,
                            )
                            if gat is not None
                            else [player_cell, fail_goal]
                        )
                        nxt = self._next_step_from_path(approach_path or path, player_cell, gat)
                        if nxt is not None and self._should_send_walk(player_cell, nxt, player, now, min_reissue_s=1.0):
                            if self._send_walk(nxt[0], nxt[1], now):
                                self._last_combat_walk_ts = now
                                self._last_combat_walk_cell = (int(nxt[0]), int(nxt[1]))
                                self._last_attack_ts = 0.0
                                self._action_watchdog.first_attack_send_ts[mob_id] = now
                    return
                has_los = self._has_walkable_los(gat, player_cell, mob_cell, portal_blocked)
                can_direct_engage = (mob_cheb <= 11) and has_los and not recent_dist_fail
                needs_initial_engage = mob_id != self._last_attack_mob_id or self._last_attack_ts <= 0.0
                if (in_attack_range or can_direct_engage) and needs_initial_engage:
                    # Zero-delay mob engagement: 0x0437 (action=7) até 11 células com LOS faz o servidor caminhar e atacar
                    if self.auto_skills_enabled and self._try_cast_offensive_skill(mob_id, mob_cell, player_cell, sp_val, now):
                        return
                    if self._send_attack(mob_id, now) and isinstance(dist_fail_map, dict):
                        dist_fail_map.pop(mob_id, None)
                    return
                if not self._can_send_cmd(now):
                    return
                if self.auto_skills_enabled and self._try_cast_offensive_skill(mob_id, mob_cell, player_cell, sp_val, now):
                    return
                if in_attack_range or can_direct_engage:
                    last_fb = self._last_combat_feedback_ts(mob_id)
                    since_send = now - self._last_attack_ts
                    since_fb = (now - last_fb) if last_fb > 0.0 else float("inf")
                    # Full-ASPD: nunca reenviar 0x0437 enquanto houver feedback 0x08C8/0x02E1/0x0A36 < 2.5s
                    if since_fb > 2.5 and since_send >= 2.5:
                        self._send_attack(mob_id, now)
                else:
                    # Somente usa 0x035F em COMBAT se alvo > 11 células ou obstruído por parede .gat,
                    # com cooldown mínimo de 1.0s e delta >= 4 células.
                    if (now - self._last_combat_walk_ts) >= 1.0:
                        nxt = self._next_step_from_path(path, player_cell, gat)
                        delta_ok = (
                            self._last_combat_walk_cell is None
                            or (nxt is not None and self._cheb_dist(self._last_combat_walk_cell, nxt) >= 4)
                        )
                        if delta_ok and self._should_send_walk(player_cell, nxt, player, now, min_reissue_s=1.0):
                            if self._send_walk(nxt[0], nxt[1], now):
                                self._last_combat_walk_ts = now
                                self._last_combat_walk_cell = (int(nxt[0]), int(nxt[1]))
                return

        self._target_mob_id = None

        # 3) EXPLORE_MAP (padrão) / WAYPOINT_PATROL (explícito)
        if self.is_dead or (hp_max > 0 and hp_val <= 0):
            return
        with self._lock:
            if self._nav_goal is not None:
                return
        nav_state_name = "PATROL" if is_waypoint_patrol else "EXPLORE"
        was_nav = self.state in ("EXPLORE", "PATROL")
        goal_near_portal = self._patrol_goal is not None and self._is_near_portal(
            self._patrol_goal, known_portals, radius=5,
        )
        if is_waypoint_patrol and goal_near_portal:
            self._patrol_goal = None
            self._patrol_best_dist = None
            self._patrol_progress_cell = None
            self._patrol_cached_path = None
        if self._patrol_goal is not None:
            goal_dist = self._cheb_dist(player_cell, self._patrol_goal)
            if goal_dist <= (4 if is_waypoint_patrol else 3):
                if not is_waypoint_patrol:
                    sec_size = self.PATROL_SECTOR_SIZE
                    reached_sec = (self._patrol_goal[0] // sec_size, self._patrol_goal[1] // sec_size)
                    self._last_explore_goal = self._patrol_goal
                    self._last_explore_sector = reached_sec
                    self._recent_explore_sectors[reached_sec] = now
                    if not self._recent_explore_sector_history or self._recent_explore_sector_history[-1] != reached_sec:
                        self._recent_explore_sector_history.append(reached_sec)
                        if len(self._recent_explore_sector_history) > 3:
                            self._recent_explore_sector_history = self._recent_explore_sector_history[-3:]
                    entry = self.visited_sectors.get(reached_sec)
                    if entry is None:
                        self.visited_sectors[reached_sec] = {"visit_count": 1, "last_visited_ts": now}
                    else:
                        entry["visit_count"] = int(entry["visit_count"]) + 1
                        entry["last_visited_ts"] = now
                self._patrol_goal = None
                self._patrol_best_dist = None
                self._patrol_progress_cell = None
                self._patrol_cached_path = None
            elif not was_nav:
                self._patrol_last_progress_ts = now
                self._patrol_progress_cell = player_cell
                if self._patrol_best_dist is None or goal_dist < self._patrol_best_dist:
                    self._patrol_best_dist = goal_dist
            else:
                moved_cell = self._patrol_progress_cell is None or player_cell != self._patrol_progress_cell
                reduced_dist = self._patrol_best_dist is None or goal_dist < self._patrol_best_dist
                stalled_for = now - self._patrol_last_progress_ts
                stuck_thresh = 1.2 if is_waypoint_patrol else 1.8
                stuck_after_walk = (
                    not moved_cell
                    and self._last_walk_ts > 0.0
                    and (now - self._last_walk_ts) >= stuck_thresh
                    and stalled_for >= stuck_thresh
                )
                timed_out = stuck_after_walk or (stalled_for >= 2.5 if is_waypoint_patrol else stalled_for > 4.0)
                if moved_cell or reduced_dist:
                    if reduced_dist:
                        self._patrol_best_dist = goal_dist
                    self._patrol_progress_cell = player_cell
                    self._patrol_last_progress_ts = now
                elif timed_out:
                    sec_size = self.PATROL_SECTOR_SIZE
                    goal_sec = (self._patrol_goal[0] // sec_size, self._patrol_goal[1] // sec_size)
                    self._patrol_blocked_goals[self._patrol_goal] = now + 60.0
                    self._patrol_blocked_sectors[goal_sec] = now + 60.0
                    self._patrol_goal = None
                    self._patrol_best_dist = None
                    self._patrol_progress_cell = None
                    self._patrol_cached_path = None

        if self._patrol_goal is None:
            goal_near_portal = False
            self._patrol_cached_path = None
            has_session_ab = bool(
                self.patrol_ab_enabled
                and self.patrol_ab_point_a is not None
                and self.patrol_ab_point_b is not None
                and self.patrol_ab_points
                and len(self.patrol_ab_points) == 2
            )
            if is_waypoint_patrol and has_session_ab:
                wp_list: list[tuple[int, int]] = list(self.patrol_ab_points)
                cand_wp = wp_list[self._patrol_idx % len(wp_list)]
                self._patrol_idx += 1
                self._patrol_goal = cand_wp
            elif is_waypoint_patrol and self.patrol_waypoints:
                wp_list = list(self.patrol_waypoints)
                cand_wp = wp_list[self._patrol_idx % len(wp_list)]
                self._patrol_idx += 1
                if self._cheb_dist(player_cell, cand_wp) <= 120:
                    self._patrol_goal = cand_wp
            if self._patrol_goal is None:
                explore_blocked = set(portal_blocked)
                for px_p, py_p in known_portals:
                    for dx in range(-5, 6):
                        for dy in range(-5, 6):
                            explore_blocked.add((px_p + dx, py_p + dy))
                self._patrol_goal = self._pick_explore_target(gat, player_cell, explore_blocked, now)
                if self._patrol_goal is None and gat is not None:
                    self._patrol_goal = self._pick_fallback_walkable(
                        gat, player_cell, explore_blocked, min_dist=18, max_dist=36,
                    )
                if self._patrol_goal is not None:
                    sec_size = self.PATROL_SECTOR_SIZE
                    goal_sec = (self._patrol_goal[0] // sec_size, self._patrol_goal[1] // sec_size)
                    self._last_explore_goal = self._patrol_goal
                    self._last_explore_sector = goal_sec
                    self._recent_explore_sectors[goal_sec] = now
                    if not self._recent_explore_sector_history or self._recent_explore_sector_history[-1] != goal_sec:
                        self._recent_explore_sector_history.append(goal_sec)
                        if len(self._recent_explore_sector_history) > 3:
                            self._recent_explore_sector_history = self._recent_explore_sector_history[-3:]
            if self._patrol_goal is not None:
                self._patrol_best_dist = self._cheb_dist(player_cell, self._patrol_goal)
                self._patrol_progress_cell = player_cell
                self._patrol_last_progress_ts = now

        if self._patrol_goal is not None:
            path: list[tuple[int, int]] = []
            nxt: tuple[int, int] | None = None
            if (
                not goal_near_portal
                and self._patrol_cached_path is not None
                and self._patrol_cached_path[0] == self._patrol_goal
            ):
                nxt, trimmed = self._next_patrol_step_from_path(self._patrol_cached_path[1], player_cell, gat)
                if nxt is not None and trimmed:
                    path = trimmed
                    self._patrol_cached_path = (self._patrol_goal, trimmed)
                else:
                    self._patrol_cached_path = None

            if not path and not goal_near_portal:
                raw_path = (
                    gat.find_path(
                        player_cell, self._patrol_goal,
                        blocked_cells=portal_blocked, goal_radius=1, prefer_clearance=False,
                    )
                    if gat is not None
                    else [player_cell, self._patrol_goal]
                )
                if raw_path and len(raw_path) > 1 and (gat is None or self._cheb_dist(raw_path[-1], self._patrol_goal) <= 3):
                    nxt, trimmed = self._next_patrol_step_from_path(raw_path, player_cell, gat)
                    if nxt is not None and trimmed:
                        path = trimmed
                        self._patrol_cached_path = (self._patrol_goal, trimmed)

            if not path or len(path) <= 1 or nxt is None or nxt == player_cell:
                if is_waypoint_patrol:
                    sec_size = self.PATROL_SECTOR_SIZE
                    goal_sec = (self._patrol_goal[0] // sec_size, self._patrol_goal[1] // sec_size)
                    self._patrol_blocked_goals[self._patrol_goal] = now + 60.0
                    self._patrol_blocked_sectors[goal_sec] = now + 60.0
                    self._patrol_goal = None
                    self._patrol_best_dist = None
                    self._patrol_progress_cell = None
                self._patrol_cached_path = None
                with self._lock:
                    self._current_path = []
                self._set_state(nav_state_name, None, self._patrol_goal)
                return

            with self._lock:
                self._current_path = path
            self._set_state(nav_state_name, None, self._patrol_goal)
            if not self._can_send_cmd(now):
                self._log_walk_skip("patrol_can_send_cmd_false", now)
            elif self._should_send_walk(player_cell, nxt, player, now, min_reissue_s=2.0):
                self._send_walk(nxt[0], nxt[1], now)
            else:
                self._log_walk_skip(f"patrol_should_send_walk_false(nxt={nxt}, player={player_cell})", now)
        else:
            with self._lock:
                self._current_path = []
            self._set_state(nav_state_name)

