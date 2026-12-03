"""Draw a Windows overlay from rAthena, a local JSON snapshot or a simulation.

An external JSON producer replaces the snapshot at least every 750 ms.
"""

import argparse
import atexit
import collections
import ctypes
from ctypes import wintypes
import datetime
import ipaddress
import json
import math
import os
from pathlib import Path
from subprocess import list2cmdline
import sys
import tempfile
import threading
import time
import tkinter as tk
import traceback
from threading import Event, Lock, Thread

import psutil

from bot_farm_controller import BotFarmController
from graceful_shutdown import get_shutdown_manager, install_shutdown_hooks, request_graceful_shutdown
from packet_relay import DebugPacketSniffer, PacketRelay, get_packet_relay, get_process_command_line, load_checksum_engine
from rathena_feed import (
    DEFAULT_GRF,
    DEFAULT_LENGTHS,
    RelayWorldBridge,
    TcpCaptureLog,
    World,
    capture,
    list_interfaces,
    packet_lengths,
    read_ragexe_map_name,
)
try:
    from rathena_mock import Loopback
except ImportError:
    Loopback = None
from rathena_terrain import Terrain, find_map_route, load_learned_warps
from overlay_gdi import (
    BG_KEY,
    CanvasPool,
    CameraTracker,
    DEFAULT_CLICK_METHOD,
    DEFAULT_CATALOG,
    EntityOverlayLabel,
    GameViewport,
    GdiPlusLayeredSurface,
    create_layered_overlay_window,
    INPUT,
    INPUT_MOUSE,
    MOUSEINPUT,
    OVERLAY_LABEL_GROUP_RADIUS,
    OverlayGdiMixin,
    PIN_CLICK_METHOD,
    PIN_UIPI_MESSAGE,
    SNAPSHOT_TTL,
    ScreenObject,
    Snapshot,
    WNDENUMPROC,
    _SESSION_LOG_FILE,
    _SessionLogTee,
    _get_base_dir,
    _resolve_resource,
    ensure_input_desktop,
    find_process_window,
    find_ragnarok_window,
    flat_height,
    get_app_dir,
    init_session_logging,
    kernel32,
    log_click_file,
    log_overlay_exception,
    normalize_dialog_option,
    npc_colors,
    screen_api,
    set_window_hidden,
    u32,
)
from overlay_nav import (
    HUD_BINDINGS,
    HUD_KEY_NAMES,
    InterceptionDriver,
    KAFRA_INTERACTION_RANGE,
    KAFRA_LOCATIONS,
    KAFRA_STORAGE_PORTALS,
    KafraVision,
    LiveFeed,
    OverlayNavMixin,
    SKILL_HOTKEYS,
    SKILL_HOTKEY_TO_VK,
    SKILL_MODES,
    SerialHID,
    SnapshotFeed,
    calculate_travel_route,
    clean_lua_text,
    decode_snapshot,
    find_cheapest_kafra_storage_route,
    load_filters_config,
    load_kafra_network,
    load_skills_config,
    load_world_map_regions,
    load_world_routes,
    log_click_file,
    normalize_dialog_option,
    normalize_skill_slot,
    parse_navi_command,
    read_catalogs,
    save_filters_config,
    save_skills_config,
)
from overlay_hud import OverlayHudMixin, WindowsTrayIcon


class Overlay(OverlayGdiMixin, OverlayNavMixin, OverlayHudMixin):
    def __init__(self, root, feed, names):
        self.root = root
        self.feed = feed
        self.names = names
        self.window = tk.Toplevel(root, bg=BG_KEY, highlightthickness=0, bd=0)
        self.window.withdraw()
        self.user32 = screen_api()
        overlay_hwnd = create_layered_overlay_window()
        self.handle = overlay_hwnd
        self._layered_surface = GdiPlusLayeredSurface(overlay_hwnd)
        self.canvas_pool = CanvasPool(self._layered_surface)
        # HWND_TOPMOST, SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE | SWP_FRAMECHANGED
        if not u32.SetWindowPos(overlay_hwnd, wintypes.HWND(-1), 0, 0, 0, 0, 0x0033):
            raise ctypes.WinError(ctypes.get_last_error())
        self._render_layout = (0, 0, 0, 0, False)
        self._hud_render_foreground = False
        self._hud_render_anchor = None
        self._hud_restack_render = False
        self._hud_focus_lost_since = None
        self._hud_snapshot_missing_since = None
        self._portal_boxes_draw_cache = None
        self._nav_obstacles_cache = None
        self._portal_guard_parsed_cache = None
        self._topmost_check_at = 0.0
        self.last = None
        self.last_stats = None
        self.active_nav_path = None
        self._active_nav_path = []
        self._active_nav_idx = 0
        self._active_nav_goal = None
        self._active_nav_wp_dist = float("inf")
        self._active_nav_wp_ts = 0.0
        self.active_nav_color = "#38BDF8"
        self.auto_loot = True
        self.auto_farm = True
        self.auto_patrol = False
        self._reset_survival()
        self._respawn_started = 0.0
        self._respawn_attempts = 0
        self._handled_death_ts = 0.0
        self._ignore_tier3_over_60 = tk.BooleanVar(value=False)
        self._last_decision_ts = 0.0
        self._last_viewport_pos = None
        self._last_fg_hwnd = None
        self._last_fg_result = False
        self._packet_relay = get_packet_relay()
        self._net_farm_controller = None
        self._relay_port = 22015
        self._last_relay_cmd_ts = 0.0
        self._relay_cmd_cooldown_s = 0.45
        self._game_hidden = False
        self.last_loot_click = 0.0
        self.last_farm_click = 0.0
        self.last_patrol_click_player_pos = None
        self._locked_mob_gid = None
        self._locked_farm_target_id = None
        self._in_active_combat = False
        self._farm_lock_started_at = 0.0
        self._farm_attack_ts = 0.0
        self._farm_target_missing_since = None
        self._farm_progress = None
        self._farm_route = None
        self._farm_pursuit = None
        self._farm_patrol_until = 0.0
        self.ignored_mobs = {}
        self._loot_attempts = {}
        self._farm_seen_attack_ts = 0.0
        self._farm_attack_action = None
        self._farm_retry_at = 0.0
        self._farm_range = 1.0
        self._farm_range_hit_ts = 0.0
        self._farm_reachability_check = None
        self.locked_combat_mob_gid = None
        self._locked_drop_gid = None
        self._drop_lock_until = 0.0
        self.current_patrol_path = []
        self.patrol_path = []
        self.patrol_waypoints = []
        self.current_waypoint = None
        self._patrol_scanned_ts = {}
        self._patrol_history_by_map = {}
        self._patrol_sector_visit_ts = {}
        self._patrol_heading = (0.0, 0.0)
        self._patrol_frontier_retry_at = 0.0
        self._patrol_no_wp_cooldown = 0.0
        self._patrol_finished_ts = {}
        self._patrol_unreachable_until = {}
        self._patrol_scan_zone = None
        self._patrol_visibility_key = None
        self._patrol_visible = ()
        self.patrol_waypoint = None
        self.visited_cells = []
        self.temp_blocked_cells = {}
        self.visual_occluded_cells = {}
        self._visual_walk_probe = None
        self._last_visual_failure = None
        self._plateau_short_step_until = 0.0
        self.stuck_count = 0
        self.patrol_target_route = None  # (map_name, x, y, target_npc_or_warp)
        self.nav_goal = None  # (map_name, x, y) — rota direcionada INDEPENDENTE do auto_patrol
        self.manual_nav_goal = None
        self._minimap_goal = None
        self._minimap_path_request = None
        self._minimap_path_worker = None
        self.minimap_nav = True
        self.travel_plan = None
        self._travel_allowed_portal = None
        self._world_map_open = False
        self._world_map_popup = None
        self._world_map_region = "all"
        self._world_map_candidates = []
        self._world_map_notice = None
        self.filters_config = load_filters_config()
        try:
            from grf_catalog_ui import load_item_tiers
            self.item_tiers = load_item_tiers()
        except Exception:
            self.item_tiers = {"t1": [], "t3": []}
        self.auto_loot = bool(self.filters_config.get("bot_loot_enabled", True))
        self.auto_farm = bool(self.filters_config.get("bot_combat_enabled", True))
        self.skills_config = load_skills_config()
        self._skill_cooldowns = {}
        self._skill_target_attempts = {}
        self._skill_cast_until = 0.0
        self._pending_buff_key = None
        self._pending_skill_target = None
        self._skill_approach_step = None
        self._skill_cast_started_at = 0.0
        self._skill_cast_target_gid = None
        self._skill_cast_max_range = 9.0
        self._skill_cast_skill_id = 0
        self._active_splash_gid = None
        # ── Parte 3: estado pré-combate por mob_gid ───────────────────────────
        # state ∈ {"PENDING", "ARMING", "WAITING", "CASTING", "DONE", "FAILED"}
        self._precombat_states: dict = {}          # {(mob_gid, idx): state}
        self._precombat_click_attempts: dict = {}  # {(mob_gid, idx): int}
        self._precombat_cast_until: float = 0.0    # monotonic: bloqueia ataques durante cast
        self._precombat_last_cs_ts: float = 0.0    # ts do último C->S de skill
        self._precombat_wait_until: float = 0.0    # aguarda resposta TCP até este ts
        self._precombat_active_slot: dict = {}      # slot em execução
        self._precombat_cursor_armed: bool = False
        self._precombat_key_future = None
        self._precombat_need_hover_reset: bool = False
        self._last_dispatched_skill_slot = None    # (ts_monotonic, idx)
        self._active_splash_until = 0.0
        self.tier1_items = self.filters_config.get("tier1_items", [])
        self.tier3_items = self.filters_config.get("tier3_items", [])
        if isinstance(feed, LiveFeed):
            feed.world.drop_is_priority = self._is_priority_drop
        self.tier3_max_weight_pct = self.filters_config.get("tier3_max_weight_pct", 55)
        self.world_routes_data = load_world_routes()
        self.world_map_regions_data = load_world_map_regions(self.world_routes_data)
        self._learned_warps = load_learned_warps()
        self._navigation_kafras = load_kafra_network()
        self._last_warp_seen = 0.0
        self._intentional_portal_click = None
        self.nav_path = None
        self.farm_map = None
        self.retreat_origin_map = None
        self.retreat_return_portal_pos = None
        self._kafra_cycle = None
        self._kafra_manual = False
        self._kafra_requested = False
        self._kafra_capacity_latched = False
        self._kafra_block = None
        self._map_stabilize_until = 0.0
        self._last_stabilized_map = None
        self._last_map_server_transition_ts = 0.0
        self._last_map_arrival_ts = 0.0
        self.center_popup_until = 0.0
        self._last_handled_invite_ts = 0.0
        self._engagement = None
        self._engage_state = None
        self._engagement_zone = None
        self._last_kill_event = 0.0
        self.post_kill_wait_until = 0.0
        self.last_kill_pos = None
        # Suporte a hardware HID (driver Interception e/ou Serial USB HID para bypass de anti-cheat)
        import os as _os
        self.interception = InterceptionDriver()
        serial_env = _os.environ.get("RAG_SERIAL_PORT") or _os.environ.get("SERIAL_PORT")
        self.serial_hid = SerialHID(port=serial_env)
        self._anti_cheat_warning_shown = False
        # Admin check para feedback no HUD
        try:
            self.is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            self.is_admin = False
        self._INPUT_MOUSE = INPUT_MOUSE
        self._INPUT = INPUT
        self._MOUSEINPUT = MOUSEINPUT
        # PID do processo Python para verificação de foco
        self._own_pid = _os.getpid()
        # Throttle de log de diagnóstico [ClickDebug]: no máximo 1 linha por segundo
        self._last_debug_log = 0.0
        # Dimensões da tela virtual (para validação de coordenadas)
        SM_CXSCREEN = 0
        SM_CYSCREEN = 1
        self._screen_w = self.user32.GetSystemMetrics(SM_CXSCREEN) or 1920
        self._screen_h = self.user32.GetSystemMetrics(SM_CYSCREEN) or 1080
        self._click_method = DEFAULT_CLICK_METHOD
        self._ragexe_pid = None
        self._game_window = (None, None, 0)
        self._overlay_visible = self.filters_config.get("hud_overlay_visible", True)
        self._show_routes = tk.BooleanVar(value=self.filters_config.get("hud_show_routes", True))
        self._automation_running = False
        self._pending_hud_interaction = None
        self._hud_npc_line_target = None
        self._hud_manual_clicks = collections.deque(maxlen=16)
        self._hud_click_grace = (0.0, 0.0)
        self._hud_pressed_keys = None
        self._hud_binding_action = None
        self._hud_edit = None
        self._hud_edit_window = None
        self._world_map_keys = None
        self._key_message_hwnd = None
        self._last_key_error = None
        self._sit_test = None
        self._hud_choice = None
        self._hud_choice_button = None
        self._hud_hotkeys = self._load_hud_hotkeys()
        self._hud_panel = None
        self._hud_drawer = None
        self._hud_submenu = None
        self._hud_panel_visible = True
        self._hud_active_drawer = None
        self._hud_active_submenu = None
        self._hud_drawer_paused = False
        self._hud_drawer_walk_since = None
        self._hud_drawer_frames = {}
        self._hud_drawer_buttons = {}
        self._hud_submenu_frames = {}
        self._hud_submenu_buttons = {}
        self._hud_pos = (self.filters_config.get("hud_x"), self.filters_config.get("hud_y"))
        self._hud_drawer_pos = None
        self._hud_submenu_pos = None
        self._hud_dragging = False
        self._hud_drag_state = None
        self._hud_tray = None
        self._hud_tray_restore = Event()
        self._hud_update_after = None
        self.current_viewport = None
        self._monster_filter = ""
        self._hud_btns = {}
        self._walk_watchdog = None
        self._show_mobs = tk.BooleanVar(value=True)
        self._show_drops = tk.BooleanVar(value=True)
        self._show_npcs = tk.BooleanVar(value=True)
        self._show_warps = tk.BooleanVar(value=True)
        self._show_players = tk.BooleanVar(value=False)
        self._show_item_name = tk.BooleanVar(value=bool(self.filters_config.get("show_item_name", True)))
        self._show_item_zeny = tk.BooleanVar(value=bool(self.filters_config.get("show_item_zeny", True)))
        self._show_item_drop_rate = tk.BooleanVar(value=bool(self.filters_config.get("show_item_drop_rate", True)))
        self._show_item_tier = tk.BooleanVar(value=bool(self.filters_config.get("show_item_tier", True)))
        self._color_item_by_rarity = tk.BooleanVar(value=bool(self.filters_config.get("color_item_by_rarity", True)))
        try:
            from item_db_catalog import get_item_drop_catalog
            self._item_drop_catalog = get_item_drop_catalog()
        except Exception:
            self._item_drop_catalog = None
        self._mob_filter_mode = self.filters_config.get("mob_filter_mode", "Todos")
        self._drop_filter_mode = self.filters_config.get("drop_filter_mode", "Todos")
        self.mob_whitelist = set(self.filters_config.get("mob_whitelist", ()))
        self.mob_whitelist_names = set()
        self.mob_blacklist = set(self.filters_config.get("mob_blacklist", ()))
        self.mob_blacklist_names = set()
        self.drop_whitelist = set(self.filters_config.get("drop_whitelist", ()))
        self.drop_whitelist_names = set()
        self.drop_blacklist = set(self.filters_config.get("drop_blacklist", ()))
        self.drop_blacklist_names = set()
        self._patrol_ab_recording = None
        self._patrol_space_last_ts = 0.0
        self._patrol_space_was_down = False
        self._hud_tooltip_win = None
        self._city_travel_state = None
        self._click_in_progress = False
        self._click_retry_history = collections.OrderedDict()
        self._game_key_ready = threading.Condition()
        self._game_key_closed = False
        self._game_key_queue = collections.deque()
        self._game_key_worker_active = False
        self._game_key_pending = set()
        self._menu_selection_active = False
        self._last_sit_attempt_at = float("-inf")
        self._sit_attempts = 0
        self._sit_confirmation = None
        self._action_click_used = None
        self._last_patrol_click_target = None
        self._directed_replan_at = 0.0
        self._directed_failures = 0
        self._patrol_interaction = None
        self._session_kills = collections.Counter()
        self._session_items = collections.Counter()
        self._session_item_ids = collections.defaultdict(set)
        self._session_items_lock = Lock()
        self._session_kill_count = 0
        self._kill_history_last_check = time.monotonic()
        self._session_active_seconds = 0.0
        self._session_active_since = None
        world = getattr(self.feed, "world", None)
        if world:
            world.on_pickup_ack_callback = self._on_pickup_ack
            world.warp_intent_callback = self._is_intentional_warp
        self._create_hud_panel()
        if hasattr(self.feed, "camera"):
            self.feed.camera.on_lbutton_down_callback = self._on_game_lbutton_down
            self.feed.camera.on_physical_click = self._record_hud_click


    def close(self):
        """Libera conexões seriais e contextos de driver HID."""
        with self._game_key_ready:
            self._game_key_closed = True
            self._game_key_ready.notify()
        if self._hud_update_after is not None:
            try:
                self.root.after_cancel(self._hud_update_after)
            except tk.TclError:
                pass
            self._hud_update_after = None
        self._stop_hud_tray()
        self._close_world_map_popup()
        camera = getattr(self.feed, "camera", None)
        if camera:
            camera.on_physical_click = None
            if hasattr(camera, "close_win32_camera"):
                camera.close_win32_camera()
        if getattr(self, "_layered_surface", None) is not None:
            self._layered_surface.close()
        if getattr(self, "handle", None):
            try:
                u32.DestroyWindow(self.handle)
            except Exception:
                pass
            self.handle = None
        if hasattr(self, "serial_hid") and self.serial_hid:
            self.serial_hid.close()
        if hasattr(self, "interception") and self.interception:
            self.interception.close()
        # Stop TCP bot controller and relay
        if getattr(self, "_net_farm_controller", None) is not None:
            try:
                self._net_farm_controller.stop()
            except Exception:
                pass
            self._net_farm_controller = None
        relay = getattr(self, "_packet_relay", None)
        if relay is not None:
            try:
                relay.stop()
            except Exception:
                pass


    def refresh(self):
        try:
            self._refresh_frame()
        except Exception:
            log_overlay_exception("REFRESH")
        finally:
            now_pc = time.perf_counter()
            period = (1.0 / 30.0) if self._hud_render_foreground else 0.05
            next_at = getattr(self, "_next_refresh_at", 0.0)
            if next_at <= 0.0 or (now_pc - next_at) > period * 3.0:
                next_at = now_pc + period
            else:
                next_at += period
            self._next_refresh_at = next_at
            delay_ms = max(1, round((next_at - now_pc) * 1000.0))
            self.window.after(delay_ms, self.refresh)

    def _refresh_frame(self):
        camera = getattr(self.feed, "camera", None)
        if isinstance(camera, CameraTracker):
            camera.drain_mouse_events()
        if self._hud_tray_restore.is_set():
            self._hud_tray_restore.clear()
            self._restore_hud()

        viewport_provider = getattr(self.feed, "viewport", None)
        game_hwnd = getattr(viewport_provider, "handle", None) or self._game_window[0]
        if not game_hwnd or not u32.IsWindow(game_hwnd):
            now_mono = time.monotonic()
            if now_mono - getattr(self, "_last_hwnd_redetect_at", 0.0) >= 1.0:
                self._last_hwnd_redetect_at = now_mono
                game_hwnd = self.get_game_hwnd(game_hwnd)
        game_window = self._remember_game_window(game_hwnd)
        self._relay_active()
        fg = u32.GetForegroundWindow() or 0
        self._poll_world_map_keys(fg)
        foreground = self._is_game_focused(fg, game_window=game_window)
        hud_focused = foreground or self._is_hud_foreground(fg)
        anchor = game_window[1] if hud_focused else None
        previous_anchor = self._hud_render_anchor
        now = time.monotonic()
        if self._session_active_since is not None:
            self._session_active_seconds += now - self._session_active_since
        self._session_active_since = None
        self._hud_focus_lost_since = None
        self._hud_render_foreground, self._hud_render_anchor = hud_focused, anchor
        if anchor != previous_anchor:
            self._hud_restack_render = True

        if not self._hud_render_foreground:
            self._finish_hud_edit()
            self._dismiss_hud_choice()
            self._close_world_map_popup()
            self._hud_pressed_keys = None
            self._hud_manual_clicks.clear()
            self._position_render_window(None)
            self._hud_snapshot_missing_since = None
            self._hud_drawer_walk_since = None
            self.current_viewport = None
            self.last = None
            self._sync_hud_windows(None, False)
            if self._relay_active() and self._hud_can_run() and (
                self.auto_farm or self.auto_patrol or self._has_hud_travel() or self.auto_loot
            ):
                snapshot = self.feed.current(allow_headless=True)
                if snapshot is not None:
                    self._action_click_used = False
                    try:
                        self._handle_actions(snapshot)
                    except Exception:
                        log_overlay_exception("_HANDLE_ACTIONS_BG")
                    finally:
                        self._action_click_used = None
                    self._session_active_since = now
            return

        snapshot = self.feed.current()
        run_logic = now >= getattr(self, "_logic_tick_next_at", 0.0)
        if run_logic:
            self._logic_tick_next_at = now + 0.08
        stats = (self.feed.stats() if hasattr(self.feed, "stats") else None) if run_logic else self.last_stats
        hud_viewport = snapshot.viewport if snapshot else None
        if hud_viewport is None and callable(viewport_provider):
            hud_viewport = viewport_provider()
        if hud_viewport is None and self._hud_render_anchor:
            hwnd = self._hud_render_anchor
            bounds = wintypes.RECT()
            origin = wintypes.POINT()
            if (u32.GetClientRect(hwnd, ctypes.byref(bounds)) and bounds.right > 0 and bounds.bottom > 0
                    and u32.ClientToScreen(hwnd, ctypes.byref(origin))):
                hud_viewport = (origin.x, origin.y, bounds.right, bounds.bottom)
        if hud_viewport is None and anchor == previous_anchor:
            hud_viewport = self.current_viewport
        self.current_viewport = hud_viewport
        try:
            if snapshot is None:
                if self._hud_snapshot_missing_since is None:
                    self._hud_snapshot_missing_since = now
                if not self._overlay_visible or now - self._hud_snapshot_missing_since >= 0.12:
                    self._position_render_window(None)
                    self.last = None
            else:
                self._hud_snapshot_missing_since = None
                self._learn_accidental_warp(snapshot)
                try:
                    if self.draw(snapshot, stats):
                        self.last = snapshot
                        self.last_stats = stats
                except Exception:
                    log_overlay_exception("DRAW")
        finally:
            if run_logic or not getattr(self, "_hud_panel_synced_once", False):
                self._hud_panel_synced_once = True
                self._sync_hud_windows(hud_viewport, True, self._hud_render_anchor)
        if run_logic:
            self._poll_hud_input()

        world = getattr(self.feed, "world", None)
        if (self._hud_active_drawer and not self._hud_drawer_paused and self._hud_binding_action is None
                and self._hud_edit is None and snapshot is not None
                and getattr(world, "_is_player_walking", lambda: False)()):
            if self._hud_drawer_walk_since is None:
                self._hud_drawer_walk_since = now
            elif now - self._hud_drawer_walk_since >= 0.25:
                self._close_hud_drawer()
        else:
            self._hud_drawer_walk_since = None

        if run_logic and snapshot is not None and (foreground or self._hud_render_foreground):
            self._action_click_used = False
            try:
                self._handle_actions(snapshot)
            except Exception:
                log_overlay_exception("_HANDLE_ACTIONS")
            finally:
                self._action_click_used = None
            if self._hud_can_run() and (self.auto_farm or self.auto_patrol or self._has_hud_travel()):
                self._session_active_since = now
        elif self._hud_can_run() and (self.auto_patrol or self.nav_goal) and self._net_farm_controller is None:
            self._click_debug("PATROL bloqueado: janela do Ragexe sem foco ou sem dados para projeção.")



def sample_objects(t):
    return [
        {"key": "d1", "kind": "drop", "id": 578, "u": .40 + .06 * math.sin(t), "v": .62},
        {"key": "d2", "kind": "drop", "id": 921, "u": .55, "v": .57},
        {"key": "m1", "kind": "mob", "id": 1014, "u": .70, "v": .48 + .09 * math.sin(t)},
    ]


def demo(root, path):
    root.deiconify()
    root.title("Ragnalok | Demonstração de dados ao vivo")
    root.geometry("760x440")
    canvas = tk.Canvas(root, bg="#243247", highlightthickness=0)
    canvas.pack(fill="both", expand=True)
    started = time.monotonic()

    def publish():
        elapsed = time.monotonic() - started
        visible = root.state() == "normal" and root.winfo_viewable()
        width, height = canvas.winfo_width(), canvas.winfo_height()
        objects = sample_objects(elapsed) if visible else []
        if int(elapsed / 4) % 2 == 1:
            objects = [item for item in objects if item["key"] != "d2"]
        data = {"version": 1, "viewport": {
            "left": canvas.winfo_rootx(), "top": canvas.winfo_rooty(),
            "width": width, "height": height,
        }, "objects": objects}
        building = path.with_suffix(".tmp")
        building.write_text(json.dumps(data), encoding="utf-8")
        os.replace(building, path)
        canvas.delete("all")
        canvas.create_text(25, 22, anchor="nw", text="Demonstração local do overlay", fill="#EAF2FF", font=("Segoe UI", 19, "bold"))
        canvas.create_text(27, 63, anchor="nw", text="Os dados desta janela são simulados. Esc para fechar.", fill="#B5C9E1", font=("Segoe UI", 11))
        for item in objects:
            x, y = width * item["u"], height * item["v"]
            canvas.create_oval(x - 8, y - 8, x + 8, y + 8, fill="#667D96", outline="")
        root.after(75, publish)

    root.bind("<Escape>", lambda _: root.destroy())
    publish()


def mock_viewport(root):
    root.deiconify()
    root.title("Ragnalok | Validação TCP em loopback")
    root.geometry("760x440")
    canvas = tk.Canvas(root, bg="#243247", highlightthickness=0)
    canvas.pack(fill="both", expand=True)
    canvas.create_text(25, 22, anchor="nw", text="Pacotes rAthena em 127.0.0.1",
                       fill="#EAF2FF", font=("Segoe UI", 19, "bold"))
    canvas.create_text(27, 63, anchor="nw", text="Auto-câmera 3D Ragnarok ativa. Esc para fechar.",
                       fill="#B5C9E1", font=("Segoe UI", 11))
    canvas.create_rectangle(280, 190, 370, 280, fill="#364E43", outline="#587962")
    root.bind("<Escape>", lambda _: root.destroy())

    def viewport():
        if root.state() == "normal" and canvas.winfo_viewable():
            width, height = canvas.winfo_width(), canvas.winfo_height()
            return canvas.winfo_rootx(), canvas.winfo_rooty(), width, height
        return None

    try:
        viewport.handle = u32.GetAncestor(root.winfo_id(), 2)
    except Exception:
        viewport.handle = None

    return viewport


_MEMORY_WARMUP_LOCK = threading.Lock()


def warmup_memory_bridge(pid: int | None = None, relay=None, camera=None) -> None:
    """Anexa leitor Win32 ReadProcessMemory à câmera (ThemidaSendEmulator permanece lazy)."""
    with _MEMORY_WARMUP_LOCK:
        if camera is not None and hasattr(camera, "attach_win32_camera"):
            try:
                camera.attach_win32_camera(pid=pid)
            except Exception as exc:
                print(f"[Warmup] Aviso ao anexar Win32CamReader: {exc}", flush=True)


def autodetect_live_session(args, stop_event=None):
    """Autodetecta interface, server, port e window a partir de Ragexe.exe ativo."""
    last_status = None
    target_name = "ragexe.exe"

    print("[Live] Iniciando autodetecção de ambiente para Ragexe.exe...", flush=True)

    while True:
        if stop_event is not None and stop_event.is_set():
            raise SystemExit(0)
        target_proc = None
        for p in psutil.process_iter(["pid", "name"]):
            try:
                pname = p.info["name"]
                if pname and pname.lower() == target_name:
                    target_proc = p
                    break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        if not target_proc:
            status = "Aguardando inicialização do processo Ragexe.exe..."
            if status != last_status:
                print(status, flush=True)
                last_status = status
            if stop_event is not None:
                if stop_event.wait(1.0):
                    raise SystemExit(0)
            else:
                time.sleep(1)
            continue

        try:
            conns = (target_proc.net_connections(kind="tcp")
                     if hasattr(target_proc, "net_connections")
                     else target_proc.connections(kind="tcp"))
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            if stop_event is not None:
                if stop_event.wait(1.0):
                    raise SystemExit(0)
            else:
                time.sleep(1)
            continue

        def _is_external_game_ip(ip_str: str) -> bool:
            return bool(ip_str and not ip_str.startswith("127.") and ip_str != "::1")

        est_conns = [c for c in conns if c.status == psutil.CONN_ESTABLISHED and c.raddr]
        game_conns = [c for c in est_conns if c.raddr.port != 443 and _is_external_game_ip(c.raddr.ip)]

        if not game_conns:
            status = f"Ragexe.exe (PID {target_proc.pid}) em execução. Aguardando conexão TCP externa do jogo..."
            if status != last_status:
                print(status, flush=True)
                last_status = status
            time.sleep(1)
            continue

        non_pregame = [c for c in game_conns if c.raddr.port not in (6900, 6121)]
        if not non_pregame:
            ports_txt = ", ".join(str(p) for p in sorted({c.raddr.port for c in game_conns}))
            status = f"Ragexe.exe na tela de login/seleção de personagem (porta {ports_txt}). Aguardando conexão com map-server..."
            if status != last_status:
                print(status, flush=True)
                last_status = status
            time.sleep(1)
            continue

        preferred = [c for c in non_pregame if c.raddr.port != 6900]
        map_conn = preferred[-1] if preferred else non_pregame[-1]
        break

    if not args.server:
        args.server = ipaddress.ip_address(map_conn.raddr.ip)
    if not args.port:
        args.port = map_conn.raddr.port
    if not args.local_port:
        args.local_port = map_conn.laddr.port

    det_hwnd, _, det_title = find_ragnarok_window(target_proc.pid)
    args.window_handle = det_hwnd
    args.ragexe_pid = target_proc.pid
    if not args.window:
        args.window = det_title or "Ragnarok"
    if det_hwnd:
        print(f"  Janela:         0x{det_hwnd:X} ('{det_title}')", flush=True)
    else:
        print("  Janela:         aguardando janela 'Ragnarok'...", flush=True)

    try:
        proc_exe = Path(target_proc.exe())
        proc_dir = proc_exe.parent
        if not args.grf or not Path(args.grf).is_file():
            cand_grf = proc_dir / "data.grf"
            if cand_grf.is_file():
                args.grf = cand_grf
        if not args.catalog or not Path(args.catalog).is_file():
            cand_lua = proc_dir / "System" / "itemInfo.lua"
            if cand_lua.is_file():
                args.catalog = cand_lua
            else:
                cand_lub = proc_dir / "System" / "itemInfo.lub"
                if cand_lub.is_file():
                    args.catalog = cand_lub
    except Exception:
        pass

    print("-" * 60, flush=True)
    print("Ambiente de jogo detectado com sucesso (TCP Relay):", flush=True)
    print(f"  PID Ragexe.exe: {args.ragexe_pid}", flush=True)
    print(f"  Servidor:Porta: {args.server}:{args.port}", flush=True)
    if args.grf and Path(args.grf).is_file():
        print(f"  GRF:            {args.grf}", flush=True)
    if args.catalog and Path(args.catalog).is_file():
        print(f"  Catálogo:       {args.catalog}", flush=True)
    print("-" * 60, flush=True)
    Thread(target=warmup_memory_bridge, kwargs={"pid": args.ragexe_pid}, name="warmup_memory_bridge", daemon=True).start()


def run_debug_session(args, stop_event=None) -> None:
    """Anexa ao Ragexe.exe antes do login e captura todo o tráfego TCP (Login/Char/PIN/Map) via Flag.SNIFF."""
    target_name = "ragexe.exe"
    last_status = None
    target_proc = None

    print("[Debug] Aguardando inicialização de Ragexe.exe (attach imediato pré-login)...", flush=True)
    while target_proc is None:
        if stop_event is not None and stop_event.is_set():
            return
        for p in psutil.process_iter(["pid", "name"]):
            try:
                pname = p.info["name"]
                if pname and pname.lower() == target_name:
                    target_proc = p
                    break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        if target_proc is None:
            status = "[Debug] Aguardando processo Ragexe.exe..."
            if status != last_status:
                print(status, flush=True)
                last_status = status
            if stop_event is not None:
                if stop_event.wait(0.1):
                    return
            else:
                time.sleep(0.1)

    pid = int(target_proc.pid)
    exe_path = ""
    try:
        exe_path = str(target_proc.exe())
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        pass
    cmdline = get_process_command_line(pid)

    print("-" * 60, flush=True)
    print(f"[Debug] Ragexe.exe detectado imediatamente: PID={pid}", flush=True)
    print(f"[Debug] Exe:     {exe_path or '(indisponivel)'}", flush=True)
    print(f"[Debug] CmdLine: {cmdline or '(vazio/indisponivel)'}", flush=True)
    print("-" * 60, flush=True)

    sniffer = DebugPacketSniffer(
        pid,
        log_dir=_get_base_dir() / "logs",
        cmdline=cmdline,
        exe_path=exe_path,
        stop_event=stop_event,
    )
    try:
        sniffer.run()
    except KeyboardInterrupt:
        print("\n[Debug] Encerrando sniffer passivo...", flush=True)
    finally:
        sniffer.stop()
        sniffer.close()



def run_live(root, args, names, tray=None):
    lengths = packet_lengths(args.packet_lengths)
    world = World(args.initial_map, args.legacy_fields, args.player_speed)
    viewport = mock_viewport(root) if args.mock else GameViewport(args.window, getattr(args, "window_handle", None))
    terrain = None if args.flat else Terrain(args.grf)
    world.terrain = terrain
    camera = CameraTracker(
        getattr(viewport, "handle", None),
        getattr(args, "ragexe_pid", None),
        world,
        terrain,
    )
    stop, ready = Event(), Event()
    traffic_log = None if (args.interface or args.mock) else TcpCaptureLog(_get_base_dir() / "logs")
    loop = Loopback(world, lengths, stop, not args.interface) if args.mock else None
    threads = []
    errors = []

    def worker(action):
        try:
            action()
        except Exception as exc:
            import traceback
            traceback.print_exc()
            errors.append(exc)
            world.reset()
            stop.set()

    def start(action):
        thread = Thread(target=worker, args=(action,), daemon=True)
        thread.start()
        threads.append(thread)

    detected_port = loop.port if loop else int(args.port or 5121)
    bridge = RelayWorldBridge(world, lengths)
    relay = None
    if not args.mock:
        detected_server = str(args.server) if getattr(args, "server", None) else None
        relay = PacketRelay(
            detected_port,
            on_packet=bridge.on_packet,
            server_ip=detected_server,
            target_pid=getattr(args, "ragexe_pid", None),
        )
        if not relay.start(detected_port):
            raise RuntimeError(f"Não foi possível iniciar PacketRelay na porta {detected_port} (WinDivert/pydivert).")
        ready.set()
        print(f"[Relay] PacketRelay TCP ativo na porta {detected_port} (use_unicorn=True — ThemidaSendEmulator).", flush=True)
        Thread(
            target=warmup_memory_bridge,
            kwargs={
                "pid": getattr(args, "ragexe_pid", None),
                "relay": relay,
                "camera": camera,
            },
            name="warmup_memory_bridge_emu",
            daemon=True,
        ).start()
    elif args.interface:
        server, port = ("127.0.0.1", loop.port)
        ragexe_pid = getattr(args, "ragexe_pid", None)
        start(lambda: capture(world, lengths, args.interface, server, port, args.local_port, stop, ready, ragexe_pid,
                              traffic_log=traffic_log))
        print(f"Captura TCP passiva em {args.interface}, servidor {server}:{port}.", flush=True)
    else:
        ready.set()
    if loop:
        def run_mock():
            while not ready.wait(.1):
                if stop.is_set():
                    return
            if not stop.is_set():
                loop.run()

        start(run_mock)
    overlay = Overlay(root, LiveFeed(world, terrain, camera, viewport, traffic_log), names)
    if tray is not None:
        overlay._hud_tray = tray
        tray.attach_overlay(overlay, root=root, stop_event=stop)
    world.on_pickup_ack_callback = overlay._on_pickup_ack
    overlay._click_method = args.click_method
    overlay._ragexe_pid = getattr(args, "ragexe_pid", None)
    overlay._hardware_cursor = getattr(args, "hardware_cursor", False)
    if relay is not None:
        overlay._packet_relay = relay
        relay.add_session_reset_callback(lambda reason: world.purge_session_entities(reason))
        world.on_server_move_callback = lambda _m: relay.begin_map_loading()

        def _on_map_accept():
            relay.on_map_accept()
            if getattr(world, "_map_loading_pending", False):
                world._map_loading_pending = False
                world._map_loading_until = 0.0
            curr_m = getattr(world, "map", None)
            if not curr_m and getattr(args, "ragexe_pid", None):
                curr_m = read_ragexe_map_name(args.ragexe_pid)
                if curr_m:
                    world.map = curr_m
                    world.current_map = f"{curr_m}.gat"
            if curr_m:
                try:
                    terrain.for_map(curr_m)
                except Exception:
                    pass

        world.on_map_accept_callback = _on_map_accept

        def _on_player_move(_x, _y):
            relay.on_world_activity(135)
            if getattr(world, "_map_loading_pending", False):
                world._map_loading_pending = False
                world._map_loading_until = 0.0

        world.on_player_move_callback = _on_player_move
        overlay._relay_port = detected_port
    if getattr(args, "auto_patrol", False):
        overlay.auto_patrol = True
    if getattr(args, "route", None):
        r_map, r_x, r_y, r_target = args.route
        overlay.patrol_target_route = (r_map, int(r_x), int(r_y), int(r_target) if r_target.isdecimal() else r_target)
    if getattr(args, "serial_port", None):
        overlay.serial_hid.connect(args.serial_port, getattr(args, "serial_baud", 115200))
    if getattr(args, "interception_dll", None):
        overlay.interception = InterceptionDriver(args.interception_dll)

    def watch_worker():
        if errors:
            root.destroy()
        else:
            root.after(100, watch_worker)

    shutdown_mgr = get_shutdown_manager()
    shutdown_mgr.configure(
        relay=relay,
        overlay=overlay,
        root=root,
        stop_event=stop,
        tray=tray,
        controller_getter=lambda: getattr(overlay, "_net_farm_controller", None),
    )

    root.protocol("WM_DELETE_WINDOW", lambda: request_graceful_shutdown("WM_CLOSE"))
    if getattr(overlay, "_hud_panel", None) is not None:
        overlay._hud_panel.protocol("WM_DELETE_WINDOW", lambda: overlay._request_exit_from_tray(stop))

    try:
        overlay.refresh()
        camera.start_tracking(root, viewport, game_has_focus=overlay._is_game_focused,
                              is_ui_point=overlay._is_point_in_game_ui)
        watch_worker()
        root.mainloop()
    finally:
        stop.set()
        if getattr(overlay, "_net_farm_controller", None) is not None:
            try:
                overlay._net_farm_controller.stop()
            except Exception:
                pass
        if relay is not None:
            try:
                relay.graceful_drain_and_close()
            except Exception:
                pass
        for thread in threads:
            thread.join(2)
        if traffic_log is not None:
            traffic_log.close()
        if loop:
            loop.close()
        if terrain:
            terrain.close()
        if hasattr(overlay, "close"):
            overlay.close()
    if errors:
        raise RuntimeError(f"Feed interrompido. {errors[0]}") from errors[0]


def tcp_port(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("A porta deve estar entre 1 e 65535.")
    return port


def _configure_frozen_dll_dirs() -> None:
    """Register bundled _MEIPASS/_internal DLL directories for PyInstaller frozen builds."""
    if not getattr(sys, "frozen", False):
        return
    _meipass = getattr(sys, "_MEIPASS", None)
    _base_dir = _get_base_dir()
    _dll_dirs = []
    if _meipass:
        _dll_dirs.extend([Path(_meipass), Path(_meipass) / "unicorn" / "lib"])
    _dll_dirs.extend([_base_dir / "_internal", _base_dir / "_internal" / "unicorn" / "lib"])
    if hasattr(os, "add_dll_directory"):
        _handles = globals().setdefault("_FROZEN_DLL_DIR_HANDLES", [])
        for _d in _dll_dirs:
            if _d.is_dir():
                try:
                    _handles.append(os.add_dll_directory(str(_d)))
                except OSError:
                    pass
    if not os.environ.get("LIBUNICORN_PATH"):
        for _d in _dll_dirs:
            if (_d / "unicorn.dll").is_file():
                os.environ["LIBUNICORN_PATH"] = str(_d)
                break


def _run_check_imports() -> int:
    """Verify all required third-party, local modules, and native DLLs without launching hooks."""
    import importlib

    _configure_frozen_dll_dirs()
    required_modules = [
        "psutil",
        "pydivert",
        "pydivert.windivert_dll",
        "unicorn",
        "capstone",
        "pefile",
        "numpy",
        "PIL",
        "PIL.Image",
        "PIL.ImageTk",
        "PIL.ImageGrab",
        "PIL.ImageDraw",
        "cv2",
        "scapy",
        "tkinter",
        "bot_farm_controller",
        "graceful_shutdown",
        "grf_catalog_ui",
        "grf_reader",
        "item_db_catalog",
        "overlay_gdi",
        "overlay_hud",
        "overlay_nav",
        "packet_relay",
        "rathena_feed",
        "rathena_terrain",
        "ro_cmd_queue",
        "themida_send_emu",
        "win32_cam_reader",
    ]
    failures: list[str] = []
    for mod_name in required_modules:
        try:
            importlib.import_module(mod_name)
        except Exception as exc:
            failures.append(f"{mod_name}: {exc}")

    try:
        import pydivert.windivert_dll as _wd

        dll_path = Path(_wd.DLL_PATH)
        sys_path = dll_path.with_suffix(".sys")
        if not dll_path.is_file():
            failures.append(f"WinDivert DLL missing at {dll_path}")
        if not sys_path.is_file():
            failures.append(f"WinDivert SYS missing at {sys_path}")
    except Exception as exc:
        failures.append(f"pydivert.windivert_dll check: {exc}")

    try:
        import unicorn as _uc

        _uc.Uc(_uc.UC_ARCH_X86, _uc.UC_MODE_32)
    except Exception as exc:
        failures.append(f"unicorn.Uc init: {exc}")

    if failures:
        for item in failures:
            print(f"[check-imports] FAIL: {item}", file=sys.stderr)
        return 1

    print(f"[check-imports] OK: {len(required_modules)} modules + WinDivert/Unicorn binaries verified.")
    return 0


def main():
    init_session_logging(str(_get_base_dir() / "session.log"))
    if len(sys.argv) == 1:
        sys.argv.append("--live")
    parser = argparse.ArgumentParser(description="Overlay Windows para rAthena e snapshots JSON.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live", action="store_true", help="Captura passiva do servidor de mapas rAthena.")
    mode.add_argument("--debug", action="store_true", help="Sniffer passivo completo (Login/Char/PIN/Map) antes do login, sem HUD.")
    mode.add_argument("--mock", action="store_true", help="Pacotes mockados via TCP em 127.0.0.1.")
    mode.add_argument("--list-interfaces", action="store_true", help="Lista interfaces disponíveis para captura.")
    mode.add_argument("--source", type=Path, help="Arquivo local de snapshots JSON completos.")
    mode.add_argument("--demo", action="store_true", help="Janela de teste com dados simulados.")
    mode.add_argument("--check-imports", action="store_true", help="Verifica imports e binários nativos sem iniciar overlay ou hooks.")
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    parser.add_argument("--interface", help="Nome ou identificador da interface Npcap (autodetectado se omitido).")
    parser.add_argument("--server", type=ipaddress.ip_address, help="IP do servidor de mapas (autodetectado se omitido).")
    parser.add_argument("--port", type=tcp_port, default=None, help="Porta TCP do servidor de mapas (autodetectado se omitido, padrão 5121).")
    parser.add_argument("--local-port", type=tcp_port, help="Porta TCP local para selecionar uma conexão.")
    parser.add_argument("--window", help="Texto no título da janela do jogo (autodetectado se omitido).")
    parser.add_argument("--initial-map", help="Mapa inicial, pois o pacote de entrada traz apenas a posição.")
    parser.add_argument("--grf", type=Path, default=DEFAULT_GRF)
    parser.add_argument("--flat", action="store_true", help="Usa terreno plano para o mock sem data.grf.")
    parser.add_argument("--packet-lengths", type=Path, default=DEFAULT_LENGTHS, help="Tabela de comprimentos do PACKETVER.")
    parser.add_argument("--legacy-fields", action="store_true", help="Usa layout de entidades anterior ao campo shield de 32 bits.")
    parser.add_argument("--player-speed", type=int, default=150, help="Tempo de caminhada por célula, em ms.")
    parser.add_argument("--rotation", type=float, help="Rotação horizontal inicial da câmera (yaw) em graus.")
    parser.add_argument("--tilt", type=float, help="Inclinação inicial da câmera (pitch) em graus.")
    parser.add_argument("--distance", type=float, help="Distância inicial da câmera em unidades de mundo.")
    parser.add_argument("--zoom", type=float, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--click-method", default=DEFAULT_CLICK_METHOD,
                        choices=["tcp_relay", "touch_win32", "win32", "postmsg", "absolute", "touch", "touch_hybrid"],
                        help="Método de ação/clique. Padrão: %(default)s.")
    parser.add_argument("--click-mode", dest="click_mode_legacy", default=None,
                        choices=["absolute", "sendinput", "postmessage", "hybrid", "win32", "touch", "touch_hybrid", "postmsg"],
                        help=argparse.SUPPRESS)
    parser.add_argument("--network-actions", action="store_true",
                        help="Envia ações de auto-loot e auto-farm diretamente via injeção TCP (pydivert).")
    parser.add_argument("--dump-outbound", action="store_true",
                        help="Grava em outbound_samples.log os próximos 30 frames OUTBOUND para análise de trailer.")
    parser.add_argument("--packet-keys",
                        help="Chaves de rotação LCG do rAthena para ofuscação de opcode (ex: 0x7E241DE0,0x5E805580,0x3D807D80).")
    parser.add_argument("--admin", action="store_true",
                        help="Relança o script com elevação UAC (Administrador) se necessário.")
    parser.add_argument("--hardware-cursor", action="store_true",
                        help="Belt-and-suspenders: envia PostMessageW E SetCursorPos+SendInput simultaneamente (requer admin para SendInput funcionar com Ragexe.exe elevado).")
    parser.add_argument("--serial-port", default=None,
                        help="Porta serial para envio de comandos (x,y,click) para microcontrolador USB HID (ex: COM3).")
    parser.add_argument("--serial-baud", type=int, default=115200,
                        help="Baudrate da porta serial para microcontrolador USB HID (padrão: 115200).")
    parser.add_argument("--interception-dll", type=Path, default=None,
                        help="Caminho explícito para interception.dll caso não esteja na raiz do projeto.")
    parser.add_argument("--auto-patrol", action="store_true",
                        help="Inicia o overlay com Auto-Patrol / Roam ativado (alternável via tecla F6).")
    parser.add_argument("--route", nargs=4, metavar=("MAP", "X", "Y", "TARGET"),
                        help="Define rota de destino: mapa x y alvo_npc_ou_portal (ex: gef_fild06 180 120 45)")
    parser.add_argument("--verbose", action="store_true",
                        help="Exibe pacotes TCP repetitivos de alta frequência no log (ex: 0x00B0, 0x0141, 0x0446, 0x0984, 0x00BE).")
    args = parser.parse_args()
    import rathena_feed as _rf_log_cfg
    _rf_log_cfg.log_verbose_packets = bool(getattr(args, "verbose", False))
    if args.click_mode_legacy:
        legacy = args.click_mode_legacy.lower()
        if legacy in ("sendinput", "hybrid"):
            args.click_method = "win32"
        elif legacy == "postmessage":
            args.click_method = "postmsg"
        else:
            args.click_method = legacy
    if args.admin or args.live or args.mock or args.debug:
        shell = ctypes.windll.shell32
        if not shell.IsUserAnAdmin():
            relaunch = shell.ShellExecuteW
            relaunch.argtypes = (
                wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR,
                wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_int
            )
            relaunch.restype = wintypes.HINSTANCE
            if getattr(sys, "frozen", False):
                command_line = list2cmdline(sys.argv[1:])
            else:
                command_line = list2cmdline([str(Path(sys.argv[0]).resolve()), *sys.argv[1:]])
            result = relaunch(None, "runas", sys.executable, command_line, os.getcwd(), 1) or 0
            if result > 32:
                return
            print(f"[Admin] Elevação UAC não concedida (código {result}). O Windows pode bloquear cliques no jogo.", flush=True)
        try:
            from themida_send_emu import enable_se_debug_privilege
            enable_se_debug_privilege()
        except Exception:
            pass
    if args.check_imports:
        raise SystemExit(_run_check_imports())
    if args.list_interfaces:
        try:
            list_interfaces()
        except RuntimeError as exc:
            parser.exit(1, f"{exc}\n")
        return
    if args.flat and not args.mock:
        parser.error("--flat requer --mock.")
    if args.mock and (args.legacy_fields or args.local_port):
        parser.error("O mock usa layout moderno e uma porta local automática.")
    if args.zoom is not None:
        args.distance = float(args.zoom)
    if (args.player_speed <= 0
            or any(value is not None and not math.isfinite(value)
                   for value in (args.rotation, args.tilt, args.distance))):
        parser.error("Parâmetros de câmera ou velocidade inválidos.")

    tray_exit_event = Event()
    install_shutdown_hooks()
    get_shutdown_manager().configure(stop_event=tray_exit_event)
    _configure_frozen_dll_dirs()
    if args.live or args.mock:
        try:
            import unicorn
            import packet_relay
            import themida_send_emu
        except Exception as _imp_exc:
            print(f"[Startup] Aviso ao pre-carregar modulos de relay/Unicorn: {_imp_exc}", flush=True)

    tray = WindowsTrayIcon("Ragnalok Overlay", on_exit=tray_exit_event.set)
    tray.start()
    atexit.register(tray.stop)
    if args.debug:
        try:
            run_debug_session(args, stop_event=tray_exit_event)
        finally:
            tray.stop()
        return
    if args.live:
        autodetect_live_session(args, stop_event=tray_exit_event)
    elif args.mock and not args.port:
        args.port = 5121

    root = tk.Tk()

    def _tk_report_callback_exception(exc, val, tb):
        err = "".join(traceback.format_exception(exc, val, tb))
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        msg = f"\n[CRASH - TKINTER CALLBACK] {ts}\n{err}\n"
        sys.stderr.write(msg)
        sys.stderr.flush()
        if _SESSION_LOG_FILE:
            try:
                _SESSION_LOG_FILE.write(msg)
                _SESSION_LOG_FILE.flush()
            except Exception:
                pass

    root.report_callback_exception = _tk_report_callback_exception
    root.configure(bg=BG_KEY, highlightthickness=0, bd=0)
    root.withdraw()
    names = read_catalogs(args.catalog)
    try:
        if args.live or args.mock:
            try:
                run_live(root, args, names, tray=tray)
            except (OSError, ValueError, RuntimeError) as exc:
                parser.exit(1, f"{exc}\n")
        elif args.demo:
            with tempfile.TemporaryDirectory(prefix="ragnalok-feed-") as folder:
                path = Path(folder, "snapshot.json")
                overlay = Overlay(root, SnapshotFeed(path), names)
                overlay._hud_tray = tray
                tray.attach_overlay(overlay, root)
                overlay._click_method = args.click_method
                if getattr(args, "serial_port", None):
                    overlay.serial_hid.connect(args.serial_port, getattr(args, "serial_baud", 115200))
                if getattr(args, "interception_dll", None):
                    overlay.interception = InterceptionDriver(args.interception_dll)
                try:
                    demo(root, path)
                    overlay.refresh()
                    root.mainloop()
                finally:
                    overlay.close()
        else:
            overlay = Overlay(root, SnapshotFeed(args.source), names)
            overlay._hud_tray = tray
            tray.attach_overlay(overlay, root)
            overlay._click_method = args.click_method
            if getattr(args, "serial_port", None):
                overlay.serial_hid.connect(args.serial_port, getattr(args, "serial_baud", 115200))
            if getattr(args, "interception_dll", None):
                overlay.interception = InterceptionDriver(args.interception_dll)
            try:
                overlay.refresh()
                root.mainloop()
            finally:
                overlay.close()
    finally:
        tray.stop()


def disable_console_quick_edit() -> None:
    """Desativa ENABLE_QUICK_EDIT_MODE e ENABLE_INSERT_MODE no console Windows para evitar pausa ao clicar."""
    if os.name != "nt":
        return
    try:
        STD_INPUT_HANDLE = -10
        ENABLE_INSERT_MODE = 0x0020
        ENABLE_QUICK_EDIT_MODE = 0x0040
        ENABLE_EXTENDED_FLAGS = 0x0080
        kernel32 = ctypes.windll.kernel32
        h_stdin = kernel32.GetStdHandle(STD_INPUT_HANDLE)
        if not h_stdin or h_stdin == -1:
            return
        mode = wintypes.DWORD(0)
        if not kernel32.GetConsoleMode(h_stdin, ctypes.byref(mode)):
            return
        new_mode = (mode.value | ENABLE_EXTENDED_FLAGS) & ~(ENABLE_QUICK_EDIT_MODE | ENABLE_INSERT_MODE)
        kernel32.SetConsoleMode(h_stdin, new_mode)
    except Exception:
        pass


if __name__ == "__main__":
    disable_console_quick_edit()
    init_session_logging()
    try:
        main()
    except Exception as exc:
        traceback.print_exc()
        if getattr(sys, "frozen", False):
            try:
                input("\n[Pressione ENTER para fechar]")
            except Exception:
                pass
        sys.exit(1)
